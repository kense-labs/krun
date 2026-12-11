//! Shared bounded command runner for Bash, Git and native host providers.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use crate::{OutputStore, ToolError};
use serde_json::{Value, json};

const PREVIEW_BYTES: usize = 256 * 1024;
const COMMAND_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub workspace_root: PathBuf,
    pub read_only: bool,
    pub env: BTreeMap<String, String>,
    pub timeout: Duration,
}

/// Adapters wrap the command with the chosen OS sandbox before execution.
pub trait CommandBuilder: std::fmt::Debug + Send + Sync {
    fn build(&self, spec: &CommandSpec) -> io::Result<Command>;
}

/// Use only inside the guest or for an explicitly selected host debugging backend.
#[derive(Debug, Default)]
pub struct NativeCommandBuilder;
impl CommandBuilder for NativeCommandBuilder {
    fn build(&self, spec: &CommandSpec) -> io::Result<Command> {
        let program = spec
            .argv
            .first()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "command argv is empty"))?;
        let mut command = Command::new(program);
        command
            .args(&spec.argv[1..])
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(&spec.env);
        Ok(command)
    }
}

#[derive(Debug, Clone)]
pub struct CommandPolicy {
    pub builder: Arc<dyn CommandBuilder>,
    pub output: Option<OutputStore>,
}
impl Default for CommandPolicy {
    fn default() -> Self {
        Self {
            builder: Arc::new(NativeCommandBuilder),
            output: None,
        }
    }
}

impl CommandPolicy {
    pub fn run(
        &self,
        spec: &CommandSpec,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Value, ToolError> {
        if cancel.is_some_and(|flag| flag()) {
            return Err(ToolError::Cancelled);
        }
        if spec.timeout.is_zero() {
            return Err(ToolError::InvalidArgs(
                "positive command timeout required".into(),
            ));
        }
        let captures = [
            Capture::new(self.output.clone())?,
            Capture::new(self.output.clone())?,
        ];
        let mut command = self.builder.build(spec)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut scope = ProcessScope::prepare(&mut command)?;
        let mut child = command.spawn()?;
        let pid = child.id();
        if let Err(error) = scope.attach(&mut child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
        let exhausted = Arc::new(AtomicBool::new(false));
        let [out_capture, err_capture] = captures;
        let out_flag = Arc::clone(&exhausted);
        let out_reader = std::thread::spawn(move || out_capture.drain(stdout, &out_flag));
        let err_flag = Arc::clone(&exhausted);
        let err_reader = std::thread::spawn(move || err_capture.drain(stderr, &err_flag));
        let (sender, receiver) = mpsc::sync_channel(1);
        let (release, released) = mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            let ready = observe_exit(&mut child);
            let _ = sender.send(ready);
            let _ = released.recv();
            child.wait()
        });
        let deadline = Instant::now() + spec.timeout;
        let mut reason = "exited";
        let observed: io::Result<()> = loop {
            if cancel.is_some_and(|flag| flag()) {
                reason = "cancelled";
                scope.kill();
                break receiver
                    .recv()
                    .map_err(|_| io::Error::other("command wait failed"))?;
            }
            if exhausted.load(Ordering::Acquire) {
                reason = "output_limit_exceeded";
                scope.kill();
                break receiver
                    .recv()
                    .map_err(|_| io::Error::other("command wait failed"))?;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                reason = "timeout";
                scope.kill();
                break receiver
                    .recv()
                    .map_err(|_| io::Error::other("command wait failed"))?;
            };
            match receiver.recv_timeout(remaining.min(Duration::from_millis(10))) {
                Ok(result) => break result,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => break Err(io::Error::other("command wait failed")),
            }
        };
        // Descendants must not retain the output pipes after the leader exits.
        scope.kill();
        let _ = release.send(());
        let status = waiter
            .join()
            .map_err(|_| io::Error::other("command waiter failed"))?;
        let stdout = out_reader
            .join()
            .map_err(|_| io::Error::other("stdout reader failed"))??;
        let stderr = err_reader
            .join()
            .map_err(|_| io::Error::other("stderr reader failed"))??;
        observed?;
        let status = status?;
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let signal: Option<i32> = None;
        if reason == "cancelled" {
            return Err(ToolError::Cancelled);
        }
        if reason == "timeout" {
            return Err(ToolError::Msg("command timed out".into()));
        }
        if exhausted.load(Ordering::Acquire) {
            reason = "output_limit_exceeded";
        }
        if reason == "output_limit_exceeded" {
            return Err(ToolError::ResourceExhausted(
                "command output quota exceeded".into(),
            ));
        }
        Ok(json!({
            "exit_code": status.code(), "signal": signal, "pid": pid, "stdout": String::from_utf8_lossy(&stdout.preview), "stderr": String::from_utf8_lossy(&stderr.preview),
            "stdout_bytes": stdout.bytes, "stderr_bytes": stderr.bytes,
            "stdout_ref": stdout.reference, "stderr_ref": stderr.reference,
            "truncated": stdout.bytes > stdout.preview.len() as u64 || stderr.bytes > stderr.preview.len() as u64,
            "termination_reason": reason, "process_scope": scope.kind(),
        }))
    }
}

#[cfg(unix)]
fn observe_exit(child: &mut std::process::Child) -> io::Result<()> {
    // Keep the exited leader unreaped until its group is stopped, preventing PID reuse.
    loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: waitid only writes the supplied siginfo for this process's child.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(windows)]
fn observe_exit(child: &mut std::process::Child) -> io::Result<()> {
    child.wait().map(|_| ())
}

struct Capture {
    preview: Vec<u8>,
    file: Option<std::fs::File>,
    reference: Option<String>,
    store: Option<OutputStore>,
    bytes: u64,
}
impl Capture {
    fn new(store: Option<OutputStore>) -> io::Result<Self> {
        let (reference, file) = match &store {
            Some(store) => {
                let (reference, file) = store.create()?;
                (Some(reference), Some(file))
            }
            None => (None, None),
        };
        Ok(Self {
            preview: Vec::new(),
            file,
            reference,
            store,
            bytes: 0,
        })
    }
    fn drain(mut self, mut reader: impl Read, exhausted: &AtomicBool) -> io::Result<Self> {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            let count = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) => {
                    exhausted.store(true, Ordering::Release);
                    return Err(error);
                }
            };
            let available = COMMAND_BYTES.saturating_sub(self.bytes).min(count as u64) as usize;
            self.bytes += count as u64;
            let retained = self.store.as_ref().map_or(
                available.min(PREVIEW_BYTES.saturating_sub(self.preview.len())),
                |store| store.reserve(available),
            );
            if retained < count {
                exhausted.store(true, Ordering::Release);
            }
            if let Some(file) = &mut self.file {
                if let Err(error) = file.write_all(&buffer[..retained]) {
                    exhausted.store(true, Ordering::Release);
                    return Err(error);
                }
            }
            let preview = retained.min(PREVIEW_BYTES.saturating_sub(self.preview.len()));
            self.preview.extend_from_slice(&buffer[..preview]);
        }
        Ok(self)
    }
}

#[cfg(unix)]
struct ProcessScope {
    pid: Option<i32>,
}
#[cfg(unix)]
impl ProcessScope {
    fn prepare(command: &mut Command) -> io::Result<Self> {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        Ok(Self { pid: None })
    }
    fn attach(&mut self, child: &mut std::process::Child) -> io::Result<()> {
        self.pid =
            Some(i32::try_from(child.id()).map_err(|_| io::Error::other("pid out of range"))?);
        Ok(())
    }
    fn kill(&mut self) {
        if let Some(pid) = self.pid.take() {
            // SAFETY: only the new group created for this command is addressed.
            unsafe {
                libc::killpg(pid, libc::SIGKILL);
            }
        }
    }
    fn kind(&self) -> &'static str {
        "process_group"
    }
}

#[cfg(windows)]
struct ProcessScope {
    job: std::os::windows::io::OwnedHandle,
}
#[cfg(windows)]
impl ProcessScope {
    fn prepare(command: &mut Command) -> io::Result<Self> {
        use std::os::windows::{io::FromRawHandle, process::CommandExt};
        use windows_sys::Win32::System::{JobObjects::*, Threading::CREATE_SUSPENDED};
        // SAFETY: the job owns its handle and is configured before any child runs.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = std::os::windows::io::OwnedHandle::from_raw_handle(handle);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            command.creation_flags(CREATE_SUSPENDED);
            Ok(Self { job })
        }
    }
    fn attach(&mut self, child: &mut std::process::Child) -> io::Result<()> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            System::{
                Diagnostics::ToolHelp::*,
                JobObjects::AssignProcessToJobObject,
                Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME},
            },
        };
        // SAFETY: child is still suspended; it joins the job before its initial thread resumes.
        unsafe {
            if AssignProcessToJobObject(self.job.as_raw_handle(), child.as_raw_handle()) == 0 {
                return Err(io::Error::last_os_error());
            }
            let raw = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if raw == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let snapshot = OwnedHandle::from_raw_handle(raw);
            let mut entry: THREADENTRY32 = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut found = Thread32First(snapshot.as_raw_handle(), &mut entry);
            while found != 0 {
                if entry.th32OwnerProcessID == child.id() {
                    let raw = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if raw.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    let thread = OwnedHandle::from_raw_handle(raw);
                    if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok(());
                }
                found = Thread32Next(snapshot.as_raw_handle(), &mut entry);
            }
            Err(io::Error::other("suspended command thread not found"))
        }
    }
    fn kill(&mut self) {
        use std::os::windows::io::AsRawHandle;
        // SAFETY: the job contains only processes owned by this command.
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.job.as_raw_handle(), 1);
        }
    }
    fn kind(&self) -> &'static str {
        "windows_job"
    }
}

impl Drop for ProcessScope {
    fn drop(&mut self) {
        self.kill();
    }
}
