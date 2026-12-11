//! Program containment inside the guest. No backend volumes or credentials enter the child.
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::json;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const SOCKET: &str = "/run/krun-program.sock";
const FRAME_MAX: usize = 4 * 1024 * 1024;
static ACTIVE: Mutex<usize> = Mutex::new(0);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    module_dir: String,
    deadline_ms: u64,
    request: serde_json::Value,
}

fn line(reader: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take((FRAME_MAX + 1) as u64)
        .read_until(b'\n', &mut data)?;
    ensure!(
        data.len() <= FRAME_MAX && data.last() == Some(&b'\n'),
        "invalid Program frame"
    );
    Ok(data)
}

fn send(stream: &Arc<Mutex<UnixStream>>, value: &serde_json::Value) -> Result<()> {
    let mut data = serde_json::to_vec(value)?;
    ensure!(data.len() < FRAME_MAX, "Program frame exceeds limit");
    data.push(b'\n');
    stream.lock().unwrap().write_all(&data)?;
    Ok(())
}

pub(crate) fn start() -> Result<()> {
    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600))?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let Ok(writer) = stream.try_clone() else {
                    return;
                };
                let _ = writer.set_write_timeout(Some(Duration::from_secs(2)));
                let output = Arc::new(Mutex::new(writer));
                if serve(stream, output.clone()).is_err() {
                    let _ = send(
                        &output,
                        &json!({"type":"exit","code":127,"drained":false,"error_code":"PROGRAM_UNAVAILABLE"}),
                    );
                }
            });
        }
    });
    Ok(())
}

struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        *ACTIVE.lock().unwrap() -= 1;
    }
}

struct Group {
    path: PathBuf,
    root: PathBuf,
    _slot: Slot,
}
impl Group {
    fn kill(&self) -> Result<()> {
        fs::write(self.path.join("cgroup.kill"), "1")?;
        Ok(())
    }
    fn empty(&self) -> Result<bool> {
        Ok(fs::read_to_string(self.path.join("cgroup.events"))?
            .lines()
            .any(|s| s == "populated 0"))
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = fs::remove_dir(&self.path);
        let _ = fs::remove_dir(&self.root);
    }
}

struct Running {
    child: Option<Child>,
    group: Arc<Group>,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.group.kill();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let group = self.group.clone();
            // Keep ownership if a kernel operation outlives the bounded drain window.
            thread::spawn(move || {
                let _ = child.wait();
                drop(group);
            });
        }
    }
}

fn serve(stream: UnixStream, output: Arc<Mutex<UnixStream>>) -> Result<()> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &raw mut size,
            )
        } == 0,
        "Program peer identity unavailable"
    );
    ensure!(
        peer.uid == 0 || peer.uid == fs::metadata(SOCKET)?.uid(),
        "Program peer denied"
    );
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let request: Request = serde_json::from_slice(&line(&mut reader)?)?;
    ensure!(
        (1..=300_000).contains(&request.deadline_ms),
        "invalid Program deadline"
    );
    ensure!(
        matches!(request.module_dir.as_str(), "/krun-program" | "/krun-probe"),
        "invalid Program modules"
    );
    ensure!(
        Path::new(&request.module_dir)
            .join("program-worker.mjs")
            .is_file(),
        "Program worker missing"
    );
    {
        let mut active = ACTIVE.lock().unwrap();
        ensure!(*active < 2, "Program capacity exhausted");
        *active += 1;
    }
    let slot = Slot;
    let began = Instant::now();
    let mut random = [0u8; 12];
    getrandom::fill(&mut random)?;
    let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let base = Path::new("/sys/fs/cgroup");
    fs::write(base.join("cgroup.subtree_control"), "+cpu +memory +pids")?;
    let path = base.join(format!("krun-program-{id}"));
    let root = PathBuf::from(format!("/run/krun-program-{id}"));
    fs::create_dir(&path)?;
    let group = Arc::new(Group {
        path,
        root,
        _slot: slot,
    });
    fs::create_dir(&group.root)?;
    fs::write(group.path.join("memory.max"), "134217728")?;
    fs::write(group.path.join("memory.swap.max"), "0")?;
    fs::write(group.path.join("memory.oom.group"), "1")?;
    fs::write(group.path.join("pids.max"), "32")?;
    fs::write(group.path.join("cpu.max"), "100000 100000")?;
    let procs = File::options()
        .write(true)
        .open(group.path.join("cgroup.procs"))?;
    let (mut control, child_control) = UnixStream::pair()?;
    control.set_write_timeout(Some(Duration::from_secs(2)))?;
    let control_shutdown = control.try_clone()?;
    let worker_fd = child_control.as_raw_fd();
    let group_fd = procs.as_raw_fd();
    let mut command = Command::new("/usr/bin/unshare");
    command
        .args(["-m", "-p", "-n", "-i", "-u", "-f", "--"])
        .arg("/usr/local/bin/krun-guest")
        .arg("--program-child")
        .arg(&group.root)
        .arg(&request.module_dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("TMPDIR", "/tmp")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Only async-signal-safe syscalls run between fork and exec.
    unsafe {
        command.pre_exec(move || {
            if libc::write(group_fd, b"0\n".as_ptr().cast(), 2) != 2 || libc::dup2(worker_fd, 3) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for (resource, value) in [
                (libc::RLIMIT_CORE, 0),
                (libc::RLIMIT_NOFILE, 128),
                (libc::RLIMIT_FSIZE, 32 * 1024 * 1024),
            ] {
                let limit = libc::rlimit {
                    rlim_cur: value,
                    rlim_max: value,
                };
                if libc::setrlimit(resource, &limit) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn().context("start isolated Program")?;
    let mut running = Running {
        child: Some(child),
        group: group.clone(),
    };
    let child = running.child.as_mut().unwrap();
    drop(child_control);
    drop(procs);
    let mut initial = serde_json::to_vec(&request.request)?;
    initial.push(b'\n');
    control.write_all(&initial)?;
    let incoming_group = group.clone();
    let mut to_child = control.try_clone()?;
    stream.set_read_timeout(None)?;
    let input = thread::spawn(move || {
        let result = (|| -> Result<()> {
            loop {
                let bytes = line(&mut reader)?;
                let message: serde_json::Value = serde_json::from_slice(&bytes)?;
                if message["type"] == "cancel" {
                    incoming_group.kill()?;
                    return Ok(());
                }
                to_child.write_all(&bytes)?;
            }
        })();
        let _ = incoming_group.kill();
        result
    });
    let result_seen = Arc::new(Mutex::new(false));
    let seen = result_seen.clone();
    let worker_group = group.clone();
    let worker_output = output.clone();
    let messages = thread::spawn(move || -> Result<()> {
        let result = (|| -> Result<()> {
            let mut control = BufReader::new(control);
            loop {
                let bytes = line(&mut control)?;
                let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                match value["type"].as_str() {
                    Some("tool") => send(&worker_output, &value)?,
                    Some("result") => {
                        send(&worker_output, &value)?;
                        *seen.lock().unwrap() = true;
                        return Ok(());
                    }
                    _ => {
                        bail!("invalid Program worker message");
                    }
                }
            }
        })();
        let _ = worker_group.kill();
        result
    });
    let mut logs = Vec::new();
    let pipes: [(&str, Box<dyn Read + Send>); 2] = [
        ("stdout", Box::new(child.stdout.take().unwrap())),
        ("stderr", Box::new(child.stderr.take().unwrap())),
    ];
    for (kind, pipe) in pipes {
        let out = output.clone();
        let log_group = group.clone();
        logs.push(thread::spawn(move || -> Result<()> {
            let mut pipe = pipe;
            let mut remaining = 128 * 1024usize;
            let mut buf = [0; 4096];
            loop {
                let n = pipe.read(&mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                if n > remaining {
                    log_group.kill()?;
                    bail!("Program output limit");
                }
                remaining -= n;
                send(&out, &json!({"type":"log","stream":kind,"bytes":&buf[..n]}))?;
            }
        }));
    }
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if began.elapsed() >= Duration::from_millis(request.deadline_ms) {
            timed_out = true;
            group.kill()?;
            if began.elapsed()
                >= Duration::from_millis(request.deadline_ms) + Duration::from_secs(5)
            {
                break None;
            }
        }
        thread::sleep(Duration::from_millis(5));
    };
    group.kill()?;
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while !group.empty()? && Instant::now() < drain_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let drained = group.empty()?;
    // Retire the read relay before dropping its cgroup owner.
    let _ = stream.shutdown(std::net::Shutdown::Read);
    let _ = control_shutdown.shutdown(std::net::Shutdown::Both);
    let _ = input.join();
    let message_ok = messages.join().is_ok_and(|r| r.is_ok());
    let log_ok = drained && logs.into_iter().all(|h| h.join().is_ok_and(|r| r.is_ok()));
    use std::os::unix::process::ExitStatusExt;
    send(
        &output,
        &json!({"type":"exit","code":status.map(|s| s.code().unwrap_or(128 + s.signal().unwrap_or(9))),
        "drained":drained,"result_received":*result_seen.lock().unwrap() && message_ok && log_ok && !timed_out,
        "error_code":if timed_out {"PROGRAM_DEADLINE"} else if !drained {"PROGRAM_DRAIN_UNCONFIRMED"} else if !log_ok {"PROGRAM_OUTPUT_LIMIT"} else {"PROGRAM_FAILED"},
        "isolated":true,"isolation":"linux-namespaces-cgroup-chroot"}),
    )?;
    Ok(())
}

fn mount(
    source: &str,
    target: &Path,
    kind: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<()> {
    let source = CString::new(source)?;
    let target = CString::new(target.as_os_str().as_encoded_bytes())?;
    let kind = kind.map(CString::new).transpose()?;
    let data = data.map(CString::new).transpose()?;
    ensure!(
        unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                flags,
                data.as_ref()
                    .map_or(std::ptr::null(), |v| v.as_ptr().cast()),
            )
        } == 0,
        "Program mount failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

pub(crate) fn child(root: &Path, modules: &str) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "Program setup requires root"
    );
    ensure!(
        root.starts_with("/run")
            && root
                .file_name()
                .is_some_and(|v| v.to_string_lossy().starts_with("krun-program-")),
        "invalid Program root"
    );
    mount(
        "",
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )?;
    mount(
        "tmpfs",
        root,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("size=8m,mode=755"),
    )?;
    for name in ["usr", "bin", "sbin", "lib"] {
        let target = root.join(name);
        fs::create_dir_all(&target)?;
        mount(
            &format!("/{name}"),
            &target,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        mount(
            "",
            &target,
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;
    }
    for name in ["program", "tmp", "proc", "dev", "etc"] {
        fs::create_dir_all(root.join(name))?;
    }
    let worker = root.join("program/program-worker.mjs");
    File::create(&worker)?;
    mount(
        &format!("{modules}/program-worker.mjs"),
        &worker,
        None,
        libc::MS_BIND,
        None,
    )?;
    mount(
        "",
        &worker,
        None,
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    )?;
    mount(
        "tmpfs",
        &root.join("tmp"),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("size=32m,mode=1777"),
    )?;
    mount(
        "proc",
        &root.join("proc"),
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    )?;
    for name in ["null", "urandom"] {
        File::create(root.join("dev").join(name))?;
        mount(
            &format!("/dev/{name}"),
            &root.join("dev").join(name),
            None,
            libc::MS_BIND,
            None,
        )?;
    }
    mount(
        "",
        root,
        None,
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    )?;
    let root_c = CString::new(root.as_os_str().as_encoded_bytes())?;
    ensure!(
        unsafe { libc::chroot(root_c.as_ptr()) } == 0,
        "Program chroot failed"
    );
    std::env::set_current_dir("/tmp")?;
    ensure!(
        unsafe { libc::setgroups(0, std::ptr::null()) } == 0,
        "Program groups failed"
    );
    // virtiofs pins DAC to the host owner. The guest service reseals /usr/* so the
    // guest sees root:0755 (override_stat) while the host file stays 0700 —
    // dropping to nobody then fails exec with EACCES. The Program module mount
    // is not resealed; use its owner when node appears root-owned.
    let node = fs::metadata("/usr/bin/node")?;
    let module = fs::metadata("/program/program-worker.mjs")?;
    let (uid, gid) = if node.uid() == 0 && module.uid() != 0 {
        (
            module.uid(),
            if module.gid() != 0 {
                module.gid()
            } else {
                module.uid()
            },
        )
    } else if node.uid() == 0 {
        (65534, 65534)
    } else {
        (
            node.uid(),
            if node.gid() != 0 { node.gid() } else { 65534 },
        )
    };
    ensure!(
        unsafe { libc::setgid(gid) } == 0 && unsafe { libc::setuid(uid) } == 0,
        "Program uid failed"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "Program no_new_privs failed"
    );
    let error = Command::new("/usr/bin/node")
        .args(["--max-old-space-size=64", "/program/program-worker.mjs"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("TMPDIR", "/tmp")
        .exec();
    Err(error).context("exec Program worker")
}
