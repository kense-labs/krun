//! Native Windows (x86_64 & aarch64) WHP worker using the libkrun ABI.
use std::ffi::{CStr, CString, c_char};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::process::CommandExt;
use std::process::Stdio;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use libloading::os::windows::{
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, Library,
};
use serde::Deserialize;
use crate::protocol::FastSha256;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_IO_PENDING, FILETIME, GetLastError,
    HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetTickCount64};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    ReadFile,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
use windows_sys::Win32::Networking::WinSock::{
    FD_CLOSE, FD_READ, SOCKET, WSACloseEvent, WSACreateEvent, WSAEnumNetworkEvents, WSAEventSelect,
    WSANETWORKEVENTS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects,
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW, GetExitCodeProcess, GetProcessTimes,
    GetCurrentProcess, IsProcessorFeaturePresent, OpenProcess, OpenProcessToken, PF_VIRT_FIRMWARE_ENABLED, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ResumeThread, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};

use crate::{
    CoreChannel, Machine, NativeConfig, PrivateBlockVolume, load_machine, machine_dir,
    native_windows_pe::dll_signing_content, protocol, save_machine, state_root,
};

use crate::net_nat;
#[path = "native_windows_socket.rs"]
pub(crate) mod socket;
use socket::{LocalListener, LocalStream, local_socket_path};

const DLL_FLAGS: u32 = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
#[cfg(target_arch = "x86_64")]
const LIBKRUN_CONTENT_SHA256: &str =
    "d949bde3fb155ea564d8c33a9f7476a759c415f7f393cd0cab08811968eabb0b";
#[cfg(target_arch = "x86_64")]
const FIRMWARE_CONTENT_SHA256: &str =
    "26e2dfbc67e76c75d652243a7392c633e397884d00b07e3706c0aabf06aa75f5";
const SCHEMA: &str = "krun.native-windows-runtime.v1";
const ROOT_OVERLAY: &str = "rootfs.qcow2";
const DISK_FORMAT_RAW: u32 = 0;
const DISK_FORMAT_QCOW2: u32 = 1;
const BOOT_TIMEOUT: Duration = Duration::from_secs(20);
const INFINITE_WAIT: u32 = u32::MAX;

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum RootDiskMode {
    Raw,
    Overlay,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    pub(crate) schema: String,
    #[serde(default)]
    pub(crate) architecture: Option<String>,
    pub(crate) rootfs_sha256: String,
    pub(crate) private_state_sha256: Option<String>,
    #[serde(default)]
    pub(crate) krun_dll_sha256: Option<String>,
    #[serde(default)]
    pub(crate) libkrunfw_dll_sha256: Option<String>,
    root_disk_mode: Option<RootDiskMode>,
    #[serde(default)]
    rootfs_chunk_bytes: Option<u64>,
    #[serde(default)]
    rootfs_chunk_sha256: Option<Vec<String>>,
    #[serde(default)]
    private_state_chunk_bytes: Option<u64>,
    #[serde(default)]
    private_state_chunk_sha256: Option<Vec<String>>,
}

#[cfg(target_arch = "aarch64")]
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn expected_dll_digests(bundle: &Bundle) -> Result<(&str, &str)> {
    if let Some(arch) = bundle.architecture.as_deref() {
        ensure!(
            arch == std::env::consts::ARCH,
            "native Windows runtime bundle architecture `{arch}` does not match host `{}`",
            std::env::consts::ARCH
        );
    }
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(k) = bundle.krun_dll_sha256.as_deref() {
            ensure!(k == LIBKRUN_CONTENT_SHA256, "krun.dll manifest digest does not match pinned x86_64 release");
        }
        if let Some(f) = bundle.libkrunfw_dll_sha256.as_deref() {
            ensure!(f == FIRMWARE_CONTENT_SHA256, "libkrunfw.dll manifest digest does not match pinned x86_64 release");
        }
        Ok((LIBKRUN_CONTENT_SHA256, FIRMWARE_CONTENT_SHA256))
    }
    #[cfg(target_arch = "aarch64")]
    {
        let krun = bundle
            .krun_dll_sha256
            .as_deref()
            .filter(|s| is_sha256_hex(s))
            .context("ARM64 Windows bundle.json missing valid `krun_dll_sha256` (run `krun-vm bundle seal`)")?;
        let fw = bundle
            .libkrunfw_dll_sha256
            .as_deref()
            .filter(|s| is_sha256_hex(s))
            .context("ARM64 Windows bundle.json missing valid `libkrunfw_dll_sha256` (run `krun-vm bundle seal`)")?;
        Ok((krun, fw))
    }
}

fn cpu_virt_firmware_enabled(whp: &WhpStatus) -> bool {
    if matches!(whp, WhpStatus::Ready) {
        return true;
    }
    if unsafe { IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) } != 0 {
        return true;
    }
    // On Windows ARM64, PF_VIRT_FIRMWARE_ENABLED is an x86-specific CPUID check and can
    // return 0 even when ARMv8 EL2 / WHP is available; do not falsely block WHP provisioning.
    cfg!(target_arch = "aarch64")
}

impl Bundle {
    fn root_disk_mode(&self) -> RootDiskMode {
        self.root_disk_mode.unwrap_or_else(|| {
            if matches!(
                std::env::var("KRUN_VM_WINDOWS_ROOT_OVERLAY").as_deref(),
                Ok("0") | Ok("false") | Ok("FALSE")
            ) {
                RootDiskMode::Raw
            } else {
                RootDiskMode::Overlay
            }
        })
    }
}

#[cfg(test)]
pub(crate) fn digest(path: &Path) -> Result<String> {
    let mut source = File::open(path).with_context(|| format!("open {}", path.display()))?;
    digest_reader(&mut source)
}

pub(crate) fn digest_file(source: &mut File) -> Result<String> {
    digest_reader(source)
}

fn digest_reader(source: &mut impl Read) -> Result<String> {
    let mut hash = FastSha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let size = source.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(hash.finalize_hex())
}

struct HashingReader<R> {
    inner: R,
    hash: FastSha256,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hash: FastSha256::new(),
        }
    }

    fn finalize_hex(self) -> String {
        self.hash.finalize_hex()
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hash.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn private_state_template(root: &Path) -> Result<(PathBuf, bool)> {
    if let Ok(gz) = bundle_asset(root, "private-state.ext4.gz") {
        return Ok((gz, true));
    }
    Ok((bundle_asset(root, "private-state.ext4")?, false))
}

fn digest_private_state_template(path: &Path, gzipped: bool) -> Result<String> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    if gzipped {
        let mut decoder = flate2::read::GzDecoder::new(file);
        digest_reader(&mut decoder)
    } else {
        let mut file = file;
        digest_reader(&mut file)
    }
}

fn open_root_disk(path: &Path, sharing: u32, write: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
        .with_context(|| format!("open native root disk {}", path.display()))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error()).context("inspect native root disk");
    }
    ensure!(
        info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && file.metadata()?.is_file()
            && info.nNumberOfLinks == 1,
        "native root disk must be a regular file without aliases"
    );
    Ok(file)
}

fn file_identity(file: &File) -> Result<(u32, u32, u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error()).context("inspect file identity");
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok((info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow, size))
}

/// Verify `path` with full-file SHA-256 while pinning it read-only (`FILE_SHARE_READ`).
/// When `chunk_spec` (`chunk_bytes`, per-chunk SHA-256 list) is supplied in the pinned
/// `bundle.json`, hashes chunks in parallel across worker threads on the same immutable file
/// identity (cutting 461 MiB verification from ~347ms to ~50ms on multi-core SHA-NI CPUs).
fn open_sealed_rootfs_verified(
    path: &Path,
    expected: &str,
    chunk_spec: Option<(u64, &[String])>,
) -> Result<File> {
    // A verified backing file cannot be replaced or written while libkrun uses it.
    let mut file = open_root_disk(path, FILE_SHARE_READ, false)?;
    if let Some((chunk_bytes, chunks)) = chunk_spec {
        ensure!(
            (1024 * 1024..=64 * 1024 * 1024).contains(&chunk_bytes) && !chunks.is_empty(),
            "invalid sealed rootfs chunk specification"
        );
        let (vol, idx_hi, idx_lo, file_len) = file_identity(&file)?;
        ensure!(file_len > 0, "sealed rootfs is empty");
        let expected_chunks = file_len.div_ceil(chunk_bytes) as usize;
        ensure!(
            chunks.len() == expected_chunks,
            "guest disk chunk count mismatch"
        );
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16)
            .min(chunks.len());
        let next_chunk = std::sync::atomic::AtomicUsize::new(0);
        // Open ONE overlapped handle (instead of 12 separate CreateFileW handles):
        // cuts AV minifilter file-open scans by 11x while remaining 100% lock-free across
        // worker threads in the Windows NT I/O Manager (no FileObject->Lock, no VAD faults).
        let overlapped_file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED,
            )
            .open(path)
            .context("open sealed rootfs overlapped handle")?;
        let (r_vol, r_hi, r_lo, r_len) = file_identity(&overlapped_file)?;
        ensure!(
            (r_vol, r_hi, r_lo, r_len) == (vol, idx_hi, idx_lo, file_len),
            "sealed rootfs identity changed during parallel verification"
        );
        let raw_handle_addr = overlapped_file.as_raw_handle() as usize;
        let mut results: Vec<Result<()>> = Vec::with_capacity(workers);
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next = &next_chunk;
                handles.push(scope.spawn(move || -> Result<()> {
                    let h = raw_handle_addr as HANDLE;
                    let ev_raw = unsafe { CreateEventW(null(), 0, 0, null()) };
                    ensure!(!ev_raw.is_null(), "create overlapped read event");
                    let _ev = unsafe { OwnedHandle::from_raw_handle(ev_raw) };
                    let mut buf = vec![0u8; 512 * 1024];
                    loop {
                        let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= chunks.len() {
                            break;
                        }
                        let mut offset = (idx as u64) * chunk_bytes;
                        let mut remaining = (file_len - offset).min(chunk_bytes);
                        let mut hash = FastSha256::new();
                        while remaining > 0 {
                            let want = (remaining as usize).min(buf.len());
                            let mut filled = 0usize;
                            while filled < want {
                                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                                ov.Anonymous.Anonymous.Offset = offset as u32;
                                ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
                                ov.hEvent = ev_raw;
                                let mut got: u32 = 0;
                                let ok = unsafe {
                                    ReadFile(
                                        h,
                                        buf[filled..].as_mut_ptr(),
                                        (want - filled) as u32,
                                        &raw mut got,
                                        &raw mut ov,
                                    )
                                };
                                if ok == 0 {
                                    let err = unsafe { GetLastError() };
                                    if err == ERROR_IO_PENDING {
                                        if unsafe { GetOverlappedResult(h, &raw const ov, &raw mut got, 1) } == 0 {
                                            return Err(io::Error::last_os_error())
                                                .context("read sealed rootfs chunk (overlapped)");
                                        }
                                    } else {
                                        return Err(io::Error::from_raw_os_error(err as i32))
                                            .context("read sealed rootfs chunk");
                                    }
                                }
                                ensure!(got > 0, "unexpected EOF reading sealed rootfs chunk {idx}");
                                filled += got as usize;
                                offset += u64::from(got);
                            }
                            hash.update(&buf[..want]);
                            remaining -= want as u64;
                        }
                        let actual = hash.finalize_hex();
                        ensure!(actual == chunks[idx], "guest disk chunk {idx} digest mismatch");
                    }
                    Ok(())
                }));
            }
            for h in handles {
                results.push(
                    h.join()
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("rootfs verification thread panicked"))),
                );
            }
        });
        drop(overlapped_file);
        for r in results {
            r?;
        }
    } else {
        ensure!(
            digest_file(&mut file)? == expected,
            "guest disk digest mismatch"
        );
    }
    protocol::read_ext4_uuid(&mut file).context("inspect native root ext4 image")?;
    Ok(file)
}

fn root_overlay_header_digest(file: &mut File) -> Result<String> {
    let mut prefix = [0; 24];
    file.read_exact(&mut prefix)
        .context("read native root overlay header")?;
    ensure!(
        prefix[..4] == *b"QFI\xfb",
        "invalid native root overlay magic"
    );
    let cluster_bits = u32::from_be_bytes(prefix[20..24].try_into().unwrap());
    ensure!(
        (9..=21).contains(&cluster_bits),
        "invalid native root overlay cluster size"
    );
    // The first cluster contains the backing file descriptor. Guest writes
    // occupy subsequent clusters and do not authorize a different backing file.
    let mut header = vec![0; (1usize << cluster_bits) - prefix.len()];
    file.read_exact(&mut header)
        .context("read native root backing descriptor")?;
    let mut hash = FastSha256::new();
    hash.update(&prefix);
    hash.update(&header);
    Ok(hash.finalize_hex())
}

fn create_root_overlay_with_lib(krun: &Library, rootfs: &Path, path: &Path) -> Result<String> {
    let mut base = open_root_disk(rootfs, FILE_SHARE_READ, false)?;
    protocol::read_ext4_uuid(&mut base).context("inspect native root ext4 image")?;
    let create = unsafe {
        krun.get::<unsafe extern "C" fn(*const c_char, *const c_char, u32) -> i32>(
            b"krun_create_disk_overlay\0",
        )
    }
    .context("libkrun ABI missing krun_create_disk_overlay")?;
    let overlay = c_path(path)?;
    let backing = c_path(rootfs)?;
    let code = unsafe { create(overlay.as_ptr(), backing.as_ptr(), DISK_FORMAT_RAW) };
    ensure!(code == 0, "create native root overlay failed ({code})");
    let mut file = open_root_disk(path, FILE_SHARE_READ | FILE_SHARE_WRITE, true)?;
    file.sync_all()?;
    root_overlay_header_digest(&mut file)
}

fn create_root_overlay(runtime: &Path, bundle: &Bundle, rootfs: &Path, path: &Path) -> Result<String> {
    // Overlay creation only reads the raw backing file's size. Authenticate
    // its contents in the worker that pins the file and attaches it to WHP.
    let (krun_sha, _) = expected_dll_digests(bundle)?;
    let (dll_path, _verified_krun) = verified_library(runtime, "krun.dll", krun_sha)?;
    let krun =
        unsafe { Library::load_with_flags(dll_path, DLL_FLAGS) }.context("load pinned libkrun")?;
    create_root_overlay_with_lib(&krun, rootfs, path)
}

pub(crate) fn bundle_asset(root: &Path, name: &str) -> Result<PathBuf> {
    let path = root
        .join(name)
        .canonicalize()
        .with_context(|| format!("locate native runtime asset {name}"))?;
    ensure!(
        path.starts_with(root) && path.is_file(),
        "invalid native runtime asset {name}"
    );
    Ok(path)
}

pub(crate) fn config(m: &Machine) -> Result<&NativeConfig> {
    m.native
        .as_ref()
        .context("missing native Windows configuration")
}

pub(crate) fn runtime_dir() -> Result<PathBuf> {
    let root = std::env::var_os("KRUN_VM_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or(std::env::current_exe()?.with_file_name("native-windows"));
    root.canonicalize()
        .context("native Windows runtime missing; set KRUN_VM_RUNTIME_DIR")
}

pub(crate) fn read_bundle(root: &Path) -> Result<(Bundle, String)> {
    let bytes = fs::read(bundle_asset(root, "bundle.json")?)?;
    let bundle: Bundle = serde_json::from_slice(&bytes)?;
    ensure!(
        bundle.schema == SCHEMA,
        "unsupported native Windows runtime schema"
    );
    Ok((bundle, FastSha256::digest_hex(&bytes)))
}

struct Libraries {
    krun: Library,
    _firmware: Library,
}

fn verified_library(root: &Path, name: &str, expected: &str) -> Result<(PathBuf, File)> {
    let path = bundle_asset(root, name)?;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(&path)?;
    ensure!(
        dll_signing_content(&mut file).with_context(|| format!("inspect {name}"))? == expected,
        "{name} content digest mismatch"
    );
    Ok((path, file))
}

fn boot_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("KRUN_VM_BOOT_TRACE").as_deref() == Ok("1"))
}

fn boot_trace(t0: Instant, label: &str) {
    if boot_trace_enabled() {
        eprintln!("[boot-trace] +{:.1}ms {label}", t0.elapsed().as_secs_f64() * 1000.0);
    }
}

/// Scoped 1ms Windows multimedia timer resolution guard so startup readiness polling
/// and active NAT bursts avoid the default 15.625ms Windows scheduler tick quantum.
pub(crate) struct HighResTimerGuard {
    _lib: Option<Library>,
    end_fn: Option<unsafe extern "system" fn(u32) -> u32>,
}

impl HighResTimerGuard {
    pub(crate) fn acquire() -> Self {
        let Ok(lib) = (unsafe { Library::load_with_flags("winmm.dll", LOAD_LIBRARY_SEARCH_SYSTEM32) }) else {
            return Self { _lib: None, end_fn: None };
        };
        let begin = unsafe { lib.get::<unsafe extern "system" fn(u32) -> u32>(b"timeBeginPeriod\0") }.ok().map(|f| *f);
        let end = unsafe { lib.get::<unsafe extern "system" fn(u32) -> u32>(b"timeEndPeriod\0") }.ok().map(|f| *f);
        if let (Some(begin_fn), Some(end_fn)) = (begin, end) {
            if unsafe { begin_fn(1) } == 0 {
                return Self { _lib: Some(lib), end_fn: Some(end_fn) };
            }
        }
        Self { _lib: None, end_fn: None }
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if let Some(end_fn) = self.end_fn {
            unsafe {
                let _ = end_fn(1);
            }
        }
    }
}

fn load_libraries(root: &Path, bundle: &Bundle) -> Result<Libraries> {
    let t0 = Instant::now();
    let (krun_sha, fw_sha) = expected_dll_digests(bundle)?;
    // Verify both pinned DLLs concurrently, and immediately load libkrunfw.dll
    // as soon as its PE digest is verified (libkrun resolves it by basename at VM entry).
    let (krun_res, fw_res) = thread::scope(|scope| {
        let fw_handle = scope.spawn(|| -> Result<(Library, File)> {
            let (fw_path, fw_guard) = verified_library(root, "libkrunfw.dll", fw_sha)?;
            boot_trace(t0, "verify libkrunfw.dll");
            let firmware = unsafe { Library::load_with_flags(fw_path, DLL_FLAGS) }
                .context("load pinned libkrun firmware")?;
            boot_trace(t0, "LoadLibrary libkrunfw.dll");
            Ok((firmware, fw_guard))
        });
        let krun_res = verified_library(root, "krun.dll", krun_sha);
        boot_trace(t0, "verify krun.dll");
        let fw_res = fw_handle
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("libkrunfw verification thread panicked")));
        (krun_res, fw_res)
    });
    let (krun_path, _verified_krun) = krun_res?;
    let (firmware, _verified_firmware) = fw_res?;
    let krun =
        unsafe { Library::load_with_flags(krun_path, DLL_FLAGS) }.context("load pinned libkrun")?;
    boot_trace(t0, "LoadLibrary krun.dll");
    Ok(Libraries {
        krun,
        _firmware: firmware,
    })
}

#[derive(Debug, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum WhpStatus {
    Ready,
    PlatformMissing,
    HypervisorInactive,
    QueryFailed { hresult: i32 },
}

fn whp_status() -> WhpStatus {
    type GetCapability = unsafe extern "system" fn(u32, *mut u32, u32, *mut u32) -> i32;
    let Ok(whp) =
        (unsafe { Library::load_with_flags("WinHvPlatform.dll", LOAD_LIBRARY_SEARCH_SYSTEM32) })
    else {
        return WhpStatus::PlatformMissing;
    };
    let Ok(capability) = (unsafe { whp.get::<GetCapability>(b"WHvGetCapability\0") }) else {
        return WhpStatus::PlatformMissing;
    };
    let mut present = 0;
    // WHvCapabilityCodeHypervisorPresent is 0 and its BOOL is four bytes.
    let result = unsafe { capability(0, &raw mut present, 4, null_mut()) };
    match (result, present) {
        (0, 0) => WhpStatus::HypervisorInactive,
        (0, _) => WhpStatus::Ready,
        (hresult, _) => WhpStatus::QueryFailed { hresult },
    }
}

fn check_whp() -> Result<()> {
    match whp_status() {
        WhpStatus::Ready => Ok(()),
        WhpStatus::PlatformMissing => bail!("Windows Hypervisor Platform is unavailable"),
        WhpStatus::HypervisorInactive => bail!("Windows Hypervisor Platform is inactive"),
        WhpStatus::QueryFailed { hresult } => {
            bail!("WHP capability query failed (HRESULT {hresult:#010x})")
        }
    }
}

const EXIT_WHP_READY: i32 = 0;
const EXIT_WHP_ACCESS_DENIED: i32 = 5;
const EXIT_WHP_UNSUPPORTED: i32 = 50;
const EXIT_WHP_UAC_CANCELLED: i32 = 1223;
const EXIT_WHP_REBOOT_REQUIRED: i32 = 3010;
const WHP_PROVISION_SCHEMA: &str = "krun.whp-provision.v1";

fn current_boot_time_ms() -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let uptime = unsafe { GetTickCount64() };
    Some((now.as_millis() as u64).saturating_sub(uptime))
}

fn whp_provision_receipt_path(program_data: &Path) -> PathBuf {
    program_data.join("krun").join("whp-provision.json")
}

fn whp_receipt_matches_boot(receipt_path: &Path, boot_time_ms: u64) -> bool {
    let Ok(file) = File::open(receipt_path) else {
        return false;
    };
    let Ok(receipt) = serde_json::from_reader::<_, serde_json::Value>(file.take(4096)) else {
        return false;
    };
    if !matches!(receipt["schema"].as_str(), Some(WHP_PROVISION_SCHEMA)) {
        return false;
    }
    let Some(receipt_boot) = receipt["bootTimeMs"].as_u64() else {
        return false;
    };
    receipt_boot > 0 && boot_time_ms.abs_diff(receipt_boot) <= 15_000
}

fn whp_reboot_pending() -> bool {
    let Some(program_data) = std::env::var_os("ProgramData") else {
        return false;
    };
    let Some(boot) = current_boot_time_ms() else {
        return false;
    };
    whp_receipt_matches_boot(&whp_provision_receipt_path(Path::new(&program_data)), boot)
}

fn write_whp_provision_receipt(program_data: &Path, boot_time_ms: u64, dism_exit_code: i32) -> Result<()> {
    let dir = program_data.join("krun");
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "refusing non-directory or symlink ProgramData/krun"
        );
        let attrs = std::os::windows::fs::MetadataExt::file_attributes(&meta);
        ensure!(
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "refusing reparse point ProgramData/krun"
        );
    } else {
        fs::create_dir_all(&dir).context("create ProgramData/krun")?;
    }
    let target = whp_provision_receipt_path(program_data);
    let tmp = dir.join(format!("whp-provision.{}.tmp", std::process::id()));
    let payload = serde_json::json!({
        "schema": WHP_PROVISION_SCHEMA,
        "feature": "HypervisorPlatform",
        "bootTimeMs": boot_time_ms,
        "dismExitCode": dism_exit_code,
    });
    fs::write(&tmp, serde_json::to_vec_pretty(&payload)?).context("write whp-provision temp receipt")?;
    let _ = fs::remove_file(&target);
    fs::rename(&tmp, &target).context("commit whp-provision receipt")?;
    Ok(())
}

fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elev).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &raw mut returned,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

fn system32_executable(name: &str) -> Result<PathBuf> {
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(len > 0 && len < buf.len(), "GetSystemDirectoryW failed");
    let sysdir = std::ffi::OsString::from_wide(&buf[..len]);
    Ok(PathBuf::from(sysdir).join(name))
}

fn run_hidden_system_tool(exe: &Path, args: &[&str], timeout: Duration) -> Result<i32> {
    let mut child = std::process::Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .with_context(|| format!("spawn {}", exe.display()))?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(1));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{} timed out after {}s", exe.display(), timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn classify_dism_exit_code(code: i32, whp_ready_after: bool) -> i32 {
    const DISM_UNKNOWN_FEATURE: i32 = -2146498548; // 0x800f080c
    const DISM_INVALID_PACKAGE: i32 = -2146498555; // 0x800f0805
    match code {
        0 => {
            if whp_ready_after {
                EXIT_WHP_READY
            } else {
                EXIT_WHP_REBOOT_REQUIRED
            }
        }
        EXIT_WHP_REBOOT_REQUIRED => EXIT_WHP_REBOOT_REQUIRED,
        EXIT_WHP_ACCESS_DENIED => EXIT_WHP_ACCESS_DENIED,
        EXIT_WHP_UAC_CANCELLED => EXIT_WHP_UAC_CANCELLED,
        EXIT_WHP_UNSUPPORTED | DISM_UNKNOWN_FEATURE | DISM_INVALID_PACKAGE => EXIT_WHP_UNSUPPORTED,
        other => other,
    }
}

fn elevated_exit_code_to_json(code: i32) -> serde_json::Value {
    match code {
        EXIT_WHP_READY => serde_json::json!({
            "status": "ready",
            "reboot_required": false,
            "exit_code": 0,
            "whp": { "state": "ready" },
        }),
        EXIT_WHP_REBOOT_REQUIRED => serde_json::json!({
            "status": "reboot_required",
            "reboot_required": true,
            "exit_code": EXIT_WHP_REBOOT_REQUIRED,
        }),
        EXIT_WHP_UAC_CANCELLED => serde_json::json!({
            "status": "uac_cancelled",
            "reboot_required": false,
            "exit_code": EXIT_WHP_UAC_CANCELLED,
        }),
        EXIT_WHP_ACCESS_DENIED => serde_json::json!({
            "status": "permission_denied",
            "reboot_required": false,
            "exit_code": EXIT_WHP_ACCESS_DENIED,
        }),
        EXIT_WHP_UNSUPPORTED => serde_json::json!({
            "status": "unsupported",
            "reboot_required": false,
            "exit_code": EXIT_WHP_UNSUPPORTED,
        }),
        other => serde_json::json!({
            "status": "failed",
            "reboot_required": false,
            "exit_code": other,
        }),
    }
}

fn run_elevated_whp_provision() -> i32 {
    if !is_current_process_elevated() {
        return EXIT_WHP_ACCESS_DENIED;
    }
    let Ok(dism) = system32_executable("dism.exe") else {
        return 1;
    };
    let dism_code = match run_hidden_system_tool(
        &dism,
        &[
            "/Online",
            "/Enable-Feature",
            "/FeatureName:HypervisorPlatform",
            "/All",
            "/NoRestart",
        ],
        Duration::from_secs(10 * 60),
    ) {
        Ok(code) => code,
        Err(_) => return 1,
    };
    if matches!(dism_code, 0 | EXIT_WHP_REBOOT_REQUIRED) {
        // Also ensure hypervisorlaunchtype is auto so HypervisorInactive (bcdedit off) recovers on reboot.
        if let Ok(bcdedit) = system32_executable("bcdedit.exe") {
            let _ = run_hidden_system_tool(
                &bcdedit,
                &["/set", "hypervisorlaunchtype", "auto"],
                Duration::from_secs(30),
            );
        }
    }
    let ready_after = matches!(whp_status(), WhpStatus::Ready);
    let final_code = classify_dism_exit_code(dism_code, ready_after);
    if final_code == EXIT_WHP_REBOOT_REQUIRED {
        if let (Some(program_data), Some(boot)) =
            (std::env::var_os("ProgramData"), current_boot_time_ms())
        {
            let _ = write_whp_provision_receipt(Path::new(&program_data), boot, dism_code);
        }
    }
    final_code
}

fn spawn_elevated_self_and_wait() -> i32 {
    let Ok(exe) = std::env::current_exe() else {
        return 1;
    };
    let verb: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = "native-enable-whp --elevated".encode_utf16().chain(Some(0)).collect();
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_HIDE;
    let ok = unsafe { ShellExecuteExW(&raw mut sei) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return match err {
            ERROR_CANCELLED => EXIT_WHP_UAC_CANCELLED,
            ERROR_ACCESS_DENIED => EXIT_WHP_ACCESS_DENIED,
            other => other as i32,
        };
    }
    if sei.hProcess.is_null() {
        return 1;
    }
    let wait_ms = 10 * 60 * 1000u32;
    let waited = unsafe { WaitForSingleObject(sei.hProcess, wait_ms) };
    let code = if waited == WAIT_OBJECT_0 {
        let mut exit_code: u32 = 1;
        if unsafe { GetExitCodeProcess(sei.hProcess, &raw mut exit_code) } != 0 {
            exit_code as i32
        } else {
            1
        }
    } else {
        unsafe { TerminateProcess(sei.hProcess, 1) };
        1
    };
    unsafe { CloseHandle(sei.hProcess) };
    code
}

pub(crate) fn enable_whp(elevated: bool) -> Result<()> {
    if elevated {
        let code = run_elevated_whp_provision();
        std::process::exit(code);
    }
    let whp = whp_status();
    if matches!(whp, WhpStatus::Ready) {
        println!(
            "{}",
            serde_json::json!({
                "status": "already_ready",
                "reboot_required": false,
                "whp": whp,
            })
        );
        return Ok(());
    }
    if whp_reboot_pending() {
        println!(
            "{}",
            serde_json::json!({
                "status": "reboot_required",
                "reboot_required": true,
                "already_provisioned": true,
                "whp": whp,
            })
        );
        return Ok(());
    }
    let cpu_virt = cpu_virt_firmware_enabled(&whp);
    if matches!(whp, WhpStatus::HypervisorInactive) && !cpu_virt {
        println!(
            "{}",
            serde_json::json!({
                "status": "virtualization_disabled",
                "reboot_required": false,
                "cpu_virt_firmware_enabled": false,
                "whp": whp,
            })
        );
        return Ok(());
    }
    let code = if is_current_process_elevated() {
        run_elevated_whp_provision()
    } else {
        spawn_elevated_self_and_wait()
    };
    println!("{}", elevated_exit_code_to_json(code));
    Ok(())
}


pub(crate) fn probe(hypervisor_only: bool, diagnostics: bool) -> Result<()> {
    if diagnostics {
        let whp = whp_status();
        let cpu_virt = cpu_virt_firmware_enabled(&whp);
        println!(
            "{}",
            serde_json::json!({
                "backend": "libkrun",
                "os": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "whp": whp,
                "cpu_virt_firmware_enabled": cpu_virt,
                "whp_pending_reboot": !matches!(whp, WhpStatus::Ready) && whp_reboot_pending(),
                "runtime_dir": runtime_dir().ok().map(|p| p.display().to_string()),
            })
        );
        return Ok(());
    }
    if hypervisor_only {
        println!("{}", serde_json::to_string(&whp_status())?);
        return Ok(());
    }
    check_whp()?;
    let root = runtime_dir()?;
    let (bundle, _) = read_bundle(&root)?;
    let rootfs = bundle_asset(&root, "rootfs.ext4")?;
    let chunk_spec = match (bundle.rootfs_chunk_bytes, bundle.rootfs_chunk_sha256.as_deref()) {
        (Some(bytes), Some(chunks)) => Some((bytes, chunks)),
        _ => None,
    };
    let priv_chunk_spec = match (
        bundle.private_state_chunk_bytes,
        bundle.private_state_chunk_sha256.as_deref(),
    ) {
        (Some(bytes), Some(chunks)) => Some((bytes, chunks)),
        _ => None,
    };
    let priv_spec = bundle
        .private_state_sha256
        .as_deref()
        .map(|expected| -> Result<(PathBuf, bool, &str)> {
            let (template, gzipped) = private_state_template(&root)?;
            Ok((template, gzipped, expected))
        })
        .transpose()?;
    // Verify sealed rootfs, optional private-state template (both 12-worker overlapped chunked
    // when uncompressed & sealed with chunks), and Authenticode-normalized DLLs concurrently.
    let (rootfs_res, priv_res, lib_res) = thread::scope(|scope| {
        let rootfs_h = scope.spawn(|| {
            open_sealed_rootfs_verified(&rootfs, &bundle.rootfs_sha256, chunk_spec).map(|_| ())
        });
        let priv_h = priv_spec.as_ref().map(|(template, gzipped, expected)| {
            scope.spawn(move || -> Result<()> {
                if !*gzipped && priv_chunk_spec.is_some() {
                    open_sealed_rootfs_verified(template, expected, priv_chunk_spec).map(|_| ())
                } else {
                    ensure!(
                        digest_private_state_template(template, *gzipped)? == *expected,
                        "guest private-state template digest mismatch"
                    );
                    Ok(())
                }
            })
        });
        let lib_res = load_libraries(&root, &bundle);
        let rootfs_res = rootfs_h
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("guest rootfs verification thread panicked")));
        let priv_res = match priv_h {
            Some(h) => h.join().unwrap_or_else(|_| {
                Err(anyhow::anyhow!("guest private-state verification thread panicked"))
            }),
            None => Ok(()),
        };
        (rootfs_res, priv_res, lib_res)
    });
    rootfs_res?;
    priv_res?;
    let _libraries = lib_res?;
    println!(
        "{}",
        serde_json::json!({
            "backend": "libkrun",
            "hypervisor": "whp",
            "architecture": std::env::consts::ARCH,
            "bundle": SCHEMA,
            "root_disk_mode": bundle.root_disk_mode(),
        })
    );
    Ok(())
}

pub(crate) fn serve_workspace_io(
    endpoint: &Path,
    root: Option<PathBuf>,
    read_only: bool,
    read_only_files: Vec<String>,
) -> Result<()> {
    use std::io::BufRead as _;

    let parent = endpoint
        .parent()
        .context("private endpoint directory required")?;
    let endpoint_scope = tools::PathSandbox::open_existing(parent, true)?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Grant {
        path: PathBuf,
        read_only: bool,
        read_only_files: Vec<String>,
    }
    let named = root.is_none();
    let grants: Vec<Grant> = if let Some(path) = root {
        vec![Grant {
            path,
            read_only,
            read_only_files,
        }]
    } else {
        let mut line = Vec::new();
        std::io::stdin()
            .lock()
            .take(262145)
            .read_until(b'\n', &mut line)?;
        ensure!(
            line.len() <= 262144 && line.last() == Some(&b'\n'),
            "invalid workspace grant frame"
        );
        serde_json::from_slice(&line)?
    };
    ensure!(
        !grants.is_empty() && grants.len() <= 128,
        "invalid workspace grant count"
    );
    let mut scopes = Vec::with_capacity(grants.len());
    for grant in grants {
        let path = tools::PathSandbox::open_existing(grant.path, grant.read_only)?;
        ensure!(
            !path.overlaps(&endpoint_scope)?,
            "workspace and transport directory overlap"
        );
        scopes.push((path, grant.read_only_files));
    }
    let token = std::env::var("KRUN_VM_WORKSPACE_TOKEN").context("workspace lease unavailable")?;
    ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid workspace lease"
    );
    let owner_pid = std::env::var("KRUN_VM_OWNER_PID")?.parse::<u32>()?;
    let owner = open_owner(owner_pid)?;
    watch_owner(owner_pid, process_created(owner.as_raw_handle())?)?;
    let listener = LocalListener::bind(endpoint)?;
    println!("KRUN_WORKSPACE_IO_READY");
    let mut stream = listener.accept(60_000)?;
    stream.set_timeout(5_000)?;
    stream.write_all(b"krun.workspace-io.v1\n")?;
    let mut input = std::io::BufReader::with_capacity(1024 * 1024 + 64, stream.try_clone()?);
    let mut presented = Vec::new();
    (&mut input).take(65).read_until(b'\n', &mut presented)?;
    ensure!(
        presented.len() == token.len() + 1
            && presented.last() == Some(&b'\n')
            && token
                .bytes()
                .zip(presented)
                .fold(0u8, |diff, (want, got)| diff | (want ^ got))
                == 0,
        "workspace lease rejected"
    );
    stream.set_timeout(0)?;
    tools::serve_workspace_io(scopes, named, input, stream)?;
    Ok(())
}

fn spawn_win_wsio_accept_thread(
    listener: LocalListener,
    registry: std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>,
) -> thread::JoinHandle<()> {
    use std::io::BufRead as _;
    use std::sync::atomic::Ordering;
    let leases = registry.leases_map();
    let stop = registry.stop_flag();
    let ep_scope = registry.endpoint_scope();
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let Ok(mut stream) = listener.accept(50) else {
                continue;
            };
            let leases_c = std::sync::Arc::clone(&leases);
            let ep_scope_c = std::sync::Arc::clone(&ep_scope);
            thread::spawn(move || {
                let _ = (|| -> Result<()> {
                    stream.set_timeout(5_000)?;
                    stream.write_all(b"krun.workspace-io.v1\n")?;
                    let mut input =
                        std::io::BufReader::with_capacity(1024 * 1024 + 64, stream.try_clone()?);
                    let mut presented = Vec::new();
                    (&mut input).take(65).read_until(b'\n', &mut presented)?;
                    ensure!(
                        presented.len() == 65 && presented.last() == Some(&b'\n'),
                        "invalid dynamic workspace lease"
                    );
                    let token_bytes = &presented[..64];
                    let matched =
                        crate::inline_wsio::InlineLeaseRegistry::lookup_constant_time(
                            &leases_c,
                            token_bytes,
                        )?;
                    let lease = matched.context("workspace lease rejected")?;
                    let sandbox = tools::PathSandbox::open_existing(lease.path, lease.read_only)?;
                    ensure!(
                        !sandbox.overlaps(&ep_scope_c)?,
                        "workspace and transport directory overlap"
                    );
                    stream.set_timeout(0)?;
                    tools::serve_workspace_io(
                        vec![(sandbox, lease.read_only_files)],
                        false,
                        input,
                        stream,
                    )?;
                    Ok(())
                })();
            });
        }
    })
}

pub(crate) fn serve_workspace_io_dynamic(endpoint: &Path) -> Result<()> {
    use std::io::BufRead as _;
    use std::sync::atomic::Ordering;

    let parent = endpoint
        .parent()
        .context("private endpoint directory required")?;
    let endpoint_scope = tools::PathSandbox::open_existing(parent, true)?;
    if let Ok(raw_pid) = std::env::var("KRUN_VM_OWNER_PID") {
        let owner_pid = raw_pid.parse::<u32>()?;
        let owner = open_owner(owner_pid)?;
        watch_owner(owner_pid, process_created(owner.as_raw_handle())?)?;
    }

    #[derive(Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    enum LeaseCmd {
        #[serde(rename_all = "camelCase")]
        AddLease {
            token: String,
            path: PathBuf,
            #[serde(default)]
            read_only: bool,
            #[serde(default)]
            read_only_files: Vec<String>,
        },
        RemoveLease {
            token: String,
        },
    }

    let registry = std::sync::Arc::new(crate::inline_wsio::InlineLeaseRegistry::new(endpoint_scope));
    let stop = registry.stop_flag();
    // Crash-recovery: remove a stale AF_UNIX socket left behind by an unclean prior exit
    // (only if no live server is currently listening on it).
    if endpoint.exists() && LocalStream::connect(endpoint, Some(100)).is_err() {
        let _ = fs::remove_file(endpoint);
    }
    let listener = LocalListener::bind(endpoint)?;
    println!("KRUN_WORKSPACE_IO_READY");
    let _ = std::io::stdout().flush();

    let accept_thread = spawn_win_wsio_accept_thread(listener, std::sync::Arc::clone(&registry));

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<LeaseCmd>(&line) {
            Ok(LeaseCmd::AddLease {
                token,
                path,
                read_only,
                read_only_files,
            }) => match registry.add_lease(None, &token, path, read_only, read_only_files) {
                Ok(()) => serde_json::json!({"ok": true}),
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
            },
            Ok(LeaseCmd::RemoveLease { token }) => {
                if let Ok(mut guard) = registry.leases_map().lock() {
                    guard.remove(&token);
                }
                serde_json::json!({"ok": true})
            }
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
        };
        let _ = writeln!(stdout, "{resp}");
        let _ = stdout.flush();
    }
    stop.store(true, Ordering::Relaxed);
    let _ = accept_thread.join();
    Ok(())
}

pub(crate) fn lock_file(path: &Path, wait: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let flags = LOCKFILE_EXCLUSIVE_LOCK | if wait { 0 } else { LOCKFILE_FAIL_IMMEDIATELY };
    let mut position = OVERLAPPED::default();
    if unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &raw mut position) } == 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("lock {}", path.display()));
    }
    Ok(file)
}

pub(crate) fn machine_lock(name: &str) -> Result<File> {
    let locks = state_root().join("locks");
    fs::create_dir_all(&locks)?;
    lock_file(&locks.join(format!("{name}.lock")), true)
}

fn validate_guest_path(path: &str) -> Result<()> {
    let mut parts = path
        .strip_prefix('/')
        .context("guest mount must be absolute")?
        .split('/');
    let first = parts.next().unwrap_or_default();
    let valid = |part: &str| {
        !part.is_empty() && part != "." && part != ".." && !part.contains(['\\', '\0', ':'])
    };
    ensure!(
        valid(first)
            && !matches!(
                first,
                "dev" | "proc" | "sys" | "run" | "usr" | "etc" | "bin" | "sbin" | "lib" | "lib64"
            )
            && parts.all(valid),
        "invalid or reserved guest mount: {path}"
    );
    Ok(())
}

pub(crate) fn add_mount_path(paths: &mut Vec<String>, path: &str) -> Result<()> {
    validate_guest_path(path)?;
    let within = |a: &str, b: &str| {
        a == b
            || a.strip_prefix(b)
                .is_some_and(|suffix| suffix.starts_with('/'))
    };
    ensure!(
        !paths
            .iter()
            .any(|existing| within(existing, path) || within(path, existing)),
        "overlapping guest mounts at {path}"
    );
    paths.push(path.to_owned());
    Ok(())
}

pub(crate) fn ext4_image(path: &Path) -> Result<u64> {
    let mut file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "ext4 image must be a regular file"
    );
    protocol::read_ext4_uuid(&mut file)
        .with_context(|| format!("inspect ext4 image {}", path.display()))?;
    Ok(file.metadata()?.len())
}

fn copy_guest_image(mut source: impl Read, output: &mut File, sparse: bool) -> io::Result<()> {
    let mut returned = 0;
    // The staged file is new and is opened without overlapped I/O.
    let sparsity_enabled = sparse
        && unsafe {
            DeviceIoControl(
                output.as_raw_handle(),
                FSCTL_SET_SPARSE,
                null(),
                0,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        } != 0;
    if !sparsity_enabled {
        let mut buffer = vec![0u8; 4 * 1024 * 1024];
        loop {
            let size = source.read(&mut buffer)?;
            if size == 0 {
                break;
            }
            output.write_all(&buffer[..size])?;
        }
        return Ok(());
    }

    let mut buffer = vec![0; 1024 * 1024];
    let zeros = vec![0; buffer.len()];
    loop {
        let size = source.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        let bytes = &buffer[..size];
        if bytes == &zeros[..size] {
            output.seek_relative(size as i64)?;
        } else {
            output.write_all(bytes)?;
        }
    }
    // Seeking over a trailing zero range does not extend the file.
    let size = output.stream_position()?;
    output.set_len(size)
}


const KRS1_MAGIC: &[u8; 4] = b"KRS1";

pub(crate) fn unpack_gzip_sparse(src: &Path, dst: &Path) -> Result<()> {
    use std::io::Seek;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::open(src).with_context(|| format!("open template {}", src.display()))?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    let mut output = File::create(dst).with_context(|| format!("create sparse image {}", dst.display()))?;
    if n == 4 && &magic == KRS1_MAGIC {
        let mut size_buf = [0u8; 8];
        file.read_exact(&mut size_buf)?;
        let logical_size = u64::from_le_bytes(size_buf);
        ensure!(logical_size > 0 && logical_size <= 256 * 1024 * 1024 * 1024, "invalid KRS1 logical size");
        let mut bytes_returned = 0u32;
        unsafe {
            let _ = DeviceIoControl(
                output.as_raw_handle(),
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            );
        }
        output.set_len(logical_size)?;
        let mut dec = flate2::read::GzDecoder::new(file);
        let mut hdr = [0u8; 12];
        let mut buf = Vec::new();
        loop {
            dec.read_exact(&mut hdr)?;
            let offset = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
            let len = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
            if offset == 0 && len == 0 {
                break;
            }
            ensure!(len <= 64 * 1024 * 1024 && offset.saturating_add(len as u64) <= logical_size, "KRS1 extent out of bounds");
            buf.resize(len, 0);
            dec.read_exact(&mut buf)?;
            output.seek(std::io::SeekFrom::Start(offset))?;
            output.write_all(&buf)?;
        }
    } else {
        file.seek(std::io::SeekFrom::Start(0))?;
        copy_guest_image(flate2::read::GzDecoder::new(file), &mut output, true)?;
    }
    output.sync_all()?;
    Ok(())
}

pub(crate) fn copy_verified(source: &Path, dest: &Path, expected: &str, sparse: bool) -> Result<()> {
    copy_verified_inner(source, dest, expected, sparse, false)
}

fn copy_verified_inner(
    source: &Path,
    dest: &Path,
    expected: &str,
    sparse: bool,
    gzipped: bool,
) -> Result<()> {
    let mut staged = dest.as_os_str().to_owned();
    staged.push(format!(".{}.partial", std::process::id()));
    let staged = PathBuf::from(staged);
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    let result = (|| -> Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(source)?;
        // Stream-hash every byte while copying/decompressing so we verify full-image
        // SHA-256 in a single pass instead of re-reading 461–512+ MiB back from disk.
        let actual = if gzipped {
            let mut hashed = HashingReader::new(flate2::read::GzDecoder::new(file));
            copy_guest_image(&mut hashed, &mut output, sparse)?;
            hashed.finalize_hex()
        } else {
            let mut hashed = HashingReader::new(file);
            copy_guest_image(&mut hashed, &mut output, sparse)?;
            hashed.finalize_hex()
        };
        ensure!(actual == expected, "guest disk digest mismatch");
        output.sync_all()?;
        drop(output);
        ext4_image(&staged)?;
        // A hard link publishes only if the destination is still absent.
        fs::hard_link(&staged, dest).context("publish native guest disk")?;
        Ok(())
    })();
    let _ = fs::remove_file(staged);
    result
}

pub(crate) fn prepare(
    m: &mut Machine,
    host_tools_endpoint: Option<&str>,
    expose_core_api: bool,
    private_block_guest: Option<&str>,
    private_block_image: Option<&str>,
) -> Result<()> {
    check_whp()?;
    // Windows libkrun supports native TSI (--net) for exec-pool while Core VMs stay isolated (network=false).
    ensure!(
        private_block_image.is_none() || private_block_guest.is_some(),
        "private disk requires a guest mount"
    );
    let runtime = runtime_dir()?;
    let (bundle, bundle_sha256) = read_bundle(&runtime)?;
    let rootfs = bundle_asset(&runtime, "rootfs.ext4")?;
    ensure!(
        Path::new(&m.image).canonicalize()? == rootfs && runtime.join("rootfs.ext4") == rootfs,
        "Windows libkrun requires the sealed rootfs.ext4"
    );
    let mut paths = Vec::new();
    fs::create_dir_all(state_root())?;
    let state = state_root().canonicalize()?;
    for volume in &mut m.volumes {
        add_mount_path(&mut paths, &volume.guest)?;
        let host = Path::new(&volume.host).canonicalize()?;
        ensure!(host.is_dir(), "host mount must be a directory");
        ensure!(
            !state.starts_with(&host) && !host.starts_with(&state),
            "host mount overlaps native VM state"
        );
        volume.host = host
            .to_str()
            .context("host mount path is not UTF-8")?
            .to_owned();
    }
    if let Some(guest) = private_block_guest {
        add_mount_path(&mut paths, guest)?;
    }
    let host_tools = host_tools_endpoint
        .map(|endpoint| -> Result<_> {
            local_socket_path(Path::new(endpoint))?;
            Ok(crate::HostToolsChannel {
                endpoint: endpoint.to_owned(),
                device: 0,
                inode: 0,
                ctime_sec: None,
                ctime_nsec: None,
            })
        })
        .transpose()?;
    let cpus = std::env::var("KRUN_VM_SMP")
        .unwrap_or_else(|_| "2".into())
        .parse()?;
    let memory_mib = std::env::var("KRUN_VM_MEMORY_MIB")
        .unwrap_or_else(|_| "2048".into())
        .parse()?;
    ensure!(
        (1..=32).contains(&cpus) && (128..=32768).contains(&memory_mib),
        "invalid native VM resources"
    );
    let mut token = [0u8; 16];
    getrandom::fill(&mut token)
        .map_err(|error| anyhow::anyhow!("generate VM instance: {error}"))?;
    let instance = token.iter().map(|byte| format!("{byte:02x}")).collect();
    m.native = Some(NativeConfig {
        runtime_dir: runtime
            .to_str()
            .context("runtime directory is not UTF-8")?
            .to_owned(),
        bundle_sha256,
        egress_proxy_endpoint: None,
        instance,
        cpus,
        memory_mib,
        pid: None,
        process_created: None,
        root_overlay_header_sha256: None,
        host_tools,
        expose_core_api,
    });
    local_socket_path(&command_socket(m)?)?;
    let _lock = machine_lock(&m.name)?;
    let dir = machine_dir(&m.name);
    fs::create_dir_all(dir.parent().context("machine parent missing")?)?;
    let reservation = dir.join(".preparing");
    if dir.try_exists()? {
        let metadata = fs::symlink_metadata(&dir)?;
        ensure!(
            metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "unsafe native machine directory"
        );
        ensure!(
            !dir.join("machine.json").try_exists()?
                && (reservation.is_file() || fs::read_dir(&dir)?.next().is_none()),
            "existing native machine directory is not an interrupted reservation"
        );
        fs::remove_dir_all(&dir).context("recover interrupted native VM preparation")?;
    }
    fs::create_dir(&dir).context("reserve native machine directory")?;
    let prepared = (|| -> Result<()> {
        File::create_new(&reservation)?;
        if matches!(bundle.root_disk_mode(), RootDiskMode::Overlay) {
            let header =
                create_root_overlay(&runtime, &bundle, &rootfs, &dir.canonicalize()?.join(ROOT_OVERLAY))?;
            m.native
                .as_mut()
                .context("missing native Windows configuration")?
                .root_overlay_header_sha256 = Some(header);
        } else {
            copy_verified(
                &rootfs,
                &dir.join("rootfs.ext4"),
                &bundle.rootfs_sha256,
                false,
            )?;
        }
        if let Some(guest) = private_block_guest {
            let disk =
                private_block_image.map_or_else(|| dir.join("private-state.ext4"), PathBuf::from);
            ensure!(
                disk.is_absolute()
                    && disk
                        .components()
                        .all(|part| !matches!(part, std::path::Component::ParentDir)),
                "invalid private disk path"
            );
            fs::create_dir_all(disk.parent().context("private disk parent missing")?)?;
            if !disk.try_exists()? {
                let expected = bundle
                    .private_state_sha256
                    .as_deref()
                    .context("private ext4 template digest missing")?;
                let (template, gzipped) = private_state_template(&runtime)?;
                copy_verified_inner(&template, &disk, expected, true, gzipped)?;
            }
            let disk = disk.canonicalize()?;
            ensure!(
                !disk.starts_with(&runtime),
                "private disk overlaps the immutable runtime bundle"
            );
            m.private_block = Some(PrivateBlockVolume {
                image: disk
                    .to_str()
                    .context("private disk path is not UTF-8")?
                    .to_owned(),
                guest: guest.to_owned(),
                block_id: "core-state".into(),
                size_bytes: ext4_image(&disk)?,
                fstype: "ext4".into(),
            });
        }
        save_machine(m)
    })();
    if prepared.is_err() {
        let _ = fs::remove_dir_all(dir);
    } else {
        let _ = fs::remove_file(reservation);
    }
    prepared
}

pub(crate) fn socket_dir(m: &Machine) -> Result<PathBuf> {
    let instance = &config(m)?.instance;
    ensure!(
        instance.len() == 32 && instance.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid native instance ID"
    );
    let primary = state_root().canonicalize()?.join("io").join(instance);
    if local_socket_path(&primary.join("ctl.sock")).is_ok() {
        return Ok(primary);
    }
    // Fall back to a short ASCII temp directory when KRUN_VM_STATE_DIR has long/CJK
    // paths exceeding Windows' 108-byte AF_UNIX sun_path UTF-8 limit.
    let temp_base = std::env::temp_dir()
        .canonicalize()
        .unwrap_or_else(|_| std::env::temp_dir());
    let short = temp_base.join("krun-io").join(instance);
    if local_socket_path(&short.join("ctl.sock")).is_ok() {
        return Ok(short);
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        let fallback = PathBuf::from(pd).join("krun-io").join(instance);
        if local_socket_path(&fallback.join("ctl.sock")).is_ok() {
            return Ok(fallback);
        }
    }
    Ok(primary)
}

pub(crate) fn command_socket(m: &Machine) -> Result<PathBuf> {
    Ok(socket_dir(m)?.join("c.sock"))
}

pub(crate) fn connect_core(m: &Machine, channel: CoreChannel) -> Result<()> {
    ensure!(m.started && running(m)?, "native WHP worker is stopped");
    ensure!(config(m)?.expose_core_api, "Core channels were not exposed");
    let endpoint = match channel {
        CoreChannel::Agent => protocol::CoreEndpoint::Agent,
        CoreChannel::Broker => protocol::CoreEndpoint::Broker,
        CoreChannel::Relay => protocol::CoreEndpoint::Relay,
    };
    let mut stream = LocalStream::connect(&command_socket(m)?, Some(5000))?;
    send_request(&mut stream, &protocol::Request::OpenCore { endpoint })?;
    let (kind, ack) =
        protocol::read_frame(&mut stream).context("open private guest Core channel")?;
    ensure!(
        kind == protocol::EXIT && ack == [0; 4],
        "guest Core channel was not admitted"
    );
    stream.enable_full_duplex()?;
    let input = pipe_input();
    // The Windows AF_UNIX provider serializes I/O on one socket. The stdin
    // thread queues bytes; only this thread polls, reads, writes or closes it.
    let mut input_closed = false;
    let mut output = io::stdout().lock();
    let mut bytes = [0; 16 * 1024];
    loop {
        if !input_closed {
            match input.try_recv() {
                Ok(data) => stream.write_all(&data?)?,
                Err(TryRecvError::Disconnected) => {
                    stream.shutdown_write();
                    input_closed = true;
                }
                Err(TryRecvError::Empty) => (),
            }
        }
        if !stream.wait_readable(if input_closed { -1 } else { 10 })? {
            continue;
        }
        let size = stream.read(&mut bytes)?;
        if size == 0 {
            return Ok(());
        }
        output.write_all(&bytes[..size])?;
        output.flush()?;
    }
}

/// Open a persistent multiplexed Warm Execution Pool broker channel over `vsock:4050`.
struct OwnedWinEvent(HANDLE);
unsafe impl Send for OwnedWinEvent {}
unsafe impl Sync for OwnedWinEvent {}
impl Drop for OwnedWinEvent {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedWsaEvent(isize);
impl Drop for OwnedWsaEvent {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                WSACloseEvent(self.0);
            }
        }
    }
}

/// Zero-polling single-thread full-duplex stdio <-> Windows AF_UNIX bridge.
/// Uses `WSAEventSelect` + `WaitForMultipleObjects` to avoid both the 15.625ms Windows
/// timer quantum of `WSAPoll(..., 1)` and the `afunix.sys` two-thread recv/send lock.
fn run_evented_stdio_bridge(
    mut stream: LocalStream,
    send_broker_shutdown_on_eof: bool,
    mut port_forwarder: Option<net_nat::BrokerPortForwarder>,
    inline_wsio: Option<std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>>,
) -> Result<()> {
    stream.enable_full_duplex()?;
    let sock_ev = OwnedWsaEvent(unsafe { WSACreateEvent() });
    ensure!(sock_ev.0 != 0, "WSACreateEvent failed");
    let raw_sock = stream.raw_socket();
    ensure!(
        unsafe { WSAEventSelect(raw_sock, sock_ev.0, (FD_READ | FD_CLOSE) as i32) } == 0,
        "WSAEventSelect failed"
    );
    let stdin_ev = std::sync::Arc::new(OwnedWinEvent(unsafe { CreateEventW(null(), 0, 0, null()) }));
    ensure!(!stdin_ev.0.is_null(), "CreateEventW failed");
    let wake_ev = std::sync::Arc::clone(&stdin_ev);

    let (queue, input) = mpsc::sync_channel::<io::Result<Vec<u8>>>(16);
    thread::spawn(move || {
        let mut source = io::stdin().lock();
        let mut buffer = [0u8; 32 * 1024];
        loop {
            match source.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let sent = queue.send(Ok(buffer[..n].to_vec())).is_ok();
                    unsafe {
                        SetEvent(wake_ev.0);
                    }
                    if !sent {
                        break;
                    }
                }
                Err(err) => {
                    let _ = queue.send(Err(err));
                    unsafe {
                        SetEvent(wake_ev.0);
                    }
                    break;
                }
            }
        }
        drop(queue);
        unsafe {
            SetEvent(wake_ev.0);
        }
    });

    let mut filter = inline_wsio.map(crate::inline_wsio::InlineFrameFilter::new);
    let mut out_to_guest = Vec::new();
    let mut local_replies = Vec::new();
    let mut input_closed = false;
    let mut output = io::stdout().lock();
    let mut bytes = [0u8; 64 * 1024];
    let mut send_input_chunk = |data: &[u8],
                                stream: &mut LocalStream,
                                output: &mut io::StdoutLock<'_>|
     -> Result<()> {
        if let Some(ref mut f) = filter {
            out_to_guest.clear();
            local_replies.clear();
            f.feed(data, &mut out_to_guest, &mut local_replies);
            if !out_to_guest.is_empty() {
                stream.write_all(&out_to_guest)?;
            }
            for reply in local_replies.drain(..) {
                output.write_all(&reply)?;
                output.flush()?;
            }
        } else {
            stream.write_all(data)?;
        }
        Ok(())
    };
    loop {
        if !input_closed {
            loop {
                match input.try_recv() {
                    Ok(data) => send_input_chunk(&data?, &mut stream, &mut output)?,
                    Err(TryRecvError::Disconnected) => {
                        if send_broker_shutdown_on_eof {
                            let _ = protocol::write_broker_frame(
                                &mut stream,
                                br#"{"id":"__eof__","op":"shutdown"}"#,
                            );
                        }
                        input_closed = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
        }
        loop {
            match stream.try_read_nonblocking(&mut bytes) {
                Ok(Some(0)) => return Ok(()),
                Ok(Some(n)) => {
                    if let Some(ref mut fwd) = port_forwarder {
                        fwd.feed(&bytes[..n]);
                    }
                    output.write_all(&bytes[..n])?;
                    output.flush()?;
                }
                Ok(None) => break,
                Err(err) => return Err(err.into()),
            }
        }
        let mut net_ev: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
        unsafe {
            WSAEnumNetworkEvents(raw_sock, sock_ev.0, &raw mut net_ev);
        }
        // Re-drain after clearing network event to avoid lost edge wakeups.
        loop {
            match stream.try_read_nonblocking(&mut bytes) {
                Ok(Some(0)) => return Ok(()),
                Ok(Some(n)) => {
                    if let Some(ref mut fwd) = port_forwarder {
                        fwd.feed(&bytes[..n]);
                    }
                    output.write_all(&bytes[..n])?;
                    output.flush()?;
                }
                Ok(None) => break,
                Err(err) => return Err(err.into()),
            }
        }
        if !input_closed {
            // Check if stdin queued anything right before we sleep.
            match input.try_recv() {
                Ok(data) => {
                    send_input_chunk(&data?, &mut stream, &mut output)?;
                    continue;
                }
                Err(TryRecvError::Disconnected) => {
                    if send_broker_shutdown_on_eof {
                        let _ = protocol::write_broker_frame(
                            &mut stream,
                            br#"{"id":"__eof__","op":"shutdown"}"#,
                        );
                    }
                    input_closed = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        let handles = [sock_ev.0 as HANDLE, stdin_ev.0];
        let count = if input_closed { 1 } else { 2 };
        let wait_ms = if input_closed && send_broker_shutdown_on_eof {
            1500
        } else {
            INFINITE_WAIT
        };
        let waited = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, wait_ms) };
        if waited == WAIT_TIMEOUT && input_closed {
            return Ok(());
        }
    }
}

/// Single-thread `WSAEventSelect` full-duplex bridge between a Windows `AF_UNIX` `LocalStream`
/// and a loopback `TcpStream` (used for `--egress-proxy-endpoint 127.0.0.1:<port>`).
pub(crate) fn bridge_unix_and_tcp(mut client: LocalStream, upstream: std::net::TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{FD_WRITE, WSAEWOULDBLOCK, WSAGetLastError, recv, send};
    if client.enable_full_duplex().is_err() || upstream.set_nonblocking(true).is_err() {
        return;
    }
    let c_ev = OwnedWsaEvent(unsafe { WSACreateEvent() });
    let u_ev = OwnedWsaEvent(unsafe { WSACreateEvent() });
    if c_ev.0 == 0 || u_ev.0 == 0 {
        return;
    }
    let c_fd = client.raw_socket();
    let u_fd = upstream.as_raw_socket() as SOCKET;
    let mask = (FD_READ | FD_WRITE | FD_CLOSE) as i32;
    if unsafe { WSAEventSelect(c_fd, c_ev.0, mask) } != 0
        || unsafe { WSAEventSelect(u_fd, u_ev.0, mask) } != 0
    {
        return;
    }

    const BUF_CAP: usize = 512 * 1024;
    let mut c_to_u: Vec<u8> = Vec::new();
    let mut c_to_u_off: usize = 0;
    let mut u_to_c: Vec<u8> = Vec::new();
    let mut u_to_c_off: usize = 0;
    let mut c_eof = false;
    let mut u_eof = false;
    let mut c_shut_wr = false;
    let mut u_shut_wr = false;
    let mut tmp = [0u8; 64 * 1024];

    let nb_send = |fd: SOCKET, data: &[u8]| -> std::result::Result<usize, bool> {
        let rc = unsafe { send(fd, data.as_ptr(), data.len().min(i32::MAX as usize) as i32, 0) };
        if rc >= 0 {
            Ok(rc as usize)
        } else {
            let err = unsafe { WSAGetLastError() };
            if err == WSAEWOULDBLOCK {
                Err(true)
            } else {
                Err(false)
            }
        }
    };
    let nb_recv = |fd: SOCKET, out: &mut [u8]| -> std::result::Result<Option<usize>, ()> {
        let rc = unsafe { recv(fd, out.as_mut_ptr(), out.len().min(i32::MAX as usize) as i32, 0) };
        if rc >= 0 {
            Ok(Some(rc as usize))
        } else {
            let err = unsafe { WSAGetLastError() };
            if err == WSAEWOULDBLOCK {
                Ok(None)
            } else {
                Err(())
            }
        }
    };

    loop {
        let mut ne: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
        unsafe {
            WSAEnumNetworkEvents(c_fd, c_ev.0, &raw mut ne);
            WSAEnumNetworkEvents(u_fd, u_ev.0, &raw mut ne);
        }

        let mut progressed = true;
        while progressed {
            progressed = false;

            while c_to_u_off < c_to_u.len() {
                match nb_send(u_fd, &c_to_u[c_to_u_off..]) {
                    Ok(0) => return,
                    Ok(n) => {
                        c_to_u_off += n;
                        progressed = true;
                    }
                    Err(true) => break,
                    Err(false) => return,
                }
            }
            if c_to_u_off == c_to_u.len() {
                c_to_u.clear();
                c_to_u_off = 0;
                if c_eof && !u_shut_wr {
                    let _ = upstream.shutdown(std::net::Shutdown::Write);
                    u_shut_wr = true;
                }
            }

            while u_to_c_off < u_to_c.len() {
                match nb_send(c_fd, &u_to_c[u_to_c_off..]) {
                    Ok(0) => {
                        u_to_c.clear();
                        u_to_c_off = 0;
                        u_eof = true;
                        c_shut_wr = true;
                        break;
                    }
                    Ok(n) => {
                        u_to_c_off += n;
                        progressed = true;
                    }
                    Err(true) => break,
                    Err(false) => {
                        u_to_c.clear();
                        u_to_c_off = 0;
                        u_eof = true;
                        c_shut_wr = true;
                        break;
                    }
                }
            }
            if u_to_c_off == u_to_c.len() {
                u_to_c.clear();
                u_to_c_off = 0;
                if u_eof && !c_shut_wr {
                    client.shutdown_write();
                    c_shut_wr = true;
                }
            }

            while !c_eof && (c_to_u.len() - c_to_u_off) < BUF_CAP {
                match nb_recv(c_fd, &mut tmp) {
                    Ok(Some(0)) => {
                        c_eof = true;
                        progressed = true;
                        break;
                    }
                    Ok(Some(n)) => {
                        c_to_u.extend_from_slice(&tmp[..n]);
                        progressed = true;
                    }
                    Ok(None) => break,
                    Err(()) => {
                        // Windows afunix.sys can surface WSAECONNRESET after the guest sends
                        // its tail bytes and closes; treat as EOF so buffered `c_to_u` flushes.
                        c_eof = true;
                        progressed = true;
                        break;
                    }
                }
            }

            while !u_eof && (u_to_c.len() - u_to_c_off) < BUF_CAP {
                match nb_recv(u_fd, &mut tmp) {
                    Ok(Some(0)) => {
                        u_eof = true;
                        progressed = true;
                        break;
                    }
                    Ok(Some(n)) => {
                        u_to_c.extend_from_slice(&tmp[..n]);
                        progressed = true;
                    }
                    Ok(None) => break,
                    Err(()) => {
                        u_eof = true;
                        progressed = true;
                        break;
                    }
                }
            }
        }

        if c_eof && u_eof && c_to_u_off == c_to_u.len() && u_to_c_off == u_to_c.len() {
            return;
        }
        // afunix.sys can drop FD_WRITE re-arming after WSAEWOULDBLOCK; spin-yield briefly
        // (up to 300us) for same-host peer drain before falling back to a 1ms wait, and
        // block at 0% CPU when both buffers are empty.
        let mut backpressured = c_to_u_off < c_to_u.len() || u_to_c_off < u_to_c.len();
        if backpressured {
            let yield_until = Instant::now() + Duration::from_micros(300);
            let mut yielded_progress = false;
            while Instant::now() < yield_until {
                thread::yield_now();
                if c_to_u_off < c_to_u.len()
                    && let Ok(n) = nb_send(u_fd, &c_to_u[c_to_u_off..])
                    && n > 0
                {
                    c_to_u_off += n;
                    yielded_progress = true;
                }
                if u_to_c_off < u_to_c.len()
                    && let Ok(n) = nb_send(c_fd, &u_to_c[u_to_c_off..])
                    && n > 0
                {
                    u_to_c_off += n;
                    yielded_progress = true;
                }
                if yielded_progress {
                    break;
                }
            }
            if yielded_progress {
                continue;
            }
            backpressured = c_to_u_off < c_to_u.len() || u_to_c_off < u_to_c.len();
        }
        let wait_ms = if backpressured { 1 } else { 30_000 };
        let handles = [c_ev.0 as HANDLE, u_ev.0 as HANDLE];
        let _ = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) };
    }
}

fn now_unix_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

fn open_broker_stream_win(sock: &Path, timeout_ms: u32, sync_clock: bool) -> Result<LocalStream> {
    let mut stream = LocalStream::connect(sock, Some(timeout_ms))?;
    send_request(
        &mut stream,
        &protocol::Request::OpenBroker {
            sync_epoch_ms: if sync_clock { now_unix_ms() } else { None },
        },
    )?;
    let (kind, ack) =
        protocol::read_frame(&mut stream).context("open private guest broker channel")?;
    ensure!(
        kind == protocol::EXIT && ack == [0; 4],
        "guest broker channel was not admitted"
    );
    Ok(stream)
}

/// Open a persistent multiplexed Warm Execution Pool broker channel over stdin/stdout (Phase L1).
pub(crate) fn connect_broker(m: &Machine) -> Result<()> {
    ensure!(m.started && running(m)?, "native WHP worker is stopped");
    let _timer_guard = HighResTimerGuard::acquire();
    let sock = command_socket(m)?;
    let stream = open_broker_stream_win(&sock, 5000, false)?;
    run_evented_stdio_bridge(
        stream,
        true,
        Some(net_nat::BrokerPortForwarder::new(sock)),
        None,
    )
}

/// Fused cold-boot + wall-clock sync + broker connect in a single vsock round-trip.
pub(crate) fn start_and_connect_broker(m: &mut Machine) -> Result<()> {
    start_and_connect_broker_with_wsio(m, None)
}

fn start_and_connect_broker_with_wsio(
    m: &mut Machine,
    inline_wsio: Option<std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>>,
) -> Result<()> {
    let t0 = Instant::now();
    let _timer_guard = HighResTimerGuard::acquire();
    let (sock, stream) = {
        let _lock = machine_lock(&m.name)?;
        *m = load_machine(&m.name)?;
        let existing = if running(m)? {
            let sock = command_socket(m)?;
            let need_sync = !m.started;
            match open_broker_stream_win(&sock, 5000, need_sync) {
                Ok(s) => {
                    if need_sync {
                        m.started = true;
                        save_machine(m)?;
                    }
                    Some((sock, s))
                }
                Err(err) => {
                    // After a hard kill (`TerminateProcess`), the worker PID can briefly stay
                    // observable while Windows tears down its AF_UNIX listener (`WSAECONNREFUSED`).
                    let mut exited = !running(m)?;
                    if !exited {
                        let wait_until = Instant::now() + Duration::from_millis(250);
                        while Instant::now() < wait_until {
                            thread::sleep(Duration::from_millis(10));
                            if !running(m)? {
                                exited = true;
                                break;
                            }
                        }
                    }
                    if exited {
                        None
                    } else {
                        return Err(err);
                    }
                }
            }
        } else {
            None
        };
        if let Some(pair) = existing {
            pair
        } else {
            reclaim_sockets(m)?;
            socket::ensure_private_socket_dir(&socket_dir(m)?)?;
            let dir = machine_dir(&m.name).canonicalize()?;
            boot_trace(t0, "start: pre-spawn");
            let (pid, child, main_thread) = start_worker(m)?;
            boot_trace(t0, "start: CreateProcessW done");
            let raw = child.as_raw_handle();
            let result = (|| -> Result<(PathBuf, LocalStream)> {
                let native = m
                    .native
                    .as_mut()
                    .context("missing native Windows configuration")?;
                native.pid = Some(pid);
                native.process_created = Some(process_created(raw)?);
                m.started = true;
                save_machine(m)?;
                boot_trace(t0, "start: save_machine(pid+started) done");
                if unsafe { ResumeThread(main_thread.as_raw_handle()) } == u32::MAX {
                    return Err(io::Error::last_os_error()).context("resume native WHP worker");
                }
                drop(main_thread);
                boot_trace(t0, "start: ResumeThread done");
                let deadline = Instant::now() + BOOT_TIMEOUT;
                let cmd_sock = command_socket(m)?;
                let mut attempts = 0u32;
                loop {
                    if let Some(status) = worker_exit_code(raw)? {
                        bail!(
                            "native WHP worker exited ({status}); see {}",
                            dir.join("boot.log").display()
                        );
                    }
                    if cmd_sock.exists() {
                        attempts += 1;
                        if let Ok(s) = open_broker_stream_win(&cmd_sock, 3000, true) {
                            boot_trace(
                                t0,
                                &format!("start: ready+clock_sync+open_broker ok (attempts={attempts})"),
                            );
                            return Ok((cmd_sock, s));
                        }
                    }
                    ensure!(
                        Instant::now() < deadline,
                        "native Windows guest readiness timeout; see {}",
                        dir.join("boot.log").display()
                    );
                    let _ = unsafe { WaitForSingleObject(raw, 1) };
                }
            })();
            match result {
                Ok(pair) => pair,
                Err(err) => {
                    terminate_worker(raw)?;
                    clear_worker(m)?;
                    reclaim_sockets(m)?;
                    return Err(err);
                }
            }
        }
    };
    run_evented_stdio_bridge(
        stream,
        true,
        Some(net_nat::BrokerPortForwarder::new(sock)),
        inline_wsio,
    )
}

/// Single-process fused Windows WHP `create` + optional in-process dynamic workspace-io +
/// single-pass overlapped DLL/rootfs verification + QCOW2 overlay + in-process WHP VMM thread
/// (for `--ephemeral`) + broker stdio bridge. Cuts 4 serial `krun-vm.exe` spawns down to 1!
pub(crate) fn create_start_and_connect_broker(
    m: &mut Machine,
    host_tools_endpoint: Option<&str>,
    egress_proxy_endpoint: Option<&str>,
    inline_workspace_io: bool,
    ephemeral: bool,
) -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let t0 = Instant::now();
    let _timer_guard = HighResTimerGuard::acquire();

    if !ephemeral {
        // Non-ephemeral inline create + broker: prepare on disk, bind optional inline wsio, launch worker.
        let mut inline_reg = None;
        let mut inline_sock_path: Option<PathBuf> = None;
        let mut accept_h = None;
        let effective_tools: Option<String> = if inline_workspace_io {
            let mut rnd = [0u8; 6];
            getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("wsio rand: {e}"))?;
            let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            let ep_dir = std::env::temp_dir()
                .canonicalize()
                .unwrap_or_else(|_| std::env::temp_dir())
                .join("kr-w")
                .join(hex);
            socket::ensure_private_socket_dir(&ep_dir)?;
            let ep_sock = ep_dir.join("w.sock");
            let ep_scope = tools::PathSandbox::open_existing(&ep_dir, true)?;
            let reg = std::sync::Arc::new(crate::inline_wsio::InlineLeaseRegistry::new(ep_scope));
            let listener = LocalListener::bind(&ep_sock)?;
            accept_h = Some(spawn_win_wsio_accept_thread(listener, std::sync::Arc::clone(&reg)));
            inline_reg = Some(reg);
            inline_sock_path = Some(ep_dir);
            Some(local_socket_path(&ep_sock)?)
        } else {
            host_tools_endpoint.map(str::to_owned)
        };
        if !crate::machine_path(&m.name).exists() {
            prepare(m, effective_tools.as_deref(), false, None, None)?;
            if let Some(ep) = egress_proxy_endpoint
                && let Some(ref mut nc) = m.native
            {
                nc.egress_proxy_endpoint = Some(ep.to_owned());
                save_machine(m)?;
            }
        }
        let res = start_and_connect_broker_with_wsio(m, inline_reg.clone());
        if let Some(r) = &inline_reg {
            r.stop_flag().store(true, Ordering::Relaxed);
        }
        if let Some(h) = accept_h {
            let _ = h.join();
        }
        if let Some(d) = inline_sock_path {
            let _ = fs::remove_dir_all(d);
        }
        return res;
    }

    // Ephemeral fast path: single `krun-vm.exe` process for wsio + overlay + WHP VMM + broker!
    check_whp()?;
    let runtime = runtime_dir()?;
    let (bundle, bundle_sha256) = read_bundle(&runtime)?;
    let rootfs = bundle_asset(&runtime, "rootfs.ext4")?;
    ensure!(
        Path::new(&m.image).canonicalize()? == rootfs && runtime.join("rootfs.ext4") == rootfs,
        "Windows libkrun requires the sealed rootfs.ext4"
    );
    fs::create_dir_all(state_root())?;

    let cpus = std::env::var("KRUN_VM_SMP")
        .unwrap_or_else(|_| "2".into())
        .parse()?;
    let memory_mib = std::env::var("KRUN_VM_MEMORY_MIB")
        .unwrap_or_else(|_| "2048".into())
        .parse()?;
    ensure!(
        (1..=32).contains(&cpus) && (128..=32768).contains(&memory_mib),
        "invalid native VM resources"
    );
    let mut token = [0u8; 16];
    getrandom::fill(&mut token).map_err(|error| anyhow::anyhow!("generate VM instance: {error}"))?;
    let instance: String = token.iter().map(|byte| format!("{byte:02x}")).collect();

    m.native = Some(NativeConfig {
        runtime_dir: runtime
            .to_str()
            .context("runtime directory is not UTF-8")?
            .to_owned(),
        bundle_sha256,
        egress_proxy_endpoint: egress_proxy_endpoint.map(str::to_owned),
        instance,
        cpus,
        memory_mib,
        pid: Some(std::process::id()),
        process_created: None,
        root_overlay_header_sha256: None,
        host_tools: None,
        expose_core_api: false,
    });

    let sock_dir = socket_dir(m)?;
    socket::ensure_private_socket_dir(&sock_dir)?;
    let cmd_sock = command_socket(m)?;
    local_socket_path(&cmd_sock)?;
    let _ = fs::remove_file(&cmd_sock);

    let mut inline_reg: Option<std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>> = None;
    let host_tools = if inline_workspace_io {
        let wsio_sock = sock_dir.join("w.sock");
        let _ = fs::remove_file(&wsio_sock);
        let ep_scope = tools::PathSandbox::open_existing(&sock_dir, true)?;
        let reg = std::sync::Arc::new(crate::inline_wsio::InlineLeaseRegistry::new(ep_scope));
        let listener = LocalListener::bind(&wsio_sock)?;
        let _inline_accept = spawn_win_wsio_accept_thread(
            listener,
            std::sync::Arc::clone(&reg),
        );
        inline_reg = Some(reg);
        Some(crate::HostToolsChannel {
            endpoint: local_socket_path(&wsio_sock)?,
            device: 0,
            inode: 0,
            ctime_sec: None,
            ctime_nsec: None,
        })
    } else {
        host_tools_endpoint
            .map(|endpoint| -> Result<_> {
                local_socket_path(Path::new(endpoint))?;
                Ok(crate::HostToolsChannel {
                    endpoint: endpoint.to_owned(),
                    device: 0,
                    inode: 0,
                    ctime_sec: None,
                    ctime_nsec: None,
                })
            })
            .transpose()?
    };
    m.native.as_mut().unwrap().host_tools = host_tools;

    let dir = machine_dir(&m.name);
    if dir.try_exists()? {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir)?;

    let chunk_spec = match (bundle.rootfs_chunk_bytes, bundle.rootfs_chunk_sha256.as_deref()) {
        (Some(bytes), Some(chunks)) => Some((bytes, chunks)),
        _ => None,
    };
    // Overlap DLL verification/LoadLibrary with parallel 12-worker sealed rootfs verification ONCE!
    let (libraries, base_guard) = if matches!(bundle.root_disk_mode(), RootDiskMode::Overlay) {
        let (lib_res, root_res) = thread::scope(|scope| {
            let root_h = scope.spawn(|| {
                let r = open_sealed_rootfs_verified(&rootfs, &bundle.rootfs_sha256, chunk_spec);
                boot_trace(t0, "ephemeral: open_sealed_rootfs done");
                r
            });
            let lib_res = load_libraries(&runtime, &bundle);
            boot_trace(t0, "ephemeral: load_libraries done");
            let root_res = root_h
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("sealed rootfs verify thread panicked")));
            (lib_res, root_res)
        });
        let libs = lib_res?;
        let base = root_res?;
        let overlay_path = dir.canonicalize()?.join(ROOT_OVERLAY);
        let header = create_root_overlay_with_lib(&libs.krun, &rootfs, &overlay_path)?;
        m.native.as_mut().unwrap().root_overlay_header_sha256 = Some(header);
        boot_trace(t0, "ephemeral: create_root_overlay done");
        (libs, Some(base))
    } else {
        let (lib_res, copy_res) = thread::scope(|scope| {
            let copy_h = scope.spawn(|| {
                copy_verified(&rootfs, &dir.join("rootfs.ext4"), &bundle.rootfs_sha256, false)
            });
            let lib_res = load_libraries(&runtime, &bundle);
            let copy_res = copy_h
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("rootfs copy thread panicked")));
            (lib_res, copy_res)
        });
        copy_res?;
        (lib_res?, None)
    };
    m.started = true;
    save_machine(m)?;

    // Spawn WHP VMM in-process on an 8 MiB stack thread (zero child process spawn!).
    let boot_failed = std::sync::Arc::new(AtomicBool::new(false));
    let boot_err = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let bf = std::sync::Arc::clone(&boot_failed);
    let be = std::sync::Arc::clone(&boot_err);
    let m_vmm = m.clone();
    let cfg_vmm = config(m)?.clone();
    thread::Builder::new()
        .name("krun-whp-vmm".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let res = (|| -> Result<()> {
                let nul = File::open("NUL")?;
                let log = File::create(machine_dir(&m_vmm.name).join("boot.log"))?;
                let handles = (
                    nul.as_raw_handle(),
                    log.as_raw_handle(),
                    log.as_raw_handle(),
                );
                let _keep_alive = (nul, log);
                boot_vm_with_loaded(&m_vmm, &cfg_vmm, libraries, base_guard, handles, t0)
            })();
            if let Err(err) = res {
                if let Ok(mut g) = be.lock() {
                    *g = Some(format!("{err:#}"));
                }
                bf.store(true, Ordering::Release);
            }
        })?;

    let deadline = Instant::now() + BOOT_TIMEOUT;
    let stream = loop {
        if cmd_sock.exists()
            && let Ok(s) = open_broker_stream_win(&cmd_sock, 3000, true)
        {
            boot_trace(t0, "ephemeral: open_broker ok");
            break s;
        }
        if boot_failed.load(Ordering::Acquire) {
            let msg = boot_err
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "in-process WHP VMM failed".into());
            if let Some(r) = &inline_reg {
                r.stop_flag().store(true, Ordering::Relaxed);
            }
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&sock_dir);
            bail!("native WHP worker exited: {msg}");
        }
        ensure!(
            Instant::now() < deadline,
            "native Windows guest readiness timeout; see {}",
            dir.join("boot.log").display()
        );
        thread::sleep(Duration::from_millis(2));
    };

    let bridge_res = run_evented_stdio_bridge(
        stream,
        true,
        Some(net_nat::BrokerPortForwarder::new(cmd_sock)),
        inline_reg.clone(),
    );
    if let Some(r) = &inline_reg {
        r.stop_flag().store(true, Ordering::Relaxed);
    }
    let _ = fs::remove_file(crate::machine_path(&m.name));
    let _ = fs::remove_dir_all(&sock_dir);
    let _ = fs::remove_dir_all(&dir);
    if let Err(err) = bridge_res {
        eprintln!("{err:#}");
        std::process::exit(1);
    }
    std::process::exit(0);
}

/// Forward stdin/stdout over private `vsock:4050` to a guest loopback TCP port (Phase L3-4).
pub(crate) fn connect_guest_port(m: &Machine, guest_port: u16) -> Result<()> {
    ensure!(m.started && running(m)?, "native WHP worker is stopped");
    ensure!(guest_port > 0, "guest_port must be non-zero");
    let mut stream = LocalStream::connect(&command_socket(m)?, Some(5000))?;
    send_request(&mut stream, &protocol::Request::OpenReverseTunnel { guest_port })?;
    let (kind, ack) =
        protocol::read_frame(&mut stream).context("open guest reverse preview tunnel")?;
    ensure!(
        kind == protocol::EXIT && ack == [0; 4],
        "guest reverse preview tunnel was not admitted"
    );
    run_evented_stdio_bridge(stream, false, None, None)
}

fn pipe_input() -> Receiver<io::Result<Vec<u8>>> {
    let (queue, input) = mpsc::sync_channel::<io::Result<Vec<u8>>>(8);
    thread::spawn(move || {
        let mut source = io::stdin().lock();
        let mut buffer = [0; 16 * 1024];
        loop {
            let data = match source.read(&mut buffer) {
                Ok(0) => break,
                Ok(size) => Ok(buffer[..size].to_vec()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    let _ = queue.send(Err(error));
                    break;
                }
            };
            if queue.send(data).is_err() {
                break;
            }
        }
    });
    input
}

pub(crate) fn send_request(stream: &mut LocalStream, request: &protocol::Request) -> Result<()> {
    request.validate()?;
    protocol::write_frame(stream, protocol::REQUEST, &serde_json::to_vec(request)?)?;
    Ok(())
}

fn request_ack(m: &Machine, request: &protocol::Request, timeout_ms: u32) -> Result<()> {
    let mut stream = LocalStream::connect(&command_socket(m)?, Some(timeout_ms))?;
    send_request(&mut stream, request)?;
    let (kind, bytes) = protocol::read_frame(&mut stream)?;
    ensure!(
        kind == protocol::EXIT && bytes == [0; 4],
        "invalid guest acknowledgement"
    );
    Ok(())
}

pub(crate) fn ping(m: &Machine) -> Result<()> {
    request_ack(m, &protocol::Request::Ping, 500)
}

pub(crate) fn synchronize_clock(m: &Machine) -> Result<()> {
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    request_ack(m, &protocol::Request::SetClock { unix_ms }, 1000)
        .context("synchronize guest wall clock before startup")
}

pub(crate) fn process_created(handle: HANDLE) -> Result<u64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe {
        GetProcessTimes(
            handle,
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("read VMM process identity");
    }
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

fn boot_process(m: &Machine, access: u32) -> Result<Option<OwnedHandle>> {
    let config = config(m)?;
    let (Some(pid), Some(created)) = (config.pid, config.process_created) else {
        return Ok(None);
    };
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | access,
            0,
            pid,
        )
    };
    if raw.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(87) {
            return Ok(None);
        }
        return Err(error).context("open native VMM process");
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    if process_created(handle.as_raw_handle())? != created {
        return Ok(None);
    }
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
        WAIT_TIMEOUT => Ok(Some(handle)),
        WAIT_OBJECT_0 => Ok(None),
        _ => Err(io::Error::last_os_error()).context("check native VMM process"),
    }
}

pub(crate) fn running(m: &Machine) -> Result<bool> {
    Ok(boot_process(m, 0)?.is_some())
}

pub(crate) fn clear_worker(m: &mut Machine) -> Result<()> {
    let native = m
        .native
        .as_mut()
        .context("missing native Windows configuration")?;
    native.pid = None;
    native.process_created = None;
    m.started = false;
    save_machine(m)
}

pub(crate) fn reclaim_sockets(m: &Machine) -> Result<()> {
    let dir = socket_dir(m)?;
    for name in ["c.sock", "a.sock", "b.sock", "ctl.sock", "n.sock", "e.sock", "s.sock"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("remove native socket"),
        }
    }
    if dir.exists() {
        fs::remove_dir(dir).context("reclaim native socket directory")?;
    }
    Ok(())
}

pub(crate) fn start_worker(m: &Machine) -> Result<(u32, OwnedHandle, OwnedHandle)> {
    let executable = std::env::current_exe()?;
    let executable: Vec<_> = executable.as_os_str().encode_wide().chain([0]).collect();
    // The application name is provided separately; argv0 is a fixed placeholder.
    let mut command = format!(
        "krun-vm.exe boot --name {} --instance {}",
        m.name,
        config(m)?.instance
    );
    if let Some(raw) = std::env::var_os("KRUN_VM_OWNER_PID") {
        let pid = raw
            .to_str()
            .context("invalid native owner PID encoding")?
            .parse::<u32>()
            .context("invalid native owner PID")?;
        let owner = open_owner(pid)?;
        let created = process_created(owner.as_raw_handle())?;
        use std::fmt::Write as _;
        write!(command, " --owner-pid {pid} --owner-created {created}")?;
    }
    let mut command: Vec<_> = command.encode_utf16().chain([0]).collect();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // Start suspended so the launcher can persist pid/process_created atomically
    // before the worker checks ownership (eliminating claim-poll sleeps/races).
    if unsafe {
        CreateProcessW(
            executable.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            null(),
            null(),
            &raw const startup,
            &raw mut process,
        )
    } == 0
    {
        return Err(io::Error::last_os_error()).context("start native WHP worker");
    }
    Ok((
        process.dwProcessId,
        unsafe { OwnedHandle::from_raw_handle(process.hProcess) },
        unsafe { OwnedHandle::from_raw_handle(process.hThread) },
    ))
}

pub(crate) fn worker_exit_code(raw: HANDLE) -> Result<Option<u32>> {
    match unsafe { WaitForSingleObject(raw, 0) } {
        WAIT_TIMEOUT => Ok(None),
        WAIT_OBJECT_0 => {
            let mut code = 0;
            if unsafe { GetExitCodeProcess(raw, &raw mut code) } == 0 {
                return Err(io::Error::last_os_error()).context("read native worker exit code");
            }
            Ok(Some(code))
        }
        _ => Err(io::Error::last_os_error()).context("check native worker exit"),
    }
}

pub(crate) fn terminate_worker(raw: HANDLE) -> Result<()> {
    if unsafe { TerminateProcess(raw, 1) } == 0
        && unsafe { WaitForSingleObject(raw, 0) } != WAIT_OBJECT_0
    {
        return Err(io::Error::last_os_error()).context("stop native WHP worker");
    }
    ensure!(
        unsafe { WaitForSingleObject(raw, 5000) } == WAIT_OBJECT_0,
        "native WHP worker failed to stop"
    );
    Ok(())
}

pub(crate) fn start(m: &mut Machine) -> Result<()> {
    let t0 = Instant::now();
    let _lock = machine_lock(&m.name)?;
    *m = load_machine(&m.name)?;
    if running(m)? {
        ping(m)?;
        if !m.started {
            synchronize_clock(m)?;
            m.started = true;
            save_machine(m)?;
        }
        return Ok(());
    }
    reclaim_sockets(m)?;
    socket::ensure_private_socket_dir(&socket_dir(m)?)?;
    let dir = machine_dir(&m.name).canonicalize()?;
    boot_trace(t0, "start: pre-spawn");
    let (pid, child, main_thread) = start_worker(m)?;
    boot_trace(t0, "start: CreateProcessW done");
    let raw = child.as_raw_handle();
    let result = (|| -> Result<()> {
        let native = m
            .native
            .as_mut()
            .context("missing native Windows configuration")?;
        native.pid = Some(pid);
        native.process_created = Some(process_created(raw)?);
        m.started = true;
        save_machine(m)?;
        boot_trace(t0, "start: save_machine(pid+started) done");
        if unsafe { ResumeThread(main_thread.as_raw_handle()) } == u32::MAX {
            return Err(io::Error::last_os_error()).context("resume native WHP worker");
        }
        drop(main_thread);
        boot_trace(t0, "start: ResumeThread done");
        let _timer_guard = HighResTimerGuard::acquire();
        let deadline = Instant::now() + BOOT_TIMEOUT;
        let cmd_sock = command_socket(m)?;
        let mut attempts = 0u32;
        loop {
            if let Some(status) = worker_exit_code(raw)? {
                bail!(
                    "native WHP worker exited ({status}); see {}",
                    dir.join("boot.log").display()
                );
            }
            if cmd_sock.exists() {
                attempts += 1;
                // Fuse readiness probe + wall-clock sync into a single vsock round-trip.
                if synchronize_clock(m).is_ok() {
                    boot_trace(t0, &format!("start: ready+clock_sync ok (attempts={attempts})"));
                    return Ok(());
                }
            }
            ensure!(
                Instant::now() < deadline,
                "native Windows guest readiness timeout; see {}",
                dir.join("boot.log").display()
            );
            // Wait on the worker process handle for 1ms so crashes wake immediately
            // while avoiding Windows' default 15.625ms sleep quantization.
            let _ = unsafe { WaitForSingleObject(raw, 1) };
        }
    })();
    if result.is_err() {
        terminate_worker(raw)?;
        clear_worker(m)?;
        reclaim_sockets(m)?;
    }
    result
}

fn stop_locked(m: &mut Machine) -> Result<()> {
    if let Some(handle) = boot_process(m, PROCESS_TERMINATE)? {
        let raw = handle.as_raw_handle();
        if let Err(error) = request_ack(m, &protocol::Request::Sync, 3000) {
            eprintln!("krun-vm: guest sync unavailable before termination: {error:#}");
        }
        terminate_worker(raw)?;
    }
    clear_worker(m)?;
    reclaim_sockets(m)?;
    Ok(())
}

pub(crate) fn stop(m: &mut Machine) -> Result<()> {
    let _lock = machine_lock(&m.name)?;
    *m = load_machine(&m.name)?;
    stop_locked(m)
}

pub(crate) fn delete(m: &mut Machine, force: bool) -> Result<()> {
    let _lock = machine_lock(&m.name)?;
    *m = load_machine(&m.name)?;
    ensure!(force || !running(m)?, "machine is running; use --force");
    stop_locked(m)?;
    let dir = machine_dir(&m.name);
    fs::remove_dir_all(dir).context("delete native VM files")
}

pub(crate) fn exec(m: &Machine, interactive: bool, argv: &[String]) -> Result<i32> {
    ensure!(running(m)?, "native WHP worker is stopped");
    let mut stream = LocalStream::connect(&command_socket(m)?, None)?;
    send_request(
        &mut stream,
        &protocol::Request::Exec {
            argv: argv.to_vec(),
        },
    )?;
    let mut input = if interactive {
        stream.enable_full_duplex()?;
        Some(pipe_input())
    } else {
        protocol::write_frame(&mut stream, protocol::INPUT_EOF, &[])?;
        None
    };
    let code = loop {
        if let Some(queue) = &input {
            match queue.try_recv() {
                Ok(data) => protocol::write_frame(&mut stream, protocol::INPUT, &data?)?,
                Err(TryRecvError::Disconnected) => {
                    protocol::write_frame(&mut stream, protocol::INPUT_EOF, &[])?;
                    input = None;
                }
                Err(TryRecvError::Empty) => (),
            }
            if !stream.wait_readable(10)? {
                continue;
            }
        }
        let (kind, bytes) = protocol::read_frame(&mut stream)?;
        match kind {
            protocol::OUTPUT => {
                io::stdout().write_all(&bytes)?;
                io::stdout().flush()?;
            }
            protocol::STDERR => {
                io::stderr().write_all(&bytes)?;
                io::stderr().flush()?;
            }
            protocol::EXIT if bytes.len() == 4 => {
                break i32::from_be_bytes(bytes.try_into().unwrap());
            }
            _ => bail!("invalid guest output frame"),
        }
    };
    stream.shutdown();
    Ok(code)
}

fn c_path(path: &Path) -> Result<CString> {
    Ok(CString::new(
        path.to_str().context("native path is not UTF-8")?,
    )?)
}

pub(crate) fn open_owner(pid: u32) -> Result<OwnedHandle> {
    let raw = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    ensure!(
        !raw.is_null(),
        "native VM owner is unavailable: {}",
        io::Error::last_os_error()
    );
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    ensure!(
        unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } == WAIT_TIMEOUT,
        "native VM owner has already exited"
    );
    Ok(handle)
}

pub(crate) fn watch_owner(pid: u32, created: u64) -> Result<()> {
    let handle = open_owner(pid)?;
    ensure!(
        process_created(handle.as_raw_handle())? == created,
        "native VM owner identity changed"
    );
    thread::Builder::new()
        .name("krun-owner".into())
        .spawn(move || {
            // Graceful application shutdown syncs the private disk via machine stop.
            // If Main crashes, prevent a stale VM from continuing to use the disk.
            unsafe { WaitForSingleObject(handle.as_raw_handle(), INFINITE_WAIT) };
            std::process::exit(1);
        })?;
    Ok(())
}

pub(crate) fn boot(m: &Machine, instance: &str, owner: Option<(u32, u64)>) -> Result<()> {
    let t0 = Instant::now();
    let config = config(m)?;
    ensure!(config.instance == instance, "native VM instance mismatch");
    if let Some((pid, created)) = owner {
        watch_owner(pid, created)?;
    }
    // A launcher that dies between CreateProcessW and saving the PID must
    // leave no VM, disk writer or socket listener behind.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut claim_polls = 0u32;
    loop {
        claim_polls += 1;
        let saved = load_machine(&m.name)?;
        let saved = self::config(&saved)?;
        ensure!(saved.instance == instance, "native VM ownership changed");
        if saved.pid == Some(std::process::id()) {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "native launcher did not claim the worker"
        );
        thread::sleep(Duration::from_millis(1));
    }
    let mut log = File::create(machine_dir(&m.name).join("boot.log"))?;
    let input = File::open("NUL")?;
    for (kind, handle) in [
        (STD_INPUT_HANDLE, input.as_raw_handle()),
        (STD_OUTPUT_HANDLE, log.as_raw_handle()),
        (STD_ERROR_HANDLE, log.as_raw_handle()),
    ] {
        if unsafe { SetStdHandle(kind, handle) } == 0 {
            return Err(io::Error::last_os_error()).context("configure native worker diagnostics");
        }
    }
    if boot_trace_enabled() {
        let _ = writeln!(log, "[worker-trace] +{:.1}ms claimed (polls={claim_polls})", t0.elapsed().as_secs_f64() * 1000.0);
    }
    let result = boot_vm(m, config, t0);
    if let Err(error) = &result {
        let _ = writeln!(log, "{error:#}");
    }
    result
}

fn boot_vm(m: &Machine, config: &NativeConfig, t0: Instant) -> Result<()> {
    let runtime = Path::new(&config.runtime_dir);
    let (bundle, bundle_sha256) = read_bundle(runtime)?;
    ensure!(
        bundle_sha256 == config.bundle_sha256,
        "native bundle changed; recreate the machine"
    );
    boot_trace(t0, "worker: read_bundle done");
    let sealed_rootfs = runtime.join("rootfs.ext4");
    let chunk_spec = match (bundle.rootfs_chunk_bytes, bundle.rootfs_chunk_sha256.as_deref()) {
        (Some(bytes), Some(chunks)) => Some((bytes, chunks)),
        _ => None,
    };
    // Overlap sealed rootfs integrity verification (in overlay mode) with DLL verification & loading.
    let (libraries, base_guard) = if config.root_overlay_header_sha256.is_some() {
        let (lib_res, root_res) = thread::scope(|scope| {
            let root_handle = scope.spawn(|| {
                let res = open_sealed_rootfs_verified(
                    &sealed_rootfs,
                    &bundle.rootfs_sha256,
                    chunk_spec,
                );
                boot_trace(t0, "worker: open_sealed_rootfs done");
                res
            });
            let lib_res = load_libraries(runtime, &bundle);
            boot_trace(t0, "worker: load_libraries done");
            let root_res = root_handle
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("sealed rootfs verification thread panicked")));
            (lib_res, root_res)
        });
        (lib_res?, Some(root_res?))
    } else {
        let libs = load_libraries(runtime, &bundle)?;
        boot_trace(t0, "worker: load_libraries done");
        (libs, None)
    };
    let console_handles = unsafe {
        (
            GetStdHandle(STD_INPUT_HANDLE),
            GetStdHandle(STD_OUTPUT_HANDLE),
            GetStdHandle(STD_ERROR_HANDLE),
        )
    };
    boot_vm_with_loaded(m, config, libraries, base_guard, console_handles, t0)
}

fn boot_vm_with_loaded(
    m: &Machine,
    config: &NativeConfig,
    libraries: Libraries,
    mut base_guard: Option<File>,
    console_handles: (HANDLE, HANDLE, HANDLE),
    t0: Instant,
) -> Result<()> {
    let machine = machine_dir(&m.name).canonicalize()?;
    let root_path = machine.join("rootfs.ext4");
    let library = &libraries.krun;
    macro_rules! api {
        ($name:literal, $ty:ty) => {
            *unsafe { library.get::<$ty>(concat!($name, "\0").as_bytes()) }
                .with_context(|| format!("libkrun ABI missing {}", $name))?
        };
    }
    let create = api!("krun_create_ctx", unsafe extern "C" fn() -> i32);
    let last_error = api!(
        "krun_get_last_error",
        unsafe extern "C" fn() -> *const c_char
    );
    let set_vm = api!(
        "krun_set_vm_config",
        unsafe extern "C" fn(u32, u8, u32) -> i32
    );
    let add_disk = api!(
        "krun_add_disk",
        unsafe extern "C" fn(u32, *const c_char, *const c_char, bool) -> i32
    );
    let block_root = api!(
        "krun_set_root_disk_remount",
        unsafe extern "C" fn(u32, *const c_char, *const c_char, *const c_char) -> i32
    );
    let add_fs = api!(
        "krun_add_virtiofs3",
        unsafe extern "C" fn(u32, *const c_char, *const c_char, u64, bool) -> i32
    );
    let add_vsock = api!("krun_add_vsock", unsafe extern "C" fn(u32, u32) -> i32);
    let add_port = api!(
        "krun_add_vsock_port2",
        unsafe extern "C" fn(u32, u32, *const c_char, bool) -> i32
    );
    let set_exec = api!(
        "krun_set_exec",
        unsafe extern "C" fn(u32, *const c_char, *const *const c_char, *const *const c_char) -> i32
    );
    let enter = api!("krun_start_enter", unsafe extern "C" fn(u32) -> i32);
    let add_console = api!(
        "krun_add_virtio_console_default",
        unsafe extern "C" fn(u32, HANDLE, HANDLE, HANDLE) -> i32
    );
    let check = |operation: &str, code: i32| -> Result<u32> {
        if let Ok(value) = u32::try_from(code) {
            return Ok(value);
        }
        let detail = unsafe { last_error() };
        let detail = if detail.is_null() {
            "".into()
        } else {
            unsafe { CStr::from_ptr(detail) }.to_string_lossy()
        };
        bail!("libkrun {operation} failed ({code}) {detail}");
    };
    let ctx = check("create context", unsafe { create() })?;
    check("configure CPU and memory", unsafe {
        set_vm(ctx, config.cpus, config.memory_mib)
    })?;
    check("attach diagnostic console", unsafe {
        add_console(
            ctx,
            console_handles.0,
            console_handles.1,
            console_handles.2,
        )
    })?;
    let mut overlay_guard = None;
    if let Some(expected) = &config.root_overlay_header_sha256 {
        let path = machine.join(ROOT_OVERLAY);
        let mut overlay = open_root_disk(&path, FILE_SHARE_READ | FILE_SHARE_WRITE, false)?;
        ensure!(
            root_overlay_header_digest(&mut overlay)? == *expected,
            "native root overlay header changed"
        );
        let add_disk_with_format = api!(
            "krun_add_disk2",
            unsafe extern "C" fn(u32, *const c_char, *const c_char, u32, bool) -> i32
        );
        let disk = c_path(&path)?;
        check("attach root overlay", unsafe {
            add_disk_with_format(
                ctx,
                c"krun-root".as_ptr(),
                disk.as_ptr(),
                DISK_FORMAT_QCOW2,
                false,
            )
        })?;
        overlay_guard = Some(overlay);
    } else {
        let root = c_path(&root_path)?;
        check("attach root disk", unsafe {
            add_disk(ctx, c"krun-root".as_ptr(), root.as_ptr(), false)
        })?;
    }
    let _overlay_guard = overlay_guard;
    check("boot from ext4", unsafe {
        block_root(ctx, c"/dev/vda".as_ptr(), c"ext4".as_ptr(), c"rw".as_ptr())
    })?;
    let mut mounts = Vec::new();
    for (index, volume) in m.volumes.iter().enumerate() {
        let tag = format!("krun{index}");
        let c_tag = CString::new(tag.as_str())?;
        let host = CString::new(volume.host.as_str())?;
        check("attach host directory", unsafe {
            add_fs(ctx, c_tag.as_ptr(), host.as_ptr(), 0, volume.read_only)
        })?;
        mounts.push(protocol::Mount {
            tag,
            guest: volume.guest.clone(),
            read_only: volume.read_only,
        });
    }
    let mut blocks = Vec::new();
    let _private_writer = if let Some(volume) = &m.private_block {
        let mut lock = Path::new(&volume.image).as_os_str().to_owned();
        lock.push(".krun-writer");
        let guard =
            lock_file(Path::new(&lock), false).context("private disk already has a writer")?;
        let id = CString::new(volume.block_id.as_str())?;
        let path = CString::new(volume.image.as_str())?;
        // This fork exposes a host-file-derived serial through virtio-blk.
        // Identify the private filesystem itself to keep attachment order irrelevant.
        let uuid = protocol::read_ext4_uuid(&mut File::open(&volume.image)?)?;
        let root_uuid = if let Some(base) = base_guard.as_mut() {
            protocol::read_ext4_uuid(base)?
        } else {
            protocol::read_ext4_uuid(&mut File::open(&root_path)?)?
        };
        ensure!(
            uuid != root_uuid,
            "private disk aliases the guest root filesystem"
        );
        check("attach private disk", unsafe {
            add_disk(ctx, id.as_ptr(), path.as_ptr(), false)
        })?;
        blocks.push(protocol::BlockMount {
            block_id: volume.block_id.clone(),
            guest: volume.guest.clone(),
            fstype: volume.fstype.clone(),
            read_only: false,
            ext4_uuid: Some(uuid),
        });
        Some(guard)
    } else {
        None
    };
    let mut _extra_writers = Vec::new();
    for extra in &m.extra_blocks {
        if !extra.read_only {
            let mut lock = Path::new(&extra.image).as_os_str().to_owned();
            lock.push(".krun-writer");
            let guard = lock_file(Path::new(&lock), false)
                .with_context(|| format!("extra block disk {} already has a writer", extra.block_id))?;
            _extra_writers.push(guard);
        }
        let id = CString::new(extra.block_id.as_str())?;
        let path = CString::new(extra.image.as_str())?;
        let ext4_uuid = if extra.fstype == "ext4" {
            File::open(&extra.image)
                .ok()
                .and_then(|mut f| protocol::read_ext4_uuid(&mut f).ok())
        } else {
            None
        };
        check("attach extra block disk", unsafe {
            add_disk(ctx, id.as_ptr(), path.as_ptr(), extra.read_only)
        })?;
        blocks.push(protocol::BlockMount {
            block_id: extra.block_id.clone(),
            guest: extra.guest.clone(),
            fstype: extra.fstype.clone(),
            read_only: extra.read_only,
            ext4_uuid,
        });
    }
    if m.network {
        let add_net = api!(
            "krun_add_net_unixstream",
            unsafe extern "C" fn(u32, *const c_char, i32, *const u8, u32, u32) -> i32
        );
        let net_sock = socket_dir(m)?.join("n.sock");
        let _ = fs::remove_file(&net_sock);
        let net_listener = LocalListener::bind(&net_sock)?;
        let policy = net_nat::EgressPolicy {
            block_private: m.block_private,
            allow_domains: m.egress_allow_domains.clone(),
            deny_domains: m.egress_deny_domains.clone(),
            audit_path: Some(crate::machine_dir(&m.name).join("net-audit.json")),
        };
        thread::spawn(move || net_nat::serve(net_listener, policy));
        let c_net_sock = CString::new(local_socket_path(&net_sock)?)?;
        check("attach virtio-net unixstream", unsafe {
            add_net(
                ctx,
                c_net_sock.as_ptr(),
                -1,
                net_nat::GUEST_MAC.as_ptr(),
                net_nat::VIRTIO_NET_FEATURES,
                0,
            )
        })?;
    }
    check("add private vsock", unsafe { add_vsock(ctx, 0) })?;
    let register = |port, path: &Path, listen| -> Result<()> {
        let endpoint = CString::new(local_socket_path(path)?)?;
        check("attach vsock port", unsafe {
            add_port(ctx, port, endpoint.as_ptr(), listen)
        })?;
        Ok(())
    };
    register(protocol::PORT, &command_socket(m)?, true)?;
    let mut env = vec![
        CString::new("PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")?,
        CString::new("HOME=/root")?,
    ];
    if let Some(channel) = &config.host_tools {
        register(
            protocol::HOST_TOOLS_PORT,
            Path::new(&channel.endpoint),
            false,
        )?;
        env.push(CString::new("KRUN_GUEST_HOST_TOOLS=1")?);
    }
    if let Some(proxy_ep) = &config.egress_proxy_endpoint {
        let resolve_loopback_port = |spec: &str| -> Option<u16> {
            spec.trim()
                .strip_prefix("127.0.0.1:")
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|p| *p > 0)
        };
        let socket_path = if let Some(addr_file) = proxy_ep.strip_prefix('@') {
            let addr_path = PathBuf::from(addr_file);
            let relay_path = socket_dir(m)?.join("e.sock");
            let _ = fs::remove_file(&relay_path);
            let listener = LocalListener::bind(&relay_path)?;
            thread::spawn(move || {
                loop {
                    match listener.accept(5_000) {
                        Ok(client) => {
                            let port = fs::read_to_string(&addr_path)
                                .ok()
                                .and_then(|raw| resolve_loopback_port(&raw));
                            let Some(port) = port else {
                                drop(client);
                                continue;
                            };
                            thread::spawn(move || {
                                let Ok(upstream) = std::net::TcpStream::connect((
                                    std::net::Ipv4Addr::LOCALHOST,
                                    port,
                                )) else {
                                    return;
                                };
                                bridge_unix_and_tcp(client, upstream);
                            });
                        }
                        Err(e) if e.to_string().contains("timed out") =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            });
            relay_path
        } else if let Some(port) = resolve_loopback_port(proxy_ep) {
            let relay_path = socket_dir(m)?.join("e.sock");
            let _ = fs::remove_file(&relay_path);
            let listener = LocalListener::bind(&relay_path)?;
            thread::spawn(move || {
                loop {
                    match listener.accept(5_000) {
                        Ok(client) => {
                            thread::spawn(move || {
                                let Ok(upstream) = std::net::TcpStream::connect((
                                    std::net::Ipv4Addr::LOCALHOST,
                                    port,
                                )) else {
                                    return;
                                };
                                bridge_unix_and_tcp(client, upstream);
                            });
                        }
                        Err(e) if e.to_string().contains("timed out") =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            });
            relay_path
        } else {
            PathBuf::from(proxy_ep)
        };
        register(
            protocol::HOST_EGRESS_PROXY_PORT,
            &socket_path,
            false,
        )?;
        env.push(CString::new("KRUN_GUEST_EGRESS_PROXY=1")?);
    }
    if let Some(ssh_spec) = m.ssh_agent.as_deref() {
        let resolved = crate::ssh_agent::resolve_host_ssh_agent_endpoint(ssh_spec)?;
        let relay_path = socket_dir(m)?.join("s.sock");
        let _ = fs::remove_file(&relay_path);
        let listener = LocalListener::bind(&relay_path)?;
        let machine_name = m.name.clone();
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        thread::Builder::new()
            .name("krun-ssh-agent".into())
            .spawn(move || {
                use std::sync::atomic::Ordering;
                loop {
                    match listener.accept(5_000) {
                        Ok(mut client) => {
                            if !crate::ssh_agent::try_acquire_conn_slot(
                                &active,
                                crate::ssh_agent::MAX_SSH_AGENT_CONNS,
                            ) {
                                drop(client);
                                continue;
                            }
                            let ep = resolved.clone();
                            let name = machine_name.clone();
                            let slot = active.clone();
                            let launched = thread::Builder::new()
                                .stack_size(256 * 1024)
                                .spawn(move || {
                                    let counters =
                                        crate::ssh_agent::bridge_ssh_agent_with_connector(
                                            &mut client,
                                            || crate::ssh_agent::connect_host_ssh_agent(&ep),
                                        );
                                    if counters.blocked_mutating > 0 || counters.protocol_errors > 0
                                    {
                                        crate::policy::emit_audit(
                                            "ssh_agent_filter",
                                            &name,
                                            "blocked",
                                            serde_json::json!({
                                                "allowed_list": counters.allowed_list,
                                                "allowed_sign": counters.allowed_sign,
                                                "blocked_mutating": counters.blocked_mutating,
                                                "protocol_errors": counters.protocol_errors,
                                            }),
                                        );
                                    }
                                    slot.fetch_sub(1, Ordering::AcqRel);
                                });
                            if launched.is_err() {
                                active.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        Err(e) if e.to_string().contains("timed out") => continue,
                        Err(_) => break,
                    }
                }
            })?;
        register(protocol::HOST_SSH_AGENT_PORT, &relay_path, false)?;
        env.push(CString::new("KRUN_GUEST_SSH_AGENT=1")?);
    }
    if config.expose_core_api {
        env.push(CString::new("KRUN_GUEST_CORE_COMMAND_PROXY=1")?);
    }
    for (name, json) in [
        ("KRUN_GUEST_MOUNTS", serde_json::to_string(&mounts)?),
        ("KRUN_GUEST_BLOCK_MOUNTS", serde_json::to_string(&blocks)?),
    ] {
        let encoded = protocol::encode_guest_env_json(&json).map_err(anyhow::Error::msg)?;
        env.push(CString::new(format!("{name}={encoded}"))?);
    }
    let envp: Vec<_> = env
        .iter()
        .map(|value| value.as_ptr())
        .chain([null()])
        .collect();
    check("configure guest init", unsafe {
        set_exec(
            ctx,
            c"/usr/local/bin/krun-guest".as_ptr(),
            [null()].as_ptr(),
            envp.as_ptr(),
        )
    })?;
    boot_trace(t0, "worker: calling krun_start_enter");
    check("enter WHP VM", unsafe { enter(ctx) })?;
    Ok(())
}

#[cfg(test)]
mod gzip_template_tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn gzipped_private_state_template_verifies_uncompressed_sha256() {
        let dir = std::env::temp_dir().join(format!(
            "krun-gz-tpl-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Minimal 2 MiB buffer with ext4 magic (0xEF53 at 0x438) + non-zero UUID at 0x468
        let mut raw = vec![0u8; 2 * 1024 * 1024];
        raw[0x438] = 0x53;
        raw[0x439] = 0xEF;
        raw[0x468..0x478].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        let expected = FastSha256::digest_hex(&raw);

        let gz_path = dir.join("private-state.ext4.gz");
        {
            let mut enc = GzEncoder::new(File::create(&gz_path).unwrap(), Compression::fast());
            enc.write_all(&raw).unwrap();
            enc.finish().unwrap();
        }
        assert!(gz_path.metadata().unwrap().len() < 16 * 1024);
        let root = dir.canonicalize().unwrap();
        let (tpl, is_gz) = private_state_template(&root).unwrap();
        assert!(is_gz);
        assert_eq!(digest_private_state_template(&tpl, true).unwrap(), expected);

        let dest = dir.join("out-private-state.ext4");
        copy_verified_inner(&tpl, &dest, &expected, true, true).unwrap();
        assert_eq!(dest.metadata().unwrap().len(), raw.len() as u64);
        assert_eq!(digest(&dest).unwrap(), expected);

        // Single-pass streaming verification must fail closed on mismatch and not publish dest.
        let bad_dest = dir.join("bad-private-state.ext4");
        assert!(copy_verified_inner(&tpl, &bad_dest, "0".repeat(64).as_str(), true, true).is_err());
        assert!(!bad_dest.exists());

        // Parallel chunked verification matches full-file SHA-256 and catches 1-byte tamper.
        let chunk_size = 1024 * 1024u64;
        let chunks = vec![
            FastSha256::digest_hex(&raw[..1024 * 1024]),
            FastSha256::digest_hex(&raw[1024 * 1024..]),
        ];
        let raw_path = dir.join("rootfs-chunk-test.ext4");
        fs::write(&raw_path, &raw).unwrap();
        assert!(open_sealed_rootfs_verified(&raw_path, &expected, Some((chunk_size, &chunks))).is_ok());
        let mut bad_chunks = chunks.clone();
        bad_chunks[1] = "f".repeat(64);
        assert!(open_sealed_rootfs_verified(&raw_path, &expected, Some((chunk_size, &bad_chunks))).is_err());
        assert!(open_sealed_rootfs_verified(&raw_path, &expected, Some((chunk_size, &chunks[..1]))).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn whp_provision_receipt_matches_same_boot_and_expires_after_reboot() {
        let dir = std::env::temp_dir().join(format!("krun-whp-rcpt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let boot_ms = 1_700_000_000_000u64;
        write_whp_provision_receipt(&dir, boot_ms, EXIT_WHP_REBOOT_REQUIRED).unwrap();
        let receipt = whp_provision_receipt_path(&dir);
        assert!(whp_receipt_matches_boot(&receipt, boot_ms));
        assert!(whp_receipt_matches_boot(&receipt, boot_ms + 5_000));
        assert!(!whp_receipt_matches_boot(&receipt, boot_ms + 60_000));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn whp_dism_and_elevated_exit_code_classification() {
        assert_eq!(classify_dism_exit_code(0, true), EXIT_WHP_READY);
        assert_eq!(classify_dism_exit_code(0, false), EXIT_WHP_REBOOT_REQUIRED);
        assert_eq!(classify_dism_exit_code(3010, false), EXIT_WHP_REBOOT_REQUIRED);
        assert_eq!(classify_dism_exit_code(-2146498548, false), EXIT_WHP_UNSUPPORTED);
        assert_eq!(classify_dism_exit_code(1223, false), EXIT_WHP_UAC_CANCELLED);
        assert_eq!(classify_dism_exit_code(5, false), EXIT_WHP_ACCESS_DENIED);

        assert_eq!(elevated_exit_code_to_json(3010)["status"], "reboot_required");
        assert_eq!(elevated_exit_code_to_json(3010)["reboot_required"], true);
        assert_eq!(elevated_exit_code_to_json(1223)["status"], "uac_cancelled");
        assert_eq!(elevated_exit_code_to_json(5)["status"], "permission_denied");
        assert_eq!(elevated_exit_code_to_json(50)["status"], "unsupported");
        assert_eq!(elevated_exit_code_to_json(0)["status"], "ready");
    }
}
