//! Opaque output resources scoped to one tools service.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

#[derive(Debug)]
struct Store {
    root: PathBuf,
    directory: cap_std::fs::Dir,
    files: Mutex<HashMap<String, PathBuf>>,
    remaining: AtomicU64,
    temporary: bool,
}

/// Complete output lives here; JSON responses contain a bounded preview and an opaque reference.
#[derive(Debug, Clone)]
pub struct OutputStore(Arc<Store>);

impl OutputStore {
    /// Trusted host-side location; resource clients still receive only opaque references.
    pub fn root(&self) -> &std::path::Path {
        &self.0.root
    }
    pub fn new(root: impl Into<PathBuf>, max_bytes: u64) -> io::Result<Self> {
        let root = root.into();
        if max_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "positive output quota required",
            ));
        }
        if root.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "output root must not be a symlink",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&root)?;
        let root = root.canonicalize()?;
        let directory = cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
        Ok(Self(Arc::new(Store {
            root,
            directory,
            files: Mutex::new(HashMap::new()),
            remaining: AtomicU64::new(max_bytes),
            temporary: false,
        })))
    }

    pub fn temporary(max_bytes: u64) -> io::Result<Self> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
        let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        // Short private roots also fit macOS sockaddr_un when a provider places IPC here.
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let mut store = Self::new(base.join(format!("krun-output-{name}")), max_bytes)?;
        Arc::get_mut(&mut store.0).expect("new store").temporary = true;
        Ok(store)
    }

    pub(crate) fn create(&self) -> io::Result<(String, File)> {
        let mut files = self
            .0
            .files
            .lock()
            .map_err(|_| io::Error::other("output registry unavailable"))?;
        if files.len() >= 4096 {
            return Err(io::Error::other("output resource count exceeded"));
        }
        let mut random = [0u8; 24];
        getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
        let reference: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = self.0.root.join(&reference);
        use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
        let mut options = cap_std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        options.follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = self.0.directory.open_with(&reference, &options)?.into_std();
        files.insert(reference.clone(), path);
        Ok((reference, file))
    }

    pub(crate) fn reserve(&self, requested: usize) -> usize {
        let mut current = self.0.remaining.load(Ordering::Relaxed);
        loop {
            let amount = current.min(requested as u64);
            match self.0.remaining.compare_exchange_weak(
                current,
                current - amount,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return amount as usize,
                Err(actual) => current = actual,
            }
        }
    }

    /// Resolve only an existing server-issued reference, never a client-supplied path.
    pub fn open(&self, reference: &str) -> io::Result<File> {
        let files = self
            .0
            .files
            .lock()
            .map_err(|_| io::Error::other("output registry unavailable"))?;
        let _path = files.get(reference).ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "unknown output resource")
        })?;
        use cap_fs_ext::{FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = self.0.directory.open_with(reference, &options)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "single-link output file required",
            ));
        }
        Ok(file.into_std())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.temporary {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}
