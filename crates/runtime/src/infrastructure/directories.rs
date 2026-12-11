//! Host-owned, versioned directory authority. No pathname or grant is accepted from tool arguments.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use tools::capability::CapabilityError;
use tools::{PathSandbox, ServiceWorker, ServiceWorkerOptions, SessionGrant, ToolsService};

use super::capabilities::CapabilityLease;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryReference {
    pub root_id: String,
    pub revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantDirectory {
    pub lease: CapabilityLease,
    pub root_id: String,
    pub logical_name: String,
    pub path: PathBuf,
    pub read_only: bool,
    pub expires_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDirectory {
    pub lease: CapabilityLease,
    pub directory: DirectoryReference,
    pub read_only: bool,
    pub expires_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeDirectory {
    pub lease: CapabilityLease,
    pub directory: DirectoryReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryStatus {
    Preparing,
    Active,
    Revoking,
    Revoked,
    Expired,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectorySnapshot {
    #[serde(flatten)]
    pub directory: DirectoryReference,
    pub session: tools::SessionIdentity,
    pub grant_id: String,
    pub logical_name: String,
    pub directory_identity: String,
    pub read_only: bool,
    pub scope: &'static str,
    pub expires_at_ms: u64,
    pub state: DirectoryStatus,
}

#[derive(Serialize)]
pub struct DirectoryList {
    pub roots_revision: u64,
    pub directories: Vec<DirectorySnapshot>,
}

pub struct DirectoryScope {
    snapshot: DirectorySnapshot,
    sandbox: PathSandbox,
    grant: SessionGrant,
    status: Mutex<DirectoryStatus>,
    worker: Mutex<Option<ServiceWorker>>,
}

impl DirectoryScope {
    pub fn snapshot(&self) -> DirectorySnapshot {
        let mut snapshot = self.snapshot.clone();
        snapshot.state = *self.status.lock().expect("directory status");
        snapshot
    }

    pub fn service(&self) -> Result<(ToolsService, SessionGrant), CapabilityError> {
        if *self.status.lock().expect("directory status") != DirectoryStatus::Active {
            return Err(error("directory_revoked", "directory authority has ended"));
        }
        if !self.grant.is_active() {
            self.invalidate(DirectoryStatus::Expired);
            return Err(error("directory_revoked", "directory authority expired"));
        }
        if self.sandbox.validate_binding().is_err() {
            self.invalidate(DirectoryStatus::Failed);
            return Err(error(
                "directory_changed",
                "authorized directory identity changed",
            ));
        }
        let worker = self.worker.lock().expect("directory worker");
        let service = worker
            .as_ref()
            .map(ServiceWorker::service)
            .ok_or_else(|| error("directory_revoked", "directory resources are closed"))?;
        Ok((service, self.grant.clone()))
    }

    fn invalidate(&self, terminal: DirectoryStatus) {
        // Keep this lock through the drain so concurrent invalidators cannot report an early barrier.
        let mut status = self.status.lock().expect("directory status");
        if *status != DirectoryStatus::Active {
            return;
        }
        *status = DirectoryStatus::Revoking;
        self.grant.revoke();
        if let Some(worker) = self.worker.lock().expect("directory worker").take() {
            worker.stop();
        }
        *status = terminal;
    }
}

struct DirectoryState {
    revision: u64,
    roots: BTreeMap<String, Arc<DirectoryScope>>,
}

pub struct DirectorySet {
    parent: SessionGrant,
    admitted: Vec<String>,
    changes: Mutex<()>,
    state: Mutex<DirectoryState>,
}

impl DirectorySet {
    pub fn new(parent: SessionGrant, admitted: Vec<String>) -> Self {
        Self {
            parent,
            admitted,
            changes: Mutex::new(()),
            state: Mutex::new(DirectoryState {
                revision: 0,
                roots: BTreeMap::new(),
            }),
        }
    }

    pub fn grant(&self, request: &GrantDirectory) -> Result<DirectorySnapshot, CapabilityError> {
        let _change = self.changes.lock().expect("directory mutation");
        self.parent
            .authorize(
                Some(&request.lease.session),
                Some(&request.lease.authorization),
            )
            .map_err(|code| error(code, "directory grant task authority rejected"))?;
        if !valid_name(&request.root_id) || !valid_name(&request.logical_name) {
            return Err(error(
                "invalid_params",
                "directory ID and logical name must be simple path segments",
            ));
        }
        let expires = expiry(request.expires_at_ms)?;
        if request.path.components().any(|part| {
            matches!(part, std::path::Component::Normal(name) if tools::PROTECTED_ROOTS.iter().any(|protected| name.eq_ignore_ascii_case(std::ffi::OsStr::new(protected))))
        }) { return Err(error("directory_protected", "control-plane directories cannot become grant roots")); }
        let sandbox =
            PathSandbox::open_existing(&request.path, request.read_only).map_err(|_| {
                error(
                    "directory_changed",
                    "directory must exist without links or traversal",
                )
            })?;
        {
            let state = self.state.lock().expect("directory set");
            if state.roots.len() >= 64 {
                return Err(error("resource_exhausted", "directory grant limit reached"));
            }
            if state.roots.contains_key(&request.root_id)
                || state
                    .roots
                    .values()
                    .any(|root| root.snapshot.logical_name == request.logical_name)
            {
                return Err(error(
                    "conflict",
                    "directory IDs and logical names cannot be reused within a task",
                ));
            }
            for root in state.roots.values() {
                root.sandbox.validate_binding().map_err(|_| {
                    error(
                        "directory_changed",
                        "previous authorized directory identity changed",
                    )
                })?;
                if sandbox
                    .overlaps(&root.sandbox)
                    .map_err(|_| error("directory_changed", "directory identity unavailable"))?
                {
                    return Err(error(
                        "directory_overlap",
                        "overlapping or aliased grants must be changed explicitly",
                    ));
                }
            }
        }
        let snapshot = DirectorySnapshot {
            directory: DirectoryReference {
                root_id: request.root_id.clone(),
                revision: 1,
            },
            session: self.parent.identity().expect("bound task grant").clone(),
            grant_id: String::new(),
            logical_name: request.logical_name.clone(),
            directory_identity: sandbox
                .identity()
                .map_err(|_| error("directory_changed", "directory identity unavailable"))?
                .to_string(),
            read_only: request.read_only,
            scope: "task",
            expires_at_ms: request.expires_at_ms,
            state: DirectoryStatus::Active,
        };
        let root = self.start(snapshot, sandbox, expires)?;
        let snapshot = root.snapshot();
        let mut state = self.state.lock().expect("directory set");
        state.roots.insert(request.root_id.clone(), Arc::new(root));
        state.revision += 1;
        Ok(snapshot)
    }

    pub fn update(&self, request: &UpdateDirectory) -> Result<DirectorySnapshot, CapabilityError> {
        let _change = self.changes.lock().expect("directory mutation");
        let expires = expiry(request.expires_at_ms)?;
        let old = self.get(&request.directory)?;
        old.sandbox
            .validate_binding()
            .map_err(|_| error("directory_changed", "authorized directory identity changed"))?;
        old.invalidate(DirectoryStatus::Revoked);
        let mut snapshot = old.snapshot();
        snapshot.directory.revision += 1;
        snapshot.read_only = request.read_only;
        snapshot.expires_at_ms = request.expires_at_ms;
        snapshot.state = DirectoryStatus::Active;
        let sandbox = old.sandbox.with_read_only(request.read_only);
        let pending = Arc::new(DirectoryScope {
            snapshot: snapshot.clone(),
            sandbox: sandbox.clone(),
            grant: old.grant.clone(),
            status: Mutex::new(DirectoryStatus::Preparing),
            worker: Mutex::new(None),
        });
        {
            let mut state = self.state.lock().expect("directory set");
            state
                .roots
                .insert(request.directory.root_id.clone(), pending.clone());
            state.revision += 1;
        }
        let root = match self.start(snapshot, sandbox, expires) {
            Ok(root) => root,
            Err(error) => {
                *pending.status.lock().expect("directory status") = DirectoryStatus::Failed;
                return Err(error);
            }
        };
        let snapshot = root.snapshot();
        let mut state = self.state.lock().expect("directory set");
        state
            .roots
            .insert(request.directory.root_id.clone(), Arc::new(root));
        Ok(snapshot)
    }

    pub fn revoke(
        &self,
        reference: &DirectoryReference,
    ) -> Result<DirectorySnapshot, CapabilityError> {
        let _change = self.changes.lock().expect("directory mutation");
        let root = self.get(reference)?;
        root.invalidate(DirectoryStatus::Revoked);
        let mut snapshot = root.snapshot();
        snapshot.directory.revision += 1;
        let revoked = Arc::new(DirectoryScope {
            snapshot: snapshot.clone(),
            sandbox: root.sandbox.clone(),
            grant: root.grant.clone(),
            status: Mutex::new(DirectoryStatus::Revoked),
            worker: Mutex::new(None),
        });
        let mut state = self.state.lock().expect("directory set");
        state.roots.insert(reference.root_id.clone(), revoked);
        state.revision += 1;
        Ok(snapshot)
    }

    pub fn list(&self) -> DirectoryList {
        let roots: Vec<_> = self
            .state
            .lock()
            .expect("directory set")
            .roots
            .values()
            .cloned()
            .collect();
        for root in &roots {
            if !root.grant.is_active() && root.snapshot().state == DirectoryStatus::Active {
                root.invalidate(DirectoryStatus::Expired);
            }
        }
        let state = self.state.lock().expect("directory set");
        DirectoryList {
            roots_revision: state.revision,
            directories: state.roots.values().map(|root| root.snapshot()).collect(),
        }
    }

    pub fn get(
        &self,
        reference: &DirectoryReference,
    ) -> Result<Arc<DirectoryScope>, CapabilityError> {
        if !self.parent.is_active() {
            return Err(error("session_revoked", "task directory authority ended"));
        }
        let root = self
            .state
            .lock()
            .expect("directory set")
            .roots
            .get(&reference.root_id)
            .cloned()
            .ok_or_else(|| error("directory_missing", "directory was not authorized"))?;
        if root.snapshot.directory.revision != reference.revision {
            return Err(error(
                "directory_revision",
                "directory grant revision is stale",
            ));
        }
        Ok(root)
    }

    pub fn close(&self) {
        let _change = self.changes.lock().expect("directory mutation");
        let roots: Vec<_> = self
            .state
            .lock()
            .expect("directory set")
            .roots
            .values()
            .cloned()
            .collect();
        for root in roots {
            root.invalidate(DirectoryStatus::Revoked);
        }
    }

    fn start(
        &self,
        mut snapshot: DirectorySnapshot,
        sandbox: PathSandbox,
        expires: SystemTime,
    ) -> Result<DirectoryScope, CapabilityError> {
        let grant = self
            .parent
            .child(expires)
            .map_err(|_| error("session_revoked", "task authority ended"))?;
        snapshot.expires_at_ms = u64::try_from(
            grant
                .expires_at()
                .expect("directory expiry")
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("valid directory expiry")
                .as_millis(),
        )
        .map_err(|_| error("invalid_params", "invalid directory expiry"))?;
        if snapshot.grant_id.is_empty() {
            use sha2::Digest;
            snapshot.grant_id = format!(
                "{:x}",
                sha2::Sha256::digest(grant.token().expect("bound directory grant"))
            );
        }
        // shortcut: dynamic directory commands require the guest filesystem service; never widen a fixed host sandbox.
        let admitted = self
            .admitted
            .iter()
            .filter(|name| !matches!(name.as_str(), "Bash" | "run_command" | "Git"))
            .cloned()
            .collect();
        let worker = super::tool_commands::spawn_sandboxed_worker(
            sandbox.clone(),
            admitted,
            ServiceWorkerOptions {
                grant: grant.clone(),
                ..ServiceWorkerOptions::default()
            },
            None,
        )
        .map_err(|_| error("provider_missing", "Rust directory provider unavailable"))?;
        Ok(DirectoryScope {
            status: Mutex::new(DirectoryStatus::Active),
            snapshot,
            sandbox,
            grant,
            worker: Mutex::new(Some(worker)),
        })
    }
}

impl Drop for DirectorySet {
    fn drop(&mut self) {
        self.close();
    }
}

fn expiry(ms: u64) -> Result<SystemTime, CapabilityError> {
    let expires = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .ok_or_else(|| error("invalid_params", "invalid directory expiry"))?;
    let remaining = expires
        .duration_since(SystemTime::now())
        .map_err(|_| error("invalid_params", "directory expiry is in the past"))?;
    if remaining.is_zero() || remaining > Duration::from_secs(3600) {
        return Err(error(
            "invalid_params",
            "directory expiry must be within one hour",
        ));
    }
    Ok(expires)
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn error(code: &'static str, message: &'static str) -> CapabilityError {
    CapabilityError::new(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (tools::OutputStore, DirectorySet, CapabilityLease) {
        let output = tools::OutputStore::temporary(1024 * 1024).unwrap();
        let grant = SessionGrant::new(
            tools::SessionIdentity {
                task_id: "directories".into(),
                runtime_generation: "core-7".into(),
                generation: 3,
                workspace_binding: "project-v2".into(),
            },
            None,
        )
        .unwrap();
        let lease = CapabilityLease {
            session: grant.identity().unwrap().clone(),
            authorization: grant.token().unwrap().into(),
        };
        (
            output,
            DirectorySet::new(grant, vec!["Read".into(), "Write".into(), "Bash".into()]),
            lease,
        )
    }

    fn expiry_ms() -> u64 {
        (SystemTime::now() + Duration::from_secs(60))
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap()
    }

    fn request(
        lease: &CapabilityLease,
        root: PathBuf,
        id: &str,
        read_only: bool,
    ) -> GrantDirectory {
        GrantDirectory {
            lease: lease.clone(),
            root_id: id.into(),
            logical_name: id.into(),
            path: root,
            read_only,
            expires_at_ms: expiry_ms(),
        }
    }

    fn call(
        service: &ToolsService,
        grant: &SessionGrant,
        id: &str,
        name: &str,
        arguments: serde_json::Value,
    ) -> tools::ToolsResponse {
        service.request(tools::ToolsRequest {
            v: tools::TOOLS_SCHEMA_V1.into(),
            id: id.into(),
            method: "tools/call".into(),
            session: grant.identity().cloned(),
            authorization: grant.token().map(str::to_owned),
            params: json!({"name":name,"arguments":arguments}),
        })
    }

    #[test]
    fn independent_roots_downgrade_and_revoke_close_old_services_without_replay() {
        let (output, directories, lease) = fixture();
        let root = output.root().canonicalize().unwrap();
        for name in ["data", "results", "added"] {
            std::fs::create_dir(root.join(name)).unwrap();
        }
        std::fs::write(root.join("data/input"), "17,23,31").unwrap();
        let data = directories
            .grant(&request(&lease, root.join("data"), "data", true))
            .unwrap();
        let results = directories
            .grant(&request(&lease, root.join("results"), "results", false))
            .unwrap();
        let (reader, read_grant) = directories.get(&data.directory).unwrap().service().unwrap();
        let (writer, write_grant) = directories
            .get(&results.directory)
            .unwrap()
            .service()
            .unwrap();
        assert_eq!(
            call(
                &reader,
                &read_grant,
                "read",
                "Read",
                json!({"file_path":"input"})
            )
            .result
            .unwrap()["content"],
            "17,23,31"
        );
        assert!(
            call(
                &reader,
                &read_grant,
                "ro",
                "Write",
                json!({"file_path":"denied","content":"no"})
            )
            .error
            .is_some()
        );
        assert!(
            call(
                &writer,
                &write_grant,
                "write",
                "Write",
                json!({"file_path":"report","content":"71"})
            )
            .error
            .is_none()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("results/report")).unwrap(),
            "71"
        );
        let added = directories
            .grant(&request(&lease, root.join("added"), "added", true))
            .unwrap();
        assert_eq!(added.directory.revision, 1);
        assert!(
            call(
                &reader,
                &read_grant,
                "still-readable",
                "Read",
                json!({"file_path":"input"})
            )
            .error
            .is_none()
        );
        let readonly = directories
            .update(&UpdateDirectory {
                lease: lease.clone(),
                directory: results.directory.clone(),
                read_only: true,
                expires_at_ms: expiry_ms(),
            })
            .unwrap();
        assert_eq!(readonly.directory.revision, 2);
        assert_eq!(readonly.grant_id, results.grant_id);
        assert_eq!(
            directories.get(&results.directory).err().unwrap().code,
            "directory_revision"
        );
        assert_eq!(
            call(
                &writer,
                &write_grant,
                "old-handle",
                "Write",
                json!({"file_path":"after-downgrade","content":"no"})
            )
            .error
            .unwrap()
            .code,
            "session_revoked"
        );
        let (readonly_service, readonly_grant) = directories
            .get(&readonly.directory)
            .unwrap()
            .service()
            .unwrap();
        assert!(
            call(
                &readonly_service,
                &readonly_grant,
                "new-ro",
                "Write",
                json!({"file_path":"new-ro","content":"no"})
            )
            .error
            .is_some()
        );
        let revoked = directories.revoke(&data.directory).unwrap();
        assert_eq!(revoked.directory.revision, 2);
        assert_eq!(revoked.state, DirectoryStatus::Revoked);
        assert_eq!(
            call(
                &reader,
                &read_grant,
                "revoked-read",
                "Read",
                json!({"file_path":"input"})
            )
            .error
            .unwrap()
            .code,
            "session_revoked"
        );
        assert!(
            directories
                .update(&UpdateDirectory {
                    lease,
                    directory: data.directory,
                    read_only: false,
                    expires_at_ms: expiry_ms()
                })
                .is_err()
        );
        assert!(directories.get(&added.directory).unwrap().service().is_ok());
        assert!(!root.join("results/after-downgrade").exists());
        assert!(!root.join("results/new-ro").exists());
    }

    #[test]
    fn overlapping_grants_and_directory_replacements_are_rejected_by_identity() {
        let (output, directories, lease) = fixture();
        let root = output.root().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("parent/child")).unwrap();
        let child = directories
            .grant(&request(&lease, root.join("parent/child"), "child", true))
            .unwrap();
        assert_eq!(
            directories
                .grant(&request(&lease, root.join("parent"), "parent", false))
                .err()
                .unwrap()
                .code,
            "directory_overlap"
        );
        assert_eq!(
            directories
                .grant(&request(&lease, root.join("parent/child"), "alias", false))
                .err()
                .unwrap()
                .code,
            "directory_overlap"
        );
        let replacement = std::fs::rename(root.join("parent/child"), root.join("saved"));
        #[cfg(unix)]
        {
            replacement.unwrap();
            std::fs::create_dir(root.join("parent/child")).unwrap();
            assert_eq!(
                directories
                    .get(&child.directory)
                    .unwrap()
                    .service()
                    .err()
                    .unwrap()
                    .code,
                "directory_changed"
            );
            assert_eq!(
                directories.list().directories[0].state,
                DirectoryStatus::Failed
            );
        }
        #[cfg(windows)]
        {
            // cap-std deliberately opens directories without FILE_SHARE_DELETE.
            // The OS must reject replacement while the authorized handle is
            // open; the original capability must remain valid and unpolluted.
            assert!(replacement.is_err());
            assert!(directories.get(&child.directory).unwrap().service().is_ok());
            assert_eq!(
                directories.list().directories[0].state,
                DirectoryStatus::Active
            );
        }
    }

    #[test]
    fn concurrent_changes_use_revision_compare_and_swap() {
        let (output, directories, lease) = fixture();
        let root = output.root().canonicalize().unwrap();
        std::fs::create_dir(root.join("project")).unwrap();
        let snapshot = directories
            .grant(&request(&lease, root.join("project"), "project", false))
            .unwrap();
        let barrier = std::sync::Barrier::new(2);
        let outcomes = std::thread::scope(|scope| {
            let changes: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        directories.update(&UpdateDirectory {
                            lease: lease.clone(),
                            directory: snapshot.directory.clone(),
                            read_only: true,
                            expires_at_ms: expiry_ms(),
                        })
                    })
                })
                .collect();
            changes
                .into_iter()
                .map(|change| change.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter_map(|outcome| outcome.as_ref().err())
                .next()
                .unwrap()
                .code,
            "directory_revision"
        );
    }
}
