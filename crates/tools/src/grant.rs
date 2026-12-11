//! Control-plane authority attached to one endpoint, never issued by tool requests.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// Identity supplied by the trusted activator and echoed by clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIdentity {
    pub task_id: String,
    pub runtime_generation: String,
    pub generation: u64,
    pub workspace_binding: String,
}

impl SessionIdentity {
    fn valid(&self) -> bool {
        self.generation > 0
            && [
                &self.task_id,
                &self.runtime_generation,
                &self.workspace_binding,
            ]
            .iter()
            .all(|id| !id.trim().is_empty() && id.len() <= 256 && !id.chars().any(char::is_control))
    }
}

/// Revocable authority. Clones share revocation; the server retains the scope.
#[derive(Clone)]
pub struct SessionGrant {
    identity: Option<SessionIdentity>,
    expires_at: Option<SystemTime>,
    revoked: Arc<AtomicBool>,
    changed: tokio::sync::watch::Sender<bool>,
    parent_revocation: Option<(Arc<AtomicBool>, tokio::sync::watch::Sender<bool>)>,
    token: Option<String>,
}

impl Default for SessionGrant {
    fn default() -> Self {
        Self {
            identity: None,
            expires_at: None,
            revoked: Arc::new(AtomicBool::new(false)),
            changed: tokio::sync::watch::channel(false).0,
            parent_revocation: None,
            token: None,
        }
    }
}

impl SessionGrant {
    pub fn new(identity: SessionIdentity, expires_at: Option<SystemTime>) -> Result<Self, String> {
        if !identity.valid() {
            return Err("task, positive generation and workspace binding are required".into());
        }
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| format!("session entropy unavailable: {e}"))?;
        let token = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            identity: Some(identity),
            expires_at,
            token: Some(token),
            ..Self::default()
        })
    }

    pub fn identity(&self) -> Option<&SessionIdentity> {
        self.identity.as_ref()
    }
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.expires_at
    }

    /// Independent root revocation, bounded by the parent task's lifetime.
    pub fn child(&self, expires_at: SystemTime) -> Result<Self, String> {
        if self.parent_revocation.is_some() || !self.is_active() {
            return Err("active task authority required for a directory grant".into());
        }
        let identity = self
            .identity
            .clone()
            .ok_or("bound task authority required")?;
        let mut grant = Self::new(
            identity,
            Some(
                self.expires_at
                    .map_or(expires_at, |parent| parent.min(expires_at)),
            ),
        )?;
        grant.parent_revocation = Some((self.revoked.clone(), self.changed.clone()));
        Ok(grant)
    }

    /// Guest-side reconstruction of the authority installed by the trusted activator.
    pub fn from_env() -> Result<Self, String> {
        if let Ok(path) = std::env::var("KRUN_TOOLS_SESSION_FILE") {
            return Self::from_file(std::path::Path::new(&path));
        }
        match (
            std::env::var("KRUN_TOOLS_SESSION").ok(),
            std::env::var("KRUN_TOOLS_TOKEN").ok(),
        ) {
            (None, None) => Ok(Self::default()),
            (Some(raw), Some(token)) => {
                let identity: SessionIdentity =
                    serde_json::from_str(&raw).map_err(|_| "invalid tools session identity")?;
                if !identity.valid()
                    || token.len() != 64
                    || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err("invalid tools session credential".into());
                }
                Ok(Self {
                    identity: Some(identity),
                    token: Some(token),
                    ..Self::default()
                })
            }
            _ => Err("tools session identity and token must be supplied together".into()),
        }
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        use std::io::Read;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Credential {
            session: SessionIdentity,
            authorization: String,
            #[serde(default)]
            expires_at_ms: Option<u64>,
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|_| "tools credential file unavailable")?
            .take(16 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "tools credential file unreadable")?;
        if bytes.len() > 16 * 1024 {
            return Err("tools credential file exceeds limit".into());
        }
        let credential: Credential =
            serde_json::from_slice(&bytes).map_err(|_| "invalid tools credential file")?;
        if !credential.session.valid()
            || credential.authorization.len() != 64
            || !credential
                .authorization
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("invalid tools session credential".into());
        }
        let expires_at = credential
            .expires_at_ms
            .map(|ms| {
                SystemTime::UNIX_EPOCH
                    .checked_add(std::time::Duration::from_millis(ms))
                    .ok_or("invalid tools expiry")
            })
            .transpose()?;
        Ok(Self {
            identity: Some(credential.session),
            token: Some(credential.authorization),
            expires_at,
            ..Self::default()
        })
    }

    pub fn write_credentials(&self, path: &std::path::Path) -> Result<(), String> {
        use std::io::Write;
        let (Some(session), Some(authorization)) = (&self.identity, &self.token) else {
            return Err("bound session credentials required".into());
        };
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|e| e.to_string())?;
        let expires_at_ms = self
            .expires_at
            .map(|time| {
                time.duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_millis()))
                    .map_err(|_| "invalid tools expiry")?
                    .map_err(|_| "invalid tools expiry")
            })
            .transpose()?;
        let bytes = serde_json::to_vec(&serde_json::json!({ "session": session, "authorization": authorization, "expires_at_ms": expires_at_ms })).map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(|e| e.to_string())
    }

    pub fn environment(&self) -> std::collections::BTreeMap<String, String> {
        let mut env = std::collections::BTreeMap::new();
        if let (Some(identity), Some(token)) = (&self.identity, &self.token) {
            env.insert(
                "KRUN_TOOLS_SESSION".into(),
                serde_json::to_string(identity).expect("session identity"),
            );
            env.insert("KRUN_TOOLS_TOKEN".into(), token.clone());
        }
        env
    }

    /// Secret capability credential; pass only through the session's private environment.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        self.changed.send_replace(true);
    }

    /// Wakes idle connections and binary streams without polling.
    pub async fn revoked(&self) {
        let mut changes = self.changed.subscribe();
        if !self.is_active() {
            return;
        }
        let wait = async {
            while changes.changed().await.is_ok() {
                if *changes.borrow() {
                    break;
                }
            }
        };
        let parent_wait = async {
            if let Some((_, changed)) = &self.parent_revocation {
                let mut changes = changed.subscribe();
                if *changes.borrow() {
                    return;
                }
                while changes.changed().await.is_ok() {
                    if *changes.borrow() {
                        break;
                    }
                }
            } else {
                std::future::pending::<()>().await;
            }
        };
        if let Some(expires) = self.expires_at {
            tokio::select! { _ = wait => {}, _ = parent_wait => {}, _ = tokio::time::sleep(expires.duration_since(SystemTime::now()).unwrap_or_default()) => {} }
        } else {
            tokio::select! { _ = wait => {}, _ = parent_wait => {} }
        }
    }

    pub fn is_active(&self) -> bool {
        !self.revoked.load(Ordering::Acquire)
            && self
                .parent_revocation
                .as_ref()
                .is_none_or(|(revoked, _)| !revoked.load(Ordering::Acquire))
            && self
                .expires_at
                .is_none_or(|expires| SystemTime::now() < expires)
    }

    pub fn authorize(
        &self,
        identity: Option<&SessionIdentity>,
        token: Option<&str>,
    ) -> Result<(), &'static str> {
        if !self.is_active() {
            return Err("session_revoked");
        }
        if self
            .identity
            .as_ref()
            .is_some_and(|expected| Some(expected) != identity)
        {
            return Err("session_mismatch");
        }
        if self.token.as_ref().is_some_and(|expected| {
            let supplied = token.unwrap_or_default();
            expected.len() != supplied.len()
                || expected
                    .bytes()
                    .zip(supplied.bytes())
                    .fold(0u8, |different, (a, b)| different | (a ^ b))
                    != 0
        }) {
            return Err("unauthorized");
        }
        Ok(())
    }
}

impl std::fmt::Debug for SessionGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionGrant")
            .field("identity", &self.identity)
            .field("expires_at", &self.expires_at)
            .field("active", &self.is_active())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_is_bound_and_revocation_reaches_clones() {
        let identity = SessionIdentity {
            runtime_generation: "test-runtime".into(),
            task_id: "task".into(),
            generation: 7,
            workspace_binding: "project-v2".into(),
        };
        let grant = SessionGrant::new(identity.clone(), None).unwrap();
        assert_eq!(grant.authorize(None, None), Err("session_mismatch"));
        let mut old = identity.clone();
        old.generation -= 1;
        assert_eq!(
            grant.authorize(Some(&old), grant.token()),
            Err("session_mismatch")
        );
        assert_eq!(
            grant.authorize(Some(&identity), Some("forged")),
            Err("unauthorized")
        );
        assert!(grant.authorize(Some(&identity), grant.token()).is_ok());
        grant.clone().revoke();
        assert_eq!(
            grant.authorize(Some(&identity), grant.token()),
            Err("session_revoked")
        );
        let expired = SessionGrant::new(identity.clone(), Some(SystemTime::UNIX_EPOCH)).unwrap();
        assert_eq!(
            expired.authorize(Some(&identity), expired.token()),
            Err("session_revoked")
        );
    }

    #[test]
    fn directory_grants_revoke_independently_and_task_revocation_wakes_children() {
        let expires = SystemTime::now() + std::time::Duration::from_secs(60);
        let parent = SessionGrant::new(
            SessionIdentity {
                task_id: "task".into(),
                runtime_generation: "runtime".into(),
                generation: 1,
                workspace_binding: "binding".into(),
            },
            Some(expires),
        )
        .unwrap();
        let first = parent
            .child(expires + std::time::Duration::from_secs(60))
            .unwrap();
        let second = parent.child(expires).unwrap();
        assert_eq!(first.expires_at(), Some(expires));
        assert_ne!(first.token(), parent.token());
        first.revoke();
        assert!(!first.is_active());
        assert!(parent.is_active() && second.is_active());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let wait = second.revoked();
            let revoke = async {
                tokio::task::yield_now().await;
                parent.revoke();
            };
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                tokio::join!(wait, revoke);
            })
            .await
            .unwrap();
        });
        assert!(!second.is_active());
        assert!(parent.child(expires).is_err());
    }
}
