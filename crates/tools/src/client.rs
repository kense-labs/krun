//! Persistent Rust client. Failed or interrupted mutations are never replayed.

use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use interprocess::local_socket::{tokio::Stream, traits::tokio::Stream as _};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use crate::grant::SessionIdentity;
use crate::protocol::{MAX_TOOLS_FRAME_BYTES, TOOLS_SCHEMA_V1, ToolsRequest, ToolsResponse};
use crate::transport::{endpoint_name, read_frame_async};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("tools protocol: {0}")]
    Protocol(String),
    #[error("tools {code}: {message}")]
    Remote { code: String, message: String },
    #[error("tools call timed out; completion is uncertain")]
    Timeout,
}

struct ClientInner {
    endpoint: PathBuf,
    session: Option<SessionIdentity>,
    authorization: Option<String>,
    connection: Mutex<Option<BufReader<Stream>>>,
}

/// Clones share one persistent connection; cancellation uses a separate control connection.
#[derive(Clone)]
pub struct ToolsClient {
    inner: Arc<ClientInner>,
}

impl ToolsClient {
    pub fn new(endpoint: impl Into<PathBuf>) -> Self {
        Self::with_session(endpoint, None, None)
    }

    pub fn with_session(
        endpoint: impl Into<PathBuf>,
        session: Option<SessionIdentity>,
        authorization: Option<String>,
    ) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                endpoint: endpoint.into(),
                session,
                authorization,
                connection: Mutex::new(None),
            }),
        }
    }

    pub fn from_env() -> Result<Self, ClientError> {
        let endpoint = std::env::var("KRUN_TOOLS_SOCK")
            .map_err(|_| ClientError::Protocol("KRUN_TOOLS_SOCK is required".into()))?;
        let grant = crate::SessionGrant::from_env().map_err(ClientError::Protocol)?;
        Ok(Self::with_grant(endpoint, &grant))
    }

    pub fn with_grant(endpoint: impl Into<PathBuf>, grant: &crate::SessionGrant) -> Self {
        Self::with_session(
            endpoint,
            grant.identity().cloned(),
            grant.token().map(str::to_owned),
        )
    }

    pub fn endpoint(&self) -> &Path {
        &self.inner.endpoint
    }

    pub async fn list(&self) -> Result<Value, ClientError> {
        self.request("tools/list", json!({}), Duration::from_secs(5))
            .await
    }

    pub async fn call(
        &self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, ClientError> {
        self.call_with_id(&Self::next_id(), name, arguments, timeout)
            .await
    }

    pub async fn call_with_id(
        &self,
        id: &str,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, ClientError> {
        let result = self
            .request_with_id(
                id,
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
                timeout,
            )
            .await;
        if matches!(result, Err(ClientError::Timeout)) {
            let _ = self.cancel(id).await;
        }
        result
    }

    /// Independent connection: a running command never holds up cancellation.
    pub async fn cancel(&self, call_id: &str) -> Result<Value, ClientError> {
        let control = Self::with_session(
            &self.inner.endpoint,
            self.inner.session.clone(),
            self.inner.authorization.clone(),
        );
        control
            .request(
                "tools/cancel",
                json!({ "id": call_id }),
                Duration::from_secs(2),
            )
            .await
    }

    pub async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ClientError> {
        self.request_with_id(&Self::next_id(), method, params, timeout)
            .await
    }

    pub async fn download_output(
        &self,
        reference: &str,
        writer: &mut (impl tokio::io::AsyncWrite + Unpin),
        timeout: Duration,
    ) -> Result<u64, ClientError> {
        self.download(
            "resources/open",
            json!({ "reference": reference }),
            writer,
            timeout,
        )
        .await
    }

    pub async fn download_file(
        &self,
        relative_path: &str,
        writer: &mut (impl tokio::io::AsyncWrite + Unpin),
        timeout: Duration,
    ) -> Result<u64, ClientError> {
        self.download(
            "resources/open_workspace",
            json!({ "file_path": relative_path }),
            writer,
            timeout,
        )
        .await
    }

    /// Dedicated binary tunnel. TLS, if needed, remains end-to-end in the caller.
    pub async fn connect_network(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<BufReader<Stream>, ClientError> {
        tokio::time::timeout(timeout, async {
            let mut connection = self.connect().await?;
            let id = Self::next_id();
            let request = ToolsRequest {
                v: TOOLS_SCHEMA_V1.into(),
                id: id.clone(),
                method: "network/connect".into(),
                session: self.inner.session.clone(),
                authorization: self.inner.authorization.clone(),
                params: json!({"host":host,"port":port}),
            };
            let mut bytes = serde_json::to_vec(&request)
                .map_err(|_| ClientError::Protocol("network request encoding failed".into()))?;
            if bytes.len() > MAX_TOOLS_FRAME_BYTES {
                return Err(ClientError::Protocol("request exceeds frame budget".into()));
            }
            bytes.push(b'\n');
            connection.get_mut().write_all(&bytes).await?;
            let line = read_frame_async(&mut connection)
                .await?
                .ok_or_else(|| ClientError::Protocol("network stream closed".into()))?;
            let response: ToolsResponse = serde_json::from_slice(&line)
                .map_err(|_| ClientError::Protocol("invalid network header".into()))?;
            if response.v != TOOLS_SCHEMA_V1
                || response.id != id
                || response.result.is_some() == response.error.is_some()
            {
                return Err(ClientError::Protocol("invalid network envelope".into()));
            }
            if let Some(error) = response.error {
                return Err(ClientError::Remote {
                    code: error.code,
                    message: error.message,
                });
            }
            if response
                .result
                .as_ref()
                .and_then(|result| result.get("connected"))
                != Some(&Value::Bool(true))
            {
                return Err(ClientError::Protocol(
                    "network connection was not confirmed".into(),
                ));
            }
            Ok(connection)
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    async fn download(
        &self,
        method: &str,
        params: Value,
        writer: &mut (impl tokio::io::AsyncWrite + Unpin),
        timeout: Duration,
    ) -> Result<u64, ClientError> {
        use tokio::io::AsyncReadExt;
        let id = Self::next_id();
        let request = ToolsRequest {
            v: TOOLS_SCHEMA_V1.into(),
            id: id.clone(),
            method: method.into(),
            session: self.inner.session.clone(),
            authorization: self.inner.authorization.clone(),
            params,
        };
        tokio::time::timeout(timeout, async {
            let mut connection = self.connect().await?;
            let mut bytes =
                serde_json::to_vec(&request).map_err(|e| ClientError::Protocol(e.to_string()))?;
            bytes.push(b'\n');
            connection.get_mut().write_all(&bytes).await?;
            let line = read_frame_async(&mut connection)
                .await?
                .ok_or_else(|| ClientError::Protocol("resource stream closed".into()))?;
            let response: ToolsResponse = serde_json::from_slice(&line)
                .map_err(|_| ClientError::Protocol("invalid resource header".into()))?;
            if response.v != TOOLS_SCHEMA_V1
                || response.id != id
                || response.result.is_some() == response.error.is_some()
            {
                return Err(ClientError::Protocol("invalid resource envelope".into()));
            }
            if let Some(error) = response.error {
                return Err(ClientError::Remote {
                    code: error.code,
                    message: error.message,
                });
            }
            let length = response
                .result
                .and_then(|value| value.get("length").and_then(Value::as_u64))
                .ok_or_else(|| ClientError::Protocol("resource length missing".into()))?;
            let copied = tokio::io::copy(&mut connection.take(length), writer).await?;
            if copied != length {
                return Err(ClientError::Protocol("incomplete resource stream".into()));
            }
            Ok(copied)
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    fn next_id() -> String {
        format!(
            "rust-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        )
    }

    async fn request_with_id(
        &self,
        id: &str,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ClientError> {
        if timeout.is_zero() {
            return Err(ClientError::Protocol("positive timeout required".into()));
        }
        let request = ToolsRequest {
            v: TOOLS_SCHEMA_V1.into(),
            id: id.into(),
            method: method.into(),
            session: self.inner.session.clone(),
            authorization: self.inner.authorization.clone(),
            params,
        };
        let mut bytes =
            serde_json::to_vec(&request).map_err(|e| ClientError::Protocol(e.to_string()))?;
        if bytes.len() > MAX_TOOLS_FRAME_BYTES {
            return Err(ClientError::Protocol("request exceeds frame budget".into()));
        }
        bytes.push(b'\n');
        tokio::time::timeout(timeout, async {
            let mut slot = self.inner.connection.lock().await;
            // An interrupted future drops the in-progress connection rather than reusing a partial frame.
            let mut connection = match slot.take() {
                Some(connection) => connection,
                None => self.connect().await?,
            };
            connection.get_mut().write_all(&bytes).await?;
            let line = read_frame_async(&mut connection)
                .await?
                .ok_or_else(|| ClientError::Protocol("tools connection closed".into()))?;
            let response: ToolsResponse = serde_json::from_slice(&line)
                .map_err(|_| ClientError::Protocol("invalid response".into()))?;
            if response.v != TOOLS_SCHEMA_V1
                || response.id != id
                || response.result.is_some() == response.error.is_some()
            {
                return Err(ClientError::Protocol("invalid response envelope".into()));
            }
            *slot = Some(connection);
            match (response.result, response.error) {
                (Some(result), None) => Ok(result),
                (None, Some(error)) => Err(ClientError::Remote {
                    code: error.code,
                    message: error.message,
                }),
                _ => unreachable!("validated response"),
            }
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    async fn connect(&self) -> Result<BufReader<Stream>, ClientError> {
        let mut connection =
            BufReader::new(Stream::connect(endpoint_name(&self.inner.endpoint)?).await?);
        if let Some(session) = &self.inner.session {
            let id = Self::next_id();
            let request = ToolsRequest {
                v: TOOLS_SCHEMA_V1.into(),
                id: id.clone(),
                method: "tools/hello".into(),
                session: Some(session.clone()),
                authorization: self.inner.authorization.clone(),
                params: json!({}),
            };
            let mut bytes = serde_json::to_vec(&request)
                .map_err(|_| ClientError::Protocol("hello encoding failed".into()))?;
            bytes.push(b'\n');
            connection.get_mut().write_all(&bytes).await?;
            let line = read_frame_async(&mut connection)
                .await?
                .ok_or_else(|| ClientError::Protocol("tools handshake closed".into()))?;
            let response: ToolsResponse = serde_json::from_slice(&line)
                .map_err(|_| ClientError::Protocol("invalid tools handshake".into()))?;
            if response.v != TOOLS_SCHEMA_V1
                || response.id != id
                || response.result.is_some() == response.error.is_some()
            {
                return Err(ClientError::Protocol("invalid hello envelope".into()));
            }
            if let Some(error) = response.error {
                return Err(ClientError::Remote {
                    code: error.code,
                    message: error.message,
                });
            }
            let result = response
                .result
                .ok_or_else(|| ClientError::Protocol("hello result missing".into()))?;
            if result["authenticated"] != true
                || result["capabilities"]["session_auth"] != true
                || serde_json::from_value::<SessionIdentity>(result["session"].clone())
                    .ok()
                    .as_ref()
                    != Some(session)
            {
                return Err(ClientError::Protocol(
                    "tools server did not prove session authority support".into(),
                ));
            }
        }
        Ok(connection)
    }
}
