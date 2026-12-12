//! Quinn listen/connect with mutual SHA-256 fingerprint pinning.
//! Additive only — does not replace same-host peercred/DACL IPC.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};

use crate::{ALPN, Identity, PinnedQuicError, TrustStore, fingerprint_der};

fn algs() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
}

#[derive(Debug)]
struct PinServerVerifier {
    trust: TrustStore,
}

impl ServerCertVerifier for PinServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.trust
            .verify_cert_der(end_entity.as_ref())
            .map(|_| ServerCertVerified::assertion())
            .map_err(|_| rustls::Error::General("untrusted_fingerprint".into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &algs())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &algs())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algs().supported_schemes()
    }
}

#[derive(Debug)]
struct PinClientVerifier {
    trust: TrustStore,
}

impl ClientCertVerifier for PinClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.trust
            .verify_cert_der(end_entity.as_ref())
            .map(|_| ClientCertVerified::assertion())
            .map_err(|_| rustls::Error::General("untrusted_fingerprint".into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &algs())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &algs())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algs().supported_schemes()
    }
}

fn server_config(
    identity: &Identity,
    trust: TrustStore,
) -> Result<ServerConfig, PinnedQuicError> {
    if trust.is_empty() {
        return Err(PinnedQuicError::EmptyTrustStore);
    }
    let key = identity.private_key()?;
    let cert = identity.cert();
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))?
        .with_client_cert_verifier(Arc::new(PinClientVerifier { trust }))
        .with_single_cert(vec![cert], key)
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let cfg = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .map_err(|e| PinnedQuicError::Identity(e.to_string()))?,
    ));
    Ok(cfg)
}

fn client_config(
    identity: &Identity,
    trust: TrustStore,
) -> Result<ClientConfig, PinnedQuicError> {
    if trust.is_empty() {
        return Err(PinnedQuicError::EmptyTrustStore);
    }
    let key = identity.private_key()?;
    let cert = identity.cert();
    let provider = rustls::crypto::ring::default_provider();
    // Empty roots: we pin by fingerprint, not WebPKI.
    let roots = RootCertStore::empty();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinServerVerifier { trust }))
        .with_client_auth_cert(vec![cert], key)
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let _ = roots;
    let cfg = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| PinnedQuicError::Identity(e.to_string()))?,
    ));
    Ok(cfg)
}

/// Bind a pinned QUIC server (requires non-empty trust — unpaired refuse).
pub async fn listen(
    addr: SocketAddr,
    identity: &Identity,
    trust: TrustStore,
) -> Result<Endpoint, PinnedQuicError> {
    let cfg = server_config(identity, trust)?;
    Endpoint::server(cfg, addr).map_err(|e| PinnedQuicError::Identity(e.to_string()))
}

/// Connect to a pinned peer.
pub async fn connect(
    addr: SocketAddr,
    identity: &Identity,
    trust: TrustStore,
    server_name: &str,
) -> Result<quinn::Connection, PinnedQuicError> {
    let cfg = client_config(identity, trust)?;
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap())
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))?;
    endpoint.set_default_client_config(cfg);
    let connecting = endpoint
        .connect(addr, server_name)
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))?;
    tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .map_err(|_| PinnedQuicError::Identity("connect timeout".into()))?
        .map_err(|e| PinnedQuicError::Identity(e.to_string()))
}

/// Peer fingerprint from the first leaf certificate presented on a connection.
#[must_use]
pub fn connection_peer_fingerprint(conn: &quinn::Connection) -> Option<String> {
    let chain = conn.peer_identity()?.downcast_ref::<Vec<CertificateDer>>()?.clone();
    chain.first().map(|c| fingerprint_der(c.as_ref()))
}

// Silence unused PrivateKeyDer import warning paths on some rustls versions.
#[allow(dead_code)]
fn _pk_ty(_: PrivateKeyDer<'_>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp() -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("pq-tx-{}-{n}-{seq}", std::process::id()))
    }

    #[tokio::test]
    async fn unpaired_listen_refuses() {
        let dir = tmp();
        let id = Identity::load_or_create(&dir).unwrap();
        let err = listen(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &id,
            TrustStore::new(),
        )
        .await
        .expect_err("empty trust");
        assert!(matches!(err, PinnedQuicError::EmptyTrustStore));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wrong_fingerprint_connect_fails() {
        let a = tmp();
        let b = tmp().with_extension("b");
        let id_a = Identity::load_or_create(&a).unwrap();
        let id_b = Identity::load_or_create(&b).unwrap();

        let mut trust_server = TrustStore::new();
        trust_server.insert(id_b.fingerprint());
        let server = listen(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &id_a,
            trust_server,
        )
        .await
        .unwrap();
        let addr = server.local_addr().unwrap();

        // Client trusts a fake fingerprint — must fail closed.
        let mut trust_client = TrustStore::new();
        trust_client.insert("1111111111111111111111111111111111111111111111111111111111111111");
        let err = connect(addr, &id_b, trust_client, "localhost")
            .await
            .expect_err("wrong fp");
        assert!(matches!(err, PinnedQuicError::Identity(_)));

        // Mutual trust succeeds.
        let mut trust_server2 = TrustStore::new();
        trust_server2.insert(id_b.fingerprint());
        let server2 = listen(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &id_a,
            trust_server2,
        )
        .await
        .unwrap();
        let addr2 = server2.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let i = server2.accept().await.expect("incoming");
            i.await.expect("accept")
        });
        let mut trust_ok = TrustStore::new();
        trust_ok.insert(id_a.fingerprint());
        let conn = connect(addr2, &id_b, trust_ok, "localhost")
            .await
            .expect("connect ok");
        let _peer = accept.await.expect("join");
        assert!(connection_peer_fingerprint(&conn).is_some());

        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }
}
