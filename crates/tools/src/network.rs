//! Exact destination grants. DNS is resolved once and only vetted addresses are dialed.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRule {
    pub host: String,
    pub port: u16,
    /// Trusted control-plane opt-in for a local Gateway or private service.
    #[serde(default)]
    pub allow_private: bool,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkPolicy {
    rules: Vec<NetworkRule>,
}

impl NetworkPolicy {
    pub fn new(rules: Vec<NetworkRule>) -> Result<Self, String> {
        if rules.len() > 64
            || rules
                .iter()
                .any(|rule| rule.port == 0 || !valid_host(&rule.host))
        {
            return Err("invalid network destination grant".into());
        }
        Ok(Self { rules })
    }

    pub fn rules(&self) -> &[NetworkRule] {
        &self.rules
    }

    pub async fn connect(&self, host: &str, port: u16) -> std::io::Result<TcpStream> {
        let rule = self
            .rules
            .iter()
            .find(|rule| rule.port == port && rule.host.eq_ignore_ascii_case(host))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "destination is not granted",
                )
            })?;
        tokio::time::timeout(Duration::from_secs(5), async {
            let addresses: Vec<_> = tokio::net::lookup_host((host, port))
                .await?
                .take(32)
                .collect();
            if addresses.is_empty()
                || (!rule.allow_private
                    && addresses
                        .iter()
                        .any(|address| !public_address(address.ip())))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "destination resolves outside the public network grant",
                ));
            }
            let mut failure = std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "destination unavailable",
            );
            for address in addresses {
                match TcpStream::connect(address).await {
                    Ok(stream) => {
                        stream.set_nodelay(true)?;
                        return Ok(stream);
                    }
                    Err(error) => failure = error,
                }
            }
            Err(failure)
        })
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "network connect deadline")
        })?
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && (host.parse::<IpAddr>().is_ok()
            || host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(a, 0 | 10 | 127 | 224..=255)
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 169 && b == 254)
                && !(a == 172 && (16..=31).contains(&b))
                && !(a == 192 && (b == 0 || b == 168 || (b == 88 && c == 99)))
                && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // Admit ordinary global unicast; deny translation, tunnels and documentation ranges.
            (segments[0] & 0xe000) == 0x2000
                && segments[0] != 0x2002
                && !(segments[0] == 0x2001 && (segments[1] < 0x200 || segments[1] == 0xdb8))
                && !(segments[0] == 0x3fff && segments[1] < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn network_is_deny_by_default_and_private_destinations_require_explicit_grants() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(
            NetworkPolicy::default()
                .connect("127.0.0.1", port)
                .await
                .is_err()
        );
        let mut rule = NetworkRule {
            host: "127.0.0.1".into(),
            port,
            allow_private: false,
        };
        assert!(
            NetworkPolicy::new(vec![rule.clone()])
                .unwrap()
                .connect(&rule.host, port)
                .await
                .is_err()
        );
        rule.allow_private = true;
        let policy = NetworkPolicy::new(vec![rule]).unwrap();
        assert!(policy.connect("127.0.0.1", port).await.is_ok());
        assert!(policy.connect("localhost", port).await.is_err());
        for ip in [
            "::1",
            "::ffff:127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(!public_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public_address(ip.parse().unwrap()), "{ip}");
        }
    }
}
