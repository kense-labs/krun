//! ACP version negotiation (architecture S8).

use crate::domain::ControlErrorCode;
use crate::error::{Error, Result};

/// Client-supported ACP protocol versions (ordered preference).
pub const ACP_CLIENT_VERSIONS: &[&str] = &["1"];

/// Pick the first client version that the agent also advertises.
/// Empty intersection → `acp_negotiate_failed` (FailClosed).
pub fn negotiate_acp_version(
    client_versions: &[&str],
    agent_versions: &[String],
) -> Result<String> {
    if client_versions.is_empty() {
        return Err(Error::control(
            ControlErrorCode::AcpNegotiateFailed,
            "client ACP version list is empty",
        ));
    }
    if agent_versions.is_empty() {
        return Err(Error::control(
            ControlErrorCode::AcpNegotiateFailed,
            "agent ACP version list is empty",
        ));
    }
    for c in client_versions {
        if agent_versions.iter().any(|a| a == c) {
            return Ok((*c).to_owned());
        }
    }
    Err(Error::control(
        ControlErrorCode::AcpNegotiateFailed,
        format!(
            "empty ACP version intersection (client={client_versions:?}, agent={agent_versions:?})"
        ),
    ))
}

/// Negotiate using the built-in client support set.
pub fn negotiate_with_client_defaults(agent_versions: &[String]) -> Result<String> {
    negotiate_acp_version(ACP_CLIENT_VERSIONS, agent_versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_first_client_intersection() {
        let agent = vec!["2".into(), "1".into()];
        assert_eq!(negotiate_acp_version(&["1", "2"], &agent).unwrap(), "1");
    }

    #[test]
    fn empty_intersection_fail_closed() {
        let agent = vec!["9".into()];
        let err = negotiate_acp_version(&["1"], &agent).unwrap_err();
        assert_eq!(
            err.control_code(),
            Some(ControlErrorCode::AcpNegotiateFailed)
        );
    }
}
