//! Wave4 A3: honest egress admit status (default deny).
//!
//! Guest native network remains unsupported. Tools-mediated
//! `network/connect` ≠ product guest egress Pass.

use serde_json::{json, Value};

/// Global product claim — stays false until a future evidenced slice flips the contract.
pub const EGRESS_CLAIMED_DEFAULT: bool = false;

/// Control method names (Authz surface; execution stays in backends).
pub const EGRESS_STATUS: &str = "egress/status";
pub const EGRESS_ADMIT: &str = "egress/admit";
pub const EGRESS_REVOKE: &str = "egress/revoke";

/// Honest status payload for doctor + `egress/status`.
#[must_use]
pub fn egress_status_json() -> Value {
    json!({
        "schema": "krun.host-caps-egress-admit.v1",
        "egress_claimed": EGRESS_CLAIMED_DEFAULT,
        "default": "deny",
        "fail_when_missing": 77,
        "backends": {
            "native_guest": {
                "status": "unsupported",
                "network_true": "fail_closed",
                "note": "krun-vm native refuses network=true"
            },
            "libkrun": {
                "status": "default_off",
                "admit_product_pass": false
            },
            "os_sandbox": {
                "status": "default_off"
            },
            "distro_vm": {
                "status": "separate_column",
                "fail_when_missing": 77
            },
            "tools_mediated": {
                "status": "available",
                "neq_guest_egress": true,
                "note": "tools network/connect allowlist ≠ guest egress Pass"
            }
        },
        "not_claimed": [
            "silent_full_egress",
            "win_gui_egress_isomorphism",
            "native_network_true_pass",
            "ping_equals_product_egress_pass"
        ]
    })
}

/// Admit scopes. Guest native always FailClosed in Wave4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressAdmitScope {
    GuestNative,
    ToolsMediated,
}

impl EgressAdmitScope {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "guest_native" | "native_guest" => Some(Self::GuestNative),
            "tools_mediated" => Some(Self::ToolsMediated),
            _ => None,
        }
    }
}

/// Result of an admit attempt (no silent open).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressAdmitOutcome {
    /// Guest native / full egress not available — caller maps to FailClosed.
    Unsupported { scope: &'static str, code: &'static str },
    /// Tools-mediated path is acknowledged but ≠ guest egress claim.
    ToolsMediatedAck { neq_guest_egress: bool },
}

/// Evaluate admit. Never flips `EGRESS_CLAIMED_DEFAULT`.
#[must_use]
pub fn evaluate_admit(scope: EgressAdmitScope) -> EgressAdmitOutcome {
    match scope {
        EgressAdmitScope::GuestNative => EgressAdmitOutcome::Unsupported {
            scope: "guest_native",
            code: "egress_backend_unsupported",
        },
        EgressAdmitScope::ToolsMediated => EgressAdmitOutcome::ToolsMediatedAck {
            neq_guest_egress: true,
        },
    }
}

/// JSON for `egress/admit` responses (success or structured refusal).
#[must_use]
pub fn admit_response_json(scope: EgressAdmitScope) -> Value {
    match evaluate_admit(scope) {
        EgressAdmitOutcome::Unsupported { scope, code } => json!({
            "ok": false,
            "egress_claimed": EGRESS_CLAIMED_DEFAULT,
            "scope": scope,
            "code": code,
            "fail_when_missing": 77,
            "note": "Wave4: guest native admit remains unsupported; default deny"
        }),
        EgressAdmitOutcome::ToolsMediatedAck { neq_guest_egress } => json!({
            "ok": true,
            "egress_claimed": EGRESS_CLAIMED_DEFAULT,
            "scope": "tools_mediated",
            "neq_guest_egress": neq_guest_egress,
            "note": "tools mediated allowlist acknowledged; not a guest egress Pass"
        }),
    }
}

/// Revoke is always idempotent; claim stays false.
#[must_use]
pub fn revoke_response_json() -> Value {
    json!({
        "ok": true,
        "egress_claimed": EGRESS_CLAIMED_DEFAULT,
        "revoked": true,
        "default": "deny"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_claimed_is_false() {
        let status = egress_status_json();
        assert_eq!(status["egress_claimed"], false);
        assert_eq!(status["default"], "deny");
        assert_eq!(status["backends"]["native_guest"]["status"], "unsupported");
        assert_eq!(
            status["backends"]["tools_mediated"]["neq_guest_egress"],
            true
        );
    }

    #[test]
    fn guest_native_admit_unsupported() {
        let out = evaluate_admit(EgressAdmitScope::GuestNative);
        assert!(matches!(
            out,
            EgressAdmitOutcome::Unsupported {
                code: "egress_backend_unsupported",
                ..
            }
        ));
        let resp = admit_response_json(EgressAdmitScope::GuestNative);
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["egress_claimed"], false);
    }

    #[test]
    fn tools_mediated_ack_does_not_claim_guest() {
        let resp = admit_response_json(EgressAdmitScope::ToolsMediated);
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["egress_claimed"], false);
        assert_eq!(resp["neq_guest_egress"], true);
    }
}
