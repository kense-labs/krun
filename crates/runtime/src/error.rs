use thiserror::Error;

use crate::domain::ControlErrorCode;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Msg(String),

    #[error("{code}: {detail}")]
    Control {
        code: ControlErrorCode,
        detail: String,
    },

    #[error("backend `{0}` not registered")]
    BackendNotRegistered(String),

    #[error("no backend available; tried: {0}")]
    NoBackend(String),

    #[error("host path invalid: {0}")]
    BadPath(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl Error {
    pub fn msg(s: impl Into<String>) -> Self {
        Self::Msg(s.into())
    }

    pub fn control(code: ControlErrorCode, detail: impl Into<String>) -> Self {
        Self::Control {
            code,
            detail: detail.into(),
        }
    }

    pub fn invalid_package(detail: impl Into<String>) -> Self {
        Self::control(ControlErrorCode::InvalidPackage, detail)
    }

    pub fn pin_mismatch(detail: impl Into<String>) -> Self {
        Self::control(ControlErrorCode::PinMismatch, detail)
    }

    pub fn fail_closed(detail: impl Into<String>) -> Self {
        Self::control(ControlErrorCode::FailClosed, detail)
    }

    pub fn protocol_violation(detail: impl Into<String>) -> Self {
        Self::control(ControlErrorCode::ProtocolViolation, detail)
    }

    #[must_use]
    pub fn control_code(&self) -> Option<ControlErrorCode> {
        match self {
            Self::Control { code, .. } => Some(*code),
            Self::NoBackend(_) | Self::BackendNotRegistered(_) => {
                Some(ControlErrorCode::BackendUnavailable)
            }
            _ => None,
        }
    }
}
