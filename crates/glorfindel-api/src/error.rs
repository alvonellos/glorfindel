//! One error shape for HTTP and socket: `{"error":{"code","message"}}`.
// 2026-12-31 Claude: internal details never reach the caller.
use serde::{Deserialize, Serialize};

/// Machine-readable error kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request is malformed or out of limits.
    BadRequest,
    /// Missing or wrong token.
    Unauthorized,
    /// Refused because of where it came from (browser or foreign host).
    Forbidden,
    /// No such thing.
    NotFound,
    /// The method is not supported on this path.
    MethodNotAllowed,
    /// The current state does not allow it.
    Conflict,
    /// Body or line too large.
    PayloadTooLarge,
    /// Try again later.
    Unavailable,
    /// A fault on our side.
    Internal,
}

impl ErrorCode {
    /// The HTTP status used for this code.
    ///
    /// ```
    /// assert_eq!(glorfindel_api::ErrorCode::NotFound.status(), 404);
    /// ```
    pub fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Conflict => 409,
            Self::PayloadTooLarge => 413,
            Self::Unavailable => 503,
            Self::Internal => 500,
        }
    }
}

/// The error sent to callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct ApiError {
    /// Kind.
    pub code: ErrorCode,
    /// Human-readable text.
    pub message: String,
}

impl ApiError {
    /// Builds an error.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Shorthand for [`ErrorCode::BadRequest`].
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }
}

/// Wrapper giving the `{"error":…}` JSON shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// The error.
    pub error: ApiError,
}

/// What a [`crate::Backend`] may fail with.
#[derive(Debug, Clone, thiserror::Error)]
pub enum BackendError {
    /// No such item.
    #[error("not found")]
    NotFound,
    /// The current state does not allow it.
    #[error("{0}")]
    Conflict(String),
    /// The input is not acceptable.
    #[error("{0}")]
    Invalid(String),
    /// Temporarily unable.
    #[error("{0}")]
    Unavailable(String),
    /// Unexpected fault; the text is logged, not sent.
    #[error("{0}")]
    Internal(String),
}

impl From<BackendError> for ApiError {
    fn from(e: BackendError) -> Self {
        match e {
            BackendError::NotFound => Self::new(ErrorCode::NotFound, "not found"),
            BackendError::Conflict(m) => Self::new(ErrorCode::Conflict, m),
            BackendError::Invalid(m) => Self::new(ErrorCode::BadRequest, m),
            BackendError::Unavailable(m) => Self::new(ErrorCode::Unavailable, m),
            BackendError::Internal(m) => {
                eprintln!("glorfindel-api: backend error: {m}");
                Self::new(ErrorCode::Internal, "internal error")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_errors_map_to_codes() {
        let cases = [
            (BackendError::NotFound, ErrorCode::NotFound, 404),
            (BackendError::Conflict("c".into()), ErrorCode::Conflict, 409),
            (
                BackendError::Invalid("i".into()),
                ErrorCode::BadRequest,
                400,
            ),
            (
                BackendError::Unavailable("u".into()),
                ErrorCode::Unavailable,
                503,
            ),
            (BackendError::Internal("x".into()), ErrorCode::Internal, 500),
        ];
        for (from, code, status) in cases {
            let e = ApiError::from(from);
            assert_eq!((e.code, e.code.status()), (code, status));
        }
    }

    #[test]
    fn internal_details_are_hidden() {
        let e = ApiError::from(BackendError::Internal("db at C:/secret".into()));
        assert!(!e.message.contains("secret"));
    }

    #[test]
    fn remaining_statuses() {
        assert_eq!(ErrorCode::Unauthorized.status(), 401);
        assert_eq!(ErrorCode::Forbidden.status(), 403);
        assert_eq!(ErrorCode::MethodNotAllowed.status(), 405);
        assert_eq!(ErrorCode::PayloadTooLarge.status(), 413);
    }

    #[test]
    fn json_shape() {
        let body = ErrorBody {
            error: ApiError::bad_request("no"),
        };
        assert_eq!(
            serde_json::to_value(body).unwrap(),
            serde_json::json!({"error": {"code": "bad_request", "message": "no"}})
        );
    }
}
