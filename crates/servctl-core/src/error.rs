use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidInput,
    Authorization,
    UnsupportedBackend,
    StalePlan,
    Busy,
    ExecutionFailed,
    RecoveryRequired,
    Interrupted,
    Unknown,
    Cancelled,
    Internal,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::Authorization => "authorization",
            Self::UnsupportedBackend => "unsupported_backend",
            Self::StalePlan => "stale_plan",
            Self::Busy => "busy",
            Self::ExecutionFailed => "execution_failed",
            Self::RecoveryRequired => "recovery_required",
            Self::Interrupted => "interrupted",
            Self::Unknown => "unknown",
            Self::Cancelled => "cancelled",
            Self::Internal => "internal",
        }
    }

    pub const fn exit_code(self) -> i32 {
        match self {
            Self::InvalidInput => 2,
            Self::Authorization => 3,
            Self::UnsupportedBackend => 4,
            Self::StalePlan | Self::Busy => 5,
            Self::ExecutionFailed => 6,
            Self::RecoveryRequired | Self::Interrupted | Self::Unknown => 7,
            Self::Cancelled => 8,
            Self::Internal => 1,
        }
    }

    pub const fn retryable(self) -> bool {
        matches!(
            self,
            Self::StalePlan
                | Self::Busy
                | Self::ExecutionFailed
                | Self::Interrupted
                | Self::Unknown
        )
    }

    pub const fn recovery_required(self) -> bool {
        matches!(
            self,
            Self::RecoveryRequired | Self::Interrupted | Self::Unknown
        )
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct ServctlError {
    pub code: ErrorCode,
    pub message: String,
}

impl ServctlError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: redact_sensitive_values(&message.into()),
        }
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, message)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnsupportedBackend, message)
    }

    pub fn execution(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ExecutionFailed, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    pub const fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    pub fn api_error(&self) -> ApiError {
        ApiError {
            code: self.code,
            message: self.message.clone(),
        }
    }

    pub fn record(&self) -> ErrorRecord {
        ErrorRecord {
            code: self.code,
            message: self.message.clone(),
            retryable: self.code.retryable(),
            recovery_required: self.code.recovery_required(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorRecord {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub recovery_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Envelope<T> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl<T> Envelope<T> {
    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(error: ServctlError) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(error.api_error()),
        }
    }
}

const SENSITIVE_KEYS: [&str; 5] = ["password", "passwd", "secret", "token", "authorization"];

/// Redacts sensitive assignments before an error crosses an API boundary.
/// The remainder of an affected line is redacted as well, since values may contain spaces.
/// Callers must still avoid placing secrets in errors; this is defense in depth, not a secret store.
pub fn redact_sensitive_values(input: &str) -> String {
    input
        .split_inclusive('\n')
        .map(|line| {
            let body = line.strip_suffix('\n').unwrap_or(line);
            let ending = &line[body.len()..];
            match sensitive_value_start(body) {
                Some(value_start) => format!("{}<redacted>{ending}", &body[..value_start]),
                None => line.to_string(),
            }
        })
        .collect()
}

fn sensitive_value_start(line: &str) -> Option<usize> {
    let lowercase = line.to_ascii_lowercase();
    for key in SENSITIVE_KEYS {
        let mut search_from = 0;
        while let Some(relative) = lowercase[search_from..].find(key) {
            let key_start = search_from + relative;
            let key_end = key_start + key.len();
            if !valid_key_start(line, key_start) {
                search_from = key_end;
                continue;
            }

            let after_key = skip_horizontal_whitespace(line, key_end);
            let separator = line.as_bytes().get(after_key).copied();
            if separator != Some(b'=') && separator != Some(b':') {
                search_from = key_end;
                continue;
            }

            let value_start = skip_horizontal_whitespace(line, after_key + 1);
            if value_start < line.len() {
                return Some(value_start);
            }
            search_from = key_end;
        }
    }
    None
}

fn valid_key_start(line: &str, start: usize) -> bool {
    if start == 0 {
        return true;
    }
    line[..start].chars().last().is_some_and(|character| {
        character.is_whitespace() || matches!(character, '(' | '[' | '{' | '"' | '\'')
    })
}

fn skip_horizontal_whitespace(input: &str, mut index: usize) -> usize {
    while let Some(byte) = input.as_bytes().get(index) {
        if *byte != b' ' && *byte != b'\t' {
            break;
        }
        index += 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_have_stable_exit_codes() {
        assert_eq!(ErrorCode::InvalidInput.exit_code(), 2);
        assert_eq!(ErrorCode::Authorization.exit_code(), 3);
        assert_eq!(ErrorCode::UnsupportedBackend.exit_code(), 4);
        assert_eq!(ErrorCode::StalePlan.exit_code(), 5);
        assert_eq!(ErrorCode::Busy.exit_code(), 5);
        assert_eq!(ErrorCode::ExecutionFailed.exit_code(), 6);
        assert_eq!(ErrorCode::RecoveryRequired.exit_code(), 7);
        assert_eq!(ErrorCode::Interrupted.exit_code(), 7);
        assert_eq!(ErrorCode::Unknown.exit_code(), 7);
        assert_eq!(ErrorCode::Cancelled.exit_code(), 8);
    }

    #[test]
    fn envelope_serializes_success_and_error() {
        let success = serde_json::to_value(Envelope::ok("ready")).unwrap();
        assert_eq!(success["success"], true);
        assert_eq!(success["data"], "ready");
        assert!(success.get("error").is_none());

        let failure = serde_json::to_value(Envelope::<&str>::err(ServctlError::invalid_input(
            "bad input",
        )))
        .unwrap();
        assert_eq!(failure["success"], false);
        assert_eq!(failure["error"]["code"], "invalid_input");
        assert!(failure.get("data").is_none());
    }

    #[test]
    fn sensitive_tokens_are_redacted() {
        assert_eq!(
            redact_sensitive_values("password=hunter2\ntoken: abc123\n"),
            "password=<redacted>\ntoken: <redacted>\n"
        );
        assert_eq!(
            ServctlError::new(ErrorCode::Internal, "token=abc123").message,
            "token=<redacted>"
        );
    }
}
