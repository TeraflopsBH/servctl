use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::outcome::OperationOutcome;
use crate::plan::{CorrelationId, OperationId};

pub const ENVELOPE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidInput,
    AuthorizationDenied,
    UnsupportedBackend,
    StalePlan,
    LockBusy,
    StateCorrupt,
    StateUnavailable,
    AuditUnavailable,
    ExecutionFailed,
    PartialOrUncertain,
    /// The request may have been accepted or applied, but no definitive
    /// response was received. Clients must inspect durable state rather than
    /// automatically retrying a mutation.
    OutcomeUnknown,
    RecoveryFailed,
    Cancelled,
    InternalError,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::AuthorizationDenied => "authorization_denied",
            Self::UnsupportedBackend => "unsupported_backend",
            Self::StalePlan => "stale_plan",
            Self::LockBusy => "lock_busy",
            Self::StateCorrupt => "state_corrupt",
            Self::StateUnavailable => "state_unavailable",
            Self::AuditUnavailable => "audit_unavailable",
            Self::ExecutionFailed => "execution_failed",
            Self::PartialOrUncertain => "partial_or_uncertain",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::RecoveryFailed => "recovery_failed",
            Self::Cancelled => "cancelled",
            Self::InternalError => "internal_error",
        }
    }

    pub const fn exit_code(self) -> i32 {
        match self {
            Self::InvalidInput => 2,
            Self::AuthorizationDenied => 3,
            Self::UnsupportedBackend => 4,
            Self::StalePlan | Self::LockBusy => 5,
            Self::ExecutionFailed
            | Self::StateUnavailable
            | Self::AuditUnavailable
            | Self::InternalError => 6,
            Self::StateCorrupt
            | Self::PartialOrUncertain
            | Self::OutcomeUnknown
            | Self::RecoveryFailed => 7,
            Self::Cancelled => 8,
        }
    }

    pub const fn retryable(self) -> bool {
        matches!(
            self,
            Self::StalePlan
                | Self::LockBusy
                | Self::StateUnavailable
                | Self::AuditUnavailable
                | Self::ExecutionFailed
                | Self::PartialOrUncertain
        )
    }

    pub const fn recovery_required(self) -> bool {
        matches!(
            self,
            Self::StateCorrupt
                | Self::StateUnavailable
                | Self::AuditUnavailable
                | Self::PartialOrUncertain
                | Self::OutcomeUnknown
                | Self::RecoveryFailed
        )
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
#[non_exhaustive]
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
        Self::new(ErrorCode::InternalError, message)
    }

    pub const fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    pub fn exit_code_for_outcome(&self, outcome: Option<OperationOutcome>) -> i32 {
        match outcome {
            Some(
                OperationOutcome::PartiallyApplied
                | OperationOutcome::RollbackFailed
                | OperationOutcome::RecoveryRequired
                | OperationOutcome::Interrupted
                | OperationOutcome::Unknown,
            ) => 7,
            _ => self.code.exit_code(),
        }
    }

    pub fn api_error(&self) -> ApiError {
        ApiError {
            code: self.code,
            // Re-redact at the serialization boundary. This also covers errors
            // assembled by older callers through struct literals.
            message: redact_sensitive_values(&self.message),
            retryable: self.code.retryable(),
            recovery_required: self.code.recovery_required(),
        }
    }

    pub fn record(&self) -> ErrorRecord {
        ErrorRecord {
            code: self.code,
            message: redact_sensitive_values(&self.message),
            retryable: self.code.retryable(),
            recovery_required: self.code.recovery_required(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub recovery_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorRecord {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub recovery_required: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvelopeContext {
    pub operation_id: Option<OperationId>,
    pub correlation_id: Option<CorrelationId>,
    pub plan_digest: Option<String>,
    pub outcome: Option<OperationOutcome>,
    /// Original operation referenced by a linked recovery result.
    pub recovery_of: Option<OperationId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub schema_version: u32,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<CorrelationId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<OperationOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_of: Option<OperationId>,
}

impl<T> Envelope<T> {
    pub fn ok(data: T) -> Self {
        Self::ok_with_context(data, EnvelopeContext::default())
    }

    pub fn ok_with_context(data: T, context: EnvelopeContext) -> Self {
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            success: true,
            data: Some(data),
            error: None,
            operation_id: context.operation_id,
            correlation_id: context.correlation_id,
            plan_digest: context.plan_digest,
            outcome: context.outcome,
            recovery_of: context.recovery_of,
        }
    }

    pub fn err(error: ServctlError) -> Self {
        Self::err_with_context(error, EnvelopeContext::default())
    }

    pub fn err_with_context(error: ServctlError, context: EnvelopeContext) -> Self {
        Self {
            schema_version: ENVELOPE_SCHEMA_VERSION,
            success: false,
            data: None,
            error: Some(error.api_error()),
            operation_id: context.operation_id,
            correlation_id: context.correlation_id,
            plan_digest: context.plan_digest,
            outcome: context.outcome,
            recovery_of: context.recovery_of,
        }
    }
}

const SENSITIVE_KEYS: [&str; 17] = [
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "token",
    "authorization",
    "credential",
    "credentials",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "private-key",
    "shadow",
    "cookie",
    "access-token",
];

/// Redacts sensitive assignments before an error crosses an API boundary.
/// The remainder of an affected line is redacted as well, since values may contain spaces.
/// Both key=value/key: value and whitespace-separated command forms are covered,
/// including quoted JSON/TOML keys. Callers must still avoid placing secrets in
/// errors; this is defense in depth, not a secret store.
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

            let mut cursor = key_end;
            // A quoted key has a closing quote between the key and its separator.
            if matches!(line.as_bytes().get(cursor), Some(b'\"' | b'\'')) {
                cursor += 1;
            }
            let whitespace_start = cursor;
            let after_whitespace = skip_horizontal_whitespace(line, cursor);
            let separator = line.as_bytes().get(after_whitespace).copied();
            let value_start = if separator == Some(b'=') || separator == Some(b':') {
                skip_horizontal_whitespace(line, after_whitespace + 1)
            } else if after_whitespace > whitespace_start && after_whitespace < line.len() {
                // Command forms such as `--password hunter2` and
                // `password hunter2` have no explicit separator.
                after_whitespace
            } else {
                search_from = key_end;
                continue;
            };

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
        character.is_whitespace() || matches!(character, '(' | '[' | '{' | '"' | '\'' | '-')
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
    fn error_codes_have_stable_names_and_exit_codes() {
        let cases = [
            (ErrorCode::InvalidInput, "invalid_input", 2),
            (ErrorCode::AuthorizationDenied, "authorization_denied", 3),
            (ErrorCode::UnsupportedBackend, "unsupported_backend", 4),
            (ErrorCode::StalePlan, "stale_plan", 5),
            (ErrorCode::LockBusy, "lock_busy", 5),
            (ErrorCode::StateCorrupt, "state_corrupt", 7),
            (ErrorCode::StateUnavailable, "state_unavailable", 6),
            (ErrorCode::AuditUnavailable, "audit_unavailable", 6),
            (ErrorCode::ExecutionFailed, "execution_failed", 6),
            (ErrorCode::PartialOrUncertain, "partial_or_uncertain", 7),
            (ErrorCode::OutcomeUnknown, "outcome_unknown", 7),
            (ErrorCode::RecoveryFailed, "recovery_failed", 7),
            (ErrorCode::Cancelled, "cancelled", 8),
            (ErrorCode::InternalError, "internal_error", 6),
        ];
        for (code, name, exit_code) in cases {
            assert_eq!(code.as_str(), name);
            assert_eq!(code.exit_code(), exit_code);
            assert_eq!(serde_json::to_value(code).unwrap(), name);
        }
        assert!(!ErrorCode::OutcomeUnknown.retryable());
        assert!(ErrorCode::OutcomeUnknown.recovery_required());
    }

    #[test]
    fn envelope_serializes_success_and_error_with_optional_context() {
        let success = serde_json::to_value(Envelope::ok("ready")).unwrap();
        assert_eq!(success["schema_version"], 1);
        assert_eq!(success["success"], true);
        assert_eq!(success["data"], "ready");
        assert!(success.get("error").is_none());
        assert!(success.get("operation_id").is_none());

        let context = EnvelopeContext {
            operation_id: Some(OperationId::parse("123e4567-e89b-12d3-a456-426614174000").unwrap()),
            correlation_id: Some(
                CorrelationId::parse("223e4567-e89b-12d3-a456-426614174000").unwrap(),
            ),
            plan_digest: Some("a".repeat(64)),
            outcome: Some(OperationOutcome::RecoveryRequired),
            recovery_of: None,
        };
        let error = ServctlError::new(ErrorCode::PartialOrUncertain, "uncertain");
        assert_eq!(error.exit_code_for_outcome(context.outcome), 7);
        let failure =
            serde_json::to_value(Envelope::<&str>::err_with_context(error, context)).unwrap();
        assert_eq!(failure["schema_version"], 1);
        assert_eq!(failure["success"], false);
        assert_eq!(failure["error"]["code"], "partial_or_uncertain");
        assert_eq!(failure["error"]["retryable"], true);
        assert_eq!(failure["error"]["recovery_required"], true);
        assert_eq!(
            failure["operation_id"],
            "123e4567-e89b-12d3-a456-426614174000"
        );
        assert_eq!(
            failure["correlation_id"],
            "223e4567-e89b-12d3-a456-426614174000"
        );
        assert_eq!(failure["plan_digest"], "a".repeat(64));
        assert_eq!(failure["outcome"], "recovery_required");
        assert!(failure.get("data").is_none());
    }

    #[test]
    fn sensitive_tokens_are_redacted() {
        assert_eq!(
            redact_sensitive_values("password=hunter2\ntoken: abc123\n"),
            "password=<redacted>\ntoken: <redacted>\n"
        );
        assert_eq!(
            ServctlError::new(ErrorCode::InternalError, "token=abc123").message,
            "token=<redacted>"
        );
    }

    #[test]
    fn sensitive_values_are_redacted_in_json_and_command_forms() {
        let cases = [
            (r#"{"password": "hunter2"}"#, "hunter2"),
            (r#"{"api_key":"abc123"}"#, "abc123"),
            ("password hunter2", "hunter2"),
            ("--password=hunter2", "hunter2"),
            ("api_key=abc", "abc"),
            ("credential: xyz", "xyz"),
            ("private_key = private-value", "private-value"),
        ];
        for (input, secret) in cases {
            let redacted = redact_sensitive_values(input);
            assert!(
                !redacted.contains(secret),
                "secret survived redaction of {input:?}: {redacted:?}"
            );
            assert!(redacted.contains("<redacted>"), "input: {input:?}");
        }
    }

    #[test]
    fn error_envelopes_redact_legacy_struct_literal_messages() {
        let error = ServctlError {
            code: ErrorCode::InternalError,
            message: r#"{"password": "hunter2"}"#.to_string(),
        };
        let serialized = serde_json::to_string(&Envelope::<&str>::err(error)).unwrap();
        assert!(!serialized.contains("hunter2"), "{serialized}");
        assert!(serialized.contains("<redacted>"), "{serialized}");
    }
}
