use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{ErrorCode, ServctlError, redact_sensitive_values};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_CONFIG_PATH: &str = "/etc/servctl/servctl.toml";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub core: CoreConfig,
    pub interface: InterfaceConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            core: CoreConfig::default(),
            interface: InterfaceConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ServctlError> {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(ServctlError::execution(format!(
                    "unable to read configuration {}: {error}",
                    path.display()
                )));
            }
        };

        Self::parse(&content).map_err(|error| {
            ServctlError::new(error.code, format!("{}: {}", path.display(), error.message))
        })
    }

    pub fn load_default() -> Result<Self, ServctlError> {
        Self::load(Path::new(DEFAULT_CONFIG_PATH))
    }

    pub fn parse(content: &str) -> Result<Self, ServctlError> {
        let config: Self = toml::from_str(content).map_err(|_| {
            // TOML parser messages can include the offending line and its
            // values. Keep only a safe category in errors and diagnostics.
            ServctlError::invalid_input("invalid configuration: TOML syntax or schema error")
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ServctlError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ServctlError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported configuration schema version {}; expected {}",
                    self.schema_version, CONFIG_SCHEMA_VERSION
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CoreConfig {
    pub log_level: LogLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InterfaceConfig {
    pub color: bool,
}

impl Default for InterfaceConfig {
    fn default() -> Self {
        Self { color: true }
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticLogger {
    level: LogLevel,
}

impl DiagnosticLogger {
    pub fn new(level: LogLevel) -> Self {
        Self { level }
    }

    pub fn level(&self) -> LogLevel {
        self.level
    }

    pub fn log(&self, level: LogLevel, message: &str) -> Result<(), ServctlError> {
        let mut stderr = std::io::stderr();
        self.write_to(level, message, &mut stderr)
    }

    pub fn write_to<W: Write>(
        &self,
        level: LogLevel,
        message: &str,
        writer: &mut W,
    ) -> Result<(), ServctlError> {
        if level > self.level {
            return Ok(());
        }
        let message = redact_sensitive_values(message);
        writeln!(writer, "[{}] {message}", level.as_str()).map_err(|error| {
            ServctlError::internal(format!("unable to write diagnostic log: {error}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_configuration_uses_safe_defaults_without_writing() {
        let root = std::env::temp_dir().join(format!("servctl-config-test-{}", std::process::id()));
        let path = root.join("missing.toml");
        let _ = fs::remove_dir_all(&root);
        let config = Config::load(&path).unwrap();
        assert_eq!(config, Config::default());
        assert!(!path.exists());
    }

    #[test]
    fn parses_partial_configuration_with_defaults() {
        let config = Config::parse("schema_version = 1\n[core]\nlog_level = \"debug\"\n").unwrap();
        assert_eq!(config.core.log_level, LogLevel::Debug);
        assert!(config.interface.color);
    }

    #[test]
    fn rejects_unknown_schema_versions() {
        let error = Config::parse("schema_version = 2\n").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert!(error.message.contains("expected 1"));
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(Config::parse("[unknown]\nvalue = true\n").is_err());
    }

    #[test]
    fn parser_errors_do_not_echo_configuration_values() {
        let error = Config::parse("[core]\nlog_level = \"hunter2\"\n").unwrap_err();
        assert!(!error.message.contains("hunter2"), "{}", error.message);
    }

    #[test]
    fn logger_filters_and_redacts_diagnostics() {
        let logger = DiagnosticLogger::new(LogLevel::Info);
        let mut output = Vec::new();
        logger
            .write_to(LogLevel::Debug, "hidden", &mut output)
            .unwrap();
        assert!(output.is_empty());

        logger
            .write_to(LogLevel::Info, "token=abc123", &mut output)
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("[info]"));
        assert!(output.contains("token=<redacted>"));
        assert!(!output.contains("abc123"));
    }
}
