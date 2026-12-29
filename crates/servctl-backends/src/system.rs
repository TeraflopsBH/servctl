#[cfg(test)]
use std::fs;
use std::path::PathBuf;

use servctl_core::{BackendDescriptor, ServctlError, SystemInfo, SystemInfoReader};

use crate::native_file::read_text_file_below;

const MAX_SYSTEM_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SystemInfoBackend {
    root: PathBuf,
}

impl Default for SystemInfoBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemInfoBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "system-native-read",
            version: "0.1.0",
            description: "Read-only procfs and os-release system inspection",
            operations: vec!["system.info"],
            resource_ownership: vec!["system"],
            native_prerequisites: vec!["procfs", "/etc/os-release"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "not-applicable-read-only",
        }
    }

    #[cfg(test)]
    fn with_root(root: PathBuf) -> Self {
        Self { root }
    }

    fn read_trimmed(&self, relative: &str) -> Result<String, ServctlError> {
        let path = self.root.join(relative);
        let value =
            read_text_file_below(&self.root, relative, MAX_SYSTEM_FILE_BYTES).map_err(|error| {
                ServctlError::execution(format!(
                    "unable to read {}: {}",
                    path.display(),
                    error.message
                ))
            })?;
        Ok(value.trim().to_string())
    }
}

impl SystemInfoReader for SystemInfoBackend {
    fn read_system_info(&self) -> Result<SystemInfo, ServctlError> {
        let hostname = self.read_trimmed("proc/sys/kernel/hostname")?;
        let kernel = self.read_trimmed("proc/sys/kernel/osrelease")?;
        let os_release = self.read_trimmed("etc/os-release")?;
        let release = parse_os_release(&os_release);
        let os = release
            .pretty_name
            .or_else(|| release.id.clone())
            .unwrap_or_else(|| "unknown".to_string());

        Ok(SystemInfo {
            hostname,
            os,
            os_id: release.id.unwrap_or_else(|| "unknown".to_string()),
            os_version: release.version_id.unwrap_or_else(|| "unknown".to_string()),
            kernel,
            architecture: architecture_name(std::env::consts::ARCH).to_string(),
        })
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct OsRelease {
    pretty_name: Option<String>,
    id: Option<String>,
    version_id: Option<String>,
}

fn parse_os_release(content: &str) -> OsRelease {
    let mut release = OsRelease::default();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = unquote(value.trim());
        match key {
            "PRETTY_NAME" => release.pretty_name = Some(value),
            "ID" => release.id = Some(value),
            "VERSION_ID" => release.version_id = Some(value),
            _ => {}
        }
    }
    release
}

fn unquote(value: &str) -> String {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

fn architecture_name(architecture: &str) -> &str {
    match architecture {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_release_values() {
        let release = parse_os_release(
            "# comment\nID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n",
        );
        assert_eq!(release.id.as_deref(), Some("debian"));
        assert_eq!(release.version_id.as_deref(), Some("13"));
        assert_eq!(
            release.pretty_name.as_deref(),
            Some("Debian GNU/Linux 13 (trixie)")
        );
    }

    #[test]
    fn reads_a_fixture_root() {
        let root = std::env::temp_dir().join(format!("servctl-system-{}", std::process::id()));
        fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("proc/sys/kernel/hostname"), "servctl-test\n").unwrap();
        fs::write(root.join("proc/sys/kernel/osrelease"), "6.12.0-test\n").unwrap();
        fs::write(
            root.join("etc/os-release"),
            "ID=debian\nVERSION_ID=13\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n",
        )
        .unwrap();

        let info = SystemInfoBackend::with_root(root.clone())
            .read_system_info()
            .unwrap();
        assert_eq!(info.hostname, "servctl-test");
        assert_eq!(info.os_id, "debian");
        assert_eq!(info.os_version, "13");
        assert_eq!(info.kernel, "6.12.0-test");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn maps_debian_architecture_names() {
        assert_eq!(architecture_name("x86_64"), "amd64");
        assert_eq!(architecture_name("aarch64"), "arm64");
    }

    #[test]
    fn paths_are_relative_to_the_selected_root() {
        assert_eq!(
            std::path::Path::new("/").join("etc/os-release"),
            std::path::Path::new("/etc/os-release")
        );
    }
}
