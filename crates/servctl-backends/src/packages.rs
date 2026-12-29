use std::path::PathBuf;

use servctl_core::{
    BackendDescriptor, ErrorCode, PackageStatus, PackageStatusReader, RepositoryEntry, ServctlError,
};

use crate::command::{CommandRunner, NativeCommandRunner, NativeReadOperation};
use crate::native_file::{read_dir_below, read_text_file_below};

const MAX_APT_SOURCE_FILE_BYTES: u64 = 1024 * 1024;

pub struct PackageStatusBackend {
    runner: NativeCommandRunner,
    root: PathBuf,
}

impl PackageStatusBackend {
    pub fn new() -> Self {
        Self {
            runner: NativeCommandRunner,
            root: PathBuf::from("/"),
        }
    }

    #[cfg(test)]
    fn with_root(root: PathBuf) -> Self {
        Self {
            runner: NativeCommandRunner,
            root,
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "dpkg-query-read",
            version: "0.1.0",
            description: "Read-only dpkg status and APT repository source inspection",
            operations: vec!["packages.status", "packages.repositories"],
            resource_ownership: vec!["packages"],
            native_prerequisites: vec!["/usr/bin/dpkg-query"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "bounded-read; timeout-outcome-unknown",
        }
    }
}

impl Default for PackageStatusBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PackageStatusReader for PackageStatusBackend {
    fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
        read_package_status_with(&self.runner)
    }

    fn read_repositories(&self) -> Result<Vec<RepositoryEntry>, ServctlError> {
        read_repositories_below(&self.root)
    }
}

/// Read-only APT repository source inspection below a native root: parses
/// `/etc/apt/sources.list` plus every `.list` (one-line) and `.sources`
/// (deb822) file in `/etc/apt/sources.list.d/`. Malformed lines and stanzas
/// are skipped; unreadable files are hard errors.
fn read_repositories_below(root: &std::path::Path) -> Result<Vec<RepositoryEntry>, ServctlError> {
    let mut entries = Vec::new();
    let main = read_text_file_below(root, "etc/apt/sources.list", MAX_APT_SOURCE_FILE_BYTES)
        .unwrap_or_default();
    entries.extend(parse_one_line_sources(&main, "/etc/apt/sources.list"));
    let directory = match read_dir_below(root, "etc/apt/sources.list.d") {
        Ok(directory) => directory,
        Err(error) => {
            if error.code == ErrorCode::StateUnavailable {
                return Ok(entries);
            }
            return Err(error);
        }
    };
    let mut paths: Vec<_> = directory
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "list" || extension == "sources")
        })
        .collect();
    paths.sort();
    for path in paths {
        let relative = path
            .strip_prefix(root)
            .map_err(|_| ServctlError::internal("APT source path escapes its root"))?
            .to_string_lossy()
            .into_owned();
        let native = format!("/{relative}");
        let content = read_text_file_below(root, &relative, MAX_APT_SOURCE_FILE_BYTES)?;
        if path
            .extension()
            .is_some_and(|extension| extension == "list")
        {
            entries.extend(parse_one_line_sources(&content, &native));
        } else {
            entries.extend(parse_deb822_sources(&content, &native));
        }
    }
    Ok(entries)
}

/// Parse one-line `deb`/`deb-src` entries (APT .list format).
fn parse_one_line_sources(content: &str, source_file: &str) -> Vec<RepositoryEntry> {
    let mut entries = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(entry_type) = fields.first().copied() else {
            continue;
        };
        if entry_type != "deb" && entry_type != "deb-src" {
            continue;
        }
        let mut options = String::new();
        let mut rest: &[&str] = &fields[1..];
        if let Some(first) = rest.first() {
            if first.starts_with('[') && first.ends_with(']') {
                options = first
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                rest = &rest[1..];
            }
        }
        if rest.len() < 2 {
            continue;
        }
        let signed_by = options
            .split_whitespace()
            .find_map(|option| option.strip_prefix("signed-by="))
            .map(str::to_string);
        entries.push(RepositoryEntry {
            source_file: source_file.to_string(),
            location: format!("line {}", index + 1),
            types: vec![entry_type.to_string()],
            uris: vec![rest[0].to_string()],
            suites: vec![rest[1].to_string()],
            components: rest[2..]
                .iter()
                .map(|component| component.to_string())
                .collect(),
            signed_by,
        });
    }
    entries
}

/// Parse deb822 `.sources` stanzas (Types/URIs/Suites/Components/Signed-By).
fn parse_deb822_sources(content: &str, source_file: &str) -> Vec<RepositoryEntry> {
    let mut entries = Vec::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut stanza_number = 0;
    // The trailing empty line flushes the final stanza.
    for line in content.lines().chain(std::iter::once("")) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            stanza_number += 1;
            if !fields.is_empty() {
                if let Some(entry) = deb822_stanza_to_entry(&fields, source_file, stanza_number) {
                    entries.push(entry);
                }
                fields.clear();
            }
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Continuation line: append to the previous field value.
            if let Some((_, value)) = fields.last_mut() {
                value.push(' ');
                value.push_str(trimmed);
            }
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            fields.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    entries
}

fn deb822_stanza_to_entry(
    fields: &[(String, String)],
    source_file: &str,
    stanza_number: usize,
) -> Option<RepositoryEntry> {
    let field = |name: &str| -> Vec<String> {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default()
    };
    let types = field("Types");
    let uris = field("URIs");
    let suites = field("Suites");
    if types.is_empty() || uris.is_empty() || suites.is_empty() {
        return None;
    }
    Some(RepositoryEntry {
        source_file: source_file.to_string(),
        location: format!("stanza {stanza_number}"),
        types,
        uris,
        suites,
        components: field("Components"),
        signed_by: fields
            .iter()
            .find(|(key, _)| key == "Signed-By")
            .map(|(_, value)| value.trim().to_string()),
    })
}

fn read_package_status_with<R: CommandRunner>(runner: &R) -> Result<PackageStatus, ServctlError> {
    let output = runner.run(NativeReadOperation::DpkgQueryStatus.request())?;
    if !output.success() {
        let (status, code) = match (output.code, output.signal) {
            (_, Some(signal)) => (format!("signal {signal}"), ErrorCode::PartialOrUncertain),
            (Some(code), None) => (code.to_string(), ErrorCode::ExecutionFailed),
            (None, None) => ("unknown".to_string(), ErrorCode::PartialOrUncertain),
        };
        return Err(ServctlError::new(
            code,
            format!(
                "dpkg-query exited with status {status}: {}",
                output.stderr.trim()
            ),
        ));
    }
    parse_package_status(&output.stdout)
}

fn parse_package_status(output: &str) -> Result<PackageStatus, ServctlError> {
    let mut status = PackageStatus {
        total: 0,
        installed: 0,
        not_installed: 0,
        config_files: 0,
        other: 0,
    };

    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let abbreviation = line
            .split('\t')
            .nth(1)
            .ok_or_else(|| ServctlError::execution("unexpected dpkg-query output format"))?;
        let state = abbreviation.chars().take(2).collect::<String>();
        match state.as_str() {
            "ii" => status.installed += 1,
            "un" => status.not_installed += 1,
            "rc" => status.config_files += 1,
            _ => status.other += 1,
        }
        status.total += 1;
    }

    Ok(status)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    #[test]
    fn parses_one_line_sources_with_options_and_skips_malformed_lines() {
        let content = "# comment\ndeb [signed-by=/etc/apt/keyrings/test.gpg] https://example.com/debian stable main contrib\ndeb-src https://example.com/debian stable main\nnot-a-deb line\ndeb https://example.com/debian\n";
        let entries = parse_one_line_sources(content, "/etc/apt/sources.list.d/test.list");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].types, vec!["deb"]);
        assert_eq!(entries[0].uris, vec!["https://example.com/debian"]);
        assert_eq!(entries[0].suites, vec!["stable"]);
        assert_eq!(entries[0].components, vec!["main", "contrib"]);
        assert_eq!(
            entries[0].signed_by.as_deref(),
            Some("/etc/apt/keyrings/test.gpg")
        );
        assert_eq!(entries[0].location, "line 2");
        assert_eq!(entries[1].types, vec!["deb-src"]);
        assert_eq!(entries[1].signed_by, None);
    }

    #[test]
    fn parses_deb822_stanzas_with_continuations() {
        let content = "Types: deb\nURIs: https://example.com/debian\nSuites: stable\nComponents: main\nSigned-By:\n /etc/apt/keyrings/test.gpg\n\nTypes: deb deb-src\nURIs: https://example.com/other\nSuites: bookworm\nComponents: main\n";
        let entries = parse_deb822_sources(content, "/etc/apt/sources.list.d/debian.sources");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].types, vec!["deb"]);
        assert_eq!(
            entries[0].signed_by.as_deref(),
            Some("/etc/apt/keyrings/test.gpg")
        );
        assert_eq!(entries[0].location, "stanza 1");
        assert_eq!(entries[1].types, vec!["deb", "deb-src"]);
        assert_eq!(entries[1].location, "stanza 2");
        assert_eq!(entries[1].signed_by, None);
    }

    #[test]
    fn reads_repositories_below_a_fixture_root() {
        let root = std::env::temp_dir().join(format!("servctl-repos-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/apt/sources.list.d")).unwrap();
        std::fs::write(
            root.join("etc/apt/sources.list"),
            "deb https://example.com/main stable main\n",
        )
        .unwrap();
        std::fs::write(
            root.join("etc/apt/sources.list.d/extra.list"),
            "deb [signed-by=/etc/apt/keyrings/extra.gpg] https://example.com/extra stable main\n",
        )
        .unwrap();
        std::fs::write(
            root.join("etc/apt/sources.list.d/debian.sources"),
            "Types: deb\nURIs: https://deb.debian.org/debian\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n",
        )
        .unwrap();
        std::fs::write(
            root.join("etc/apt/sources.list.d/ignored.txt"),
            "deb x y z\n",
        )
        .unwrap();
        let backend = PackageStatusBackend::with_root(root.clone());
        let entries = backend.read_repositories().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(
            entries
                .iter()
                .any(|entry| entry.source_file == "/etc/apt/sources.list")
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.signed_by.as_deref() == Some("/etc/apt/keyrings/extra.gpg"))
        );
        assert!(entries.iter().any(|entry| entry.source_file
            == "/etc/apt/sources.list.d/debian.sources"
            && entry.location == "stanza 1"));
        let _ = std::fs::remove_dir_all(&root);
    }

    use super::*;
    use crate::command::{CommandOutput, CommandRequest};

    struct FakeRunner {
        output: Result<CommandOutput, ServctlError>,
        requests: RefCell<Vec<CommandRequest>>,
    }

    impl FakeRunner {
        fn new(output: Result<CommandOutput, ServctlError>) -> Self {
            Self {
                output,
                requests: RefCell::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.requests.borrow_mut().push(request);
            self.output.clone()
        }
    }

    fn successful_output(stdout: &str) -> Result<CommandOutput, ServctlError> {
        Ok(CommandOutput {
            code: Some(0),
            signal: None,
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    #[test]
    fn parses_package_status_counts() {
        let status =
            parse_package_status("alpha\tii \nbeta\trc \ngamma\tun \ndelta\thi \n").unwrap();
        assert_eq!(status.total, 4);
        assert_eq!(status.installed, 1);
        assert_eq!(status.not_installed, 1);
        assert_eq!(status.config_files, 1);
        assert_eq!(status.other, 1);
    }

    #[test]
    fn rejects_malformed_output() {
        assert!(parse_package_status("missing-separator\n").is_err());
    }

    #[test]
    fn preserves_native_failure() {
        let runner = FakeRunner::new(Ok(CommandOutput {
            code: Some(1),
            signal: None,
            stdout: String::new(),
            stderr: "native error".to_string(),
        }));
        let error = read_package_status_with(&runner).unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        assert!(error.message.contains("native error"));
    }

    #[test]
    fn preserves_signal_as_unknown() {
        let runner = FakeRunner::new(Ok(CommandOutput {
            code: None,
            signal: Some(15),
            stdout: String::new(),
            stderr: String::new(),
        }));
        let error = read_package_status_with(&runner).unwrap_err();
        assert_eq!(error.code, ErrorCode::PartialOrUncertain);
        assert!(error.message.contains("signal 15"));
    }

    #[test]
    fn uses_the_fixed_dpkg_read_operation() {
        let runner = FakeRunner::new(successful_output("alpha\tii \n"));
        let status = read_package_status_with(&runner).unwrap();
        assert_eq!(status.total, 1);
        let requests = runner.requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].program,
            std::path::PathBuf::from("/usr/bin/dpkg-query")
        );
        assert_eq!(requests[0].args.len(), 2);
    }
}
