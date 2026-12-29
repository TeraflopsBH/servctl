//! Read-only local account directory inspection (M3-05 first increment).
//!
//! Parses `etc/passwd` and `etc/group` below a configurable root ( `/` in
//! production) into typed user and group entries. Password fields are parsed
//! but never stored or returned: `UserEntry` and `GroupEntry` carry no secret
//! material. No account is created, modified, or removed by this backend.

#[cfg(test)]
use std::fs;
use std::path::PathBuf;

use servctl_core::{
    AccountsDirectory, AccountsReader, BackendDescriptor, GroupEntry, ServctlError, UserEntry,
};

use crate::native_file::read_text_file_below;

const MAX_ACCOUNTS_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AccountsBackend {
    root: PathBuf,
}

impl Default for AccountsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl AccountsBackend {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "accounts-native-read",
            version: "0.1.0",
            description: "Read-only passwd and group account directory inspection",
            operations: vec!["accounts.directory"],
            resource_ownership: vec!["accounts"],
            native_prerequisites: vec!["/etc/passwd", "/etc/group"],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "not-applicable-read-only",
        }
    }

    #[cfg(test)]
    fn with_root(root: PathBuf) -> Self {
        Self { root }
    }

    fn read_to_string(&self, relative: &str) -> Result<String, ServctlError> {
        let path = self.root.join(relative);
        read_text_file_below(&self.root, relative, MAX_ACCOUNTS_FILE_BYTES).map_err(|error| {
            ServctlError::execution(format!(
                "unable to read {}: {}",
                path.display(),
                error.message
            ))
        })
    }
}

/// Parse one passwd line into a [`UserEntry`]. The password field is
/// discarded. Returns `None` for blank lines, comments, and malformed rows.
fn parse_passwd_line(line: &str) -> Option<UserEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() != 7 {
        return None;
    }
    let uid = fields[2].parse::<u32>().ok()?;
    let gid = fields[3].parse::<u32>().ok()?;
    Some(UserEntry {
        name: fields[0].to_string(),
        uid,
        gid,
        gecos: fields[4].to_string(),
        home: fields[5].to_string(),
        shell: fields[6].to_string(),
    })
}

/// Parse one group line into a [`GroupEntry`]. The password field is
/// discarded; an empty member list yields an empty vector.
fn parse_group_line(line: &str) -> Option<GroupEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let fields: Vec<&str> = line.split(':').collect();
    if fields.len() != 4 {
        return None;
    }
    let gid = fields[2].parse::<u32>().ok()?;
    let members = if fields[3].is_empty() {
        Vec::new()
    } else {
        fields[3].split(',').map(str::to_string).collect()
    };
    Some(GroupEntry {
        name: fields[0].to_string(),
        gid,
        members,
    })
}

impl AccountsReader for AccountsBackend {
    fn read_accounts(&self) -> Result<AccountsDirectory, ServctlError> {
        let passwd = self.read_to_string("etc/passwd")?;
        let group = self.read_to_string("etc/group")?;
        let users = passwd
            .lines()
            .filter_map(parse_passwd_line)
            .collect::<Vec<_>>();
        let groups = group
            .lines()
            .filter_map(parse_group_line)
            .collect::<Vec<_>>();
        Ok(AccountsDirectory { users, groups })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_entries_without_password_material() {
        let user = parse_passwd_line("alice:x:1000:1000:Alice Example:/home/alice:/bin/bash")
            .expect("valid passwd line");
        assert_eq!(user.name, "alice");
        assert_eq!(user.uid, 1000);
        assert_eq!(user.gid, 1000);
        assert_eq!(user.gecos, "Alice Example");
        assert_eq!(user.home, "/home/alice");
        assert_eq!(user.shell, "/bin/bash");
        // The password field is never stored on the entry type.
        let serialized = serde_json::to_string(&user).unwrap();
        assert!(
            !serialized.contains(":x:"),
            "password field leaked: {serialized}"
        );
    }

    #[test]
    fn skips_blank_comment_and_malformed_passwd_lines() {
        assert!(parse_passwd_line("").is_none());
        assert!(parse_passwd_line("   ").is_none());
        assert!(parse_passwd_line("# comment").is_none());
        assert!(parse_passwd_line("too:few:fields").is_none());
        assert!(parse_passwd_line("bad:pw:not-a-uid:1000::/home/bad:/bin/sh").is_none());
        assert!(parse_passwd_line("a:b:1:2:3:4:5:6").is_none());
    }

    #[test]
    fn parses_group_entries_and_member_lists() {
        let group = parse_group_line("alice:x:1000:alice,bob").expect("valid group line");
        assert_eq!(group.name, "alice");
        assert_eq!(group.gid, 1000);
        assert_eq!(group.members, vec!["alice", "bob"]);

        let empty = parse_group_line("nogroup:x:65534:").expect("valid group line");
        assert!(empty.members.is_empty());
    }

    #[test]
    fn skips_malformed_group_lines() {
        assert!(parse_group_line("").is_none());
        assert!(parse_group_line("# comment").is_none());
        assert!(parse_group_line("too:few:fields").is_none());
        assert!(parse_group_line("bad:x:not-a-gid:").is_none());
        assert!(parse_group_line("a:b:1:2:3").is_none());
    }

    #[test]
    fn reads_a_fixture_root() {
        let root = std::env::temp_dir().join(format!("servctl-accounts-{}", std::process::id()));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        )
        .unwrap();
        fs::write(root.join("etc/group"), "root:x:0:\nalice:x:1000:alice\n").unwrap();

        let directory = AccountsBackend::with_root(root.clone())
            .read_accounts()
            .unwrap();
        assert_eq!(directory.users.len(), 2);
        assert_eq!(directory.users[0].name, "root");
        assert_eq!(directory.users[1].uid, 1000);
        assert_eq!(directory.groups.len(), 2);
        assert_eq!(directory.groups[1].members, vec!["alice"]);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_files_are_stable_errors() {
        let root =
            std::env::temp_dir().join(format!("servctl-accounts-missing-{}", std::process::id()));
        let error = AccountsBackend::with_root(root)
            .read_accounts()
            .unwrap_err();
        assert_eq!(error.code, servctl_core::ErrorCode::ExecutionFailed);
    }

    #[test]
    fn descriptor_is_read_only() {
        let descriptor = AccountsBackend::descriptor();
        assert_eq!(descriptor.id, "accounts-native-read");
        assert_eq!(descriptor.operations, vec!["accounts.directory"]);
        assert_eq!(descriptor.lock_scope, "none-read-only");
        assert_eq!(descriptor.recovery, "not-applicable");
    }
}
