//! Read-only storage discovery (M4-S1 first increment).
//!
//! Runs `lsblk --json --bytes` read-only through the bounded native command
//! runner for block devices, parses `proc/self/mountinfo` for mounts, and
//! parses `proc/swaps` for swap areas. Device holder links are read from
//! sysfs below a configurable root. No device, mount, filesystem, or swap
//! setting is changed by this backend.

#[cfg(test)]
use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use servctl_core::{
    BackendDescriptor, BlockDevice, ErrorCode, MountEntry, QuotaEntry, ServctlError, StorageReader,
    SubvolumeEntry, SwapEntry,
};

use crate::command::{CommandOutput, CommandRequest, CommandRunner, NativeCommandRunner};
use crate::native_file::{read_dir_below, read_text_file_below};

const LSBLK_COMMAND: &str = "/usr/bin/lsblk";
const REPQUOTA_COMMAND: &str = "/usr/sbin/repquota";
const BTRFS_COMMAND: &str = "/usr/bin/btrfs";
const ZFS_COMMAND: &str = "/usr/sbin/zfs";
const MAX_LSBLK_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPQUOTA_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SUBVOLUME_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STORAGE_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub struct StorageBackend {
    runner: Box<dyn CommandRunner>,
    root: PathBuf,
}

impl Default for StorageBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageBackend {
    pub fn new() -> Self {
        Self {
            runner: Box::new(NativeCommandRunner),
            root: PathBuf::from("/"),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "storage-native-read",
            version: "0.1.0",
            description: "Read-only block device, mount, swap, quota, and subvolume inspection",
            operations: vec![
                "storage.block_devices",
                "storage.mounts",
                "storage.swaps",
                "storage.quotas",
                "storage.subvolumes",
            ],
            resource_ownership: vec!["storage"],
            native_prerequisites: vec![
                LSBLK_COMMAND,
                REPQUOTA_COMMAND,
                BTRFS_COMMAND,
                ZFS_COMMAND,
                "/proc/self/mountinfo",
                "/proc/swaps",
                "/sys/class/block",
            ],
            lock_scope: "none-read-only",
            recovery: "not-applicable",
            interrupt_policy: "bounded-read",
        }
    }

    #[cfg(test)]
    fn with_runner_and_root(runner: Box<dyn CommandRunner>, root: PathBuf) -> Self {
        Self { runner, root }
    }

    /// Run one bounded native read command and require success.
    fn run_bounded(&self, program: &str, args: &[&str]) -> Result<CommandOutput, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(program),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: MAX_SUBVOLUME_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("{program} failed: {}", output.stderr.trim()),
            ));
        }
        Ok(output)
    }

    fn read_text(&self, relative: &str) -> Result<String, ServctlError> {
        let path = self.root.join(relative);
        read_text_file_below(&self.root, relative, MAX_STORAGE_FILE_BYTES).map_err(|error| {
            ServctlError::execution(format!(
                "unable to read {}: {}",
                path.display(),
                error.message
            ))
        })
    }

    fn holders(&self, name: &str) -> Result<Vec<String>, ServctlError> {
        if !valid_device_name(name) {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "lsblk entry has an invalid device name",
            ));
        }
        let relative = format!("sys/class/block/{name}/holders");
        let Ok(entries) = read_dir_below(&self.root, &relative) else {
            return Ok(Vec::new());
        };
        let mut holders: Vec<String> = entries
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        holders.sort();
        Ok(holders)
    }
}

pub(crate) fn valid_device_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

/// Flatten an lsblk JSON device tree (disks with nested children) into a
/// flat list of devices.
fn flatten_devices(entries: &[Value]) -> Vec<Value> {
    let mut devices = Vec::new();
    for entry in entries {
        devices.push(entry.clone());
        if let Some(children) = entry.get("children").and_then(Value::as_array) {
            devices.extend(flatten_devices(children));
        }
    }
    devices
}

pub(crate) fn parse_lsblk(json: &str) -> Result<Vec<BlockDevice>, ServctlError> {
    let value: Value = serde_json::from_str(json).map_err(|error| {
        ServctlError::new(
            ErrorCode::StateCorrupt,
            format!(
                "unable to parse lsblk JSON output at line {} column {}",
                error.line(),
                error.column()
            ),
        )
    })?;
    let entries = value
        .get("blockdevices")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "lsblk JSON output has no blockdevices array",
            )
        })?;
    let mut devices = Vec::new();
    for entry in flatten_devices(entries) {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ServctlError::new(ErrorCode::StateCorrupt, "lsblk entry has no name"))?;
        if !valid_device_name(name) {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "lsblk entry has an invalid device name",
            ));
        }
        devices.push(BlockDevice {
            name: name.to_string(),
            path: entry
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            size_bytes: entry.get("size").and_then(Value::as_u64).unwrap_or(0),
            readonly: entry.get("ro").and_then(Value::as_bool).unwrap_or(false),
            removable: entry.get("rm").and_then(Value::as_bool).unwrap_or(false),
            kind: entry
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            filesystem: entry
                .get("fstype")
                .and_then(Value::as_str)
                .map(str::to_string),
            fs_uuid: entry
                .get("uuid")
                .and_then(Value::as_str)
                .map(str::to_string),
            model: entry
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string),
            mount_points: Vec::new(),
            holders: Vec::new(),
        });
    }
    Ok(devices)
}

/// Unescape the octal escapes used by procfs mountinfo paths.
fn unescape_mount_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

pub(crate) fn parse_mountinfo(content: &str) -> Vec<MountEntry> {
    let mut mounts = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        if fields.len() < separator + 3 || fields.len() < 5 {
            continue;
        }
        let target = unescape_mount_path(fields[4]);
        let fstype = fields[separator + 1].to_string();
        let source = unescape_mount_path(fields[separator + 2]);
        // fields[5] is the per-mount option list; `ro` marks a read-only
        // mount (it is the first option in procfs mountinfo).
        let read_only = fields[5].split(',').any(|option| option == "ro");
        mounts.push(MountEntry {
            source,
            target,
            fstype,
            read_only,
        });
    }
    mounts
}

pub(crate) fn parse_swaps(content: &str) -> Vec<SwapEntry> {
    let mut swaps = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 || fields[0] == "Filename" {
            continue;
        }
        let (Ok(size_kib), Ok(used_kib), Ok(priority)) = (
            fields[2].parse::<u64>(),
            fields[3].parse::<u64>(),
            fields[4].parse::<i32>(),
        ) else {
            continue;
        };
        swaps.push(SwapEntry {
            path: fields[0].to_string(),
            kind: fields[1].to_string(),
            size_bytes: size_kib * 1024,
            used_bytes: used_kib * 1024,
            priority,
        });
    }
    swaps
}

/// Parse `repquota -a` / `repquota -a -g` output into quota entries.
///
/// Report shape (quota 4.09, verified in a Debian 13 container):
///
/// ```text
/// *** Report for user quotas on device /dev/loop0
/// Block grace time: 7days; Inode grace time: 7days
///                         Block limits                File limits
/// User            used    soft    hard  grace    used  soft  hard  grace
/// ----------------------------------------------------------------------
/// root      --      45       0       0              3     0     0
/// ```
///
/// Entry lines carry a name, an indicator flag field made of '+'/'-'
/// characters, then six numeric limit fields (block used/soft/hard, inode
/// used/soft/hard) with optional non-numeric grace fields interleaved.
/// Records are keyed by the report device and mapped to the current mount
/// target through the procfs mount table; a device without a current mount
/// keeps its device path as the target.
pub(crate) fn parse_repquota(
    content: &str,
    kind: &str,
    mounts: &[MountEntry],
) -> Result<Vec<QuotaEntry>, ServctlError> {
    let targets: std::collections::HashMap<&str, &str> = mounts
        .iter()
        .map(|mount| (mount.source.as_str(), mount.target.as_str()))
        .collect();
    let mut entries = Vec::new();
    let mut device: Option<String> = None;
    for line in content.lines() {
        if let Some(rest) = line.trim_end().strip_prefix("*** Report for ") {
            let Some((_, device_path)) = rest.rsplit_once(" on device ") else {
                return Err(malformed_repquota());
            };
            device = Some(device_path.trim().to_string());
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Entry lines have a name followed by an indicator flag field of
        // '+'/'-' characters; every other line is a header, separator, or
        // blank line.
        if fields.len() < 3
            || fields[1].is_empty()
            || !fields[1].chars().all(|c| c == '+' || c == '-')
        {
            continue;
        }
        let device = device.clone().ok_or_else(malformed_repquota)?;
        let mut numerics = Vec::new();
        for field in &fields[2..] {
            if let Ok(value) = field.parse::<u64>() {
                numerics.push(value);
            }
            // Non-numeric fields are grace times (for example "7days").
        }
        if numerics.len() != 6 {
            return Err(malformed_repquota());
        }
        let target = targets
            .get(device.as_str())
            .map(|target| target.to_string())
            .unwrap_or(device);
        entries.push(QuotaEntry {
            target,
            principal_kind: kind.to_string(),
            name: fields[0].to_string(),
            flags: fields[1].to_string(),
            block_used: numerics[0],
            block_soft: numerics[1],
            block_hard: numerics[2],
            inode_used: numerics[3],
            inode_soft: numerics[4],
            inode_hard: numerics[5],
        });
    }
    Ok(entries)
}

fn malformed_repquota() -> ServctlError {
    ServctlError::new(
        ErrorCode::StateCorrupt,
        "repquota output contains a malformed quota record",
    )
}

/// Parse `btrfs subvolume list [-s] -p TARGET` output. Entry lines look
/// like `ID 256 gen 9 parent 5 top level 5 path @data`; the path follows
/// the `path` keyword. Empty output (no subvolumes) yields no entries.
pub(crate) fn parse_btrfs_subvolume_list(
    content: &str,
    target: &str,
) -> Result<Vec<SubvolumeEntry>, ServctlError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&"ID") {
            continue;
        }
        if fields.len() < 4 {
            return Err(malformed_subvolume_list());
        }
        let id = fields[1].to_string();
        let path = fields
            .windows(2)
            .find(|window| window[0] == "path")
            .map(|window| window[1].to_string())
            .ok_or_else(malformed_subvolume_list)?;
        entries.push(SubvolumeEntry {
            target: target.to_string(),
            filesystem: "btrfs".to_string(),
            id: Some(id),
            path,
            snapshot: false,
        });
    }
    Ok(entries)
}

/// Parse `zfs list -H -t filesystem -o name,mountpoint` output into
/// (dataset name, mountpoint) pairs.
pub(crate) fn parse_zfs_dataset_list(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((fields.next()?.to_string(), fields.next()?.to_string()))
        })
        .collect()
}

/// Parse `zfs list -H -t filesystem,snapshot -o name -r DATASET` output
/// into subvolume entries; snapshot names contain `@`.
pub(crate) fn parse_zfs_recursive_list(content: &str, target: &str) -> Vec<SubvolumeEntry> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|name| SubvolumeEntry {
            target: target.to_string(),
            filesystem: "zfs".to_string(),
            id: None,
            path: name.to_string(),
            snapshot: name.contains('@'),
        })
        .collect()
}

fn malformed_subvolume_list() -> ServctlError {
    ServctlError::new(
        ErrorCode::StateCorrupt,
        "btrfs subvolume list output contains a malformed entry",
    )
}

impl StorageReader for StorageBackend {
    fn read_block_devices(&self) -> Result<Vec<BlockDevice>, ServctlError> {
        let output = self.runner.run(CommandRequest {
            program: PathBuf::from(LSBLK_COMMAND),
            args: vec![
                "--json".to_string(),
                "--bytes".to_string(),
                "--output".to_string(),
                "NAME,PATH,SIZE,RO,TYPE,FSTYPE,UUID,MODEL,RM".to_string(),
            ],
            max_output_bytes: MAX_LSBLK_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("lsblk failed: {}", output.stderr.trim()),
            ));
        }
        let mut devices = parse_lsblk(&output.stdout)?;
        let mounts = parse_mountinfo(&self.read_text("proc/self/mountinfo")?);
        for device in &mut devices {
            device.mount_points = mounts
                .iter()
                .filter(|mount| mount.source == device.path)
                .map(|mount| mount.target.clone())
                .collect();
            device.holders = self.holders(&device.name)?;
        }
        Ok(devices)
    }

    fn read_mounts(&self) -> Result<Vec<MountEntry>, ServctlError> {
        Ok(parse_mountinfo(&self.read_text("proc/self/mountinfo")?))
    }

    fn read_swaps(&self) -> Result<Vec<SwapEntry>, ServctlError> {
        Ok(parse_swaps(&self.read_text("proc/swaps")?))
    }

    fn read_subvolumes(&self) -> Result<Vec<SubvolumeEntry>, ServctlError> {
        // M4-S5 increment 4a (read-only): list subvolumes and snapshots on
        // Btrfs and ZFS mounts through the native tools. Btrfs lists every
        // subvolume with `btrfs subvolume list -p` and marks snapshots with
        // a second `list -s` listing; ZFS maps each mount target to its
        // dataset and lists the dataset tree with snapshots through
        // `zfs list -H -r`. Mounts of other filesystems are skipped.
        let mounts = parse_mountinfo(&self.read_text("proc/self/mountinfo")?);
        let mut entries = Vec::new();
        for mount in mounts.iter().filter(|mount| mount.fstype == "btrfs") {
            let output =
                self.run_bounded(BTRFS_COMMAND, &["subvolume", "list", "-p", &mount.target])?;
            let mut listed = parse_btrfs_subvolume_list(&output.stdout, &mount.target)?;
            let snapshots = self.run_bounded(
                BTRFS_COMMAND,
                &["subvolume", "list", "-s", "-p", &mount.target],
            )?;
            let snapshot_paths: std::collections::HashSet<String> =
                parse_btrfs_subvolume_list(&snapshots.stdout, &mount.target)?
                    .into_iter()
                    .map(|entry| entry.path)
                    .collect();
            for entry in &mut listed {
                entry.snapshot = snapshot_paths.contains(&entry.path);
            }
            entries.extend(listed);
        }
        let zfs_mounts: Vec<_> = mounts
            .iter()
            .filter(|mount| mount.fstype == "zfs")
            .collect();
        if !zfs_mounts.is_empty() {
            let output = self.run_bounded(
                ZFS_COMMAND,
                &["list", "-H", "-t", "filesystem", "-o", "name,mountpoint"],
            )?;
            let datasets = parse_zfs_dataset_list(&output.stdout);
            for mount in zfs_mounts {
                let Some((dataset, _)) = datasets
                    .iter()
                    .find(|(_, mountpoint)| mountpoint == &mount.target)
                else {
                    continue;
                };
                let output = self.run_bounded(
                    ZFS_COMMAND,
                    &[
                        "list",
                        "-H",
                        "-t",
                        "filesystem,snapshot",
                        "-o",
                        "name",
                        "-r",
                        dataset,
                    ],
                )?;
                entries.extend(parse_zfs_recursive_list(&output.stdout, &mount.target));
            }
        }
        Ok(entries)
    }

    fn read_quotas(&self) -> Result<Vec<QuotaEntry>, ServctlError> {
        // M4-S5 increment 2 (read-only): `repquota -a` reports user quota
        // records for every filesystem with quotas enabled and
        // `repquota -a -g` the group records; both exit 0 with empty output
        // when no filesystem has quotas enabled (verified against quota
        // 4.09 in a Debian 13 container). Records are keyed by the device
        // in each report header and mapped to the current mount target
        // through the procfs mount table.
        let mounts = parse_mountinfo(&self.read_text("proc/self/mountinfo")?);
        let mut entries = Vec::new();
        for (args, kind) in [(vec!["-a"], "user"), (vec!["-a", "-g"], "group")] {
            let output = self.runner.run(CommandRequest {
                program: PathBuf::from(REPQUOTA_COMMAND),
                args: args.into_iter().map(str::to_string).collect(),
                max_output_bytes: MAX_REPQUOTA_OUTPUT_BYTES,
                timeout_seconds: 30,
            })?;
            if !output.success() {
                return Err(ServctlError::new(
                    ErrorCode::ExecutionFailed,
                    format!("repquota failed: {}", output.stderr.trim()),
                ));
            }
            entries.extend(parse_repquota(&output.stdout, kind, &mounts)?);
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LSBLK_JSON: &str = r#"{
        "blockdevices": [
            {"name":"sda","path":"/dev/sda","size":1000204886016,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":"SSD","rm":false,
             "children":[
                {"name":"sda1","path":"/dev/sda1","size":536870912,"ro":false,"type":"part","fstype":"vfat","uuid":"B3B4-6404","model":null,"rm":false},
                {"name":"sda2","path":"/dev/sda2","size":999667949568,"ro":false,"type":"part","fstype":"ext4","uuid":"1234-5678","model":null,"rm":false}
             ]},
            {"name":"loop0","path":"/dev/loop0","size":1024,"ro":true,"type":"loop","fstype":"squashfs","uuid":null,"model":null,"rm":false}
        ]
    }"#;

    const MOUNTINFO: &str = "\
28 33 0:25 / /sys rw,nosuid shared:7 - sysfs sysfs rw
29 33 0:26 / /proc rw,nosuid shared:13 - proc proc rw
30 33 0:7 / /boot/efi rw,relatime - vfat /dev/sda1 rw
31 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw
32 33 0:9 / /mnt/with\\040space rw - tmpfs tmpfs rw
";

    const SWAPS: &str = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/dm-2                               partition\t2002940\t\t15616\t\t-1
";

    #[test]
    fn parses_lsblk_tree_into_flat_devices() {
        let devices = parse_lsblk(LSBLK_JSON).unwrap();
        assert_eq!(devices.len(), 4);
        assert_eq!(devices[0].name, "sda");
        assert_eq!(devices[0].kind, "disk");
        assert_eq!(devices[0].size_bytes, 1000204886016);
        assert_eq!(devices[0].model.as_deref(), Some("SSD"));
        assert_eq!(devices[1].name, "sda1");
        assert_eq!(devices[1].filesystem.as_deref(), Some("vfat"));
        assert_eq!(devices[1].fs_uuid.as_deref(), Some("B3B4-6404"));
        assert_eq!(devices[2].name, "sda2");
        assert_eq!(devices[3].name, "loop0");
        assert!(devices[3].readonly);
    }

    #[test]
    fn rejects_invalid_lsblk_json() {
        assert!(parse_lsblk("not json").is_err());
        assert!(parse_lsblk("{}").is_err());
    }

    #[test]
    fn rejects_device_names_that_could_escape_sysfs_paths() {
        let json = r#"{"blockdevices":[{"name":"../outside","path":"/dev/sda"}]}"#;
        let error = parse_lsblk(json).unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(!valid_device_name("sda/../outside"));
        assert!(valid_device_name("nvme0n1"));
        assert!(valid_device_name("dm-0"));
    }

    #[test]
    fn parses_mountinfo_with_escapes() {
        let mounts = parse_mountinfo(MOUNTINFO);
        assert_eq!(mounts.len(), 5);
        assert_eq!(mounts[0].target, "/sys");
        assert_eq!(mounts[0].fstype, "sysfs");
        assert_eq!(mounts[2].source, "/dev/sda1");
        assert_eq!(mounts[2].target, "/boot/efi");
        assert_eq!(mounts[4].target, "/mnt/with space");
    }

    #[test]
    fn parses_swaps_with_kib_conversion() {
        let swaps = parse_swaps(SWAPS);
        assert_eq!(swaps.len(), 1);
        assert_eq!(swaps[0].path, "/dev/dm-2");
        assert_eq!(swaps[0].kind, "partition");
        assert_eq!(swaps[0].size_bytes, 2002940 * 1024);
        assert_eq!(swaps[0].used_bytes, 15616 * 1024);
        assert_eq!(swaps[0].priority, -1);
    }

    const REPQUOTA_USERS: &str = "\
*** Report for user quotas on device /dev/loop0
Block grace time: 7days; Inode grace time: 7days
                        Block limits                File limits
User            used    soft    hard  grace    used  soft  hard  grace
----------------------------------------------------------------------
root      --      45       0       0              3     0     0
testquota +-     900    1000    2000  7days      50     500    1000  7days
";

    const REPQUOTA_GROUPS: &str = "\
*** Report for group quotas on device /dev/sda2
Block grace time: 7days; Inode grace time: 7days
                        Block limits                File limits
Group           used    soft    hard  grace    used  soft  hard  grace
----------------------------------------------------------------------
developers --     100     200     300              10     20     30
";

    fn quota_mounts() -> Vec<MountEntry> {
        vec![
            MountEntry {
                source: "/dev/loop0".to_string(),
                target: "/mnt/q".to_string(),
                fstype: "ext4".to_string(),
                read_only: false,
            },
            MountEntry {
                source: "/dev/sda2".to_string(),
                target: "/".to_string(),
                fstype: "ext4".to_string(),
                read_only: false,
            },
        ]
    }

    #[test]
    fn parses_repquota_user_report_with_grace_fields() {
        let entries = parse_repquota(REPQUOTA_USERS, "user", &quota_mounts()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].target, "/mnt/q");
        assert_eq!(entries[0].principal_kind, "user");
        assert_eq!(entries[0].name, "root");
        assert_eq!(entries[0].flags, "--");
        assert_eq!(entries[0].block_used, 45);
        assert_eq!(entries[0].block_soft, 0);
        assert_eq!(entries[0].block_hard, 0);
        assert_eq!(entries[0].inode_used, 3);
        assert_eq!(entries[0].inode_soft, 0);
        assert_eq!(entries[0].inode_hard, 0);
        // Grace fields ("7days") are skipped; the six limits stay in order.
        assert_eq!(entries[1].name, "testquota");
        assert_eq!(entries[1].flags, "+-");
        assert_eq!(entries[1].block_used, 900);
        assert_eq!(entries[1].block_soft, 1000);
        assert_eq!(entries[1].block_hard, 2000);
        assert_eq!(entries[1].inode_used, 50);
        assert_eq!(entries[1].inode_soft, 500);
        assert_eq!(entries[1].inode_hard, 1000);
    }

    #[test]
    fn parses_repquota_group_report_and_keeps_unmatched_device() {
        let entries = parse_repquota(REPQUOTA_GROUPS, "group", &quota_mounts()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].target, "/");
        assert_eq!(entries[0].principal_kind, "group");
        assert_eq!(entries[0].name, "developers");
        assert_eq!(entries[0].block_hard, 300);
        // A report device with no current mount keeps its device path.
        let unmatched = parse_repquota(
            &REPQUOTA_GROUPS.replace("/dev/sda2", "/dev/nvme0n1p9"),
            "group",
            &quota_mounts(),
        )
        .unwrap();
        assert_eq!(unmatched[0].target, "/dev/nvme0n1p9");
    }

    #[test]
    fn repquota_empty_output_yields_no_entries() {
        assert!(
            parse_repquota("", "user", &quota_mounts())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn repquota_malformed_record_is_state_corrupt() {
        let malformed = "\
*** Report for user quotas on device /dev/loop0
root      --      45       0       0              3     0
";
        let error = parse_repquota(malformed, "user", &quota_mounts()).unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        // An entry line before any report header is malformed too.
        let error = parse_repquota(
            "root      --      45       0       0              3     0     0\n",
            "user",
            &quota_mounts(),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
    }

    struct FakeRunner {
        output: crate::command::CommandOutput,
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &self,
            _request: CommandRequest,
        ) -> Result<crate::command::CommandOutput, ServctlError> {
            Ok(self.output.clone())
        }
    }

    fn fixture_root(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("servctl-storage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/self")).unwrap();
        fs::write(root.join("proc/self/mountinfo"), MOUNTINFO).unwrap();
        fs::write(root.join("proc/swaps"), SWAPS).unwrap();
        root
    }

    #[test]
    fn reads_devices_with_mounts_and_holders_from_fixture_root() {
        let root = fixture_root("devices");
        fs::create_dir_all(root.join("sys/class/block/sda2/holders")).unwrap();
        fs::write(root.join("sys/class/block/sda2/holders/dm-0"), b"").unwrap();
        let backend = StorageBackend::with_runner_and_root(
            Box::new(FakeRunner {
                output: crate::command::CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: LSBLK_JSON.to_string(),
                    stderr: String::new(),
                },
            }),
            root.clone(),
        );
        let devices = backend.read_block_devices().unwrap();
        let sda2 = devices.iter().find(|device| device.name == "sda2").unwrap();
        assert_eq!(sda2.mount_points, vec!["/"]);
        assert_eq!(sda2.holders, vec!["dm-0"]);
        let sda1 = devices.iter().find(|device| device.name == "sda1").unwrap();
        assert_eq!(sda1.mount_points, vec!["/boot/efi"]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn command_failure_is_a_stable_error() {
        let root = fixture_root("failure");
        let backend = StorageBackend::with_runner_and_root(
            Box::new(FakeRunner {
                output: crate::command::CommandOutput {
                    code: Some(1),
                    signal: None,
                    stdout: String::new(),
                    stderr: "lsblk: error".to_string(),
                },
            }),
            root.clone(),
        );
        let error = backend.read_block_devices().unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reads_mounts_and_swaps_from_fixture_root() {
        let root = fixture_root("mounts");
        let backend = StorageBackend::with_runner_and_root(
            Box::new(FakeRunner {
                output: crate::command::CommandOutput {
                    code: Some(0),
                    signal: None,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            }),
            root.clone(),
        );
        assert_eq!(backend.read_mounts().unwrap().len(), 5);
        assert_eq!(backend.read_swaps().unwrap().len(), 1);
        let _ = fs::remove_dir_all(root);
    }

    const BTRFS_LIST: &str = "\
ID 256 gen 9 parent 5 top level 5 path @data\n\
ID 257 gen 9 parent 5 top level 5 path @snap\n";

    const BTRFS_SNAPSHOTS: &str = "\
ID 257 gen 9 parent 5 top level 5 path @snap\n";

    #[test]
    fn parses_btrfs_subvolume_list() {
        let entries = parse_btrfs_subvolume_list(BTRFS_LIST, "/mnt/b").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].target, "/mnt/b");
        assert_eq!(entries[0].filesystem, "btrfs");
        assert_eq!(entries[0].id.as_deref(), Some("256"));
        assert_eq!(entries[0].path, "@data");
        assert!(!entries[0].snapshot);
        assert_eq!(entries[1].path, "@snap");
        let snapshots = parse_btrfs_subvolume_list(BTRFS_SNAPSHOTS, "/mnt/b").unwrap();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].path, "@snap");
        assert!(parse_btrfs_subvolume_list("", "/mnt/b").unwrap().is_empty());
        let error = parse_btrfs_subvolume_list("ID 256\n", "/mnt/b").unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
    }

    #[test]
    fn parses_zfs_lists() {
        let datasets = parse_zfs_dataset_list("tank/tankdata\t/mnt/z\nother\tnone\n");
        assert_eq!(
            datasets,
            vec![
                ("tank/tankdata".to_string(), "/mnt/z".to_string()),
                ("other".to_string(), "none".to_string())
            ]
        );
        let entries = parse_zfs_recursive_list(
            "tank/tankdata\ntank/tankdata@snap1\ntank/tankdata/sub\n",
            "/mnt/z",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].path, "tank/tankdata");
        assert!(!entries[0].snapshot);
        assert!(entries[0].id.is_none());
        assert!(entries[1].snapshot);
        assert_eq!(entries[2].path, "tank/tankdata/sub");
    }

    #[test]
    fn descriptor_is_read_only() {
        let descriptor = StorageBackend::descriptor();
        assert_eq!(descriptor.id, "storage-native-read");
        assert_eq!(
            descriptor.operations,
            vec![
                "storage.block_devices",
                "storage.mounts",
                "storage.swaps",
                "storage.quotas",
                "storage.subvolumes"
            ]
        );
        assert_eq!(descriptor.lock_scope, "none-read-only");
        assert_eq!(descriptor.recovery, "not-applicable");
    }
}
