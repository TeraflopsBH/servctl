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
    BackendDescriptor, BlockDevice, ErrorCode, MountEntry, ServctlError, StorageReader, SwapEntry,
};

use crate::command::{CommandRequest, CommandRunner, NativeCommandRunner};
use crate::native_file::{read_dir_below, read_text_file_below};

const LSBLK_COMMAND: &str = "/usr/bin/lsblk";
const MAX_LSBLK_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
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
            description: "Read-only block device, mount, and swap inspection",
            operations: vec!["storage.block_devices", "storage.mounts", "storage.swaps"],
            resource_ownership: vec!["storage"],
            native_prerequisites: vec![
                LSBLK_COMMAND,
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

    #[test]
    fn descriptor_is_read_only() {
        let descriptor = StorageBackend::descriptor();
        assert_eq!(descriptor.id, "storage-native-read");
        assert_eq!(
            descriptor.operations,
            vec!["storage.block_devices", "storage.mounts", "storage.swaps"]
        );
        assert_eq!(descriptor.lock_scope, "none-read-only");
        assert_eq!(descriptor.recovery, "not-applicable");
    }
}
