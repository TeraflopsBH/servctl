//! ADR-0011 protected storage target policy.
//!
//! Shared, pure core validation so storage (and future) mutation backends
//! reuse the same protected-target and stable-binding checks. The policy
//! refuses to mutate any target that is the root filesystem or its source
//! device, a boot/EFI partition, an active swap area, a device with holders
//! (in-use device-mapper or loop relationships), a target already mounted
//! from a different source, or a device whose identity cannot be bound
//! stably. Physical-disk and disposable-media restrictions are enforced by
//! the backend execution gate on top of this policy.

use crate::model::MountEntry;

/// Stable identity of one block device as bound by a storage mutation plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub fs_uuid: Option<String>,
    pub filesystem: Option<String>,
    pub kind: String,
    pub holders: Vec<String>,
}

/// Read-only native snapshot used to evaluate the protected-target policy.
/// Callers must populate it from a fresh native read at plan time and again
/// immediately before any native mutation.
#[derive(Debug, Clone, Default)]
pub struct StorageSafetySnapshot {
    pub devices: Vec<DeviceIdentity>,
    pub mounts: Vec<MountEntry>,
    pub swap_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAssessment {
    Allowed,
    Refused(Vec<String>),
}

impl TargetAssessment {
    pub fn refusal_message(reasons: &[String]) -> String {
        format!(
            "protected storage target policy refused the mutation: {}",
            reasons.join("; ")
        )
    }
}

/// Evaluate whether a mount mutation may touch `source` at `target`.
pub fn assess_mount_target(
    snapshot: &StorageSafetySnapshot,
    source: &str,
    target: &str,
) -> TargetAssessment {
    let mut reasons: Vec<String> = Vec::new();
    if matches!(target, "/" | "/boot" | "/boot/efi") {
        reasons.push(format!(
            "mount target {target} is a protected root/boot target"
        ));
    }
    let Some(device) = snapshot.devices.iter().find(|device| device.path == source) else {
        reasons.push(format!(
            "source device {source} is not present in the block device inventory; its identity cannot be bound stably"
        ));
        return TargetAssessment::Refused(reasons);
    };
    if snapshot
        .mounts
        .iter()
        .any(|mount| mount.target == "/" && mount.source == source)
    {
        reasons.push(format!(
            "source device {source} is the root filesystem backing device"
        ));
    }
    if snapshot.mounts.iter().any(|mount| {
        matches!(mount.target.as_str(), "/boot" | "/boot/efi") && mount.source == source
    }) {
        reasons.push(format!(
            "source device {source} is a boot or EFI system partition"
        ));
    }
    if snapshot.swap_paths.iter().any(|path| path == source) {
        reasons.push(format!("source device {source} is an active swap area"));
    }
    if !device.holders.is_empty() {
        reasons.push(format!(
            "source device {source} has holders ({}); in-use device relationships are protected",
            device.holders.join(", ")
        ));
    }
    if let Some(existing) = snapshot.mounts.iter().find(|mount| mount.target == target) {
        if existing.source != source {
            reasons.push(format!(
                "mount target {target} is already mounted from {}; refusing to overwrite an unexpected mount",
                existing.source
            ));
        }
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Evaluate whether an unmount mutation may touch `source` at `target`.
/// Root/boot targets, root/boot/swap source devices, held devices, and
/// targets that are not mounted are always refused.
pub fn assess_unmount_target(
    snapshot: &StorageSafetySnapshot,
    source: &str,
    target: &str,
) -> TargetAssessment {
    let mut reasons: Vec<String> = Vec::new();
    if matches!(target, "/" | "/boot" | "/boot/efi") {
        reasons.push(format!(
            "mount target {target} is a protected root/boot target"
        ));
    }
    let Some(mount) = snapshot.mounts.iter().find(|mount| mount.target == target) else {
        reasons.push(format!("mount target {target} is not mounted"));
        return TargetAssessment::Refused(reasons);
    };
    if mount.source != source {
        reasons.push(format!(
            "bound source {source} does not match the mounted source {}",
            mount.source
        ));
    }
    if snapshot
        .mounts
        .iter()
        .any(|entry| entry.target == "/" && entry.source == mount.source)
    {
        reasons.push(format!(
            "source device {} is the root filesystem backing device",
            mount.source
        ));
    }
    if snapshot.mounts.iter().any(|entry| {
        matches!(entry.target.as_str(), "/boot" | "/boot/efi") && entry.source == mount.source
    }) {
        reasons.push(format!(
            "source device {} is a boot or EFI system partition",
            mount.source
        ));
    }
    if snapshot.swap_paths.iter().any(|path| path == &mount.source) {
        reasons.push(format!(
            "source device {} is an active swap area",
            mount.source
        ));
    }
    if let Some(device) = snapshot
        .devices
        .iter()
        .find(|device| device.path == mount.source)
    {
        if !device.holders.is_empty() {
            reasons.push(format!(
                "source device {} has holders ({}); in-use device relationships are protected",
                mount.source,
                device.holders.join(", ")
            ));
        }
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Evaluate a persistent fstab configuration change. Adding an entry
/// refuses protected targets, root/boot/swap source devices, held devices,
/// and unbound identities; removing an entry refuses protected targets and
/// root/boot/swap source devices so the system cannot be made unbootable.
pub fn assess_fstab_target(
    snapshot: &StorageSafetySnapshot,
    source: &str,
    target: &str,
    remove: bool,
) -> TargetAssessment {
    let mut reasons: Vec<String> = Vec::new();
    if matches!(target, "/" | "/boot" | "/boot/efi") {
        reasons.push(format!(
            "fstab target {target} is a protected root/boot target"
        ));
    }
    if !remove {
        let Some(device) = snapshot.devices.iter().find(|device| device.path == source) else {
            reasons.push(format!(
                "source device {source} is not present in the block device inventory; its identity cannot be bound stably"
            ));
            return TargetAssessment::Refused(reasons);
        };
        if !device.holders.is_empty() {
            reasons.push(format!(
                "source device {source} has holders ({}); in-use device relationships are protected",
                device.holders.join(", ")
            ));
        }
    }
    if snapshot
        .mounts
        .iter()
        .any(|mount| mount.target == "/" && mount.source == source)
    {
        reasons.push(format!(
            "source device {source} is the root filesystem backing device"
        ));
    }
    if snapshot.mounts.iter().any(|mount| {
        matches!(mount.target.as_str(), "/boot" | "/boot/efi") && mount.source == source
    }) {
        reasons.push(format!(
            "source device {source} is a boot or EFI system partition"
        ));
    }
    if snapshot.swap_paths.iter().any(|path| path == source) {
        reasons.push(format!("source device {source} is an active swap area"));
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Derive the disk name from a partition name: `vda2` -> `vda`,
/// `nvme0n1p2` -> `nvme0n1`, `mmcblk0p1` -> `mmcblk0`. Only call this for
/// partition names; whole-disk names are used as-is.
fn disk_name_of(name: &str) -> String {
    let trimmed = name.trim_end_matches(|character: char| character.is_ascii_digit());
    if let Some(stripped) = trimmed.strip_suffix('p') {
        // The 'p' separator before a partition number appears only when the
        // character before it is a digit (nvme0n1p2, mmcblk0p1); a disk like
        // `vdp` keeps its name.
        if stripped
            .chars()
            .last()
            .is_some_and(|character| character.is_ascii_digit())
        {
            return stripped.to_string();
        }
    }
    trimmed.to_string()
}

/// Determine the disk that backs the root filesystem. Device-mapper, LUKS,
/// and LVM roots are resolved one level up through holder links to the
/// underlying partition or disk. Returns `None` when the root disk cannot
/// be determined, which formatting treats as fail-closed.
fn root_disk_name(snapshot: &StorageSafetySnapshot) -> Option<String> {
    let root = snapshot.mounts.iter().find(|mount| mount.target == "/")?;
    let root_device = snapshot
        .devices
        .iter()
        .find(|device| device.path == root.source)?;
    match root_device.kind.as_str() {
        "part" => Some(disk_name_of(&root_device.name)),
        "disk" => Some(root_device.name.clone()),
        _ => {
            let underlying = snapshot.devices.iter().find(|device| {
                device
                    .holders
                    .iter()
                    .any(|holder| holder == &root_device.name)
            })?;
            match underlying.kind.as_str() {
                "part" => Some(disk_name_of(&underlying.name)),
                "disk" => Some(underlying.name.clone()),
                _ => None,
            }
        }
    }
}

/// Evaluate whether a format mutation may touch `source`. Formatting is
/// irreversible (ADR-0016): the target must be a partition, never a whole
/// disk; root/boot/swap backing devices, mounted or held devices, and
/// unbound identities are always refused. Any mount of the source refuses,
/// unlike mount assessment where the same-source mount is tolerated.
pub fn assess_format_target(snapshot: &StorageSafetySnapshot, source: &str) -> TargetAssessment {
    let mut reasons: Vec<String> = Vec::new();
    let Some(device) = snapshot.devices.iter().find(|device| device.path == source) else {
        reasons.push(format!(
            "target device {source} is not present in the block device inventory; its identity cannot be bound stably"
        ));
        return TargetAssessment::Refused(reasons);
    };
    if device.kind != "part" {
        reasons.push(format!(
            "target {source} is a {} device; formatting requires a partition, never a whole disk",
            device.kind
        ));
    }
    if snapshot
        .mounts
        .iter()
        .any(|mount| mount.target == "/" && mount.source == source)
    {
        reasons.push(format!(
            "target {source} is the root filesystem backing device"
        ));
    }
    if snapshot.mounts.iter().any(|mount| {
        matches!(mount.target.as_str(), "/boot" | "/boot/efi") && mount.source == source
    }) {
        reasons.push(format!("target {source} is a boot or EFI system partition"));
    }
    if snapshot.swap_paths.iter().any(|path| path == source) {
        reasons.push(format!("target {source} is an active swap area"));
    }
    if let Some(mount) = snapshot.mounts.iter().find(|mount| mount.source == source) {
        reasons.push(format!(
            "target {source} is mounted at {}; in-use devices are protected",
            mount.target
        ));
    }
    if !device.holders.is_empty() {
        reasons.push(format!(
            "target {source} has holders ({}); in-use device relationships are protected",
            device.holders.join(", ")
        ));
    }
    // Root-disk refusal: formatting any partition on the disk that backs the
    // root filesystem is refused even when the partition itself is not the
    // root backing device. Fail closed when the root disk cannot be
    // determined from the snapshot.
    let target_disk = match device.kind.as_str() {
        "part" => disk_name_of(&device.name),
        _ => device.name.clone(),
    };
    match root_disk_name(snapshot) {
        Some(root_disk) if root_disk == target_disk && device.kind == "part" => {
            reasons.push(format!(
                "target {source} is a partition on the root disk {root_disk}"
            ));
        }
        None => reasons.push(
            "unable to determine the root disk from the native snapshot; refusing all formatting"
                .to_string(),
        ),
        _ => {}
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Evaluate whether a partition creation may target `disk`. The target must
/// be a whole disk (never a partition), not the root disk, not held, and no
/// partition on it may be mounted or active swap: modifying a partition
/// table while the disk is in use is refused.
pub fn assess_partition_create_target(
    snapshot: &StorageSafetySnapshot,
    disk: &str,
) -> TargetAssessment {
    let mut reasons: Vec<String> = Vec::new();
    let Some(device) = snapshot.devices.iter().find(|device| device.path == disk) else {
        reasons.push(format!(
            "target disk {disk} is not present in the block device inventory; its identity cannot be bound stably"
        ));
        return TargetAssessment::Refused(reasons);
    };
    if device.kind != "disk" {
        reasons.push(format!(
            "target {disk} is a {} device; partition creation requires a whole disk",
            device.kind
        ));
    }
    if !device.holders.is_empty() {
        reasons.push(format!(
            "target disk {disk} has holders ({}); in-use device relationships are protected",
            device.holders.join(", ")
        ));
    }
    // Root-disk refusal, fail-closed like formatting.
    match root_disk_name(snapshot) {
        Some(root_disk) if root_disk == device.name => {
            reasons.push(format!("target disk {disk} is the root disk"));
        }
        None => reasons.push(
            "unable to determine the root disk from the native snapshot; refusing all partition creation"
                .to_string(),
        ),
        _ => {}
    }
    // No partition on the target disk may be mounted or active swap.
    for other in &snapshot.devices {
        if other.kind == "part" && disk_name_of(&other.name) == device.name {
            if let Some(mount) = snapshot
                .mounts
                .iter()
                .find(|mount| mount.source == other.path)
            {
                reasons.push(format!(
                    "partition {} on the target disk is mounted at {}",
                    other.path, mount.target
                ));
            }
            if snapshot.swap_paths.iter().any(|path| path == &other.path) {
                reasons.push(format!(
                    "partition {} on the target disk is an active swap area",
                    other.path
                ));
            }
        }
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Extract the partition number from a partition device name
/// (`vdb1` -> 1, `nvme0n1p2` -> 2). Returns `None` when no numeric suffix
/// follows the disk name.
fn partition_number_of(name: &str) -> Option<u32> {
    let disk = disk_name_of(name);
    let suffix = name.strip_prefix(&disk)?;
    let digits = suffix.strip_prefix('p').unwrap_or(suffix);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Evaluate whether a partition deletion may target partition `number` on
/// `disk`. The disk-level protections are identical to partition creation
/// (whole disk, never the root disk, no holders, and no partition on the
/// disk mounted or active swap), and additionally the target partition
/// must exist and carry no holder relationships (for example an LVM or
/// LUKS member).
pub fn assess_partition_delete_target(
    snapshot: &StorageSafetySnapshot,
    disk: &str,
    number: u32,
) -> TargetAssessment {
    // Disk-level protections are identical to partition creation.
    if let TargetAssessment::Refused(reasons) = assess_partition_create_target(snapshot, disk) {
        return TargetAssessment::Refused(reasons);
    }
    let mut reasons: Vec<String> = Vec::new();
    let Some(device) = snapshot.devices.iter().find(|device| device.path == disk) else {
        // A missing disk was already refused by the creation assessment.
        return TargetAssessment::Allowed;
    };
    let Some(partition) = snapshot.devices.iter().find(|other| {
        other.kind == "part"
            && disk_name_of(&other.name) == device.name
            && partition_number_of(&other.name) == Some(number)
    }) else {
        reasons.push(format!(
            "partition {number} does not exist on target disk {disk}"
        ));
        return TargetAssessment::Refused(reasons);
    };
    if !partition.holders.is_empty() {
        reasons.push(format!(
            "target partition {} has holders ({}); in-use device relationships are protected",
            partition.path,
            partition.holders.join(", ")
        ));
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Evaluate whether a quota mutation may target the filesystem mounted at
/// `target`. The target must be a mount target present in the native
/// snapshot, mounted read-write, on a quota-supported filesystem (ext4 or
/// xfs per the M4-S5 scope), and never the root filesystem. Unknown targets
/// are refused fail-closed because their identity cannot be bound stably.
pub fn assess_quota_target(snapshot: &StorageSafetySnapshot, target: &str) -> TargetAssessment {
    let mut reasons: Vec<String> = Vec::new();
    let Some(mount) = snapshot.mounts.iter().find(|mount| mount.target == target) else {
        reasons.push(format!(
            "target {target} is not a mounted filesystem in the native snapshot; its identity cannot be bound stably"
        ));
        return TargetAssessment::Refused(reasons);
    };
    if target == "/" {
        reasons.push("the root filesystem is protected from quota mutation".to_string());
    }
    if mount.read_only {
        reasons.push(format!("target filesystem {target} is mounted read-only"));
    }
    if !matches!(mount.fstype.as_str(), "ext4" | "xfs") {
        reasons.push(format!(
            "target filesystem {target} has unsupported type {}; quota mutation supports ext4 and xfs only",
            mount.fstype
        ));
    }
    if reasons.is_empty() {
        TargetAssessment::Allowed
    } else {
        TargetAssessment::Refused(reasons)
    }
}

/// Revalidate a plan-time device binding against a fresh snapshot.
/// Returns a drift description when the bound identity no longer matches;
/// device names alone are never sufficient identity.
pub fn binding_drift(
    snapshot: &StorageSafetySnapshot,
    source: &str,
    expected_uuid: Option<&str>,
    expected_size_bytes: u64,
) -> Option<String> {
    let device = snapshot
        .devices
        .iter()
        .find(|device| device.path == source)?;
    if device.fs_uuid.as_deref() != expected_uuid {
        return Some(format!(
            "filesystem UUID of {source} changed since plan time (was {:?}, now {:?})",
            expected_uuid, device.fs_uuid
        ));
    }
    if device.size_bytes != expected_size_bytes {
        return Some(format!(
            "device size of {source} changed since plan time (was {expected_size_bytes}, now {})",
            device.size_bytes
        ));
    }
    None
}

/// A device disappeared entirely since plan time.
pub fn binding_device_missing(snapshot: &StorageSafetySnapshot, source: &str) -> bool {
    !snapshot.devices.iter().any(|device| device.path == source)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(path: &str, holders: &[&str]) -> DeviceIdentity {
        DeviceIdentity {
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            path: path.to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: Some("1234-5678".to_string()),
            filesystem: Some("ext4".to_string()),
            kind: "part".to_string(),
            holders: holders.iter().map(|holder| holder.to_string()).collect(),
        }
    }

    fn mount(source: &str, target: &str) -> MountEntry {
        MountEntry {
            source: source.to_string(),
            target: target.to_string(),
            fstype: "ext4".to_string(),
            read_only: false,
        }
    }

    fn snapshot() -> StorageSafetySnapshot {
        StorageSafetySnapshot {
            devices: vec![
                device("/dev/sda2", &[]),
                device("/dev/sda1", &[]),
                device("/dev/dm-2", &["cryptsetup"]),
                device("/dev/vdb1", &[]),
            ],
            mounts: vec![mount("/dev/sda2", "/"), mount("/dev/sda1", "/boot/efi")],
            swap_paths: vec!["/dev/dm-2".to_string()],
        }
    }

    #[test]
    fn allows_an_unbound_virtual_partition_at_a_free_target() {
        assert_eq!(
            assess_mount_target(&snapshot(), "/dev/vdb1", "/mnt/test"),
            TargetAssessment::Allowed
        );
    }

    #[test]
    fn refuses_root_filesystem_and_its_device() {
        for (source, target) in [("/dev/sda2", "/mnt/test"), ("/dev/vdb1", "/")] {
            let assessment = assess_mount_target(&snapshot(), source, target);
            assert!(
                matches!(assessment, TargetAssessment::Refused(_)),
                "{source} at {target} must be refused"
            );
        }
    }

    #[test]
    fn refuses_boot_and_efi_partitions() {
        for target in ["/mnt/test", "/boot", "/boot/efi"] {
            let source = if target == "/mnt/test" {
                "/dev/sda1"
            } else {
                "/dev/vdb1"
            };
            assert!(
                matches!(
                    assess_mount_target(&snapshot(), source, target),
                    TargetAssessment::Refused(_)
                ),
                "{source} at {target} must be refused"
            );
        }
    }

    #[test]
    fn refuses_active_swap_and_held_devices() {
        // /dev/dm-2 is both swap and held by cryptsetup.
        assert!(matches!(
            assess_mount_target(&snapshot(), "/dev/dm-2", "/mnt/test"),
            TargetAssessment::Refused(_)
        ));
        let mut held = snapshot();
        held.swap_paths.clear();
        assert!(matches!(
            assess_mount_target(&held, "/dev/dm-2", "/mnt/test"),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn refuses_unknown_devices_and_conflicting_mount_targets() {
        assert!(matches!(
            assess_mount_target(&snapshot(), "/dev/nonexistent", "/mnt/test"),
            TargetAssessment::Refused(_)
        ));
        let mut conflict = snapshot();
        conflict.mounts.push(mount("/dev/sda2", "/mnt/data"));
        assert!(matches!(
            assess_mount_target(&conflict, "/dev/vdb1", "/mnt/data"),
            TargetAssessment::Refused(_)
        ));
        // The same source already mounted at the target is not a conflict.
        let mut same = snapshot();
        same.mounts.push(mount("/dev/vdb1", "/mnt/data"));
        assert_eq!(
            assess_mount_target(&same, "/dev/vdb1", "/mnt/data"),
            TargetAssessment::Allowed
        );
    }

    #[test]
    fn unmount_assessment_refuses_protected_and_unmounted_targets() {
        let mut snap = snapshot();
        snap.mounts.push(mount("/dev/vdb1", "/mnt/data"));
        assert_eq!(
            assess_unmount_target(&snap, "/dev/vdb1", "/mnt/data"),
            TargetAssessment::Allowed
        );
        // Root target and root device are refused.
        assert!(matches!(
            assess_unmount_target(&snap, "/dev/sda2", "/"),
            TargetAssessment::Refused(_)
        ));
        // Boot target is refused even for a non-boot source.
        assert!(matches!(
            assess_unmount_target(&snap, "/dev/vdb1", "/boot"),
            TargetAssessment::Refused(_)
        ));
        // Unmounted target is refused.
        assert!(matches!(
            assess_unmount_target(&snap, "/dev/vdb1", "/mnt/other"),
            TargetAssessment::Refused(_)
        ));
        // Swap-backed source is refused.
        snap.mounts.push(mount("/dev/dm-2", "/mnt/swap"));
        assert!(matches!(
            assess_unmount_target(&snap, "/dev/dm-2", "/mnt/swap"),
            TargetAssessment::Refused(_)
        ));
        // Held device is refused.
        let mut held = snapshot();
        held.mounts.push(mount("/dev/dm-2", "/mnt/held"));
        assert!(matches!(
            assess_unmount_target(&held, "/dev/dm-2", "/mnt/held"),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn fstab_assessment_refuses_protected_targets_and_sources() {
        let snap = snapshot();
        assert_eq!(
            assess_fstab_target(&snap, "/dev/vdb1", "/mnt/data", false),
            TargetAssessment::Allowed
        );
        assert!(matches!(
            assess_fstab_target(&snap, "/dev/vdb1", "/", false),
            TargetAssessment::Refused(_)
        ));
        assert!(matches!(
            assess_fstab_target(&snap, "/dev/sda2", "/mnt/data", false),
            TargetAssessment::Refused(_)
        ));
        assert!(matches!(
            assess_fstab_target(&snap, "/dev/dm-2", "/mnt/data", false),
            TargetAssessment::Refused(_)
        ));
        assert!(matches!(
            assess_fstab_target(&snap, "/dev/missing", "/mnt/data", false),
            TargetAssessment::Refused(_)
        ));
        // Removal refuses protected targets and root sources but allows an
        // ordinary entry removal.
        assert_eq!(
            assess_fstab_target(&snap, "/dev/vdb1", "/mnt/data", true),
            TargetAssessment::Allowed
        );
        assert!(matches!(
            assess_fstab_target(&snap, "/dev/vdb1", "/boot/efi", true),
            TargetAssessment::Refused(_)
        ));
        assert!(matches!(
            assess_fstab_target(&snap, "/dev/sda2", "/mnt/data", true),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn format_assessment_refuses_protected_in_use_and_unbound_targets() {
        let snap = snapshot();
        // An ordinary unmounted, unheld virtual partition may be formatted.
        assert_eq!(
            assess_format_target(&snap, "/dev/vdb1"),
            TargetAssessment::Allowed
        );
        // Root filesystem backing device.
        assert!(matches!(
            assess_format_target(&snap, "/dev/sda2"),
            TargetAssessment::Refused(_)
        ));
        // Boot/EFI partition.
        assert!(matches!(
            assess_format_target(&snap, "/dev/sda1"),
            TargetAssessment::Refused(_)
        ));
        // Active swap area (also held).
        assert!(matches!(
            assess_format_target(&snap, "/dev/dm-2"),
            TargetAssessment::Refused(_)
        ));
        // Whole disk is never a format target.
        let mut whole_disk = snap.clone();
        whole_disk.devices.push(DeviceIdentity {
            name: "vdc".to_string(),
            path: "/dev/vdc".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: None,
            filesystem: None,
            kind: "disk".to_string(),
            holders: vec![],
        });
        assert!(matches!(
            assess_format_target(&whole_disk, "/dev/vdc"),
            TargetAssessment::Refused(_)
        ));
        // Mounted target is refused even when not root/boot/swap.
        let mut mounted = snap.clone();
        mounted.mounts.push(mount("/dev/vdb1", "/mnt/data"));
        assert!(matches!(
            assess_format_target(&mounted, "/dev/vdb1"),
            TargetAssessment::Refused(_)
        ));
        // Held target is refused.
        let mut held = snap.clone();
        held.devices.iter_mut().for_each(|device| {
            if device.path == "/dev/vdb1" {
                device.holders = vec!["dm-9".to_string()];
            }
        });
        assert!(matches!(
            assess_format_target(&held, "/dev/vdb1"),
            TargetAssessment::Refused(_)
        ));
        // Unknown device cannot be bound stably.
        assert!(matches!(
            assess_format_target(&snap, "/dev/missing"),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn format_assessment_refuses_root_disk_siblings_and_fails_closed() {
        // /dev/sda1 is an ordinary unmounted partition, but it sits on the
        // root disk (root filesystem is /dev/sda2): formatting it must be
        // refused even without any boot mount entry.
        let mut snap = snapshot();
        snap.mounts.retain(|mount| mount.target != "/boot/efi");
        assert!(matches!(
            assess_format_target(&snap, "/dev/sda1"),
            TargetAssessment::Refused(_)
        ));
        // A device-mapper root resolves to its underlying disk through
        // holder links: dm-9 sits on vdb2, so vdb1 is a root-disk sibling.
        let mut lvm = snapshot();
        lvm.mounts.retain(|mount| mount.target != "/");
        lvm.mounts.push(mount("/dev/dm-9", "/"));
        lvm.devices.push(DeviceIdentity {
            name: "dm-9".to_string(),
            path: "/dev/dm-9".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: Some("lvm-uuid".to_string()),
            filesystem: Some("ext4".to_string()),
            kind: "crypt".to_string(),
            holders: vec![],
        });
        lvm.devices.push(DeviceIdentity {
            name: "vdb2".to_string(),
            path: "/dev/vdb2".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: None,
            filesystem: None,
            kind: "part".to_string(),
            holders: vec!["dm-9".to_string()],
        });
        assert!(matches!(
            assess_format_target(&lvm, "/dev/vdb1"),
            TargetAssessment::Refused(_)
        ));
        // Fail closed: when the root disk cannot be determined, every
        // format target is refused.
        let mut unknown_root = snapshot();
        unknown_root.mounts.retain(|mount| mount.target != "/");
        unknown_root
            .mounts
            .push(mount("/dev/not-in-inventory", "/"));
        assert!(matches!(
            assess_format_target(&unknown_root, "/dev/vdb1"),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn partition_create_assessment_refuses_protected_and_in_use_disks() {
        // A clean virtual disk with no mounted or swap partitions is allowed.
        let mut snap = snapshot();
        snap.devices.push(DeviceIdentity {
            name: "sda".to_string(),
            path: "/dev/sda".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: None,
            filesystem: None,
            kind: "disk".to_string(),
            holders: vec![],
        });
        snap.devices.push(DeviceIdentity {
            name: "vdb".to_string(),
            path: "/dev/vdb".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: None,
            filesystem: None,
            kind: "disk".to_string(),
            holders: vec![],
        });
        assert_eq!(
            assess_partition_create_target(&snap, "/dev/vdb"),
            TargetAssessment::Allowed
        );
        // A partition is never a valid target.
        assert!(matches!(
            assess_partition_create_target(&snap, "/dev/vdb1"),
            TargetAssessment::Refused(_)
        ));
        // The root disk is refused.
        assert!(matches!(
            assess_partition_create_target(&snap, "/dev/sda"),
            TargetAssessment::Refused(_)
        ));
        // Unknown disk cannot be bound stably.
        assert!(matches!(
            assess_partition_create_target(&snap, "/dev/missing"),
            TargetAssessment::Refused(_)
        ));
        // A held disk is refused.
        let mut held = snap.clone();
        held.devices.iter_mut().for_each(|device| {
            if device.path == "/dev/vdb" {
                device.holders = vec!["md0".to_string()];
            }
        });
        assert!(matches!(
            assess_partition_create_target(&held, "/dev/vdb"),
            TargetAssessment::Refused(_)
        ));
        // A disk with a mounted partition is refused.
        let mut mounted = snap.clone();
        mounted.devices.push(DeviceIdentity {
            name: "vdb1".to_string(),
            path: "/dev/vdb1".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: Some("data-uuid".to_string()),
            filesystem: Some("ext4".to_string()),
            kind: "part".to_string(),
            holders: vec![],
        });
        mounted.mounts.push(mount("/dev/vdb1", "/mnt/data"));
        assert!(matches!(
            assess_partition_create_target(&mounted, "/dev/vdb"),
            TargetAssessment::Refused(_)
        ));
        // A disk with an active swap partition is refused.
        let mut swap = snap.clone();
        swap.devices.push(DeviceIdentity {
            name: "vdb2".to_string(),
            path: "/dev/vdb2".to_string(),
            size_bytes: 1_073_741_824,
            fs_uuid: None,
            filesystem: Some("swap".to_string()),
            kind: "part".to_string(),
            holders: vec![],
        });
        swap.swap_paths.push("/dev/vdb2".to_string());
        assert!(matches!(
            assess_partition_create_target(&swap, "/dev/vdb"),
            TargetAssessment::Refused(_)
        ));
        // Fail closed when the root disk cannot be determined.
        let mut unknown_root = snap.clone();
        unknown_root.mounts.retain(|mount| mount.target != "/");
        unknown_root
            .mounts
            .push(mount("/dev/not-in-inventory", "/"));
        assert!(matches!(
            assess_partition_create_target(&unknown_root, "/dev/vdb"),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn partition_delete_assessment_refuses_protected_and_in_use_partitions() {
        let mut snap = snapshot();
        for name in ["sda", "vdb"] {
            snap.devices.push(DeviceIdentity {
                name: name.to_string(),
                path: format!("/dev/{name}"),
                size_bytes: 1_073_741_824,
                fs_uuid: None,
                filesystem: None,
                kind: "disk".to_string(),
                holders: vec![],
            });
        }
        // A clean unmounted partition on a non-root disk is allowed.
        assert_eq!(
            assess_partition_delete_target(&snap, "/dev/vdb", 1),
            TargetAssessment::Allowed
        );
        // A partition number that does not exist is refused.
        assert!(matches!(
            assess_partition_delete_target(&snap, "/dev/vdb", 7),
            TargetAssessment::Refused(_)
        ));
        // The root disk is refused.
        assert!(matches!(
            assess_partition_delete_target(&snap, "/dev/sda", 2),
            TargetAssessment::Refused(_)
        ));
        // Unknown disks and partition targets are refused.
        assert!(matches!(
            assess_partition_delete_target(&snap, "/dev/missing", 1),
            TargetAssessment::Refused(_)
        ));
        assert!(matches!(
            assess_partition_delete_target(&snap, "/dev/vdb1", 1),
            TargetAssessment::Refused(_)
        ));
        // A held target partition (for example an LVM or LUKS member) is
        // refused even when nothing is mounted.
        let mut held = snap.clone();
        held.devices.iter_mut().for_each(|device| {
            if device.path == "/dev/vdb1" {
                device.holders = vec!["vg0-lv0".to_string()];
            }
        });
        assert!(matches!(
            assess_partition_delete_target(&held, "/dev/vdb", 1),
            TargetAssessment::Refused(_)
        ));
        // A mounted or active-swap partition anywhere on the disk refuses
        // the deletion like partition creation does.
        let mut mounted = snap.clone();
        mounted.mounts.push(mount("/dev/vdb1", "/mnt/data"));
        assert!(matches!(
            assess_partition_delete_target(&mounted, "/dev/vdb", 1),
            TargetAssessment::Refused(_)
        ));
        let mut swap = snap.clone();
        swap.swap_paths.push("/dev/vdb1".to_string());
        assert!(matches!(
            assess_partition_delete_target(&swap, "/dev/vdb", 1),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn quota_assessment_refuses_root_read_only_unknown_and_unsupported_targets() {
        let snap = snapshot();
        // The root filesystem is protected.
        assert!(matches!(
            assess_quota_target(&snap, "/"),
            TargetAssessment::Refused(_)
        ));
        // A mounted ext4 filesystem is allowed.
        assert_eq!(
            assess_quota_target(&snap, "/boot/efi"),
            TargetAssessment::Allowed
        );
        // Unknown targets are refused fail-closed.
        assert!(matches!(
            assess_quota_target(&snap, "/mnt/nonexistent"),
            TargetAssessment::Refused(_)
        ));
        // A read-only mount is refused.
        let mut ro = snapshot();
        ro.mounts.iter_mut().for_each(|mount| {
            if mount.target == "/boot/efi" {
                mount.read_only = true;
            }
        });
        assert!(matches!(
            assess_quota_target(&ro, "/boot/efi"),
            TargetAssessment::Refused(_)
        ));
        // An unsupported filesystem type is refused.
        let mut vfat = snapshot();
        vfat.mounts.iter_mut().for_each(|mount| {
            if mount.target == "/boot/efi" {
                mount.fstype = "vfat".to_string();
            }
        });
        assert!(matches!(
            assess_quota_target(&vfat, "/boot/efi"),
            TargetAssessment::Refused(_)
        ));
    }

    #[test]
    fn binding_drift_detects_uuid_size_and_disappearance() {
        let snap = snapshot();
        assert_eq!(
            binding_drift(&snap, "/dev/vdb1", Some("1234-5678"), 1_073_741_824),
            None
        );
        assert!(binding_drift(&snap, "/dev/vdb1", Some("9999-0000"), 1_073_741_824).is_some());
        assert!(binding_drift(&snap, "/dev/vdb1", Some("1234-5678"), 42).is_some());
        assert!(!binding_device_missing(&snap, "/dev/vdb1"));
        assert!(binding_device_missing(&snap, "/dev/gone"));
    }
}
