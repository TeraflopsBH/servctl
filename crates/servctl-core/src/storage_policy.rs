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
