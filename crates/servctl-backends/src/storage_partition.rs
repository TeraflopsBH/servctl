//! M4-S4 increments 2/3: `storage.partition.create` and
//! `storage.partition.delete` (partition table mutations via sfdisk).
//!
//! Implements the owner-approved ADR-0011 protected storage target policy
//! through the shared core policy (`servctl_core::storage_policy`): the
//! target must be a whole disk, never the root disk, never held, and no
//! partition on it may be mounted or active swap. Every plan binds the
//! disk by path + size + partition table digest + dump digest and
//! revalidates them immediately before the native action (`stale_plan` on
//! any table change).
//!
//! Partition-table operations are recoverable under ADR-0016: before the
//! first native action the previous partition table is captured as an
//! `sfdisk --dump` script and stored as schema-1 file-centric recovery
//! material (digest-verified into the operation journal); on failure the
//! previous table is automatically restored through sfdisk and verified by
//! readback. Restoring a previously blank (untabled) disk is not automatic
//! and ends truthfully as `recovery_required`.
//!
//! Apply is default-closed: it requires the `storage-apply-test` Cargo
//! feature, the disposable M4-N5 VM identity (DMI product UUID), and a
//! virtio (`vd*`) or loop device as disposable virtual media. Normal builds
//! and packages refuse every storage mutation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use servctl_core::storage_policy::{
    StorageSafetySnapshot, TargetAssessment, assess_partition_create_target,
    assess_partition_delete_target,
};
use servctl_core::{
    ApplyOutcome, BackendDescriptor, Capability, ErrorCode, ExecutionContext, MutationBackend,
    OperationPlan, PlannedChange, PrivilegeLevel, ReadContext, RecoveryMaterial, RecoveryMode,
    RecoveryOutcome, RecoveryPolicy, RecoveryResource, ServctlError, StateFingerprint,
    Verification, VerificationPolicy, VerificationStatus,
};

use crate::command::{CommandOutput, CommandRequest};
use crate::storage_mutation::{
    StorageMutationBackend, compute_request_digest, digest_bytes, validate_device_path,
};

const SFDISK_COMMAND: &str = "/usr/sbin/sfdisk";
const MAX_SFDISK_OUTPUT_BYTES: usize = 1024 * 1024;
const DEFAULT_RECOVERY_ROOT: &str = "/var/lib/servctl/operations";
pub const STORAGE_PARTITION_CREATE_OPERATION: &str = "storage.partition.create";
pub const STORAGE_PARTITION_DELETE_OPERATION: &str = "storage.partition.delete";

/// One partition entry from the sfdisk JSON dump.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PartitionEntry {
    node: String,
    number: u32,
    start: u64,
    size: u64,
    type_id: String,
}

/// Partition table state of one disk, bound by a plan. An empty label
/// marks a disk without a recognized partition table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PartitionTable {
    label: String,
    disk_id: Option<String>,
    sectors: u64,
    partitions: Vec<PartitionEntry>,
}

impl PartitionTable {
    /// Canonical identity for binding and verification: the disk size in
    /// sectors plus the exact partition set. Label and disk ID are excluded
    /// because a blank disk gets a freshly generated label and ID at first
    /// partition creation; full-text drift (including the label ID) is
    /// covered separately by the bound dump digest.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut text = format!("sectors={}\n", self.sectors);
        for partition in &self.partitions {
            text.push_str(&format!(
                "{},{},{},{}\n",
                partition.node, partition.start, partition.size, partition.type_id
            ));
        }
        text.into_bytes()
    }

    fn digest(&self) -> String {
        digest_bytes(&self.canonical_bytes())
    }

    fn fingerprint(&self, disk: &str) -> StateFingerprint {
        StateFingerprint {
            resource_key: disk.to_string(),
            digest: self.digest(),
        }
    }

    /// Parse canonical binding bytes back into a partition table. Label and
    /// disk ID are not part of the canonical identity and are left unknown;
    /// the restore script carries the current label instead.
    fn parse_canonical(bytes: &[u8]) -> Result<PartitionTable, ServctlError> {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            ServctlError::new(
                ErrorCode::StateCorrupt,
                "recovery material is not valid UTF-8",
            )
        })?;
        let mut lines = text.lines();
        let sectors = lines
            .next()
            .and_then(|line| line.strip_prefix("sectors="))
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    "recovery material is missing the sector count",
                )
            })?;
        let mut partitions = Vec::new();
        for line in lines {
            let mut fields = line.split(',');
            let node = fields.next().unwrap_or_default().to_string();
            let start = fields
                .next()
                .and_then(|value| value.parse().ok())
                .ok_or_else(malformed_partition_entry)?;
            let size = fields
                .next()
                .and_then(|value| value.parse().ok())
                .ok_or_else(malformed_partition_entry)?;
            let type_id = fields.next().unwrap_or_default().to_string();
            if node.is_empty() || !valid_partition_type(&type_id) || fields.next().is_some() {
                return Err(malformed_partition_entry());
            }
            partitions.push(PartitionEntry {
                number: partition_number(&node).unwrap_or(0),
                node,
                start,
                size,
                type_id,
            });
        }
        partitions.sort_by_key(|partition| partition.start);
        Ok(PartitionTable {
            label: String::new(),
            disk_id: None,
            sectors,
            partitions,
        })
    }
}

fn malformed_partition_entry() -> ServctlError {
    ServctlError::new(
        ErrorCode::StateCorrupt,
        "recovery material contains a malformed partition entry",
    )
}

/// sfdisk script header preserving the disk label and disk ID; a blank
/// disk gets a fresh DOS label. Shared by the create and delete scripts.
fn script_header(table: &PartitionTable) -> String {
    let mut script = String::new();
    if table.label.is_empty() {
        script.push_str("label: dos\n");
    } else {
        script.push_str(&format!("label: {}\n", table.label));
    }
    if let Some(disk_id) = &table.disk_id {
        script.push_str(&format!("label-id: {disk_id}\n"));
    }
    script.push_str("unit: sectors\n");
    script
}

/// Build the sfdisk script that restores the original partition set. The
/// label and disk ID come from the current table: partition creation
/// preserves them on an existing table, so they still hold the original
/// values and the restore is exact. A blank current label (the disk was
/// wiped since the failed operation) omits the directives and lets sfdisk
/// create a fresh label.
fn restore_script(original: &PartitionTable, current: &PartitionTable) -> String {
    let mut script = String::new();
    if !current.label.is_empty() {
        script.push_str(&format!("label: {}\n", current.label));
        if let Some(disk_id) = &current.disk_id {
            script.push_str(&format!("label-id: {disk_id}\n"));
        }
    }
    script.push_str("unit: sectors\n");
    for partition in &original.partitions {
        script.push_str(&format!(
            "{} : start={}, size={}, type={}\n",
            partition.node, partition.start, partition.size, partition.type_id
        ));
    }
    script
}

#[derive(Debug, Deserialize)]
struct SfdiskDump {
    partitiontable: SfdiskTableJson,
}

#[derive(Debug, Deserialize)]
struct SfdiskTableJson {
    label: String,
    id: Option<String>,
    sectorsize: Option<u64>,
    partitions: Option<Vec<SfdiskPartitionJson>>,
}

#[derive(Debug, Deserialize)]
struct SfdiskPartitionJson {
    node: String,
    start: u64,
    size: u64,
    #[serde(rename = "type")]
    type_id: String,
}

/// Derive the partition number from a partition node name (`vdb3` -> 3,
/// `nvme0n1p2` -> 2).
fn partition_number(node: &str) -> Option<u32> {
    let digits: String = node
        .chars()
        .rev()
        .take_while(|character| character.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.chars().rev().collect::<String>().parse().ok()
}

/// Derive the full node name for a new partition number on a disk
/// (`/dev/vdb` + 3 -> `/dev/vdb3`, `/dev/nvme0n1` + 2 -> `/dev/nvme0n1p2`).
fn partition_node_name(device: &str, number: u32) -> String {
    if device
        .chars()
        .last()
        .is_some_and(|character| character.is_ascii_digit())
    {
        format!("{device}p{number}")
    } else {
        format!("{device}{number}")
    }
}

/// Smallest partition number not already used on the table (DOS labels
/// allow 1-4, GPT labels allow 1-128; the caller validates the range).
fn next_free_number(table: &PartitionTable) -> u32 {
    let used: Vec<u32> = table
        .partitions
        .iter()
        .map(|partition| partition.number)
        .collect();
    (1..=128).find(|number| !used.contains(number)).unwrap_or(0)
}

/// Validate a partition type identifier for script safety: ASCII
/// alphanumeric only (sfdisk type IDs such as `83`, `82`, `fd`, `7`).
fn valid_partition_type(type_id: &str) -> bool {
    !type_id.is_empty()
        && type_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
}

/// Find the first free range of `size` sectors at or after `minimum_start`
/// that does not overlap any existing partition and fits the disk.
fn first_fit(table: &PartitionTable, size: u64, minimum_start: u64) -> Option<u64> {
    let mut candidate = minimum_start;
    for partition in &table.partitions {
        if candidate + size <= partition.start {
            return (candidate + size <= table.sectors).then_some(candidate);
        }
        candidate = candidate.max(partition.start + partition.size);
    }
    (candidate + size <= table.sectors).then_some(candidate)
}

/// Check that `[start, start + size)` does not overlap any existing
/// partition and fits within the disk.
fn range_is_free(table: &PartitionTable, start: u64, size: u64) -> bool {
    if start == 0 || start + size > table.sectors {
        return false;
    }
    !table
        .partitions
        .iter()
        .any(|partition| start < partition.start + partition.size && partition.start < start + size)
}

/// Whether an identical partition (same start, size, and type) already
/// exists, making the requested creation a truthful no_change.
fn identical_partition_exists(
    table: &PartitionTable,
    start: u64,
    size: u64,
    type_id: &str,
) -> bool {
    table.partitions.iter().any(|partition| {
        partition.start == start && partition.size == size && partition.type_id == type_id
    })
}

/// A validated partition creation plan with its typed parameters.
struct ValidatedCreatePlan {
    device: String,
    size_sectors: u64,
    start: u64,
    type_id: String,
}

struct ValidatedDeletePlan {
    device: String,
    partition_number: u32,
}

/// A validated partition mutation plan: creation or deletion.
enum ValidatedPartitionPlan {
    Create(ValidatedCreatePlan),
    Delete(ValidatedDeletePlan),
}

impl ValidatedPartitionPlan {
    fn device(&self) -> &str {
        match self {
            ValidatedPartitionPlan::Create(validated) => &validated.device,
            ValidatedPartitionPlan::Delete(validated) => &validated.device,
        }
    }
}

pub struct StoragePartitionBackend {
    /// Shared read-only snapshot, identity, and apply-gate helpers.
    snapshots: StorageMutationBackend,
    recovery_root: PathBuf,
}

impl Default for StoragePartitionBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl StoragePartitionBackend {
    pub fn new() -> Self {
        Self {
            snapshots: StorageMutationBackend::new(),
            recovery_root: PathBuf::from(DEFAULT_RECOVERY_ROOT),
        }
    }

    pub fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            id: "storage-partition-mutation",
            version: "0.1.0",
            description: "ADR-0011 protected partition table mutations with canonical table file recovery",
            operations: vec![
                STORAGE_PARTITION_CREATE_OPERATION,
                STORAGE_PARTITION_DELETE_OPERATION,
            ],
            resource_ownership: vec!["storage"],
            native_prerequisites: vec![
                SFDISK_COMMAND,
                "/proc/self/mountinfo",
                "/proc/swaps",
                "/sys/class/block",
            ],
            lock_scope: "host-wide-servctl-mutation",
            recovery: "canonical-table-file-recovery",
            interrupt_policy: "bounded-native-command; digest-verified-recovery-material",
        }
    }

    #[cfg(test)]
    fn with_roots(
        runner: Box<dyn crate::command::CommandRunner>,
        root: PathBuf,
        recovery_root: PathBuf,
    ) -> Self {
        Self {
            snapshots: StorageMutationBackend::with_runner_and_root(runner, root),
            recovery_root,
        }
    }

    /// Current partition table of a disk from the sfdisk JSON dump. A disk
    /// without a recognized partition table yields an empty table.
    fn read_table(&self, disk: &str, disk_size_bytes: u64) -> Result<PartitionTable, ServctlError> {
        let output = self.snapshots.runner.run(CommandRequest {
            program: PathBuf::from(SFDISK_COMMAND),
            args: vec!["--json".to_string(), disk.to_string()],
            max_output_bytes: MAX_SFDISK_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            if output
                .stderr
                .contains("does not contain a recognized partition table")
            {
                return Ok(PartitionTable {
                    label: String::new(),
                    disk_id: None,
                    sectors: disk_size_bytes / 512,
                    partitions: Vec::new(),
                });
            }
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("sfdisk JSON dump failed: {}", output.stderr.trim()),
            ));
        }
        let dump: SfdiskDump =
            serde_json::from_slice(output.stdout.as_bytes()).map_err(|error| {
                ServctlError::new(
                    ErrorCode::StateCorrupt,
                    format!("unable to parse sfdisk JSON output: {error}"),
                )
            })?;
        let table = dump.partitiontable;
        // sfdisk's JSON dump carries the sector size but not the disk
        // sector count; the count comes from the bound device size.
        let sector_size = table.sectorsize.unwrap_or(512);
        if sector_size == 0 || disk_size_bytes % sector_size != 0 {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "device size is not a multiple of the disk sector size",
            ));
        }
        let mut partitions: Vec<PartitionEntry> = table
            .partitions
            .unwrap_or_default()
            .into_iter()
            .map(|partition| PartitionEntry {
                number: partition_number(&partition.node).unwrap_or(0),
                node: partition.node,
                start: partition.start,
                size: partition.size,
                type_id: partition.type_id,
            })
            .collect();
        partitions.sort_by_key(|partition| partition.start);
        Ok(PartitionTable {
            label: table.label,
            disk_id: table.id,
            sectors: disk_size_bytes / sector_size,
            partitions,
        })
    }

    /// Current sfdisk dump script of a disk (the recovery material). A disk
    /// without a recognized partition table yields an empty script.
    fn read_dump(&self, disk: &str) -> Result<String, ServctlError> {
        let output = self.snapshots.runner.run(CommandRequest {
            program: PathBuf::from(SFDISK_COMMAND),
            args: vec!["--dump".to_string(), disk.to_string()],
            max_output_bytes: MAX_SFDISK_OUTPUT_BYTES,
            timeout_seconds: 30,
        })?;
        if !output.success() {
            if output
                .stderr
                .contains("does not contain a recognized partition table")
            {
                return Ok(String::new());
            }
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("sfdisk dump failed: {}", output.stderr.trim()),
            ));
        }
        Ok(output.stdout)
    }

    /// Build the typed partition creation plan with the full binding.
    pub fn plan_create(
        &self,
        device: &str,
        size_bytes: u64,
        start_sector: Option<u64>,
        partition_type: Option<&str>,
    ) -> Result<OperationPlan, ServctlError> {
        validate_device_path(device)?;
        if size_bytes == 0 || size_bytes % 512 != 0 {
            return Err(ServctlError::invalid_input(
                "partition size must be a positive multiple of 512 bytes",
            ));
        }
        let size_sectors = size_bytes / 512;
        let partition_type = partition_type.unwrap_or("83");
        if !valid_partition_type(partition_type) {
            return Err(ServctlError::invalid_input(
                "partition type must be a non-empty ASCII alphanumeric identifier",
            ));
        }
        let snapshot = self.snapshots.safety_snapshot()?;
        match assess_partition_create_target(&snapshot, device) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let disk = snapshot
            .devices
            .iter()
            .find(|entry| entry.path == device)
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        let table = self.read_table(device, disk.size_bytes)?;
        let start = match start_sector {
            Some(start) => {
                let identical =
                    identical_partition_exists(&table, start, size_sectors, partition_type);
                if !identical && !range_is_free(&table, start, size_sectors) {
                    return Err(ServctlError::invalid_input(format!(
                        "requested partition range at sector {start} overlaps an existing partition or exceeds the disk"
                    )));
                }
                start
            }
            None => first_fit(&table, size_sectors, 2048).ok_or_else(|| {
                ServctlError::invalid_input(
                    "no free space large enough for the requested partition on this disk",
                )
            })?,
        };
        let number = next_free_number(&table);
        if number == 0 {
            return Err(ServctlError::invalid_input(
                "no free partition number remains on this disk label",
            ));
        }
        let node = partition_node_name(device, number);
        let mut desired = table.clone();
        if !identical_partition_exists(&table, start, size_sectors, partition_type) {
            desired.partitions.push(PartitionEntry {
                node,
                number,
                start,
                size: size_sectors,
                type_id: partition_type.to_string(),
            });
            desired.partitions.sort_by_key(|partition| partition.start);
        }
        let dump = self.read_dump(device)?;
        let parameters = BTreeMap::from([
            ("device".to_string(), device.to_string()),
            ("size_bytes".to_string(), size_bytes.to_string()),
            ("start_sector".to_string(), start.to_string()),
            ("type".to_string(), partition_type.to_string()),
            ("disk_size".to_string(), disk.size_bytes.to_string()),
            ("table_digest".to_string(), table.digest()),
            ("dump_digest".to_string(), digest_bytes(dump.as_bytes())),
        ]);
        let request_digest =
            compute_request_digest(STORAGE_PARTITION_CREATE_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: STORAGE_PARTITION_CREATE_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: device.to_string(),
                action: "partition.create".to_string(),
                before_digest: table.digest(),
                after_digest: desired.digest(),
                summary: format!(
                    "create partition {start}+{size_sectors}s type {partition_type} on {device} with explicit destructive confirmation; sfdisk-dump recovery restores the previous partition table on failure"
                ),
            }],
            resource_keys: vec![device.to_string()],
            preconditions: vec![table.fingerprint(device)],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("create partition on {device}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    /// Plan one M4-S4 partition deletion under the ADR-0011
    /// protected-target policy and the ADR-0016 file recovery policy.
    pub fn plan_delete(&self, device: &str, partition: u32) -> Result<OperationPlan, ServctlError> {
        validate_device_path(device)?;
        if !(1..=128).contains(&partition) {
            return Err(ServctlError::invalid_input(
                "partition number must be in the range 1-128",
            ));
        }
        let snapshot = self.snapshots.safety_snapshot()?;
        match assess_partition_delete_target(&snapshot, device, partition) {
            TargetAssessment::Allowed => {}
            TargetAssessment::Refused(reasons) => {
                return Err(ServctlError::invalid_input(
                    TargetAssessment::refusal_message(&reasons),
                ));
            }
        }
        let disk = snapshot
            .devices
            .iter()
            .find(|entry| entry.path == device)
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        let table = self.read_table(device, disk.size_bytes)?;
        if !table
            .partitions
            .iter()
            .any(|entry| entry.number == partition)
        {
            return Err(ServctlError::invalid_input(format!(
                "partition {partition} does not exist on {device}"
            )));
        }
        let mut desired = table.clone();
        desired.partitions.retain(|entry| entry.number != partition);
        let dump = self.read_dump(device)?;
        let parameters = BTreeMap::from([
            ("device".to_string(), device.to_string()),
            ("partition".to_string(), partition.to_string()),
            ("disk_size".to_string(), disk.size_bytes.to_string()),
            ("table_digest".to_string(), table.digest()),
            ("dump_digest".to_string(), digest_bytes(dump.as_bytes())),
        ]);
        let request_digest =
            compute_request_digest(STORAGE_PARTITION_DELETE_OPERATION, &parameters)?;
        OperationPlan {
            schema_version: 1,
            operation_id: servctl_core::OperationId::new(),
            operation_type: STORAGE_PARTITION_DELETE_OPERATION.to_string(),
            request_digest,
            parameters,
            recovery_of: None,
            changes: vec![PlannedChange {
                resource_key: device.to_string(),
                action: "partition.delete".to_string(),
                before_digest: table.digest(),
                after_digest: desired.digest(),
                summary: format!(
                    "delete partition {partition} on {device} with explicit destructive confirmation; canonical table recovery restores the previous partition table on failure"
                ),
            }],
            resource_keys: vec![device.to_string()],
            preconditions: vec![table.fingerprint(device)],
            capabilities: vec![Capability::StorageSet],
            required_privileges: PrivilegeLevel::RootOrSudo,
            risk: servctl_core::RiskClass::Recoverable,
            verification: VerificationPolicy::NativeReadback,
            recovery: RecoveryPolicy::RestorePreviousState,
            confirmation: servctl_core::ConfirmationPolicy::Destructive,
            summary: format!("delete partition {partition} on {device}"),
            plan_digest: String::new(),
        }
        .bind()
    }

    fn validate_plan(&self, plan: &OperationPlan) -> Result<ValidatedPartitionPlan, ServctlError> {
        plan.validate_mutation()?;
        plan.verify_digest()?;
        let get = |key: &str| {
            plan.parameters.get(key).cloned().ok_or_else(|| {
                ServctlError::invalid_input(format!(
                    "partition plan is missing the {key} parameter"
                ))
            })
        };
        let device = get("device")?;
        validate_device_path(&device)?;
        let disk_size: u64 = get("disk_size")?.parse().map_err(|_| {
            ServctlError::invalid_input("partition plan has an invalid disk_size binding")
        })?;
        let table_digest = get("table_digest")?;
        let dump_digest = get("dump_digest")?;
        let (expected_action, expected_parameters) = match plan.operation_type.as_str() {
            STORAGE_PARTITION_CREATE_OPERATION => ("partition.create", 7),
            STORAGE_PARTITION_DELETE_OPERATION => ("partition.delete", 5),
            _ => {
                return Err(ServctlError::invalid_input(
                    "storage partition backend received a different operation type",
                ));
            }
        };
        if plan.parameters.len() != expected_parameters
            || plan.request_digest
                != compute_request_digest(&plan.operation_type, &plan.parameters)?
        {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "partition request digest does not match typed parameters",
            ));
        }
        if plan.resource_keys != vec![device.clone()]
            || plan.preconditions.len() != 1
            || plan.preconditions[0].resource_key != device
            || plan.changes.len() != 1
            || plan.changes[0].resource_key != device
            || plan.changes[0].action != expected_action
        {
            return Err(ServctlError::invalid_input(
                "partition plan has unexpected resources or changes",
            ));
        }
        if plan.capabilities != vec![Capability::StorageSet]
            || plan.required_privileges != PrivilegeLevel::RootOrSudo
            || plan.risk != servctl_core::RiskClass::Recoverable
            || plan.verification != VerificationPolicy::NativeReadback
            || plan.recovery != RecoveryPolicy::RestorePreviousState
            || plan.confirmation != servctl_core::ConfirmationPolicy::Destructive
        {
            return Err(ServctlError::invalid_input(
                "partition plan has unsupported safety or recovery policy",
            ));
        }
        let _ = (disk_size, table_digest, dump_digest);
        match plan.operation_type.as_str() {
            STORAGE_PARTITION_CREATE_OPERATION => {
                let size_bytes: u64 = get("size_bytes")?.parse().map_err(|_| {
                    ServctlError::invalid_input("partition plan has an invalid size_bytes binding")
                })?;
                if size_bytes == 0 || size_bytes % 512 != 0 {
                    return Err(ServctlError::invalid_input(
                        "partition plan has an invalid size binding",
                    ));
                }
                let start: u64 = get("start_sector")?.parse().map_err(|_| {
                    ServctlError::invalid_input(
                        "partition plan has an invalid start_sector binding",
                    )
                })?;
                let type_id = get("type")?;
                if !valid_partition_type(&type_id) {
                    return Err(ServctlError::invalid_input(
                        "partition plan has an invalid type binding",
                    ));
                }
                Ok(ValidatedPartitionPlan::Create(ValidatedCreatePlan {
                    device,
                    size_sectors: size_bytes / 512,
                    start,
                    type_id,
                }))
            }
            _ => {
                let partition_number: u32 = get("partition")?.parse().map_err(|_| {
                    ServctlError::invalid_input(
                        "partition plan has an invalid partition number binding",
                    )
                })?;
                if !(1..=128).contains(&partition_number) {
                    return Err(ServctlError::invalid_input(
                        "partition plan has an invalid partition number binding",
                    ));
                }
                Ok(ValidatedPartitionPlan::Delete(ValidatedDeletePlan {
                    device,
                    partition_number,
                }))
            }
        }
    }

    /// Revalidate the plan-time binding, the protected-target policy, and
    /// the requested change against a fresh native snapshot. Returns the
    /// fresh partition table.
    fn revalidate(
        &self,
        plan: &OperationPlan,
        validated: &ValidatedPartitionPlan,
    ) -> Result<PartitionTable, ServctlError> {
        let snapshot: StorageSafetySnapshot = self.snapshots.safety_snapshot()?;
        let disk = snapshot
            .devices
            .iter()
            .find(|device| device.path == validated.device())
            .ok_or_else(|| {
                ServctlError::new(
                    ErrorCode::StalePlan,
                    format!(
                        "bound disk {} disappeared since plan time",
                        validated.device()
                    ),
                )
            })?;
        let expected_size: u64 = plan.parameters["disk_size"].parse().map_err(|_| {
            ServctlError::invalid_input("partition plan has an invalid disk_size binding")
        })?;
        if disk.size_bytes != expected_size {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "disk size of {} changed since plan time (was {expected_size}, now {})",
                    validated.device(),
                    disk.size_bytes
                ),
            ));
        }
        match validated {
            ValidatedPartitionPlan::Create(create) => {
                match assess_partition_create_target(&snapshot, &create.device) {
                    TargetAssessment::Allowed => {}
                    TargetAssessment::Refused(reasons) => {
                        return Err(ServctlError::invalid_input(
                            TargetAssessment::refusal_message(&reasons),
                        ));
                    }
                }
            }
            ValidatedPartitionPlan::Delete(delete) => {
                match assess_partition_delete_target(
                    &snapshot,
                    &delete.device,
                    delete.partition_number,
                ) {
                    TargetAssessment::Allowed => {}
                    TargetAssessment::Refused(reasons) => {
                        return Err(ServctlError::invalid_input(
                            TargetAssessment::refusal_message(&reasons),
                        ));
                    }
                }
            }
        }
        let table = self.read_table(validated.device(), disk.size_bytes)?;
        let expected_digest = &plan.parameters["table_digest"];
        if table.digest() != *expected_digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "partition table of {} changed since plan time",
                    validated.device()
                ),
            ));
        }
        // Full-text drift (including the disk label ID) is covered by the
        // bound dump digest.
        let dump = self.read_dump(validated.device())?;
        let expected_dump_digest = &plan.parameters["dump_digest"];
        if digest_bytes(dump.as_bytes()) != *expected_dump_digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                format!(
                    "partition table dump of {} changed since plan time",
                    validated.device()
                ),
            ));
        }
        if let ValidatedPartitionPlan::Create(create) = validated {
            if !identical_partition_exists(
                &table,
                create.start,
                create.size_sectors,
                &create.type_id,
            ) && !range_is_free(&table, create.start, create.size_sectors)
            {
                return Err(ServctlError::new(
                    ErrorCode::StalePlan,
                    "requested partition range is no longer free on the current partition table",
                ));
            }
        }
        Ok(table)
    }

    /// Build the sfdisk script that creates the planned partition while
    /// preserving every existing partition and the disk label ID.
    fn create_script(&self, validated: &ValidatedCreatePlan, table: &PartitionTable) -> String {
        let mut script = script_header(table);
        for partition in &table.partitions {
            script.push_str(&format!(
                "{} : start={}, size={}, type={}\n",
                partition.node, partition.start, partition.size, partition.type_id
            ));
        }
        let number = next_free_number(table);
        let node = partition_node_name(&validated.device, number);
        script.push_str(&format!(
            "{} : start={}, size={}, type={}\n",
            node, validated.start, validated.size_sectors, validated.type_id
        ));
        script
    }

    /// Build the sfdisk script that deletes one partition while preserving
    /// every other partition and the disk label ID.
    fn delete_script(&self, table: &PartitionTable, partition_number: u32) -> String {
        let mut script = script_header(table);
        for partition in &table.partitions {
            if partition.number == partition_number {
                continue;
            }
            script.push_str(&format!(
                "{} : start={}, size={}, type={}\n",
                partition.node, partition.start, partition.size, partition.type_id
            ));
        }
        script
    }

    fn run_sfdisk(
        &self,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<CommandOutput, ServctlError> {
        let request = CommandRequest {
            program: PathBuf::from(SFDISK_COMMAND),
            args: args.iter().map(|arg| arg.to_string()).collect(),
            max_output_bytes: MAX_SFDISK_OUTPUT_BYTES,
            timeout_seconds: 120,
        };
        match input {
            Some(input) => self.snapshots.runner.run_with_input(request, input),
            None => self.snapshots.runner.run(request),
        }
    }

    /// Read the durable recovery material copy from the operation journal
    /// and verify its digest against the bound table digest. The material is
    /// the canonical table binding bytes staged at plan time. The engine
    /// passes the linked recovery plan (a new operation ID) to recover(), so
    /// the material is read from the original operation's journal directory
    /// through the recovery_of reference.
    fn read_recovery_material(&self, plan: &OperationPlan) -> Result<Vec<u8>, ServctlError> {
        let expected = plan.parameters.get("table_digest").ok_or_else(|| {
            ServctlError::invalid_input("partition plan is missing the table_digest binding")
        })?;
        let owner = plan
            .recovery_of
            .clone()
            .unwrap_or_else(|| plan.operation_id.clone());
        let path = self
            .recovery_root
            .join(owner.as_str())
            .join("recovery/material/0000.bin");
        let bytes = std::fs::read(&path).map_err(|error| {
            ServctlError::new(
                ErrorCode::StateUnavailable,
                format!(
                    "unable to read recovery material {}: {error}",
                    path.display()
                ),
            )
        })?;
        if digest_bytes(&bytes) != *expected {
            return Err(ServctlError::new(
                ErrorCode::StateCorrupt,
                "durable recovery material digest does not match the plan",
            ));
        }
        Ok(bytes)
    }
}

impl MutationBackend for StoragePartitionBackend {
    fn inspect(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Vec<StateFingerprint>, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let snapshot = self.snapshots.safety_snapshot()?;
        let disk = snapshot
            .devices
            .iter()
            .find(|device| device.path == validated.device())
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        let table = self.read_table(validated.device(), disk.size_bytes)?;
        Ok(vec![table.fingerprint(validated.device())])
    }

    fn recovery_material(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<RecoveryMaterial, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let snapshot = self.snapshots.safety_snapshot()?;
        let disk = snapshot
            .devices
            .iter()
            .find(|device| device.path == validated.device())
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        let table = self.read_table(validated.device(), disk.size_bytes)?;
        if table.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current partition table does not match the approved plan preconditions",
            ));
        }
        // Stage the canonical table binding bytes as the recovery material.
        // Engine invariant (file_state validate_recovery_material): recovery
        // resources must match the plan preconditions 1:1 by resource key and
        // digest, so the staged content must hash to the precondition digest
        // — the canonical bytes, not the sfdisk dump text (which also covers
        // the label ID and can never equal the canonical digest).
        let content = table.canonical_bytes();
        let content_digest = digest_bytes(&content);
        // Materialize the canonical bytes as a temporary file for the engine
        // to copy and digest into the operation journal; apply removes it
        // once the copy exists. A blank disk stages its empty partition set
        // like any other table; recover() refuses an empty restore.
        let path = std::env::temp_dir().join(format!(
            "servctl-partition-table-{}.txt",
            plan.operation_id.as_str()
        ));
        std::fs::write(&path, &content).map_err(|error| {
            ServctlError::execution(format!("unable to write recovery staging file: {error}"))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let native_reference = path.to_string_lossy().into_owned();
        RecoveryMaterial::new(
            plan.operation_id.clone(),
            vec![RecoveryResource {
                resource_key: validated.device().to_string(),
                native_reference,
                content_digest,
            }],
        )
    }

    fn apply(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<ApplyOutcome, ServctlError> {
        let validated = self.validate_plan(plan)?;
        self.snapshots.require_apply_gate(validated.device())?;
        // The engine has copied the recovery material into the journal by
        // now; the staging file is no longer needed.
        let _ = std::fs::remove_file(std::env::temp_dir().join(format!(
            "servctl-partition-table-{}.txt",
            plan.operation_id.as_str()
        )));
        let table = self.revalidate(plan, &validated)?;
        if table.digest() != plan.preconditions[0].digest {
            return Err(ServctlError::new(
                ErrorCode::StalePlan,
                "current partition table does not match the approved plan preconditions",
            ));
        }
        let script = match &validated {
            ValidatedPartitionPlan::Create(create) => {
                // An identical partition already present is a truthful
                // no_change.
                if identical_partition_exists(
                    &table,
                    create.start,
                    create.size_sectors,
                    &create.type_id,
                ) {
                    return Ok(ApplyOutcome::NoChange);
                }
                self.create_script(create, &table)
            }
            ValidatedPartitionPlan::Delete(delete) => {
                self.delete_script(&table, delete.partition_number)
            }
        };
        let output = self.run_sfdisk(&[validated.device()], Some(script.as_bytes()))?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("native partition mutation failed: {}", output.stderr.trim()),
            ));
        }
        let snapshot = self.snapshots.safety_snapshot()?;
        let disk = snapshot
            .devices
            .iter()
            .find(|device| device.path == validated.device())
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        let after = self.read_table(validated.device(), disk.size_bytes)?;
        if after.digest() == plan.changes[0].after_digest {
            Ok(ApplyOutcome::Changed)
        } else {
            Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                "partition table readback does not match the requested mutation",
            ))
        }
    }

    fn verify(
        &mut self,
        plan: &OperationPlan,
        _context: &dyn ReadContext,
    ) -> Result<Verification, ServctlError> {
        let validated = self.validate_plan(plan)?;
        let snapshot = self.snapshots.safety_snapshot()?;
        let disk = snapshot
            .devices
            .iter()
            .find(|device| device.path == validated.device())
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        let table = self.read_table(validated.device(), disk.size_bytes)?;
        let status = if table.digest() == plan.changes[0].after_digest {
            VerificationStatus::Matches
        } else {
            VerificationStatus::Mismatch
        };
        Ok(Verification {
            status,
            fingerprints: vec![table.fingerprint(validated.device())],
        })
    }

    fn recover(
        &mut self,
        plan: &OperationPlan,
        _context: &mut ExecutionContext,
    ) -> Result<RecoveryOutcome, ServctlError> {
        let validated = self.validate_plan(plan)?;
        self.snapshots.require_apply_gate(validated.device())?;
        let material = self.read_recovery_material(plan)?;
        let original = PartitionTable::parse_canonical(&material)?;
        if original.partitions.is_empty() {
            // Restoring an empty partition set does not remove the label a
            // creation wrote onto a previously blank disk; recovery of a
            // blank original is operator-driven.
            return Err(ServctlError::unsupported(
                "automatic restore of an empty partition table is not supported; recovery is operator-driven",
            ));
        }
        let snapshot = self.snapshots.safety_snapshot()?;
        let disk = snapshot
            .devices
            .iter()
            .find(|device| device.path == validated.device())
            .ok_or_else(|| ServctlError::invalid_input("target disk is not present"))?;
        // Rebuild the restore script from the canonical partition set. The
        // current label and disk ID are carried over explicitly: partition
        // creation preserves them on an existing table, so they still hold
        // the original values, and omitting the directives would make
        // sfdisk generate a fresh disk identifier (verified against real
        // sfdisk in a Debian 13 container).
        let current = self.read_table(validated.device(), disk.size_bytes)?;
        let script = restore_script(&original, &current);
        let output = self.run_sfdisk(&[validated.device()], Some(script.as_bytes()))?;
        if !output.success() {
            return Err(ServctlError::new(
                ErrorCode::ExecutionFailed,
                format!("partition table restore failed: {}", output.stderr.trim()),
            ));
        }
        let restored = self.read_table(validated.device(), disk.size_bytes)?;
        if restored.digest() == plan.preconditions[0].digest {
            Ok(RecoveryOutcome::Restored(vec![
                restored.fingerprint(validated.device()),
            ]))
        } else {
            Ok(RecoveryOutcome::Failed)
        }
    }

    fn recovery_mode(&self) -> RecoveryMode {
        RecoveryMode::File
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::rc::Rc;

    use servctl_core::{ConfirmationPolicy, Principal, RiskClass};

    use super::*;
    use crate::command::CommandRunner;
    const TEST_VM_UUID: &str = "e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c";

    const LSBLK_JSON: &str = r#"{
        "blockdevices": [
            {"name":"sda","path":"/dev/sda","size":1000,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"sda2","path":"/dev/sda2","size":900,"ro":false,"type":"part","fstype":"ext4","uuid":"root-uuid","model":null,"rm":false}
             ]},
            {"name":"vdb","path":"/dev/vdb","size":268435456,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false,
             "children":[
                {"name":"vdb1","path":"/dev/vdb1","size":51200000,"ro":false,"type":"part","fstype":"ext4","uuid":"data-uuid","model":null,"rm":false}
             ]},
            {"name":"vdc","path":"/dev/vdc","size":268435456,"ro":false,"type":"disk","fstype":null,"uuid":null,"model":null,"rm":false}
        ]
    }"#;

    const MOUNTINFO: &str = "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n";
    const SWAPS: &str = "Filename\tType\tSize\tUsed\tPriority\n";

    type Part = (String, u64, u64, String);

    struct Fixture {
        root: PathBuf,
        recovery_root: PathBuf,
    }

    impl Fixture {
        fn new(uuid: &str) -> Self {
            let id = servctl_core::OperationId::new();
            let root = std::env::temp_dir().join(format!("servctl-partition-test-{}", id.as_str()));
            let recovery_root =
                std::env::temp_dir().join(format!("servctl-partition-recovery-{}", id.as_str()));
            fs::create_dir_all(root.join("proc/self")).unwrap();
            fs::create_dir_all(root.join("sys/class/dmi/id")).unwrap();
            fs::create_dir_all(&recovery_root).unwrap();
            fs::write(root.join("proc/self/mountinfo"), MOUNTINFO).unwrap();
            fs::write(root.join("proc/swaps"), SWAPS).unwrap();
            fs::write(root.join("sys/class/dmi/id/product_uuid"), uuid).unwrap();
            Self {
                root,
                recovery_root,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
            let _ = fs::remove_dir_all(&self.recovery_root);
        }
    }

    struct FakePartitionRunner {
        vdb_parts: RefCell<Vec<Part>>,
        vdc_parts: RefCell<Vec<Part>>,
        fail_sfdisk: Cell<bool>,
        calls: Rc<RefCell<Vec<String>>>,
    }

    impl FakePartitionRunner {
        fn new() -> Self {
            Self {
                vdb_parts: RefCell::new(vec![(
                    "/dev/vdb1".to_string(),
                    2048,
                    100000,
                    "83".to_string(),
                )]),
                vdc_parts: RefCell::new(Vec::new()),
                fail_sfdisk: Cell::new(false),
                calls: Rc::new(RefCell::new(Vec::new())),
            }
        }

        fn parts_for(&self, disk: &str) -> &RefCell<Vec<Part>> {
            if disk == "/dev/vdc" {
                &self.vdc_parts
            } else {
                &self.vdb_parts
            }
        }

        fn is_blank(&self, disk: &str) -> bool {
            self.parts_for(disk).borrow().is_empty()
        }

        fn json_for(&self, disk: &str) -> String {
            let parts = self.parts_for(disk).borrow();
            let entries: Vec<String> = parts
                .iter()
                .map(|(node, start, size, type_id)| {
                    format!(
                        "{{\"node\":\"{node}\",\"start\":{start},\"size\":{size},\"type\":\"{type_id}\"}}"
                    )
                })
                .collect();
            format!(
                "{{\"partitiontable\":{{\"label\":\"dos\",\"id\":\"0x12345678\",\"device\":\"{disk}\",\"unit\":\"sectors\",\"sectors\":524288,\"partitions\":[{}]}}}}",
                entries.join(",")
            )
        }

        fn dump_for(&self, disk: &str) -> String {
            let parts = self.parts_for(disk).borrow();
            let mut text =
                format!("label: dos\nlabel-id: 0x12345678\ndevice: {disk}\nunit: sectors\n");
            for (node, start, size, type_id) in parts.iter() {
                text.push_str(&format!(
                    "{node} : start={start}, size={size}, type={type_id}\n"
                ));
            }
            text
        }

        fn no_table_error(disk: &str) -> CommandOutput {
            CommandOutput {
                code: Some(1),
                signal: None,
                stdout: String::new(),
                stderr: format!("sfdisk: {disk}: does not contain a recognized partition table"),
            }
        }
    }

    impl CommandRunner for FakePartitionRunner {
        fn run(&self, request: CommandRequest) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(format!(
                "{} {}",
                request.program.display(),
                request.args.join(" ")
            ));
            let program = request.program.display().to_string();
            let ok = |stdout: &str| CommandOutput {
                code: Some(0),
                signal: None,
                stdout: stdout.to_string(),
                stderr: String::new(),
            };
            if program == "/usr/bin/lsblk" {
                return Ok(ok(LSBLK_JSON));
            }
            if program == SFDISK_COMMAND {
                let disk = request.args.last().cloned().unwrap_or_default();
                if request.args.iter().any(|arg| arg == "--json") {
                    if self.is_blank(&disk) {
                        return Ok(Self::no_table_error(&disk));
                    }
                    return Ok(ok(&self.json_for(&disk)));
                }
                if request.args.iter().any(|arg| arg == "--dump") {
                    if self.is_blank(&disk) {
                        return Ok(Self::no_table_error(&disk));
                    }
                    return Ok(ok(&self.dump_for(&disk)));
                }
            }
            Ok(ok(""))
        }

        fn run_with_input(
            &self,
            request: CommandRequest,
            input: &[u8],
        ) -> Result<CommandOutput, ServctlError> {
            self.calls.borrow_mut().push(format!(
                "{} {} <stdin>",
                request.program.display(),
                request.args.join(" ")
            ));
            if self.fail_sfdisk.get() {
                return Ok(CommandOutput {
                    code: Some(1),
                    signal: None,
                    stdout: String::new(),
                    stderr: "injected sfdisk failure".to_string(),
                });
            }
            let disk = request.args.last().cloned().unwrap_or_default();
            // Simulate sfdisk applying the script: the resulting table is
            // exactly the partition lines carried by the script.
            let text = String::from_utf8_lossy(input);
            let mut parts: Vec<Part> = Vec::new();
            for line in text.lines() {
                if let Some((node, rest)) = line.split_once(" : start=") {
                    let mut fields = rest.split(", size=");
                    let start: u64 = fields
                        .next()
                        .and_then(|value| value.trim().parse().ok())
                        .unwrap_or(0);
                    let mut fields = fields.next().unwrap_or("").split(", type=");
                    let size: u64 = fields
                        .next()
                        .and_then(|value| value.trim().parse().ok())
                        .unwrap_or(0);
                    let type_id = fields.next().unwrap_or("").trim().to_string();
                    parts.push((node.to_string(), start, size, type_id));
                }
            }
            *self.parts_for(&disk).borrow_mut() = parts;
            Ok(CommandOutput {
                code: Some(0),
                signal: None,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    fn make_backend(fixture: &Fixture, runner: FakePartitionRunner) -> StoragePartitionBackend {
        StoragePartitionBackend::with_roots(
            Box::new(runner),
            fixture.root.clone(),
            fixture.recovery_root.clone(),
        )
    }

    fn test_backend() -> (Fixture, StoragePartitionBackend) {
        let fixture = Fixture::new(TEST_VM_UUID);
        let backend = make_backend(&fixture, FakePartitionRunner::new());
        (fixture, backend)
    }

    fn execution_context() -> ExecutionContext {
        ExecutionContext::new(
            Principal::new(
                0,
                servctl_core::IdentityAttribution::Attributed("alice".to_string()),
                [Capability::StorageSet],
            ),
            "digest".to_string(),
            [Capability::StorageSet].into_iter().collect(),
        )
    }

    struct NullContext;

    impl ReadContext for NullContext {
        fn config(&self) -> &servctl_core::Config {
            unimplemented!()
        }
        fn system_info(&self) -> &dyn servctl_core::SystemInfoReader {
            unimplemented!()
        }
        fn package_status(&self) -> &dyn servctl_core::PackageStatusReader {
            unimplemented!()
        }
        fn services(&self) -> &dyn servctl_core::ServicesReader {
            unimplemented!()
        }
        fn accounts(&self) -> &dyn servctl_core::AccountsReader {
            unimplemented!()
        }
        fn network(&self) -> &dyn servctl_core::NetworkReader {
            unimplemented!()
        }
        fn storage(&self) -> &dyn servctl_core::StorageReader {
            unimplemented!()
        }
        fn require(&self, _capability: Capability) -> Result<(), ServctlError> {
            unimplemented!()
        }
    }

    #[test]
    fn plan_create_binds_table_identity_and_recovery_policy() {
        let (_fixture, backend) = test_backend();
        // 100 MiB = 204800 sectors; the first fit after vdb1 (end 102048).
        let plan = backend
            .plan_create("/dev/vdb", 104_857_600, None, None)
            .unwrap();
        assert_eq!(plan.operation_type, STORAGE_PARTITION_CREATE_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(plan.capabilities, vec![Capability::StorageSet]);
        assert_eq!(plan.parameters.get("device").unwrap(), "/dev/vdb");
        assert_eq!(plan.parameters.get("start_sector").unwrap(), "102048");
        assert_eq!(plan.parameters.get("type").unwrap(), "83");
        assert_eq!(plan.parameters.get("disk_size").unwrap(), "268435456");
        assert!(plan.parameters.contains_key("table_digest"));
        assert!(plan.parameters.contains_key("dump_digest"));
        assert_eq!(plan.changes[0].action, "partition.create");
        assert_ne!(
            plan.changes[0].before_digest, plan.changes[0].after_digest,
            "creation changes the partition table"
        );
        plan.verify_digest().unwrap();
    }

    #[test]
    fn plan_create_validates_parameters_and_refuses_protected_disks() {
        let (_fixture, backend) = test_backend();
        // Overlapping explicit range that is not an identical partition.
        assert!(
            backend
                .plan_create("/dev/vdb", 51_200_000, Some(4096), None)
                .is_err()
        );
        // Range beyond the disk.
        assert!(
            backend
                .plan_create("/dev/vdb", 104_857_600, Some(500000), None)
                .is_err()
        );
        // Size not a multiple of 512.
        assert!(backend.plan_create("/dev/vdb", 1000, None, None).is_err());
        // Unsafe partition type.
        assert!(
            backend
                .plan_create("/dev/vdb", 104_857_600, None, Some("83; rm"))
                .is_err()
        );
        // Root disk, partition target, and unknown disk are refused.
        for disk in ["/dev/sda", "/dev/vdb1", "/dev/missing"] {
            let error = backend
                .plan_create(disk, 104_857_600, None, None)
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput, "{disk}");
        }
    }

    #[test]
    fn plan_create_on_blank_disk_binds_empty_dump() {
        let (_fixture, backend) = test_backend();
        let plan = backend
            .plan_create("/dev/vdc", 104_857_600, None, None)
            .unwrap();
        assert_eq!(plan.parameters.get("start_sector").unwrap(), "2048");
        assert_eq!(
            plan.parameters.get("dump_digest").unwrap(),
            &digest_bytes(&[])
        );
    }

    #[test]
    fn apply_create_updates_table_and_verifies() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend
            .plan_create("/dev/vdb", 104_857_600, None, None)
            .unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
    }

    #[test]
    fn apply_create_is_no_change_for_identical_partition() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        // Exactly the existing vdb1: start 2048, 100000 sectors, type 83.
        let plan = backend
            .plan_create("/dev/vdb", 51_200_000, Some(2048), Some("83"))
            .unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::NoChange
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
    }

    #[test]
    fn apply_create_failure_is_truthful_mismatch() {
        let (fixture, _backend) = test_backend();
        let failing = FakePartitionRunner::new();
        failing.fail_sfdisk.set(true);
        let mut backend = make_backend(&fixture, failing);
        let plan = backend
            .plan_create("/dev/vdb", 104_857_600, None, None)
            .unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::ExecutionFailed);
        let verification = backend.verify(&plan, &NullContext).unwrap();
        assert_eq!(verification.status, VerificationStatus::Mismatch);
        assert_eq!(
            verification.fingerprints[0].digest, plan.preconditions[0].digest,
            "a failed creation leaves the bound table unchanged"
        );
    }

    #[test]
    fn apply_create_is_refused_outside_the_disposable_vm_identity() {
        let fixture = Fixture::new("not-the-test-vm");
        let mut backend = make_backend(&fixture, FakePartitionRunner::new());
        let plan = backend
            .plan_create("/dev/vdb", 104_857_600, None, None)
            .unwrap();
        let mut context = execution_context();
        let error = backend.apply(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn recovery_material_and_automatic_restore_roundtrip() {
        let (fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend
            .plan_create("/dev/vdb", 104_857_600, None, None)
            .unwrap();
        let material = backend.recovery_material(&plan, &NullContext).unwrap();
        assert_eq!(material.resources.len(), 1);
        let resource = &material.resources[0];
        assert_eq!(resource.resource_key, "/dev/vdb");
        // Engine invariant (file_state validate_recovery_material): the
        // recovery resource must match the plan precondition 1:1 by resource
        // key and digest.
        assert_eq!(resource.resource_key, plan.preconditions[0].resource_key);
        assert_eq!(resource.content_digest, plan.preconditions[0].digest);
        // The engine copies the staged canonical bytes into the journal;
        // simulate that copy at the durable recovery material path.
        let material_bytes = fs::read(&resource.native_reference).unwrap();
        assert_eq!(digest_bytes(&material_bytes), resource.content_digest);
        let material_dir = fixture
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material");
        fs::create_dir_all(&material_dir).unwrap();
        fs::write(material_dir.join("0000.bin"), &material_bytes).unwrap();
        // Apply the creation, then recover restores the original table.
        backend.apply(&plan, &mut context).unwrap();
        // The engine passes the linked recovery plan (a new operation ID
        // with recovery_of set) to recover(); the material must be read
        // from the original operation's journal directory.
        let mut recovery_plan = plan.clone();
        recovery_plan.operation_id = servctl_core::OperationId::new();
        recovery_plan.recovery_of = Some(plan.operation_id.clone());
        recovery_plan.plan_digest = String::new();
        recovery_plan = recovery_plan.bind().unwrap();
        let outcome = backend.recover(&recovery_plan, &mut context).unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints[0].digest, plan.preconditions[0].digest);
            }
            other => panic!("expected Restored, got {other:?}"),
        }
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Mismatch,
            "after restore the table no longer matches the desired creation"
        );
    }

    #[test]
    fn blank_disk_restore_is_truthfully_unsupported() {
        let (fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend
            .plan_create("/dev/vdc", 104_857_600, None, None)
            .unwrap();
        let material = backend.recovery_material(&plan, &NullContext).unwrap();
        // A blank disk still stages its canonical (empty partition set)
        // bytes so the engine invariant holds: the resource digest equals
        // the precondition digest.
        let resource = &material.resources[0];
        assert_eq!(resource.resource_key, plan.preconditions[0].resource_key);
        assert_eq!(resource.content_digest, plan.preconditions[0].digest);
        // Simulate the engine's material copy with the staged bytes.
        let material_bytes = fs::read(&resource.native_reference).unwrap();
        let material_dir = fixture
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material");
        fs::create_dir_all(&material_dir).unwrap();
        fs::write(material_dir.join("0000.bin"), &material_bytes).unwrap();
        backend.apply(&plan, &mut context).unwrap();
        let error = backend.recover(&plan, &mut context).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedBackend);
    }

    #[test]
    fn canonical_bytes_roundtrip_through_parse() {
        let (_fixture, backend) = test_backend();
        let snapshot = backend.snapshots.safety_snapshot().unwrap();
        let disk = snapshot
            .devices
            .iter()
            .find(|entry| entry.path == "/dev/vdb")
            .unwrap();
        let table = backend.read_table("/dev/vdb", disk.size_bytes).unwrap();
        let parsed = PartitionTable::parse_canonical(&table.canonical_bytes()).unwrap();
        assert_eq!(parsed.sectors, table.sectors);
        assert_eq!(parsed.partitions, table.partitions);
        assert_eq!(parsed.digest(), table.digest());
        // A blank disk roundtrips to an empty partition set.
        let blank = backend.read_table("/dev/vdc", disk.size_bytes).unwrap();
        let parsed_blank = PartitionTable::parse_canonical(&blank.canonical_bytes()).unwrap();
        assert!(parsed_blank.partitions.is_empty());
        assert_eq!(parsed_blank.digest(), blank.digest());
        // Malformed material is refused as state corruption.
        assert!(PartitionTable::parse_canonical(b"sectors=abc\n").is_err());
        assert!(PartitionTable::parse_canonical(b"sectors=10\n/dev/vdb1,xyz,5,83\n").is_err());
        assert!(PartitionTable::parse_canonical(b"sectors=10\n/dev/vdb1,1,5,83; rm\n").is_err());
    }

    #[test]
    fn restore_script_restores_partitions_and_preserves_label_id() {
        let (_fixture, backend) = test_backend();
        let snapshot = backend.snapshots.safety_snapshot().unwrap();
        let disk = snapshot
            .devices
            .iter()
            .find(|entry| entry.path == "/dev/vdb")
            .unwrap();
        let original = backend.read_table("/dev/vdb", disk.size_bytes).unwrap();
        let current = backend.read_table("/dev/vdb", disk.size_bytes).unwrap();
        let script = restore_script(&original, &current);
        // Label and disk ID are carried over so sfdisk does not generate a
        // fresh disk identifier; partition lines use full /dev/ node paths.
        assert!(script.contains("label: dos\n"));
        assert!(script.contains("label-id: 0x12345678\n"));
        assert!(script.contains("/dev/vdb1 : start=2048, size=100000, type=83\n"));
        // A blank current table omits the label directives.
        let blank_current = PartitionTable {
            label: String::new(),
            disk_id: None,
            sectors: original.sectors,
            partitions: Vec::new(),
        };
        let script = restore_script(&original, &blank_current);
        assert!(!script.contains("label"));
        assert!(script.contains("/dev/vdb1 : start=2048, size=100000, type=83\n"));
    }

    #[test]
    fn create_script_uses_full_device_nodes() {
        // Regression guard: sfdisk scripts must carry full /dev/ node
        // paths; a bare "vdb2" node is rejected by real sfdisk even though
        // a self-consistent fake runner would accept it.
        let (_fixture, backend) = test_backend();
        let plan = backend
            .plan_create("/dev/vdb", 104_857_600, None, None)
            .unwrap();
        let ValidatedPartitionPlan::Create(validated) = backend.validate_plan(&plan).unwrap()
        else {
            panic!("expected a create plan");
        };
        let snapshot = backend.snapshots.safety_snapshot().unwrap();
        let disk = snapshot
            .devices
            .iter()
            .find(|entry| entry.path == "/dev/vdb")
            .unwrap();
        let table = backend.read_table("/dev/vdb", disk.size_bytes).unwrap();
        let script = backend.create_script(&validated, &table);
        assert!(
            script.contains("/dev/vdb2 : start=102048"),
            "script must use full device node paths: {script}"
        );
    }

    #[test]
    fn descriptor_declares_both_partition_operations() {
        let descriptor = StoragePartitionBackend::descriptor();
        assert_eq!(
            descriptor.operations,
            vec![
                STORAGE_PARTITION_CREATE_OPERATION,
                STORAGE_PARTITION_DELETE_OPERATION
            ]
        );
        assert_eq!(descriptor.lock_scope, "host-wide-servctl-mutation");
    }

    #[test]
    fn plan_delete_binds_parameters_and_refuses_protected_targets() {
        let (_fixture, backend) = test_backend();
        let plan = backend.plan_delete("/dev/vdb", 1).unwrap();
        assert_eq!(plan.operation_type, STORAGE_PARTITION_DELETE_OPERATION);
        assert_eq!(plan.risk, RiskClass::Recoverable);
        assert_eq!(plan.confirmation, ConfirmationPolicy::Destructive);
        assert_eq!(plan.recovery, RecoveryPolicy::RestorePreviousState);
        assert_eq!(plan.changes[0].action, "partition.delete");
        assert_eq!(plan.parameters.len(), 5);
        assert_eq!(plan.parameters.get("device").unwrap(), "/dev/vdb");
        assert_eq!(plan.parameters.get("partition").unwrap(), "1");
        assert!(plan.parameters.contains_key("table_digest"));
        assert!(plan.parameters.contains_key("dump_digest"));
        assert_ne!(
            plan.changes[0].before_digest, plan.changes[0].after_digest,
            "deletion changes the partition table"
        );
        plan.verify_digest().unwrap();
        // Root disk, partition target, and unknown disk are refused.
        for (disk, part) in [("/dev/sda", 2), ("/dev/vdb1", 1), ("/dev/missing", 1)] {
            assert!(backend.plan_delete(disk, part).is_err(), "{disk}");
        }
        // A partition number that does not exist is refused.
        assert!(backend.plan_delete("/dev/vdb", 7).is_err());
        // Out-of-range partition numbers are refused.
        assert!(backend.plan_delete("/dev/vdb", 0).is_err());
        assert!(backend.plan_delete("/dev/vdb", 129).is_err());
    }

    #[test]
    fn plan_delete_refuses_a_disk_with_mounted_partitions() {
        let (fixture, backend) = test_backend();
        // Mount the existing vdb1 partition: the disk is then in use and
        // table modification is refused like partition creation.
        fs::write(
            fixture.root.join("proc/self/mountinfo"),
            "30 33 0:8 / / rw,relatime - ext4 /dev/sda2 rw\n31 33 0:8 / /mnt/data rw,relatime - ext4 /dev/vdb1 rw\n",
        )
        .unwrap();
        let error = backend.plan_delete("/dev/vdb", 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn apply_delete_removes_partition_and_verifies() {
        let (_fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend.plan_delete("/dev/vdb", 1).unwrap();
        assert_eq!(
            backend.apply(&plan, &mut context).unwrap(),
            ApplyOutcome::Changed
        );
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Matches
        );
    }

    #[test]
    fn delete_recovery_roundtrip_restores_the_partition() {
        let (fixture, mut backend) = test_backend();
        let mut context = execution_context();
        let plan = backend.plan_delete("/dev/vdb", 1).unwrap();
        let material = backend.recovery_material(&plan, &NullContext).unwrap();
        let resource = &material.resources[0];
        // Engine invariant: the material matches the plan preconditions.
        assert_eq!(resource.resource_key, plan.preconditions[0].resource_key);
        assert_eq!(resource.content_digest, plan.preconditions[0].digest);
        // The engine copies the staged canonical bytes into the journal;
        // simulate that copy at the durable recovery material path.
        let material_bytes = fs::read(&resource.native_reference).unwrap();
        let material_dir = fixture
            .recovery_root
            .join(plan.operation_id.as_str())
            .join("recovery/material");
        fs::create_dir_all(&material_dir).unwrap();
        fs::write(material_dir.join("0000.bin"), &material_bytes).unwrap();
        // Apply the deletion, then recover through a linked recovery plan
        // (a new operation ID with recovery_of set).
        backend.apply(&plan, &mut context).unwrap();
        let mut recovery_plan = plan.clone();
        recovery_plan.operation_id = servctl_core::OperationId::new();
        recovery_plan.recovery_of = Some(plan.operation_id.clone());
        recovery_plan.plan_digest = String::new();
        recovery_plan = recovery_plan.bind().unwrap();
        let outcome = backend.recover(&recovery_plan, &mut context).unwrap();
        match outcome {
            RecoveryOutcome::Restored(fingerprints) => {
                assert_eq!(fingerprints[0].digest, plan.preconditions[0].digest);
            }
            other => panic!("expected Restored, got {other:?}"),
        }
        // The deleted partition is back: verification no longer matches
        // the deletion's desired state.
        assert_eq!(
            backend.verify(&plan, &NullContext).unwrap().status,
            VerificationStatus::Mismatch,
            "after restore the table no longer matches the desired deletion"
        );
    }

    #[test]
    fn delete_script_preserves_label_id_and_full_device_nodes() {
        let (_fixture, backend) = test_backend();
        let table = PartitionTable {
            label: "dos".to_string(),
            disk_id: Some("0x12345678".to_string()),
            sectors: 524288,
            partitions: vec![
                PartitionEntry {
                    number: 1,
                    node: "/dev/vdb1".to_string(),
                    start: 2048,
                    size: 100000,
                    type_id: "83".to_string(),
                },
                PartitionEntry {
                    number: 2,
                    node: "/dev/vdb2".to_string(),
                    start: 102048,
                    size: 50000,
                    type_id: "83".to_string(),
                },
            ],
        };
        let script = backend.delete_script(&table, 2);
        assert!(script.contains("label: dos\n"));
        assert!(script.contains("label-id: 0x12345678\n"));
        assert!(script.contains("/dev/vdb1 : start=2048, size=100000, type=83\n"));
        assert!(
            !script.contains("/dev/vdb2"),
            "the deleted partition must not appear in the script: {script}"
        );
    }
}
