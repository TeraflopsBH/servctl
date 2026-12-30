use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemInfo {
    pub hostname: String,
    pub os: String,
    pub os_id: String,
    pub os_version: String,
    pub kernel: String,
    pub architecture: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageStatus {
    pub total: usize,
    pub installed: usize,
    pub not_installed: usize,
    pub config_files: usize,
    pub other: usize,
}

/// One configured APT repository entry from read-only source inspection.
/// Both one-line `.list` entries and deb822 `.sources` stanzas map onto
/// this shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepositoryEntry {
    /// Absolute native path of the source file.
    pub source_file: String,
    /// Human-readable location: "line N" or "stanza N".
    pub location: String,
    /// Entry types (for example `deb`, `deb-src`).
    pub types: Vec<String>,
    pub uris: Vec<String>,
    pub suites: Vec<String>,
    pub components: Vec<String>,
    /// `signed-by` option or deb822 `Signed-By` value, when present.
    pub signed_by: Option<String>,
}

/// One local user account entry from read-only passwd inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

/// One local group entry from read-only group inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// Read-only local account directory (passwd and group files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountsDirectory {
    pub users: Vec<UserEntry>,
    pub groups: Vec<GroupEntry>,
}

/// One systemd service unit from read-only `systemctl` inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceUnitStatus {
    pub name: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Ok,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorStatus,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

/// One IP address assigned to a network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkAddress {
    pub family: String,
    pub local: String,
    pub prefix_len: u32,
    pub scope: String,
}

/// Which network manager controls an interface, as detected read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceManager {
    NetworkManager,
    SystemdNetworkd,
    Ifupdown,
    /// More than one manager claims the interface; operator review required.
    Conflict,
    /// No detected manager; ownership is unknown, not proven unmanaged.
    Unknown,
}

/// One network interface with its assigned addresses (read-only inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkInterface {
    pub name: String,
    pub mac: String,
    pub mtu: u32,
    pub operstate: String,
    pub addresses: Vec<NetworkAddress>,
    pub manager: InterfaceManager,
}

/// One routing table entry (read-only inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: Option<String>,
    pub protocol: Option<String>,
    pub metric: Option<u32>,
}

/// Resolver configuration from resolv.conf (read-only inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsConfig {
    pub nameservers: Vec<String>,
}

/// One nftables table with its chains (read-only firewall inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirewallTable {
    pub name: String,
    pub family: String,
    pub chains: Vec<FirewallChain>,
}

/// One nftables chain within a table (read-only firewall inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirewallChain {
    pub name: String,
    pub hook: Option<String>,
    pub priority: Option<i32>,
    pub policy: Option<String>,
    pub rules: Vec<FirewallRule>,
}

/// One nftables rule (read-only firewall inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirewallRule {
    pub handle: Option<u64>,
    pub description: String,
}

/// One network virtual device: bridge, VLAN, or bond (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VirtualDevice {
    pub name: String,
    pub kind: String,
    pub mac: String,
    pub mtu: u32,
    pub operstate: String,
    /// Kind-specific properties (e.g. VLAN id, bond slaves, bridge ports).
    pub properties: std::collections::BTreeMap<String, String>,
}

/// One block device with filesystem and holder information (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockDevice {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub readonly: bool,
    pub removable: bool,
    pub kind: String,
    pub filesystem: Option<String>,
    pub fs_uuid: Option<String>,
    pub model: Option<String>,
    pub mount_points: Vec<String>,
    pub holders: Vec<String>,
}

/// One mount entry from procfs (read-only inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MountEntry {
    pub source: String,
    pub target: String,
    pub fstype: String,
    /// Whether the filesystem is mounted read-only (mount option `ro`).
    pub read_only: bool,
}

/// One swap area from procfs (read-only inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwapEntry {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub used_bytes: u64,
    pub priority: i32,
}

/// One subvolume or snapshot reported by the native storage tools
/// (read-only inspection, M4-S5 increment 4a). Btrfs entries carry the
/// native subvolume ID and the path relative to the listed mount; ZFS
/// entries carry the dataset name (snapshots include `@name`) and no ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubvolumeEntry {
    /// Mount target the entry was listed from.
    pub target: String,
    /// Filesystem type: `btrfs` or `zfs`.
    pub filesystem: String,
    /// Native subvolume ID (Btrfs only); `None` for ZFS datasets.
    pub id: Option<String>,
    /// Btrfs path relative to the mount, or the ZFS dataset name.
    pub path: String,
    /// Whether the entry is a snapshot.
    pub snapshot: bool,
}

/// One quota record reported by the native quota tools (read-only
/// inspection, M4-S5 increment 2). Block and inode limits use the native
/// units exactly as `repquota` reports them: block limits in 1K blocks
/// (1024 bytes), inode limits as file counts. Zero means unlimited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuotaEntry {
    /// Mount target the quota applies to (the filesystem mount point).
    pub target: String,
    /// Principal kind: `user` or `group`.
    pub principal_kind: String,
    /// Principal name (user or group name).
    pub name: String,
    /// Indicator flags from `repquota` (`--` when no grace period is
    /// exceeded).
    pub flags: String,
    pub block_used: u64,
    pub block_soft: u64,
    pub block_hard: u64,
    pub inode_used: u64,
    pub inode_soft: u64,
    pub inode_hard: u64,
}
