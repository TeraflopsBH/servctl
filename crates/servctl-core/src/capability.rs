use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    SystemRead,
    PackagesRead,
    SystemHostnameSet,
    SystemAccountsSet,
    NetworkSet,
}

impl Capability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemRead => "system.read",
            Self::PackagesRead => "packages.read",
            Self::SystemHostnameSet => "system.hostname.set",
            Self::SystemAccountsSet => "system.accounts.set",
            Self::NetworkSet => "network.set",
        }
    }
}
