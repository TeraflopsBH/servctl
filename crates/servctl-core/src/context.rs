use std::collections::BTreeSet;

use crate::{
    Capability, Config, PackageStatusReader, ServctlError, ServicesReader, SystemInfoReader,
};

pub trait ReadContext {
    fn config(&self) -> &Config;
    fn system_info(&self) -> &dyn SystemInfoReader;
    fn package_status(&self) -> &dyn PackageStatusReader;
    fn services(&self) -> &dyn ServicesReader;
    fn require(&self, capability: Capability) -> Result<(), ServctlError>;
}

pub struct LocalReadContext<'a> {
    system: &'a dyn SystemInfoReader,
    packages: &'a dyn PackageStatusReader,
    services: &'a dyn ServicesReader,
    capabilities: BTreeSet<Capability>,
    config: Config,
}

impl<'a> LocalReadContext<'a> {
    pub fn new(
        system: &'a dyn SystemInfoReader,
        packages: &'a dyn PackageStatusReader,
        services: &'a dyn ServicesReader,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Self {
        Self {
            system,
            packages,
            services,
            capabilities: capabilities.into_iter().collect(),
            config: Config::default(),
        }
    }

    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }
}

impl ReadContext for LocalReadContext<'_> {
    fn config(&self) -> &Config {
        &self.config
    }

    fn system_info(&self) -> &dyn SystemInfoReader {
        self.system
    }

    fn package_status(&self) -> &dyn PackageStatusReader {
        self.packages
    }

    fn services(&self) -> &dyn ServicesReader {
        self.services
    }

    fn require(&self, capability: Capability) -> Result<(), ServctlError> {
        if self.capabilities.contains(&capability) {
            Ok(())
        } else {
            Err(ServctlError::new(
                crate::ErrorCode::AuthorizationDenied,
                format!("capability required: {}", capability.as_str()),
            ))
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionContext {
    principal: crate::Principal,
    plan_digest: String,
    capabilities: BTreeSet<Capability>,
}

impl ExecutionContext {
    pub(crate) fn new(
        principal: crate::Principal,
        plan_digest: String,
        capabilities: BTreeSet<Capability>,
    ) -> Self {
        Self {
            principal,
            plan_digest,
            capabilities,
        }
    }

    pub fn require(&self, capability: Capability) -> Result<(), ServctlError> {
        if self.capabilities.contains(&capability) {
            Ok(())
        } else {
            Err(ServctlError::new(
                crate::ErrorCode::AuthorizationDenied,
                format!("capability required: {}", capability.as_str()),
            ))
        }
    }

    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    pub fn principal(&self) -> &crate::Principal {
        &self.principal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PackageStatus, SystemInfo};

    struct FakeSystem;
    struct FakePackages;
    struct FakeServices;

    impl ServicesReader for FakeServices {
        fn read_services(&self) -> Result<Vec<crate::ServiceUnitStatus>, ServctlError> {
            Ok(Vec::new())
        }
    }

    impl SystemInfoReader for FakeSystem {
        fn read_system_info(&self) -> Result<SystemInfo, ServctlError> {
            Ok(SystemInfo {
                hostname: "test".to_string(),
                os: "Debian".to_string(),
                os_id: "debian".to_string(),
                os_version: "13".to_string(),
                kernel: "6.12".to_string(),
                architecture: "amd64".to_string(),
            })
        }
    }

    impl PackageStatusReader for FakePackages {
        fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
            Ok(PackageStatus {
                total: 0,
                installed: 0,
                not_installed: 0,
                config_files: 0,
                other: 0,
            })
        }
    }

    #[test]
    fn read_context_enforces_capabilities() {
        let context = LocalReadContext::new(
            &FakeSystem,
            &FakePackages,
            &FakeServices,
            [Capability::SystemRead],
        );
        assert!(context.require(Capability::SystemRead).is_ok());
        let error = context.require(Capability::PackagesRead).unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::AuthorizationDenied);
    }

    #[test]
    fn read_context_carries_validated_configuration() {
        let config =
            crate::Config::parse("schema_version = 1\n[core]\nlog_level = \"debug\"\n").unwrap();
        let context = LocalReadContext::new(
            &FakeSystem,
            &FakePackages,
            &FakeServices,
            [Capability::SystemRead],
        )
        .with_config(config);
        assert_eq!(context.config().core.log_level, crate::LogLevel::Debug);
    }
}
