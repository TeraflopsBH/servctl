use servctl_core::{
    ModuleDescriptor, PackageStatus, PackageStatusReader, ServctlError, SystemInfo,
    SystemInfoReader,
};

pub struct SystemModule;

impl SystemModule {
    pub const DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
        id: "system",
        name: "System",
        version: "0.1.0",
    };

    pub fn info(&self, reader: &dyn SystemInfoReader) -> Result<SystemInfo, ServctlError> {
        reader.read_system_info()
    }
}

pub struct PackagesModule;

impl PackagesModule {
    pub const DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
        id: "packages",
        name: "Packages",
        version: "0.1.0",
    };

    pub fn status(&self, reader: &dyn PackageStatusReader) -> Result<PackageStatus, ServctlError> {
        reader.read_package_status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeSystemReader;

    impl SystemInfoReader for FakeSystemReader {
        fn read_system_info(&self) -> Result<SystemInfo, ServctlError> {
            Ok(SystemInfo {
                hostname: "test-host".to_string(),
                os: "Debian GNU/Linux 13".to_string(),
                os_id: "debian".to_string(),
                os_version: "13".to_string(),
                kernel: "6.12.0-test".to_string(),
                architecture: "amd64".to_string(),
            })
        }
    }

    struct FakePackageReader;

    impl PackageStatusReader for FakePackageReader {
        fn read_package_status(&self) -> Result<PackageStatus, ServctlError> {
            Ok(PackageStatus {
                total: 1,
                installed: 1,
                not_installed: 0,
                config_files: 0,
                other: 0,
            })
        }
    }

    #[test]
    fn system_module_uses_the_read_port() {
        let info = SystemModule.info(&FakeSystemReader).unwrap();
        assert_eq!(info.hostname, "test-host");
    }

    #[test]
    fn packages_module_uses_the_read_port() {
        let status = PackagesModule.status(&FakePackageReader).unwrap();
        assert_eq!(status.total, 1);
    }

    #[test]
    fn descriptors_have_stable_ids() {
        assert_eq!(SystemModule::DESCRIPTOR.id, "system");
        assert_eq!(PackagesModule::DESCRIPTOR.id, "packages");
    }
}
