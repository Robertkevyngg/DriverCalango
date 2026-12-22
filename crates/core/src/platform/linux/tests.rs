//! Backend Linux de ponta a ponta sobre um laptop falso (FakeFs + FakeRunner):
//! Ubuntu 24.04, iGPU Intel + NVIDIA (DKMS), Wi-Fi Intel, NVMe, webcam, Bluetooth.

use std::str::FromStr;
use std::sync::Arc;

use jiff::Timestamp;

use super::*;
use crate::backup::{BackupEntry, BackupId, RestorePointStatus};
use crate::integrity::Evidence;
use crate::model::{
    DeviceClass, DeviceId, DeviceStatus, PackageManagerKind, RiskLevel, SCHEMA_VERSION, ScanReport,
    SourceKind,
};
use crate::plan::{PackageSpec, PlanId};
use crate::testing::{FakeResponse, FakeRunner, FixedToolLocator};
use crate::validate::{FirmwareVersion, FwupdDeviceId, PackageVersion};

const FS: &str = include_str!("../../../tests/fixtures/linux/laptop_fs.json");
const LSPCI: &str = include_str!("../../../tests/fixtures/linux/lspci_laptop.txt");
const MODINFO_NVIDIA: &str = include_str!("../../../tests/fixtures/linux/modinfo_nvidia.txt");
const MODINFO_INTREE: &str = include_str!("../../../tests/fixtures/linux/modinfo_intree.txt");
const DKMS: &str = include_str!("../../../tests/fixtures/linux/dkms_status.txt");
const FWUPD_DEVICES: &str = include_str!("../../../tests/fixtures/linux/fwupd_get_devices.json");
const FWUPD_UPDATES: &str = include_str!("../../../tests/fixtures/linux/fwupd_get_updates.json");
const DPKG: &str = include_str!("../../../tests/fixtures/linux/dpkg_query_laptop.txt");
const APT_SIM: &str = include_str!("../../../tests/fixtures/linux/apt_simulation_laptop.txt");
const UBUNTU_DRIVERS: &str =
    include_str!("../../../tests/fixtures/linux/ubuntu_drivers_devices.txt");
const APT_UPGRADE_ALL: &str = include_str!("../../../tests/fixtures/linux/apt_upgrade_all.txt");
const SNAP_LIST: &str = include_str!("../../../tests/fixtures/linux/snap_list.txt");
const SNAP_REFRESH: &str = include_str!("../../../tests/fixtures/linux/snap_refresh_list.txt");
const FLATPAK_LIST: &str = include_str!("../../../tests/fixtures/linux/flatpak_list_system.txt");
const FLATPAK_UPDATES: &str =
    include_str!("../../../tests/fixtures/linux/flatpak_updates_system.txt");

pub(crate) fn laptop_runner() -> FakeRunner {
    FakeRunner::new()
        .on(
            lspci::KEY,
            FakeResponse::ok(LSPCI)
                .with_stderr("lspci: Unable to load libkmod resources: error -2"),
        )
        .on(
            super::LSUSB_KEY,
            FakeResponse::ok(
                "Bus 001 Device 004: ID 8087:0026 Intel Corp. AX201 Bluetooth\n\
                 Bus 001 Device 003: ID 06cb:00f9 Synaptics, Inc. Fingerprint Reader\n",
            ),
        )
        .on(modules::MODINFO_KEY, FakeResponse::ok(MODINFO_INTREE))
        .on_args(
            modules::MODINFO_KEY,
            &["nvidia"],
            FakeResponse::ok(MODINFO_NVIDIA),
        )
        .on(dkms::KEY, FakeResponse::ok(DKMS))
        .on(fwupd::DEVICES_KEY, FakeResponse::ok(FWUPD_DEVICES))
        .on(fwupd::UPDATES_KEY, FakeResponse::ok(FWUPD_UPDATES))
        .on(packages::LIST_KEY, FakeResponse::ok(DPKG))
        .on(packages::CHECK_KEY, FakeResponse::ok(APT_SIM))
        .on(packages::SIMULATE_KEY, FakeResponse::ok(APT_SIM))
        .on(ubuntu_drivers::KEY, FakeResponse::ok(UBUNTU_DRIVERS))
        .on(packages::CHECK_ALL_KEY, FakeResponse::ok(APT_UPGRADE_ALL))
        .on(snap::LIST_KEY, FakeResponse::ok(SNAP_LIST))
        .on(snap::REFRESH_LIST_KEY, FakeResponse::ok(SNAP_REFRESH))
        .on_args(
            flatpak::LIST_KEY,
            &["list", "--system", "--columns=ref,version,active:f,origin"],
            FakeResponse::ok(FLATPAK_LIST),
        )
        .on(flatpak::LIST_KEY, FakeResponse::ok(""))
        .on_args(
            flatpak::UPDATES_KEY,
            &[
                "remote-ls",
                "--updates",
                "--system",
                "--columns=ref,version,commit:f",
            ],
            FakeResponse::ok(FLATPAK_UPDATES),
        )
        .on(flatpak::UPDATES_KEY, FakeResponse::ok(""))
        .on(
            brew::OUTDATED_KEY,
            FakeResponse::ok(r#"{"formulae":[],"casks":[]}"#),
        )
}

pub(crate) fn laptop_backend(
    runner: Arc<dyn CommandRunner>,
    locator: FixedToolLocator,
) -> LinuxBackend {
    let env = BackendEnv {
        runner,
        locator: Arc::new(locator),
        system_paths: SystemPaths::linux(),
        windows_update: crate::platform::windows::WindowsUpdateOptions::default(),
        sources: crate::platform::SourceOptions::default(),
    };
    LinuxBackend::with_fs(env, Arc::new(FakeFs::from_json(FS).unwrap()))
}

pub(crate) async fn laptop_report(backend: &LinuxBackend) -> ScanReport {
    let outcome = backend
        .scan(&ScanOptions::default(), &OpContext::detached())
        .await
        .unwrap();
    ScanReport {
        schema_version: SCHEMA_VERSION,
        id: uuid::Uuid::nil(),
        started_at: Timestamp::UNIX_EPOCH,
        finished_at: Timestamp::UNIX_EPOCH,
        system: outcome.system,
        capabilities: outcome.capabilities,
        inventory: outcome.inventory,
        warnings: outcome.warnings,
    }
}

fn device<'a>(report: &'a ScanReport, id: &str) -> &'a crate::model::Device {
    report
        .inventory
        .device(&DeviceId(id.into()))
        .unwrap_or_else(|| panic!("dispositivo {id} ausente"))
}

#[tokio::test]
async fn scan_reads_devices_drivers_modules_firmware_and_packages() {
    let backend = laptop_backend(Arc::new(laptop_runner()), FixedToolLocator::all());
    let report = laptop_report(&backend).await;

    // Sistema.
    assert_eq!(report.system.os_name, "Ubuntu 24.04.1 LTS");
    assert_eq!(report.system.kernel.as_deref(), Some("6.8.0-45-generic"));
    assert!(!report.system.elevated);
    assert_eq!(
        report.system.distro.as_ref().unwrap().package_manager,
        Some(PackageManagerKind::Apt)
    );

    // 9 PCI + 3 USB (o hub-raiz `usb1` fica de fora).
    assert_eq!(report.inventory.devices.len(), 12);

    let igpu = device(&report, "pci/0000:00:02.0");
    assert_eq!(igpu.name, "TigerLake-LP GT2 [Iris Xe Graphics]");
    assert_eq!(igpu.class, DeviceClass::Display);
    let i915 = igpu.driver.as_ref().unwrap();
    assert_eq!(i915.origin, DriverOrigin::KernelInTree);
    assert_eq!(
        i915.signer.as_deref(),
        Some("Build time autogenerated kernel key")
    );

    let nvidia = device(&report, "pci/0000:01:00.0").driver.as_ref().unwrap();
    assert_eq!(nvidia.origin, DriverOrigin::KernelOutOfTree { dkms: true });
    assert_eq!(nvidia.version.as_deref(), Some("550.120"));
    assert_eq!(nvidia.signer.as_deref(), Some("DKMS module signing key"));

    let xhci = device(&report, "pci/0000:00:14.0").driver.as_ref().unwrap();
    assert_eq!(xhci.name, "xhci_hcd");
    assert_eq!(xhci.module.as_deref(), Some("xhci_pci"));

    assert_eq!(
        device(&report, "pci/0000:00:14.3").class,
        DeviceClass::Wireless
    );
    assert_eq!(
        device(&report, "pci/0000:00:00.0").status,
        DeviceStatus::Ok,
        "ponte sem driver é normal"
    );
    assert_eq!(
        device(&report, "pci/0000:00:15.0").status,
        DeviceStatus::NoDriver
    );

    let camera = device(&report, "usb/1-4");
    assert_eq!(camera.class, DeviceClass::Camera);
    assert_eq!(camera.name, "Integrated Camera");
    assert_eq!(camera.driver.as_ref().unwrap().name, "uvcvideo");
    assert_eq!(device(&report, "usb/1-10").class, DeviceClass::Bluetooth);
    assert_eq!(device(&report, "usb/1-9").status, DeviceStatus::NoDriver);

    assert_eq!(report.inventory.firmware.len(), 3);
    assert_eq!(report.capabilities.fwupd_daemon, Some(true));

    let packages: Vec<&str> = report
        .inventory
        .driver_packages
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        packages,
        [
            "intel-microcode",
            "linux-firmware",
            "linux-generic",
            "nvidia-dkms-550",
            "nvidia-driver-550",
            "v4l2loopback-dkms"
        ]
    );

    // DKMS compilado mas não instalado para o kernel atual → aviso.
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.origin == "dkms" && w.message.contains("v4l2loopback")),
        "{:?}",
        report.warnings
    );
}

#[tokio::test]
async fn scan_degrades_gracefully_without_any_tool() {
    let runner = Arc::new(FakeRunner::new());
    let backend = laptop_backend(runner.clone(), FixedToolLocator::only(&[]));
    let report = laptop_report(&backend).await;

    assert_eq!(report.inventory.devices.len(), 12, "o sysfs basta");
    assert_eq!(
        device(&report, "pci/0000:00:02.0").name,
        "Dispositivo PCI 8086:9a49"
    );
    assert!(report.inventory.driver_packages.is_empty());
    assert!(report.warnings.iter().any(|w| w.origin == "fwupd"));
    assert!(
        runner.calls().is_empty(),
        "sem ferramentas, nada é executado"
    );
}

#[tokio::test]
async fn sources_find_package_firmware_and_driver_updates() {
    let backend = laptop_backend(Arc::new(laptop_runner()), FixedToolLocator::all());
    let report = laptop_report(&backend).await;
    let ctx = OpContext::detached();
    let sources = backend.update_sources();

    let mut by_kind = BTreeMap::new();
    for source in &sources {
        assert_eq!(
            source.availability(&report),
            crate::platform::Availability::Ready
        );
        by_kind.insert(
            source.kind(),
            source.find_updates(&report, &ctx).await.unwrap(),
        );
    }

    let pkgs = &by_kind[&SourceKind::DistroPackages].candidates;
    let ids: Vec<&str> = pkgs.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "pkg:linux-firmware",
            "pkg:intel-microcode",
            "pkg:linux-generic"
        ]
    );
    let kernel = &pkgs[2];
    assert_eq!(kernel.available_version.as_deref(), Some("6.8.0-47.47"));
    assert_eq!(kernel.risk, RiskLevel::Medium);

    let firmware = &by_kind[&SourceKind::Fwupd].candidates;
    assert_eq!(firmware.len(), 2);

    let drivers = &by_kind[&SourceKind::UbuntuDrivers].candidates;
    assert_eq!(drivers.len(), 1);
    assert_eq!(drivers[0].id, "ubuntu-drivers:nvidia-driver-560");
    assert_eq!(
        drivers[0].target,
        UpdateTarget::Device(DeviceId("pci/0000:01:00.0".into()))
    );

    // Pacotes viram UMA transação do apt com versões fixadas.
    let package_source = sources
        .iter()
        .find(|s| s.kind() == SourceKind::DistroPackages)
        .unwrap();
    let planned = package_source.plan_install(pkgs).unwrap();
    assert_eq!(planned.len(), 1);
    assert_eq!(planned[0].candidates, [0, 1, 2]);
}

#[tokio::test]
async fn backup_snapshots_every_driver_package_and_firmware() {
    let backend = laptop_backend(Arc::new(laptop_runner()), FixedToolLocator::all());
    let report = laptop_report(&backend).await;
    let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
    let targets = [UpdateTarget::Firmware {
        device_id: "362301da643102b9f38477387e2193e57abaa590".into(),
    }];
    let actions = backend.plan_backup(&report, &targets, &slot).unwrap();
    assert_eq!(actions.len(), 2);
    let PrivilegedAction::Linux(LinuxAction::SnapshotState {
        packages, firmware, ..
    }) = &actions[0]
    else {
        panic!("esperado snapshot, veio {:?}", actions[0]);
    };
    assert_eq!(packages.len(), 6);
    assert!(*firmware);
    assert!(matches!(
        actions[1],
        PrivilegedAction::Common(CommonAction::CommitBackup { .. })
    ));
    for action in &actions {
        backend.compile(action).unwrap();
    }
}

#[tokio::test]
async fn rollback_restores_only_what_changed() {
    let backend = laptop_backend(Arc::new(laptop_runner()), FixedToolLocator::all());
    let report = laptop_report(&backend).await;
    let spec = |name: &str, version: &str| PackageSpec {
        name: PackageName::from_str(name).unwrap(),
        version: Some(PackageVersion::from_str(version).unwrap()),
    };
    let manifest = BackupManifest {
        schema_version: SCHEMA_VERSION,
        id: BackupId(BackupSlotName::from_str("20261120T090000Z-01").unwrap()),
        plan_id: PlanId(uuid::Uuid::nil()),
        created_at: Timestamp::UNIX_EPOCH,
        system: report.system.clone(),
        restore_point: RestorePointStatus::NotApplicable,
        entries: vec![
            BackupEntry {
                target: UpdateTarget::Package {
                    name: "linux-firmware".into(),
                },
                content: BackupContent::PackageVersions {
                    manager: PackageManagerKind::Apt,
                    packages: vec![
                        spec("linux-firmware", "20240318.git3b128b60-0ubuntu2.1"),
                        spec("nvidia-driver-550", "550.120-0ubuntu0.24.04.1"),
                    ],
                },
                files: Vec::new(),
            },
            BackupEntry {
                target: UpdateTarget::Firmware {
                    device_id: "362301da643102b9f38477387e2193e57abaa590".into(),
                },
                content: BackupContent::FirmwareVersion {
                    device_id: FwupdDeviceId::from_str("362301da643102b9f38477387e2193e57abaa590")
                        .unwrap(),
                    version: FirmwareVersion::from_str("RQR12.09_B0030").unwrap(),
                },
                files: Vec::new(),
            },
        ],
    };
    let verified = Verified::new(manifest, Evidence::BackupHashes { files: 0 });
    let actions = backend.plan_rollback(&report, &verified).unwrap();
    assert_eq!(actions.len(), 2);
    let PrivilegedAction::Linux(LinuxAction::RestorePackages { packages, .. }) = &actions[0] else {
        panic!("esperado RestorePackages");
    };
    assert_eq!(packages.len(), 1, "nvidia-driver-550 não mudou");
    assert_eq!(packages[0].name.as_str(), "linux-firmware");
    assert!(matches!(
        &actions[1],
        PrivilegedAction::Linux(LinuxAction::FwupdDowngrade { version, .. }) if version.as_str() == "RQR12.09_B0030"
    ));
}

#[tokio::test]
async fn apt_simulation_is_offered_in_dry_run() {
    let runner = Arc::new(laptop_runner());
    let backend = laptop_backend(runner.clone(), FixedToolLocator::all());
    let action = PrivilegedAction::Linux(LinuxAction::UpgradePackages {
        manager: PackageManagerKind::Apt,
        packages: vec![PackageSpec {
            name: PackageName::from_str("linux-firmware").unwrap(),
            version: Some(PackageVersion::from_str("20240318.git3b128b60-0ubuntu2.5").unwrap()),
        }],
    });
    let simulation = backend
        .simulate(&action, &OpContext::detached())
        .await
        .unwrap()
        .unwrap();
    assert!(
        simulation
            .lines
            .iter()
            .any(|l| l.starts_with("Inst linux-image-6.8.0-47-generic"))
    );
    let call = runner.calls().pop().unwrap();
    assert_eq!(call.effect, crate::exec::Effect::ReadOnly);
    assert!(call.args.contains(&"-s".to_owned()));
    assert!(
        call.args
            .contains(&"linux-firmware=20240318.git3b128b60-0ubuntu2.5".to_owned())
    );
}

#[test]
fn linux_tools_probe_includes_immutable_system_tools() {
    assert!(TOOLS.contains(&Tool::RpmOstree));
    assert!(TOOLS.contains(&Tool::TransactionalUpdate));
}
