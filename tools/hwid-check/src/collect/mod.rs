//! Hardware, firmware, OS, and peripheral HWID collectors.

pub mod cpu;
pub mod display;
pub mod network;
pub mod peripherals;
pub mod registry;
pub mod smbios;
pub mod storage;
pub mod system;
pub mod tpm;
pub mod uefi;

/// Aggregated raw data collected from all machine HWID sources.
#[derive(Clone, Debug, Default)]
pub struct CollectedData {
    /// CPUID, security features, hypervisor, and TSC/QPC drift.
    pub cpu: cpu::CpuReport,
    /// SMBIOS tables (Type 0, 1, 2, 3, 4, 17) and ACPI security tables.
    pub smbios: smbios::SmbiosAcpiReport,
    /// UEFI Secure Boot variables and key database hashes.
    pub uefi: uefi::UefiReport,
    /// TPM 2.0 capability, EK, and PCR measurements via TBS.
    pub tpm: tpm::TpmReport,
    /// Physical disks, `NVMe` Identify, ATA SMART, GPT/MBR, and C: volume
    /// serial.
    pub storage: storage::StorageReport,
    /// Network adapters, current vs. permanent NDIS MACs, and gateways.
    pub network: network::NetworkReport,
    /// Dual-path monitor EDID (registry vs. live) and GPU adapter LUIDs.
    pub display: display::DisplayReport,
    /// USB/HID peripherals and PCI devices.
    pub peripherals: peripherals::PeripheralsReport,
    /// Fixed Windows HWID and security-policy registry values.
    pub registry: registry::RegistryReport,
    /// `KUSER_SHARED_DATA` and `NtQuerySystemInformation` security queries.
    pub system: system::SystemReport,
}

/// Run all collectors on the current machine.
#[must_use]
pub fn collect_all() -> CollectedData {
    CollectedData {
        cpu: cpu::collect(),
        smbios: smbios::collect(),
        uefi: uefi::collect(),
        tpm: tpm::collect(),
        storage: storage::collect(),
        network: network::collect(),
        display: display::collect(),
        peripherals: peripherals::collect(),
        registry: registry::collect(),
        system: system::collect(),
    }
}
