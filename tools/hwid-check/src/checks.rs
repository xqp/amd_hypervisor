//! Cross-checks, plausibility checks, and stable HWID snapshot assembly.

use crate::{
    collect::CollectedData,
    report::{Finding, Severity, Snapshot, format_mac},
};

/// Evaluate all consistency, spoofing, VM/hypervisor, and platform-integrity
/// checks over `data`, returning both human-readable findings and the stable
/// HWID [`Snapshot`].
#[must_use]
pub fn evaluate(data: &CollectedData) -> (Vec<Finding>, Snapshot) {
    let mut findings = Vec::new();
    let mut snap = Snapshot::default();

    check_cpu(data, &mut findings, &mut snap);
    check_smbios(data, &mut findings, &mut snap);
    check_smbios_cross_and_acpi(data, &mut findings, &mut snap);
    check_uefi(data, &mut findings, &mut snap);
    check_tpm(data, &mut findings, &mut snap);
    check_storage(data, &mut findings, &mut snap);
    check_network(data, &mut findings, &mut snap);
    check_display(data, &mut findings, &mut snap);
    check_peripherals(data, &mut findings, &mut snap);
    check_registry(data, &mut findings, &mut snap);
    check_system(data, &mut findings);

    (findings, snap)
}

fn check_cpu(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let cpu = &data.cpu;
    snap.insert("cpu.vendor", &cpu.vendor);
    snap.insert("cpu.brand", &cpu.brand_string);
    snap.insert("cpu.signature", format!("{:#010X}", cpu.signature));

    findings.push(Finding::new(
        "CPU",
        "CPUID Identity",
        Severity::Info,
        format!(
            "{} | {} (sig {:#X}, addr={:?}/{:?}, freq={:?}/{:?} MHz, sec=[{}])",
            cpu.vendor,
            cpu.brand_string,
            cpu.signature,
            cpu.physical_address_bits,
            cpu.linear_address_bits,
            cpu.base_frequency_mhz,
            cpu.max_frequency_mhz,
            cpu.security_features.join(",")
        ),
    ));

    if cpu.hypervisor_present {
        let hv = cpu.hypervisor_vendor.as_deref().unwrap_or("<unbekannt>");
        let iface = cpu.hypervisor_interface.as_deref().unwrap_or("n/a");
        let max_priv = cpu
            .hypervisor_max_priv_leaf
            .map_or_else(|| "n/a".to_owned(), |v| format!("{v:#x}"));
        let sev = if hv == "Microsoft Hv" {
            Severity::Warn
        } else {
            Severity::Fail
        };
        findings.push(Finding::new(
            "CPU",
            "Hypervisor-Bit (CPUID.1.ECX[31])",
            sev,
            format!(
                "Hypervisor aktiv: '{hv}' (iface='{iface}', leaf5={max_priv}; Microsoft Hv kann VBS/HVCI sein; andere Vendors sind VM/Custom-HV)"
            ),
        ));
    } else {
        findings.push(Finding::new(
            "CPU",
            "Hypervisor-Bit (CPUID.1.ECX[31])",
            Severity::Ok,
            "Kein Hypervisor-Bit gesetzt",
        ));
    }

    if let Some(reg_cpu) = data.registry.processor_name.as_deref()
        && !cpu.brand_string.is_empty()
        && !reg_cpu.eq_ignore_ascii_case(&cpu.brand_string)
    {
        findings.push(Finding::new(
            "CPU",
            "Cross-Check CPUID vs. Registry",
            Severity::Fail,
            format!("CPUID='{0}' != Registry='{reg_cpu}'", cpu.brand_string),
        ));
    }

    if let Some(ppm) = cpu.tsc_qpc_drift_ppm {
        let (sev, msg) = if ppm > 5000 {
            (
                Severity::Fail,
                format!(
                    "TSC/QPC-Drift {ppm} ppm > 5000 ppm (starkes Hypervisor-/Timing-Emulations-Signal)"
                ),
            )
        } else if ppm > 1000 {
            (
                Severity::Warn,
                format!("TSC/QPC-Drift {ppm} ppm > 1000 ppm Toleranz"),
            )
        } else {
            (
                Severity::Ok,
                format!("TSC/QPC-Verhaeltnis stabil ({ppm} ppm)"),
            )
        };
        findings.push(Finding::new("CPU", "TSC-vs-QPC Drift", sev, msg));
    }
}

fn check_smbios(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let sm = &data.smbios;
    if let Some(err) = &sm.error {
        findings.push(Finding::new(
            "SMBIOS/ACPI",
            "RSMB Lesen",
            Severity::Skip,
            err,
        ));
        return;
    }

    if let Some(hash) = &sm.raw_sha256 {
        snap.insert("smbios.raw_sha256", hash);
    }
    snap.insert("smbios.bios_vendor", &sm.bios_vendor);
    snap.insert("smbios.bios_version", &sm.bios_version);
    snap.insert("smbios.bios_release_date", &sm.bios_release_date);
    snap.insert("smbios.system_manufacturer", &sm.system_manufacturer);
    snap.insert("smbios.system_product", &sm.system_product);
    snap.insert("smbios.system_serial", &sm.system_serial);
    if let Some(uuid) = &sm.system_uuid {
        snap.insert("smbios.system_uuid", uuid);
    }
    snap.insert("smbios.baseboard_manufacturer", &sm.baseboard_manufacturer);
    snap.insert("smbios.baseboard_product", &sm.baseboard_product);
    snap.insert("smbios.baseboard_serial", &sm.baseboard_serial);
    snap.insert("smbios.chassis_serial", &sm.chassis_serial);
    snap.insert("smbios.chassis_asset_tag", &sm.chassis_asset_tag);
    snap.insert("smbios.processor_version", &sm.processor_version);
    snap.insert("smbios.processor_serial", &sm.processor_serial);
    if let Some(pid) = sm.processor_id {
        snap.insert("smbios.processor_id", format!("{pid:#018X}"));
    }

    if let Some(uuid) = &sm.system_uuid {
        if is_bogus_uuid(uuid) {
            findings.push(Finding::new(
                "SMBIOS/ACPI",
                "System UUID (Type 1)",
                Severity::Fail,
                format!("Ungueltige/Default-UUID: {uuid}"),
            ));
        } else {
            findings.push(Finding::new(
                "SMBIOS/ACPI",
                "System UUID (Type 1)",
                Severity::Ok,
                uuid,
            ));
        }
    }

    for (label, val) in [
        ("BIOS Vendor", sm.bios_vendor.as_str()),
        ("System Manufacturer", sm.system_manufacturer.as_str()),
        ("System Product", sm.system_product.as_str()),
        ("System Serial", sm.system_serial.as_str()),
        ("Baseboard Manufacturer", sm.baseboard_manufacturer.as_str()),
        ("Baseboard Product", sm.baseboard_product.as_str()),
        ("Baseboard Serial", sm.baseboard_serial.as_str()),
        ("Chassis Serial", sm.chassis_serial.as_str()),
    ] {
        if is_vm_indicator(val) {
            findings.push(Finding::new(
                "SMBIOS/ACPI",
                label,
                Severity::Fail,
                format!("VM-/Hypervisor-String erkannt: '{val}'"),
            ));
        } else if is_placeholder_string(val) {
            findings.push(Finding::new(
                "SMBIOS/ACPI",
                label,
                Severity::Warn,
                format!("Platzhalter-/Default-Wert: '{val}'"),
            ));
        }
    }

    for (idx, dimm) in sm.dimms.iter().enumerate() {
        snap.insert(
            format!("smbios.dimm.{idx}.manufacturer"),
            &dimm.manufacturer,
        );
        snap.insert(format!("smbios.dimm.{idx}.serial"), &dimm.serial);
        snap.insert(format!("smbios.dimm.{idx}.part"), &dimm.part_number);
        snap.insert(format!("smbios.dimm.{idx}.asset_tag"), &dimm.asset_tag);
        snap.insert(
            format!("smbios.dimm.{idx}.size_mib"),
            dimm.size_mib.to_string(),
        );
        if is_placeholder_string(&dimm.serial) {
            findings.push(Finding::new(
                "SMBIOS/ACPI",
                format!("RAM DIMM {idx} ({}, {} MiB)", dimm.locator, dimm.size_mib),
                Severity::Warn,
                format!("DIMM-Seriennummer ist leer/Platzhalter: '{}'", dimm.serial),
            ));
        }
    }
}

fn check_smbios_cross_and_acpi(
    data: &CollectedData,
    findings: &mut Vec<Finding>,
    snap: &mut Snapshot,
) {
    let sm = &data.smbios;
    if sm.error.is_some() {
        return;
    }

    let pairs = [
        (
            "BIOSVendor",
            sm.bios_vendor.as_str(),
            data.registry.bios_vendor.as_deref(),
        ),
        (
            "BIOSVersion",
            sm.bios_version.as_str(),
            data.registry.bios_version.as_deref(),
        ),
        (
            "SystemManufacturer",
            sm.system_manufacturer.as_str(),
            data.registry.system_manufacturer.as_deref(),
        ),
        (
            "SystemProductName",
            sm.system_product.as_str(),
            data.registry.system_product.as_deref(),
        ),
        (
            "BaseBoardManufacturer",
            sm.baseboard_manufacturer.as_str(),
            data.registry.baseboard_manufacturer.as_deref(),
        ),
        (
            "BaseBoardProduct",
            sm.baseboard_product.as_str(),
            data.registry.baseboard_product.as_deref(),
        ),
    ];
    for (field, smbios_val, reg_opt) in pairs {
        if let Some(reg_val) = reg_opt
            && !smbios_val.is_empty()
            && !reg_val.is_empty()
            && !smbios_val.eq_ignore_ascii_case(reg_val)
        {
            findings.push(Finding::new(
                "SMBIOS/ACPI",
                format!("Cross-Check {field} (SMBIOS vs. Registry)"),
                Severity::Fail,
                format!("SMBIOS='{smbios_val}' != Registry='{reg_val}'"),
            ));
        }
    }

    check_acpi_tables(sm, findings, snap);
}

fn check_acpi_tables(
    sm: &crate::collect::smbios::SmbiosAcpiReport,
    findings: &mut Vec<Finding>,
    snap: &mut Snapshot,
) {
    let has_iommu = sm
        .acpi_tables_present
        .iter()
        .any(|t| t == "DMAR" || t == "IVRS");
    if has_iommu {
        let iommu_detail = sm.acpi_iommu.as_ref().map_or_else(
            || format!("Vorhanden: {}", sm.acpi_tables_present.join(", ")),
            |im| {
                snap.insert(format!("acpi.{}.sha256", im.table), &im.sha256);
                format!(
                    "Vorhanden: {} ({}: units={}, regions={}, sha256={})",
                    sm.acpi_tables_present.join(", "),
                    im.table,
                    im.unit_count,
                    im.region_count,
                    &im.sha256[..16]
                )
            },
        );
        findings.push(Finding::new(
            "SMBIOS/ACPI",
            "ACPI IOMMU/TPM Tabellen",
            Severity::Ok,
            iommu_detail,
        ));
    } else {
        findings.push(Finding::new(
            "SMBIOS/ACPI",
            "ACPI IOMMU-Tabelle (DMAR/IVRS)",
            Severity::Warn,
            format!(
                "Weder DMAR noch IVRS gefunden (vorhanden: {})",
                if sm.acpi_tables_present.is_empty() {
                    "keine".to_owned()
                } else {
                    sm.acpi_tables_present.join(", ")
                }
            ),
        ));
    }

    if let Some(tpm2) = &sm.acpi_tpm2 {
        snap.insert(
            "acpi.tpm2",
            format!(
                "class={} method={} ctrl={:#x} oem={}/{}",
                tpm2.platform_class,
                tpm2.start_method,
                tpm2.control_area,
                tpm2.oem_id,
                tpm2.oem_table_id
            ),
        );
        findings.push(Finding::new(
            "SMBIOS/ACPI",
            "ACPI TPM2 Tabelle",
            Severity::Ok,
            format!(
                "class={} start_method={} ctrl={:#x} oem='{}'/'{}'",
                tpm2.platform_class,
                tpm2.start_method,
                tpm2.control_area,
                tpm2.oem_id,
                tpm2.oem_table_id
            ),
        ));
    }
}

fn check_uefi(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let uefi = &data.uefi;
    if let Some(err) = &uefi.error {
        findings.push(Finding::new(
            "UEFI/SecureBoot",
            "UEFI Variablen",
            Severity::Skip,
            err,
        ));
        return;
    }

    match uefi.secure_boot {
        Some(true) => findings.push(Finding::new(
            "UEFI/SecureBoot",
            "SecureBoot",
            Severity::Ok,
            format!("Aktiviert (DeployedMode={:?})", uefi.deployed_mode),
        )),
        Some(false) => findings.push(Finding::new(
            "UEFI/SecureBoot",
            "SecureBoot",
            Severity::Fail,
            "Deaktiviert (Vanguard erwartet Secure Boot)",
        )),
        None => findings.push(Finding::new(
            "UEFI/SecureBoot",
            "SecureBoot",
            Severity::Warn,
            "Variable nicht vorhanden",
        )),
    }

    for (name, flag) in [
        ("SetupMode", uefi.setup_mode),
        ("AuditMode", uefi.audit_mode),
        ("CustomMode", uefi.custom_mode),
    ] {
        if flag == Some(true) {
            findings.push(Finding::new(
                "UEFI/SecureBoot",
                name,
                Severity::Fail,
                format!("{name}=1 (unsicherer/nicht-standard Secure-Boot-Modus)"),
            ));
        }
    }

    for (name, size, hash) in &uefi.var_hashes {
        snap.insert(format!("uefi.{name}.sha256"), hash);
        findings.push(Finding::new(
            "UEFI/SecureBoot",
            format!("UEFI Var {name}"),
            Severity::Info,
            format!("{size} Bytes, SHA-256={}", &hash[..16]),
        ));
    }

    for db in &uefi.sig_dbs {
        check_uefi_sig_db(db, findings, snap);
    }
}

fn check_uefi_sig_db(
    db: &crate::collect::uefi::EfiSigDb,
    findings: &mut Vec<Finding>,
    snap: &mut Snapshot,
) {
    use crate::collect::uefi::EfiSigKind;

    let mut x509 = 0usize;
    let mut sha256 = 0usize;
    let mut rsa2048 = 0usize;
    let mut sha1 = 0usize;
    let mut other = 0usize;
    let mut msft_pinned = 0usize;
    let mut cns: Vec<String> = Vec::new();

    for entry in &db.entries {
        match entry.kind {
            EfiSigKind::X509 => {
                x509 += 1;
                if entry.pinned_microsoft.is_some() {
                    msft_pinned += 1;
                }
                if let Some(cn) = &entry.x509_subject_cn
                    && cns.len() < 6
                {
                    cns.push(cn.clone());
                }
            }
            EfiSigKind::Sha256 => sha256 += 1,
            EfiSigKind::Rsa2048 => rsa2048 += 1,
            EfiSigKind::Sha1 => sha1 += 1,
            EfiSigKind::X509Sha256
            | EfiSigKind::X509Sha384
            | EfiSigKind::X509Sha512
            | EfiSigKind::Other(_) => other += 1,
        }
    }

    snap.insert(
        format!("uefi.{}.entries", db.name),
        format!(
            "{} (x509={x509}, sha256={sha256}, rsa2048={rsa2048}, sha1={sha1})",
            db.entries.len()
        ),
    );

    if db.malformed_tail > 0 {
        findings.push(Finding::new(
            "UEFI/SecureBoot",
            format!("EFI_SIGNATURE_LIST ({})", db.name),
            Severity::Warn,
            format!(
                "{} unparsbare Restbytes am Ende von {}",
                db.malformed_tail, db.name
            ),
        ));
    }

    let cn_summary = if cns.is_empty() {
        String::new()
    } else {
        format!(" | X509 CNs: [{}]", cns.join(", "))
    };
    let counts = format!(
        "{} Eintraege (x509={x509}, msft_pinned={msft_pinned}, sha256={sha256}, rsa2048={rsa2048}, sha1={sha1}, other={other}){cn_summary}",
        db.entries.len()
    );

    let is_suspicious = match db.name.as_str() {
        "dbx" => db.entries.len() < 10,
        "db" => sha256 > 0,
        "PK" => cns.iter().any(|cn| {
            let l = cn.to_ascii_lowercase();
            l.contains("test") || l.contains("ovmf") || l.contains("snakeoil")
        }),
        _ => false,
    };

    let severity = if is_suspicious {
        Severity::Warn
    } else if matches!(db.name.as_str(), "PK" | "KEK" | "db" | "dbx") {
        Severity::Ok
    } else {
        Severity::Info
    };

    findings.push(Finding::new(
        "UEFI/SecureBoot",
        format!("Signature DB ({})", db.name),
        severity,
        counts,
    ));
}

fn check_tpm(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let tpm = &data.tpm;
    if let Some(err) = &tpm.error {
        findings.push(Finding::new("TPM", "TPM 2.0 Zugriff", Severity::Fail, err));
        return;
    }
    if !tpm.present {
        findings.push(Finding::new(
            "TPM",
            "TPM 2.0 Zugriff",
            Severity::Fail,
            "Kein TPM 2.0 gefunden",
        ));
        return;
    }

    if let Some(mfr) = &tpm.manufacturer_id {
        snap.insert("tpm.manufacturer", mfr);
        if let Some(fw) = tpm.firmware_version_1 {
            snap.insert("tpm.firmware_v1", format!("{fw:#010X}"));
        }
        let friendly = tpm.manufacturer_name.as_deref().unwrap_or("Unknown");
        let is_emu = matches!(mfr.trim(), "SW" | "VMW" | "QEMU")
            || (mfr.trim() == "MSFT" && tpm.vendor_tpm_type == Some(0x08));
        if is_emu {
            findings.push(Finding::new(
                "TPM",
                "TPM Hersteller",
                Severity::Fail,
                format!("Virtuelles/Emuliertes TPM erkannt: '{mfr}' ({friendly})"),
            ));
        } else {
            findings.push(Finding::new(
                "TPM",
                "TPM Hersteller",
                Severity::Ok,
                format!(
                    "'{mfr}' ({friendly}), type={:?}, fw={:?}",
                    tpm.vendor_tpm_type, tpm.firmware_version_1
                ),
            ));
        }
    }

    if let Some(ek) = &tpm.ek_public_sha256 {
        snap.insert("tpm.ek_public_sha256", ek);
        findings.push(Finding::new(
            "TPM",
            "Endorsement Key (0x81010001)",
            Severity::Ok,
            format!("EK Public SHA-256={}", &ek[..16]),
        ));
    } else {
        findings.push(Finding::new(
            "TPM",
            "Endorsement Key (0x81010001)",
            Severity::Warn,
            "RSA-2048 EK nicht lesbar",
        ));
    }

    if let Some(sz) = tpm.ek_cert_nv_size {
        snap.insert("tpm.ek_cert_nv_size", sz.to_string());
        findings.push(Finding::new(
            "TPM",
            "EK-Zertifikat NV (0x01C00002)",
            Severity::Ok,
            format!("Vorhanden ({sz} Bytes)"),
        ));
    } else {
        findings.push(Finding::new(
            "TPM",
            "EK-Zertifikat NV (0x01C00002)",
            Severity::Warn,
            "Kein EK-Zertifikat im NV-Index 0x01C00002 gefunden",
        ));
    }

    for (name, pcr) in [
        ("PCR0", tpm.pcr0_sha256.as_deref()),
        ("PCR7", tpm.pcr7_sha256.as_deref()),
        ("PCR14", tpm.pcr14_sha256.as_deref()),
    ] {
        if let Some(hex) = pcr {
            snap.insert(format!("tpm.{name}.sha256"), hex);
            if is_all_zero_hex(hex) && name != "PCR14" {
                findings.push(Finding::new(
                    "TPM",
                    name,
                    Severity::Fail,
                    format!("{name} ist komplett 0 (keine Measured-Boot-Messung)"),
                ));
            } else {
                findings.push(Finding::new(
                    "TPM",
                    name,
                    Severity::Info,
                    format!("SHA-256={}", &hex[..16]),
                ));
            }
        }
    }
}

fn check_storage(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let st = &data.storage;
    check_volumes(st, findings, snap);

    if let Some(err) = &st.error {
        findings.push(Finding::new(
            "Storage",
            "PhysicalDrive Zugriff",
            Severity::Skip,
            err,
        ));
        return;
    }

    for disk in &st.disks {
        check_disk(disk, findings, snap);
    }
}

fn check_volumes(
    st: &crate::collect::storage::StorageReport,
    findings: &mut Vec<Finding>,
    snap: &mut Snapshot,
) {
    if st.volumes.is_empty()
        && let Some(serial) = st.system_volume_serial
    {
        snap.insert("storage.c_volume_serial", format!("{serial:08X}"));
        findings.push(Finding::new(
            "Storage",
            "Volume Serial (C:)",
            if serial == 0 {
                Severity::Warn
            } else {
                Severity::Ok
            },
            format!("{serial:08X}"),
        ));
    }

    for vol in &st.volumes {
        let lower = vol.letter.to_ascii_lowercase();
        if let Some(win32) = vol.win32_serial {
            snap.insert(
                format!("storage.vol.{lower}.win32_serial"),
                format!("{win32:08X}"),
            );
            if vol.letter == 'C' {
                snap.insert("storage.c_volume_serial", format!("{win32:08X}"));
            }
        }
        if let Some(ntfs64) = vol.ntfs_ioctl_serial.or(vol.ntfs_vbr_serial) {
            snap.insert(
                format!("storage.vol.{lower}.ntfs_serial"),
                format!("{ntfs64:016X}"),
            );
        }

        if let (Some(ioctl), Some(vbr)) = (vol.ntfs_ioctl_serial, vol.ntfs_vbr_serial)
            && ioctl != vbr
        {
            findings.push(Finding::new(
                "Storage",
                format!("Cross-Check Volume {}: (FSCTL vs. Raw VBR)", vol.letter),
                Severity::Fail,
                format!("FSCTL_GET_NTFS_VOLUME_DATA={ioctl:016X} != Raw VBR={vbr:016X}"),
            ));
        }

        if let (Some(win32), Some(ntfs64)) = (
            vol.win32_serial,
            vol.ntfs_ioctl_serial.or(vol.ntfs_vbr_serial),
        ) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "GetVolumeInformationW returns the low 32 bits of the 64-bit NTFS volume serial"
            )]
            let low32 = ntfs64 as u32;
            if win32 != low32 {
                findings.push(Finding::new(
                    "Storage",
                    format!("Cross-Check Volume {}: (Win32 vs. NTFS 64-bit)", vol.letter),
                    Severity::Fail,
                    format!("GetVolumeInformationW={win32:08X} != NTFS_low32={low32:08X}"),
                ));
            }
        }

        let is_zero = vol.win32_serial == Some(0)
            || vol.ntfs_ioctl_serial == Some(0)
            || vol.ntfs_vbr_serial == Some(0);
        let win32_str = vol
            .win32_serial
            .map_or_else(|| "n/a".to_owned(), |s| format!("{s:08X}"));
        let detail = if vol.fs_name.eq_ignore_ascii_case("NTFS") {
            let ioctl_str = vol
                .ntfs_ioctl_serial
                .map_or_else(|| "n/a".to_owned(), |s| format!("{s:016X}"));
            let vbr_str = vol
                .ntfs_vbr_serial
                .map_or_else(|| "n/a".to_owned(), |s| format!("{s:016X}"));
            format!(
                "fs={} win32={win32_str} ntfs_fsctl={ioctl_str} ntfs_vbr={vbr_str}",
                vol.fs_name
            )
        } else {
            format!("fs={} win32={win32_str}", vol.fs_name)
        };
        findings.push(Finding::new(
            "Storage",
            format!("NTFS/Volume Serial ({}:)", vol.letter),
            if is_zero {
                Severity::Warn
            } else {
                Severity::Ok
            },
            detail,
        ));
    }
}

fn check_disk(
    disk: &crate::collect::storage::DiskInfo,
    findings: &mut Vec<Finding>,
    snap: &mut Snapshot,
) {
    let idx = disk.index;
    snap.insert(format!("storage.disk{idx}.product"), &disk.product);
    snap.insert(
        format!("storage.disk{idx}.query_serial"),
        &disk.query_serial,
    );
    if let Some(sn) = &disk.nvme_serial {
        snap.insert(format!("storage.disk{idx}.nvme_serial"), sn);
    }
    if let Some(sig) = &disk.disk_signature {
        snap.insert(format!("storage.disk{idx}.signature"), sig);
    }
    if let Some(mbr) = disk.raw_mbr_signature {
        snap.insert(
            format!("storage.disk{idx}.mbr_signature"),
            format!("{mbr:08X}"),
        );
    }
    if let Some(gpt) = &disk.raw_gpt_guid {
        snap.insert(format!("storage.disk{idx}.raw_gpt_guid"), gpt);
    }

    if is_vm_indicator(&disk.product) || is_vm_indicator(&disk.vendor) {
        findings.push(Finding::new(
            "Storage",
            format!("PhysicalDrive{idx}"),
            Severity::Fail,
            format!("Virtuelle Disk erkannt: {} {}", disk.vendor, disk.product),
        ));
    }

    if is_placeholder_string(&disk.query_serial) {
        findings.push(Finding::new(
            "Storage",
            format!("PhysicalDrive{idx} Serial"),
            Severity::Warn,
            format!("Leer/Platzhalter-Seriennummer: '{}'", disk.query_serial),
        ));
    }

    // Cross-check STORAGE_QUERY_PROPERTY serial vs NVMe IDENTIFY serial
    if let Some(nvme_sn) = &disk.nvme_serial
        && !disk.query_serial.is_empty()
        && !serials_roughly_match(&disk.query_serial, nvme_sn)
    {
        findings.push(Finding::new(
            "Storage",
            format!("Cross-Check PhysicalDrive{idx} (Query vs. NVMe Identify)"),
            Severity::Fail,
            format!(
                "STORAGE_QUERY_PROPERTY='{}' != NVMe IDENTIFY='{nvme_sn}'",
                disk.query_serial
            ),
        ));
    }

    check_disk_signatures(disk, findings);

    findings.push(Finding::new(
        "Storage",
        format!("PhysicalDrive{idx}"),
        Severity::Info,
        format!(
            "bus={} model='{}' serial='{}' nvme=({:?}, {:?}, {:?}) layout={:?}:{:?} mbr_lba0={:?} smart=(h:{:?}, cyc:{:?})",
            disk.bus_type,
            disk.product,
            disk.query_serial,
            disk.nvme_serial,
            disk.nvme_model,
            disk.nvme_firmware,
            disk.partition_style,
            disk.disk_signature,
            disk.raw_mbr_signature.map(|s| format!("{s:08X}")),
            disk.smart_power_on_hours,
            disk.smart_power_cycles
        ),
    ));
}

fn check_disk_signatures(disk: &crate::collect::storage::DiskInfo, findings: &mut Vec<Finding>) {
    let idx = disk.index;

    // Cross-check IOCTL_DISK_GET_DRIVE_LAYOUT_EX vs raw LBA 0 MBR signature
    if disk.partition_style.as_deref() == Some("MBR")
        && let (Some(ioctl_sig), Some(raw_sig)) = (&disk.disk_signature, disk.raw_mbr_signature)
    {
        let raw_hex = format!("{raw_sig:08X}");
        if !ioctl_sig.eq_ignore_ascii_case(&raw_hex) {
            findings.push(Finding::new(
                "Storage",
                format!("Cross-Check PhysicalDrive{idx} MBR Signature (IOCTL vs. LBA 0)"),
                Severity::Fail,
                format!("DRIVE_LAYOUT_EX={ioctl_sig} != LBA0[0x1B8]={raw_hex}"),
            ));
        }
    }

    // Cross-check IOCTL_DISK_GET_DRIVE_LAYOUT_EX vs raw LBA 1 GPT Disk GUID
    if disk.partition_style.as_deref() == Some("GPT")
        && let (Some(ioctl_guid), Some(raw_guid)) = (&disk.disk_signature, &disk.raw_gpt_guid)
        && !ioctl_guid.eq_ignore_ascii_case(raw_guid)
    {
        findings.push(Finding::new(
            "Storage",
            format!("Cross-Check PhysicalDrive{idx} GPT GUID (IOCTL vs. LBA 1)"),
            Severity::Fail,
            format!("DRIVE_LAYOUT_EX={ioctl_guid} != LBA1[0x38]={raw_guid}"),
        ));
    }

    if disk.disk_signature.is_some()
        || disk.raw_mbr_signature.is_some()
        || disk.raw_gpt_guid.is_some()
    {
        let style = disk.partition_style.as_deref().unwrap_or("?");
        let mbr_str = disk
            .raw_mbr_signature
            .map_or_else(|| "n/a".to_owned(), |s| format!("{s:08X}"));
        let layout_str = disk.disk_signature.as_deref().unwrap_or("n/a");
        let suspicious_zero = (style == "MBR" && disk.raw_mbr_signature == Some(0))
            || layout_str == "00000000-0000-0000-0000-000000000000";
        findings.push(Finding::new(
            "Storage",
            format!("PhysicalDrive{idx} MBR/GPT Signature"),
            if suspicious_zero {
                Severity::Warn
            } else {
                Severity::Ok
            },
            format!("style={style} layout={layout_str} mbr_lba0={mbr_str}"),
        ));
    }
}

fn check_network(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let net = &data.network;
    if let Some(err) = &net.error {
        findings.push(Finding::new(
            "Network/NDIS",
            "Adapter-Aufzaehlung",
            Severity::Skip,
            err,
        ));
        return;
    }

    for (idx, nic) in net.adapters.iter().enumerate() {
        let label = format!("{} ({})", nic.friendly_name, nic.description);
        if let Some(cur) = nic.current_mac {
            let cur_str = format_mac(cur);
            snap.insert(format!("nic.{idx}.current_mac"), &cur_str);

            if cur == [0; 6] {
                findings.push(Finding::new(
                    "Network/NDIS",
                    label.clone(),
                    Severity::Warn,
                    "Current MAC ist 00:00:00:00:00:00",
                ));
            } else if (cur[0] & 0x02) != 0 {
                findings.push(Finding::new(
                    "Network/NDIS",
                    label.clone(),
                    Severity::Warn,
                    format!(
                        "Current MAC {cur_str} hat Locally-Administered-Bit (oft gespooft/virtuell)"
                    ),
                ));
            }

            if is_virtual_mac_oui(cur) {
                findings.push(Finding::new(
                    "Network/NDIS",
                    label.clone(),
                    Severity::Warn,
                    format!("Virtuelle/VM-OUI in MAC {cur_str}"),
                ));
            }
        }

        if let Some(perm) = nic.permanent_mac {
            let perm_str = format_mac(perm);
            snap.insert(format!("nic.{idx}.permanent_mac"), &perm_str);

            if let Some(cur) = nic.current_mac
                && cur != perm
            {
                findings.push(Finding::new(
                    "Network/NDIS",
                    format!("Cross-Check MAC ({})", nic.friendly_name),
                    Severity::Fail,
                    format!(
                        "Current MAC ({}) != NDIS Permanent MAC ({perm_str})",
                        format_mac(cur)
                    ),
                ));
            } else {
                findings.push(Finding::new(
                    "Network/NDIS",
                    format!("NDIS Permanent MAC ({})", nic.friendly_name),
                    Severity::Ok,
                    perm_str,
                ));
            }
        }
    }
}

fn check_display(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let disp = &data.display;
    if let Some(err) = &disp.error {
        findings.push(Finding::new(
            "Display/EDID",
            "Monitor-Scan",
            Severity::Skip,
            err,
        ));
        return;
    }

    for (idx, gpu) in disp.display_adapters.iter().enumerate() {
        snap.insert(format!("display.gpu.{idx}"), gpu);
        if is_vm_indicator(gpu) {
            findings.push(Finding::new(
                "Display/EDID",
                format!("GPU {idx}"),
                Severity::Fail,
                format!("Virtueller Display-Adapter: '{gpu}'"),
            ));
        }
    }

    for (idx, mon) in disp.monitors.iter().enumerate() {
        if let Some(reg) = &mon.registry_edid {
            snap.insert(format!("display.monitor.{idx}.id"), &mon.id);
            snap.insert(format!("display.monitor.{idx}.edid_sha256"), &reg.sha256);
            if let Some(s) = &reg.ascii_serial {
                snap.insert(format!("display.monitor.{idx}.ascii_serial"), s);
            }
            if !reg.header_valid || !reg.checksum_valid {
                findings.push(Finding::new(
                    "Display/EDID",
                    format!("EDID Integritaet ({})", mon.id),
                    Severity::Fail,
                    format!(
                        "Ungueltiger EDID-Block (header={}, checksum={})",
                        reg.header_valid, reg.checksum_valid
                    ),
                ));
            }
        }

        if let (Some(reg), Some(live)) = (&mon.registry_edid, &mon.live_edid) {
            if reg.sha256 == live.sha256 {
                findings.push(Finding::new(
                    "Display/EDID",
                    format!("Monitor ({})", mon.id),
                    Severity::Ok,
                    format!(
                        "{} prod={:#06X} ser={:#010X} ascii={:?} ({})",
                        reg.manufacturer,
                        reg.product_code,
                        reg.serial_number,
                        reg.ascii_serial,
                        reg.year
                    ),
                ));
            } else {
                findings.push(Finding::new(
                    "Display/EDID",
                    format!("Cross-Check EDID ({})", mon.id),
                    Severity::Fail,
                    format!(
                        "Registry-EDID ({}) != SetupAPI-Live-EDID ({})",
                        &reg.sha256[..16],
                        &live.sha256[..16]
                    ),
                ));
            }
        }
    }
}

fn check_peripherals(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let per = &data.peripherals;
    if let Some(err) = &per.error {
        findings.push(Finding::new("PCI/USB", "Geraete-Scan", Severity::Skip, err));
        return;
    }

    let mut vm_pci = Vec::new();
    for dev in &per.pci_devices {
        if is_virtual_pci_vendor(dev.vendor_id) {
            vm_pci.push(format!(
                "{:04X}:{:04X} ({})",
                dev.vendor_id, dev.device_id, dev.instance
            ));
        }
    }
    snap.insert("pci.device_count", per.pci_devices.len().to_string());
    if vm_pci.is_empty() {
        findings.push(Finding::new(
            "PCI/USB",
            "PCI Vendor-Check",
            Severity::Ok,
            format!(
                "{} PCI-Geraete geprueft, keine VM-Vendor-IDs",
                per.pci_devices.len()
            ),
        ));
    } else {
        findings.push(Finding::new(
            "PCI/USB",
            "PCI Vendor-Check",
            Severity::Fail,
            format!("Virtuelle PCI-Geraete gefunden: {}", vm_pci.join("; ")),
        ));
    }

    let usb_with_serial: Vec<_> = per
        .usb_devices
        .iter()
        .filter(|u| !u.serial.is_empty())
        .collect();
    for (idx, u) in usb_with_serial.iter().enumerate() {
        snap.insert(
            format!("usb.{idx}"),
            format!("{:04X}:{:04X}:{}", u.vendor_id, u.product_id, u.serial),
        );
    }
    findings.push(Finding::new(
        "PCI/USB",
        "USB-Peripherie",
        Severity::Info,
        format!(
            "{} USB-Geraete ({} mit Hardware-Seriennummer)",
            per.usb_devices.len(),
            usb_with_serial.len()
        ),
    ));
}

fn check_registry(data: &CollectedData, findings: &mut Vec<Finding>, snap: &mut Snapshot) {
    let reg = &data.registry;

    if let Some(guid) = &reg.machine_guid {
        snap.insert("registry.machine_guid", guid);
        if is_bogus_uuid(guid) {
            findings.push(Finding::new(
                "Registry/System",
                "MachineGuid",
                Severity::Fail,
                format!("Ungueltige MachineGuid: {guid}"),
            ));
        } else {
            findings.push(Finding::new(
                "Registry/System",
                "MachineGuid",
                Severity::Ok,
                guid,
            ));
        }
    }
    if let Some(pid) = &reg.product_id {
        snap.insert("registry.product_id", pid);
    }
    if let Some(date) = reg.install_date {
        snap.insert("registry.install_date", date.to_string());
    }
    if let Some(time) = reg.install_time {
        snap.insert("registry.install_time", time.to_string());
    }
    if let Some(name) = &reg.computer_name {
        snap.insert("registry.computer_name", name);
    }
    if let Some(ver) = &reg.display_version {
        snap.insert("registry.display_version", ver);
    }
    if let Some(ed) = &reg.edition_id {
        snap.insert("registry.edition_id", ed);
    }

    if let (Some(reg_build), Some(kusd_build)) = (&reg.current_build, data.system.nt_build)
        && reg_build.parse::<u32>().ok() != Some(kusd_build)
    {
        findings.push(Finding::new(
            "Registry/System",
            "Cross-Check BuildNumber (Registry vs. KUSER_SHARED_DATA)",
            Severity::Fail,
            format!("Registry='{reg_build}' != KUSER_SHARED_DATA={kusd_build}"),
        ));
    }

    if reg.vulnerable_driver_blocklist == Some(0) {
        findings.push(Finding::new(
            "Registry/System",
            "Vulnerable Driver Blocklist",
            Severity::Warn,
            "Microsoft Vulnerable Driver Blocklist ist per Registry deaktiviert",
        ));
    }

    if reg.bcd_testsigning == Some(true)
        || reg.bcd_nointegritychecks == Some(true)
        || reg.bcd_debug == Some(true)
    {
        findings.push(Finding::new(
            "Registry/System",
            "BCD Boot-Flags",
            Severity::Fail,
            format!(
                "Unsichere BCD-Flags aktiv: testsigning={:?}, nointegritychecks={:?}, debug={:?}, hv_launch={:?}",
                reg.bcd_testsigning,
                reg.bcd_nointegritychecks,
                reg.bcd_debug,
                reg.bcd_hypervisor_launch
            ),
        ));
    } else if reg.bcd_hypervisor_launch.is_some()
        || reg.bcd_testsigning.is_some()
        || reg.bcd_bootlog.is_some()
    {
        findings.push(Finding::new(
            "Registry/System",
            "BCD Boot-Flags",
            Severity::Ok,
            format!(
                "testsigning={:?}, nointegritychecks={:?}, debug={:?}, hv_launch={:?}",
                reg.bcd_testsigning,
                reg.bcd_nointegritychecks,
                reg.bcd_debug,
                reg.bcd_hypervisor_launch
            ),
        ));
    }
}

fn check_system(data: &CollectedData, findings: &mut Vec<Finding>) {
    let reg = &data.registry;
    let sys = &data.system;

    if sys.ci_enabled == Some(false) {
        findings.push(Finding::new(
            "Registry/System",
            "Code Integrity",
            Severity::Fail,
            "Code Integrity ist DEAKTIVIERT",
        ));
    }
    if sys.testsigning_enabled == Some(true) {
        findings.push(Finding::new(
            "Registry/System",
            "TestSigning",
            Severity::Fail,
            "TestSigning ist AKTIV (Vanguard blockiert TestSigning)",
        ));
    }
    if sys.kd_debugger_enabled == Some(true) || sys.ci_debug_enabled == Some(true) {
        findings.push(Finding::new(
            "Registry/System",
            "Kernel-Debugger",
            Severity::Fail,
            "Kernel-Debugger / CI DebugMode ist AKTIV",
        ));
    }
    if sys.safe_boot_mode == Some(true) || reg.safe_boot_option.is_some_and(|v| v != 0) {
        findings.push(Finding::new(
            "Registry/System",
            "SafeBoot",
            Severity::Warn,
            "System laeuft im SafeBoot-Modus",
        ));
    }

    match sys.hvci_enabled {
        Some(true) => findings.push(Finding::new(
            "Registry/System",
            "HVCI / Memory Integrity",
            Severity::Ok,
            format!(
                "Aktiv (SecureKernel={:?}, DmaGuard={:?}, Policy: VBS={:?}/HVCI={:?}/LSA={:?})",
                sys.secure_kernel_running,
                sys.dma_guard_enabled,
                reg.vbs_policy,
                reg.hvci_policy,
                reg.lsa_cfg_flags
            ),
        )),
        Some(false) => findings.push(Finding::new(
            "Registry/System",
            "HVCI / Memory Integrity",
            Severity::Warn,
            format!(
                "Deaktiviert (Policy: VBS={:?}/HVCI={:?}/LSA={:?})",
                reg.vbs_policy, reg.hvci_policy, reg.lsa_cfg_flags
            ),
        )),
        None => {}
    }

    if let Some(root) = &sys.nt_system_root {
        findings.push(Finding::new(
            "Registry/System",
            "KUSER_SHARED_DATA",
            Severity::Info,
            format!(
                "Root='{root}' NT={:?}.{:?} Build={:?} BootId={:?} Pages={:?} CI={:?}",
                sys.nt_major,
                sys.nt_minor,
                sys.nt_build,
                sys.boot_id,
                sys.physical_pages,
                sys.ci_options
            ),
        ));
    }
}

/// Detect common placeholder/unprogrammed SMBIOS or disk serial strings.
#[must_use]
pub fn is_placeholder_string(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "to be filled by o.e.m."
            | "default string"
            | "system serial number"
            | "system product name"
            | "system manufacturer"
            | "none"
            | "n/a"
            | "not specified"
            | "not applicable"
            | "chassis serial number"
            | "00000000"
            | "000000000000"
            | "123456789"
            | "unknown"
    ) || t
        .bytes()
        .all(|b| b == b'0' || b == b'F' || b == b'f' || b == b' ')
}

/// Detect well-known VM / emulator / hypervisor strings.
#[must_use]
pub fn is_vm_indicator(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    [
        "qemu",
        "vmware",
        "virtualbox",
        "vbox",
        "bochs",
        "seabios",
        "xen",
        "parallels",
        "red hat",
        "innotek",
        "virtio",
        "hyper-v",
        "virtual hd",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Detect all-zero or all-FF UUIDs.
#[must_use]
pub fn is_bogus_uuid(uuid: &str) -> bool {
    let hex_only: String = uuid.chars().filter(char::is_ascii_hexdigit).collect();
    hex_only.len() < 32
        || hex_only.bytes().all(|b| b == b'0')
        || hex_only.bytes().all(|b| b == b'f' || b == b'F')
}

/// Detect well-known virtualization OUI prefixes in a 6-byte MAC.
#[must_use]
pub const fn is_virtual_mac_oui(mac: [u8; 6]) -> bool {
    matches!(
        (mac[0], mac[1], mac[2]),
        (0x00, 0x05, 0x69)
            | (0x00, 0x0C, 0x29)
            | (0x00, 0x50, 0x56)
            | (0x08, 0x00, 0x27)
            | (0x52, 0x54, 0x00)
            | (0x00, 0x15, 0x5D)
            | (0x00, 0x16, 0x3E)
            | (0x00, 0x1C, 0x42)
    )
}

/// Detect known virtual PCI vendor IDs.
#[must_use]
pub const fn is_virtual_pci_vendor(vendor_id: u16) -> bool {
    matches!(
        vendor_id,
        0x15AD // VMware
            | 0x1AF4 // VirtIO / Red Hat
            | 0x1414 // Microsoft Hyper-V
            | 0x1AB8 // Parallels
            | 0x80EE // VirtualBox / InnoTek
            | 0x1234 // QEMU / Bochs
    )
}

/// Compare two disk serial strings ignoring whitespace, underscores, and dots
/// (Windows `storport` sometimes appends/strips trailing `.` or pads spaces).
#[must_use]
pub fn serials_roughly_match(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect()
    };
    let na = norm(a);
    let nb = norm(b);
    !na.is_empty() && (na == nb || na.contains(&nb) || nb.contains(&na))
}

fn is_all_zero_hex(hex: &str) -> bool {
    !hex.is_empty() && hex.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_placeholders_and_vm_strings() {
        assert!(is_placeholder_string("To be filled by O.E.M."));
        assert!(is_placeholder_string("Default string"));
        assert!(is_placeholder_string("0000000000"));
        assert!(!is_placeholder_string("S4E2NX0M123456"));

        assert!(is_vm_indicator("QEMU HARDDISK"));
        assert!(is_vm_indicator("VMware Virtual Platform"));
        assert!(!is_vm_indicator("Samsung SSD 990 PRO 2TB"));
    }

    #[test]
    fn detects_bogus_uuids_and_virtual_ouis() {
        assert!(is_bogus_uuid("00000000-0000-0000-0000-000000000000"));
        assert!(is_bogus_uuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"));
        assert!(!is_bogus_uuid("12345678-1234-5678-9ABC-DEF011223344"));

        assert!(is_virtual_mac_oui([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]));
        assert!(is_virtual_mac_oui([0x00, 0x15, 0x5D, 0x01, 0x02, 0x03]));
        assert!(!is_virtual_mac_oui([0xD8, 0xBB, 0xC1, 0x11, 0x22, 0x33]));
    }

    #[test]
    fn cross_checks_smbios_vs_registry_mismatch() {
        let mut data = CollectedData::default();
        data.smbios.baseboard_product = "ROG STRIX B650E".to_owned();
        data.registry.baseboard_product = Some("PRIME A320M".to_owned());

        let (findings, _) = evaluate(&data);
        assert!(
            findings
                .iter()
                .any(|f| { f.severity == Severity::Fail && f.check.contains("BaseBoardProduct") })
        );
    }

    #[test]
    fn cross_checks_mac_mismatch() {
        let mut data = CollectedData::default();
        data.network
            .adapters
            .push(crate::collect::network::NicInfo {
                friendly_name: "Ethernet".to_owned(),
                description: "Intel I225-V".to_owned(),
                current_mac: Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
                permanent_mac: Some([0xD8, 0xBB, 0xC1, 0x33, 0x44, 0x55]),
            });

        let (findings, _) = evaluate(&data);
        assert!(
            findings
                .iter()
                .any(|f| { f.severity == Severity::Fail && f.check.contains("Cross-Check MAC") })
        );
        assert!(findings.iter().any(|f| {
            f.severity == Severity::Warn && f.detail.contains("Locally-Administered")
        }));
    }

    #[test]
    fn cross_checks_ntfs_serial_and_mbr_signature_mismatches() {
        let mut data = CollectedData::default();
        data.storage
            .volumes
            .push(crate::collect::storage::VolumeInfo {
                letter: 'C',
                fs_name: "NTFS".to_owned(),
                win32_serial: Some(0x1111_2222),
                ntfs_ioctl_serial: Some(0xAABB_CCDD_3333_4444),
                ntfs_vbr_serial: Some(0xAABB_CCDD_5555_6666),
            });
        data.storage.disks.push(crate::collect::storage::DiskInfo {
            index: 0,
            partition_style: Some("MBR".to_owned()),
            disk_signature: Some("12345678".to_owned()),
            raw_mbr_signature: Some(0xDEAD_BEEF),
            ..Default::default()
        });

        let (findings, snap) = evaluate(&data);
        assert!(
            findings
                .iter()
                .any(|f| { f.severity == Severity::Fail && f.check.contains("FSCTL vs. Raw VBR") })
        );
        assert!(findings.iter().any(|f| {
            f.severity == Severity::Fail && f.check.contains("Win32 vs. NTFS 64-bit")
        }));
        assert!(findings.iter().any(|f| {
            f.severity == Severity::Fail && f.check.contains("MBR Signature (IOCTL vs. LBA 0)")
        }));
        assert_eq!(
            snap.fields
                .get("storage.vol.c.ntfs_serial")
                .map(String::as_str),
            Some("AABBCCDD33334444")
        );
        assert_eq!(
            snap.fields
                .get("storage.disk0.mbr_signature")
                .map(String::as_str),
            Some("DEADBEEF")
        );
    }
}
