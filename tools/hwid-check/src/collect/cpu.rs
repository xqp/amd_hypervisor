//! CPUID identity, security features, hypervisor probe, and TSC/QPC drift.

use raw_cpuid::CpuId;

/// Collected CPU identity, security flags, hypervisor presence, and timing.
#[derive(Clone, Debug, Default)]
pub struct CpuReport {
    /// CPU vendor string (e.g. `"AuthenticAMD"`, `"GenuineIntel"`).
    pub vendor: String,
    /// 48-byte processor brand string from CPUID `0x80000002..=0x80000004`.
    pub brand_string: String,
    /// CPUID leaf 1 signature (family/model/stepping).
    pub signature: u32,
    /// Physical address width from CPUID `0x80000008`.
    pub physical_address_bits: Option<u8>,
    /// Linear address width from CPUID `0x80000008`.
    pub linear_address_bits: Option<u8>,
    /// CPUID leaf `0x16` base frequency in MHz, if reported.
    pub base_frequency_mhz: Option<u16>,
    /// CPUID leaf `0x16` max frequency in MHz, if reported.
    pub max_frequency_mhz: Option<u16>,
    /// Whether CPUID leaf 1 ECX bit 31 (hypervisor present) is set.
    pub hypervisor_present: bool,
    /// Hypervisor vendor string from CPUID `0x40000000`, if present.
    pub hypervisor_vendor: Option<String>,
    /// Hypervisor interface signature from CPUID `0x40000001.EAX` (e.g.
    /// `"Hv#1"`).
    pub hypervisor_interface: Option<String>,
    /// Hypervisor implementation limits leaf (`CPUID 0x40000005.EAX`), if
    /// present.
    pub hypervisor_max_priv_leaf: Option<u32>,
    /// Supported CPU security features (e.g. `"SMEP"`, `"SMAP"`, `"NX"`).
    pub security_features: Vec<&'static str>,
    /// Measured TSC-vs-QPC ratio deviation in parts-per-million across two
    /// short intervals, if measurable on this platform.
    pub tsc_qpc_drift_ppm: Option<u64>,
}

/// Collect CPUID identity and measure TSC-vs-QPC timing stability.
#[must_use]
pub fn collect() -> CpuReport {
    let cpuid = CpuId::new();
    let vendor = cpuid
        .get_vendor_info()
        .map(|v| v.as_str().to_owned())
        .unwrap_or_default();
    let brand_string = cpuid
        .get_processor_brand_string()
        .map(|b| b.as_str().trim().to_owned())
        .unwrap_or_default();

    let (signature, hypervisor_present) = cpuid.get_feature_info().map_or((0, false), |f| {
        let sig = (u32::from(f.extended_family_id()) << 20)
            | (u32::from(f.extended_model_id()) << 16)
            | (u32::from(f.base_family_id()) << 8)
            | (u32::from(f.base_model_id()) << 4)
            | u32::from(f.stepping_id());
        (sig, f.has_hypervisor())
    });

    let (hypervisor_vendor, hypervisor_interface, hypervisor_max_priv_leaf) = if hypervisor_present
    {
        let (vendor_str, iface, max_leaf) = read_hypervisor_details();
        (Some(vendor_str), iface, max_leaf)
    } else {
        (None, None, None)
    };

    let (physical_address_bits, linear_address_bits) = cpuid
        .get_processor_capacity_feature_info()
        .map_or((None, None), |c| {
            (
                Some(c.physical_address_bits()),
                Some(c.linear_address_bits()),
            )
        });

    let (base_frequency_mhz, max_frequency_mhz) =
        cpuid
            .get_processor_frequency_info()
            .map_or((None, None), |f| {
                (
                    Some(f.processor_base_frequency()),
                    Some(f.processor_max_frequency()),
                )
            });

    let mut security_features = Vec::new();
    if let Some(ext) = cpuid.get_extended_feature_info() {
        if ext.has_smep() {
            security_features.push("SMEP");
        }
        if ext.has_smap() {
            security_features.push("SMAP");
        }
    }
    if cpuid
        .get_extended_processor_and_feature_identifiers()
        .is_some_and(|e| e.has_execute_disable())
    {
        security_features.push("NX");
    }

    let tsc_qpc_drift_ppm = measure_tsc_qpc_drift_ppm();

    CpuReport {
        vendor,
        brand_string,
        signature,
        physical_address_bits,
        linear_address_bits,
        base_frequency_mhz,
        max_frequency_mhz,
        hypervisor_present,
        hypervisor_vendor,
        hypervisor_interface,
        hypervisor_max_priv_leaf,
        security_features,
        tsc_qpc_drift_ppm,
    }
}

fn read_hypervisor_details() -> (String, Option<String>, Option<u32>) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86")]
        use core::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::__cpuid;

        let res0 = __cpuid(0x4000_0000);
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&res0.ebx.to_le_bytes());
        bytes[4..8].copy_from_slice(&res0.ecx.to_le_bytes());
        bytes[8..12].copy_from_slice(&res0.edx.to_le_bytes());
        let vendor = String::from_utf8_lossy(&bytes)
            .trim_matches('\0')
            .trim()
            .to_owned();

        let iface = if res0.eax >= 0x4000_0001 {
            let res1 = __cpuid(0x4000_0001);
            let s = String::from_utf8_lossy(&res1.eax.to_le_bytes())
                .trim_matches('\0')
                .to_owned();
            (!s.is_empty()).then_some(s)
        } else {
            None
        };

        let max_priv = if res0.eax >= 0x4000_0005 {
            Some(__cpuid(0x4000_0005).eax)
        } else {
            None
        };

        (vendor, iface, max_priv)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        (String::new(), None, None)
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn measure_tsc_qpc_drift_ppm() -> Option<u64> {
    use core::arch::x86_64::_rdtsc;
    use std::{thread, time::Duration};

    use windows_sys::Win32::System::Performance::QueryPerformanceCounter;

    let sample = || -> Option<(u64, u64)> {
        let mut qpc = 0i64;
        // SAFETY: `qpc` is a valid aligned `i64` out-pointer.
        if unsafe { QueryPerformanceCounter(&raw mut qpc) } == 0 {
            return None;
        }
        // SAFETY: `RDTSC` is always available on x86_64.
        let tsc = unsafe { _rdtsc() };
        u64::try_from(qpc).ok().map(|q| (tsc, q))
    };

    let (t0, q0) = sample()?;
    thread::sleep(Duration::from_millis(25));
    let (t1, q1) = sample()?;
    thread::sleep(Duration::from_millis(25));
    let (t2, q2) = sample()?;

    let dt1 = t1.checked_sub(t0)?;
    let dq1 = q1.checked_sub(q0)?;
    let dt2 = t2.checked_sub(t1)?;
    let dq2 = q2.checked_sub(q1)?;
    if dq1 == 0 || dq2 == 0 {
        return None;
    }

    let r1 = (u128::from(dt1) << 32) / u128::from(dq1);
    let r2 = (u128::from(dt2) << 32) / u128::from(dq2);
    if r1 == 0 {
        return None;
    }
    let diff = r1.abs_diff(r2);
    let ppm = (diff * 1_000_000) / r1;
    u64::try_from(ppm).ok()
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn measure_tsc_qpc_drift_ppm() -> Option<u64> {
    None
}
