//! Builds the UEFI crates and stages the EFI system partition.
//!
//! The ESP is a plain directory rather than a filesystem image: QEMU's
//! virtual-FAT driver serves it to the guest directly, so boot media is
//! regenerated from source on every run and no image artifact ever needs to
//! be built, tracked, or cleaned up.

use std::{env, fs, path::PathBuf, process::Command};

use anyhow::{Context, Result};

use crate::{Guest, paths, proc};

/// UEFI crates staged into the ESP: package name, image file produced under
/// `target/`, and destination path inside the ESP.
const IMAGES: [(&str, &str, &str); 2] = [
    ("hv-loader", "hv-loader.efi", "EFI/BOOT/BOOTX64.EFI"),
    ("hv-core", "hv-core.efi", "pulzar.efi"),
];

/// Cargo build profile.
#[derive(Clone, Copy)]
pub enum Profile {
    /// Debug profile (`target/.../debug`).
    Debug,
    /// Release profile (`target/.../release`).
    Release,
}

impl Profile {
    /// Selects [`Profile::Release`] when `release` is set, otherwise
    /// [`Profile::Debug`].
    pub const fn from_release(release: bool) -> Self {
        if release { Self::Release } else { Self::Debug }
    }
}

/// An optional `hv-core` feature a staged build can switch on.
#[derive(Clone, Copy)]
pub enum Feature {
    /// The virtual TPM (`hv-core/vtpm`).
    Vtpm,
    /// The guest-invisible live overlay HUD (`hv-core/overlay`).
    Overlay,
    /// Trusting the guest with the machine's memory (`hv-core/trusted-guest`).
    TrustedGuest,
    /// Leaving the performance counters to the guest
    /// (`hv-core/pmu-passthrough`).
    PmuPassthrough,
    /// Observing legacy PCI configuration accesses (`hv-core/pciconf-capture`).
    PciconfCapture,
    /// Spoofing a subsystem identity over legacy PCI config
    /// (`hv-core/pciconf-spoof`).
    PciconfSpoof,
}

impl Feature {
    /// The `cargo build --features` argument this switches on.
    const fn flag(self) -> &'static str {
        match self {
            Self::Vtpm => "hv-core/vtpm",
            Self::Overlay => "hv-core/overlay",
            Self::TrustedGuest => "hv-core/trusted-guest",
            Self::PmuPassthrough => "hv-core/pmu-passthrough",
            Self::PciconfCapture => "hv-core/pciconf-capture",
            Self::PciconfSpoof => "hv-core/pciconf-spoof",
        }
    }
}

/// Build options for staging the UEFI boot media.
pub struct Options {
    /// Guest OS target for `hv-loader`.
    pub os: Guest,
    /// Cargo build profile.
    pub profile: Profile,
    /// Compile every log record out of both images.
    pub silent: bool,
    /// Optional `hv-core` features to switch on for this build.
    pub features: Vec<Feature>,
}

/// Compiles the UEFI crates and repopulates `dist/esp/` from scratch,
/// returning its path.
///
/// `options.silent` builds both images with their `quiet` feature, which takes
/// `log`'s static maximum level to `Off` and so compiles every record out of
/// the whole image. It is asked of both packages rather than one, even though
/// `log` is compiled once for the build and either would do it: a flag whose
/// effect depends on feature unification is one that stops working the moment
/// the dependency graph changes.
pub fn stage(options: &Options) -> Result<PathBuf> {
    let root = paths::workspace_root()?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut build = Command::new(cargo);
    build.current_dir(&root).arg("build");
    for (package, _, _) in IMAGES {
        build.args(["--package", package]);
    }
    if matches!(options.profile, Profile::Release) {
        build.arg("--release");
    }
    build.args(["--features", "hv-core/nested,hv-loader/nested"]);
    // OVMF keeps its SecureBoot and SetupMode variable cache where the portal's
    // one-byte shadow cannot detach it, and arming the read there breaks the
    // guest's boot instead of spoofing anything. The shadow is a real-hardware
    // facility, so it is compiled out of every QEMU image.
    build.args(["--features", "hv-core/no-variable-spoof"]);
    if options.os == Guest::Windows {
        build.args(["--features", "hv-loader/windows-guest"]);
    } else if options.os == Guest::Cachyos {
        build.args(["--features", "hv-loader/cachyos-guest"]);
    }
    for feature in &options.features {
        build.args(["--features", feature.flag()]);
    }
    if options.silent {
        let features: Vec<String> = IMAGES
            .iter()
            .map(|(package, _, _)| format!("{package}/quiet"))
            .collect();
        build.args(["--features", &features.join(",")]);
    }
    proc::run(&mut build, "it ships with the Rust toolchain")?;

    let profile = match options.profile {
        Profile::Release => "release",
        Profile::Debug => "debug",
    };
    let artifacts = root.join("target/x86_64-unknown-uefi").join(profile);
    let dir = paths::esp_dir()?;
    if dir.exists() {
        fs::remove_dir_all(&dir)
            .with_context(|| format!("failed to clear stale ESP at {}", dir.display()))?;
    }
    for (_, image, destination) in IMAGES {
        let to = dir.join(destination);
        let parent = to
            .parent()
            .with_context(|| format!("{} has no parent directory", to.display()))?;
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
        fs::copy(artifacts.join(image), &to)
            .with_context(|| format!("failed to stage {image} as {}", to.display()))?;
    }
    println!("staged ESP at {}", dir.display());
    Ok(dir)
}
