//! CLI tool to inspect and update MBR disk signatures, GPT disk GUIDs, and
//! NTFS/FAT volume serial numbers on Windows.
//!
//! Raw disk and volume writes require Administrator elevation. On a live
//! mounted system volume (`C:`), Windows refuses `FSCTL_LOCK_VOLUME`; to
//! change `C:`'s NTFS serial safely, run `disk-id set-volume` offline from
//! `WinPE` or another OS.

mod format;

use anyhow::Result;
#[cfg(windows)]
use anyhow::{Context, bail};
use clap::{Parser, Subcommand};

/// Command-line interface for `disk-id`.
#[derive(Debug, Parser)]
#[command(
    name = "disk-id",
    about = "Zeigt und setzt MBR-Signatur, GPT-Disk-GUID und NTFS/FAT Volume Serials"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Aktuelle MBR/GPT-Signaturen einer Disk oder Volume-Serial anzeigen.
    Show {
        /// Physische Disk-Nummer (z. B. `0` fuer `\\.\PhysicalDrive0`).
        #[arg(long)]
        disk: Option<u32>,
        /// Laufwerksbuchstabe (z. B. `C` oder `E:`).
        #[arg(long)]
        volume: Option<String>,
    },
    /// 32-Bit MBR-Disk-Signatur in LBA 0 (Offset `0x1B8`) setzen.
    SetMbr {
        /// Physische Disk-Nummer (z. B. `0` fuer `\\.\PhysicalDrive0`).
        #[arg(long)]
        disk: u32,
        /// Neue 32-Bit-Signatur als Hex (z. B. `1A2B3C4D`).
        #[arg(long, value_name = "HEX32")]
        signature: String,
        /// Nur pruefen und anzeigen, nichts auf die Disk schreiben.
        #[arg(long)]
        dry_run: bool,
    },
    /// GPT Disk GUID in Primary- und Backup-GPT-Header setzen (inkl. CRC32).
    SetGpt {
        /// Physische Disk-Nummer (z. B. `0` fuer `\\.\PhysicalDrive0`).
        #[arg(long)]
        disk: u32,
        /// Neue Disk GUID im Format `8-4-4-4-12`.
        #[arg(long, value_name = "GUID")]
        guid: String,
        /// Nur pruefen und anzeigen, nichts auf die Disk schreiben.
        #[arg(long)]
        dry_run: bool,
    },
    /// NTFS (64-Bit) oder FAT32/FAT16 (32-Bit) Volume Serial im VBR setzen.
    SetVolume {
        /// Laufwerksbuchstabe (z. B. `E` oder `E:`).
        #[arg(long)]
        volume: String,
        /// Neue Volume Serial: 16 Hex-Zeichen fuer NTFS, 8 Hex-Zeichen fuer
        /// FAT32/FAT16.
        #[arg(long, value_name = "HEX")]
        serial: String,
        /// Nur pruefen und anzeigen, nichts auf das Volume schreiben.
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(windows)]
    {
        run_windows(cli.cmd)
    }
    #[cfg(not(windows))]
    {
        let _ = cli;
        anyhow::bail!("disk-id unterstuetzt nur Windows")
    }
}

#[cfg(windows)]
fn run_windows(cmd: Command) -> Result<()> {
    match cmd {
        Command::Show { disk, volume } => show_info(disk, volume.as_deref()),
        Command::SetMbr {
            disk,
            signature,
            dry_run,
        } => set_mbr(disk, &signature, dry_run),
        Command::SetGpt {
            disk,
            guid,
            dry_run,
        } => set_gpt(disk, &guid, dry_run),
        Command::SetVolume {
            volume,
            serial,
            dry_run,
        } => set_volume(&volume, &serial, dry_run),
    }
}

#[cfg(windows)]
fn parse_drive_letter(input: &str) -> Result<char> {
    let trimmed = input.trim().trim_end_matches(['\\', ':']);
    let mut chars = trimmed.chars();
    let Some(ch) = chars.next() else {
        bail!("Leerer Laufwerksbuchstabe");
    };
    if chars.next().is_some() || !ch.is_ascii_alphabetic() {
        bail!("Ungueltiger Laufwerksbuchstabe: '{input}' (erwartet z. B. 'C' oder 'E:')");
    }
    Ok(ch.to_ascii_uppercase())
}

#[cfg(windows)]
fn show_info(disk: Option<u32>, volume: Option<&str>) -> Result<()> {
    if disk.is_none() && volume.is_none() {
        bail!("Mindestens --disk <N> oder --volume <X> angeben");
    }
    if let Some(d) = disk {
        let dev = RawHandle::open(&format!("\\\\.\\PhysicalDrive{d}"), false)?;
        let sector_size = dev.sector_size();
        let lba0 = dev.read_at(0, sector_size)?;
        let mbr_sig = if lba0.len() >= 512 && lba0[510] == 0x55 && lba0[511] == 0xAA {
            Some(u32::from_le_bytes([
                lba0[0x1B8],
                lba0[0x1B9],
                lba0[0x1BA],
                lba0[0x1BB],
            ]))
        } else {
            None
        };
        let lba1 = dev.read_at(u64::try_from(sector_size)?, sector_size)?;
        let gpt_guid = if lba1.len() >= 92 && &lba1[0..8] == b"EFI PART" {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&lba1[0x38..0x48]);
            Some(format::format_guid(&raw))
        } else {
            None
        };
        println!("PhysicalDrive{d} (sector={sector_size}B):");
        println!(
            "  MBR Signature (LBA0 0x1B8): {}",
            mbr_sig.map_or_else(|| "n/a".to_owned(), |s| format!("{s:08X}"))
        );
        println!(
            "  GPT Disk GUID (LBA1 0x38) : {}",
            gpt_guid.as_deref().unwrap_or("kein GPT")
        );
    }

    if let Some(v) = volume {
        let letter = parse_drive_letter(v)?;
        let dev = RawHandle::open(&format!("\\\\.\\{letter}:"), false)?;
        let mut vbr = dev.read_at(0, 512)?;
        let fs = format::detect_vbr_fs(&vbr);
        println!("Volume {letter}:");
        match fs {
            Some(format::VolumeFs::Ntfs) => {
                let s = u64::from_le_bytes([
                    vbr[0x48], vbr[0x49], vbr[0x4A], vbr[0x4B], vbr[0x4C], vbr[0x4D], vbr[0x4E],
                    vbr[0x4F],
                ]);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "Windows displays the low 32 bits of the 64-bit NTFS serial"
                )]
                let low32 = s as u32;
                let xor32 = ((s >> 32) as u32) ^ low32;
                println!("  FS: NTFS  VBR64={s:016X}  low32={low32:08X}  xor32={xor32:08X}");
            }
            Some(format::VolumeFs::Fat32) => {
                let s = u32::from_le_bytes([vbr[0x43], vbr[0x44], vbr[0x45], vbr[0x46]]);
                println!("  FS: FAT32  BS_VolID={s:08X}");
            }
            Some(format::VolumeFs::Fat16) => {
                let s = u32::from_le_bytes([vbr[0x27], vbr[0x28], vbr[0x29], vbr[0x2A]]);
                println!("  FS: FAT16/12  BS_VolID={s:08X}");
            }
            None => {
                let _ = &mut vbr;
                println!("  FS: unbekannt (kein NTFS/FAT VBR)");
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn set_mbr(disk: u32, signature_hex: &str, dry_run: bool) -> Result<()> {
    let new_sig = format::parse_hex_u32(signature_hex)?;
    let dev = RawHandle::open(&format!("\\\\.\\PhysicalDrive{disk}"), !dry_run)?;
    let sector_size = dev.sector_size();
    let mut lba0 = dev.read_at(0, sector_size)?;
    let old_sig = format::patch_mbr_signature(&mut lba0, new_sig)?;

    if dry_run {
        println!(
            "[DRY-RUN] PhysicalDrive{disk} MBR Signature: {old_sig:08X} -> {new_sig:08X} (nicht geschrieben)"
        );
        return Ok(());
    }

    dev.write_at(0, &lba0)?;
    dev.update_disk_properties();
    println!("PhysicalDrive{disk} MBR Signature aktualisiert: {old_sig:08X} -> {new_sig:08X}");
    Ok(())
}

#[cfg(windows)]
fn set_gpt(disk: u32, guid_str: &str, dry_run: bool) -> Result<()> {
    let new_guid = format::parse_guid(guid_str)?;
    let dev = RawHandle::open(&format!("\\\\.\\PhysicalDrive{disk}"), !dry_run)?;
    let sector_size = dev.sector_size();
    let sector_u64 = u64::try_from(sector_size)?;

    let mut primary = dev.read_at(sector_u64, sector_size)?;
    let (old_guid, primary_crc, backup_lba) = format::patch_gpt_header_guid(&mut primary, new_guid)
        .context("Primary GPT-Header (LBA 1)")?;

    let backup_offset = backup_lba
        .checked_mul(sector_u64)
        .context("Backup-GPT-Offset Ueberlauf")?;
    let mut backup = dev.read_at(backup_offset, sector_size)?;
    let (_, backup_crc, _) = format::patch_gpt_header_guid(&mut backup, new_guid)
        .context("Backup GPT-Header (AlternateLBA)")?;

    let old_str = format::format_guid(&old_guid);
    let new_str = format::format_guid(&new_guid);
    if dry_run {
        println!(
            "[DRY-RUN] PhysicalDrive{disk} GPT Disk GUID: {old_str} -> {new_str} (primary_crc={primary_crc:08X}, backup_crc={backup_crc:08X}, backup_lba={backup_lba})"
        );
        return Ok(());
    }

    dev.write_at(sector_u64, &primary)?;
    dev.write_at(backup_offset, &backup)?;
    dev.update_disk_properties();
    println!(
        "PhysicalDrive{disk} GPT Disk GUID aktualisiert: {old_str} -> {new_str} (Primary + Backup LBA {backup_lba}, CRC32 aktualisiert)"
    );
    Ok(())
}

#[cfg(windows)]
fn set_volume(volume: &str, serial_hex: &str, dry_run: bool) -> Result<()> {
    let letter = parse_drive_letter(volume)?;
    let dev = RawHandle::open(&format!("\\\\.\\{letter}:"), !dry_run)?;
    let sector_size = dev.sector_size().max(512);

    let mut vbr = dev.read_at(0, sector_size)?;
    let info = format::patch_vbr_serial(&mut vbr, serial_hex)?;

    let mut backup_vbr = None;
    if let Some(bk_off) = info.backup_offset
        && let Ok(mut bk) = dev.read_at(bk_off, sector_size)
        && format::detect_vbr_fs(&bk) == Some(info.fs)
        && format::patch_vbr_serial(&mut bk, serial_hex).is_ok()
    {
        backup_vbr = Some((bk_off, bk));
    }

    if dry_run {
        println!(
            "[DRY-RUN] Volume {letter}: ({}) Serial: {} -> {} (backup_vbr={})",
            info.fs.name(),
            info.old_serial,
            info.new_serial,
            backup_vbr.is_some()
        );
        return Ok(());
    }

    dev.lock_and_dismount_volume(letter)?;
    let write_res = (|| -> Result<()> {
        dev.write_at(0, &vbr)?;
        if let Some((bk_off, bk)) = &backup_vbr {
            dev.write_at(*bk_off, bk)?;
        }
        Ok(())
    })();
    dev.unlock_volume();
    write_res?;

    println!(
        "Volume {letter}: ({}) Serial aktualisiert: {} -> {} (Backup-VBR={})",
        info.fs.name(),
        info.old_serial,
        info.new_serial,
        if backup_vbr.is_some() {
            "aktualisiert"
        } else {
            "nicht vorhanden"
        }
    );
    Ok(())
}

#[cfg(windows)]
struct RawHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl RawHandle {
    fn open(path: &str, write: bool) -> Result<Self> {
        use windows_sys::Win32::{
            Foundation::{ERROR_ACCESS_DENIED, GetLastError, INVALID_HANDLE_VALUE},
            Storage::FileSystem::{
                CreateFileW, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
                FILE_SHARE_WRITE, OPEN_EXISTING,
            },
        };

        let wide: Vec<u16> = path.encode_utf16().chain(core::iter::once(0)).collect();
        let access = if write {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE
        } else {
            FILE_GENERIC_READ
        };
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: `GetLastError` is always safe.
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                bail!("Zugriff auf {path} verweigert (als Administrator ausfuehren)");
            }
            bail!("Konnte {path} nicht oeffnen (Win32-Fehler {err})");
        }
        Ok(Self(handle))
    }

    fn sector_size(&self) -> usize {
        use windows_sys::Win32::System::IO::DeviceIoControl;

        const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
        let mut buf = [0u8; 64];
        let mut returned = 0u32;
        // SAFETY: `self.0` is an open device handle and `buf` is 64 bytes.
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                core::ptr::null(),
                0,
                buf.as_mut_ptr().cast(),
                u32::try_from(buf.len()).unwrap_or(64),
                &raw mut returned,
                core::ptr::null_mut(),
            )
        };
        if ok != 0 && returned >= 24 {
            // `DISK_GEOMETRY.BytesPerSector` is at offset 20.
            let bps = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
            if bps >= 512 && bps.is_power_of_two() && bps <= 4096 {
                return bps;
            }
        }
        512
    }

    fn seek(&self, offset: u64) -> Result<()> {
        use windows_sys::Win32::{
            Foundation::GetLastError,
            Storage::FileSystem::{FILE_BEGIN, SetFilePointerEx},
        };

        let off_i64 = i64::try_from(offset).context("Offset ueberschreitet i64")?;
        let mut new_pos = 0i64;
        // SAFETY: `self.0` is an open handle and `new_pos` is a valid pointer.
        let ok = unsafe { SetFilePointerEx(self.0, off_i64, &raw mut new_pos, FILE_BEGIN) };
        if ok == 0 {
            // SAFETY: `GetLastError` is always safe.
            let err = unsafe { GetLastError() };
            bail!("SetFilePointerEx({offset:#x}) fehlgeschlagen (Win32-Fehler {err})");
        }
        Ok(())
    }

    fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        use windows_sys::Win32::{Foundation::GetLastError, Storage::FileSystem::ReadFile};

        self.seek(offset)?;
        let mut buf = vec![0u8; len];
        let mut read = 0u32;
        let len_u32 = u32::try_from(len).context("Leselaenge zu gross")?;
        // SAFETY: `self.0` is an open handle and `buf` is valid for `len_u32`
        // bytes.
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                len_u32,
                &raw mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || (read as usize) < len {
            // SAFETY: `GetLastError` is always safe.
            let err = unsafe { GetLastError() };
            bail!(
                "ReadFile bei Offset {offset:#x} fehlgeschlagen (gelesen={read}/{len}, Win32-Fehler {err})"
            );
        }
        Ok(buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        use windows_sys::Win32::{Foundation::GetLastError, Storage::FileSystem::WriteFile};

        self.seek(offset)?;
        let mut written = 0u32;
        let len_u32 = u32::try_from(data.len()).context("Schreiblaenge zu gross")?;
        // SAFETY: `self.0` is an open writable handle and `data` is valid for
        // `len_u32` bytes.
        let ok = unsafe {
            WriteFile(
                self.0,
                data.as_ptr(),
                len_u32,
                &raw mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || (written as usize) != data.len() {
            // SAFETY: `GetLastError` is always safe.
            let err = unsafe { GetLastError() };
            bail!(
                "WriteFile bei Offset {offset:#x} fehlgeschlagen (geschrieben={written}/{}, Win32-Fehler {err})",
                data.len()
            );
        }
        Ok(())
    }

    fn lock_and_dismount_volume(&self, letter: char) -> Result<()> {
        use windows_sys::Win32::{Foundation::GetLastError, System::IO::DeviceIoControl};

        const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
        const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;

        let mut returned = 0u32;
        // SAFETY: `self.0` is an open volume handle.
        let locked = unsafe {
            DeviceIoControl(
                self.0,
                FSCTL_LOCK_VOLUME,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut returned,
                core::ptr::null_mut(),
            )
        };
        if locked == 0 {
            // SAFETY: `GetLastError` is always safe.
            let err = unsafe { GetLastError() };
            bail!(
                "FSCTL_LOCK_VOLUME auf {letter}: fehlgeschlagen (Win32-Fehler {err}). \
                 Volume ist aktiv (z. B. laufendes Windows auf C:): fuer das System-Volume \
                 bitte offline aus WinPE/Recovery oder einem anderen OS ausfuehren."
            );
        }

        // SAFETY: `self.0` is an open, locked volume handle.
        let dismounted = unsafe {
            DeviceIoControl(
                self.0,
                FSCTL_DISMOUNT_VOLUME,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut returned,
                core::ptr::null_mut(),
            )
        };
        if dismounted == 0 {
            // SAFETY: `GetLastError` is always safe.
            let err = unsafe { GetLastError() };
            self.unlock_volume();
            bail!("FSCTL_DISMOUNT_VOLUME auf {letter}: fehlgeschlagen (Win32-Fehler {err})");
        }
        Ok(())
    }

    fn unlock_volume(&self) {
        use windows_sys::Win32::System::IO::DeviceIoControl;

        const FSCTL_UNLOCK_VOLUME: u32 = 0x0009_001C;
        let mut returned = 0u32;
        // SAFETY: `self.0` is an open volume handle.
        let _ = unsafe {
            DeviceIoControl(
                self.0,
                FSCTL_UNLOCK_VOLUME,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut returned,
                core::ptr::null_mut(),
            )
        };
    }

    fn update_disk_properties(&self) {
        use windows_sys::Win32::System::IO::DeviceIoControl;

        const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
        let mut returned = 0u32;
        // SAFETY: `self.0` is an open disk handle.
        let _ = unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_DISK_UPDATE_PROPERTIES,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut returned,
                core::ptr::null_mut(),
            )
        };
    }
}

#[cfg(windows)]
impl Drop for RawHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;

        // SAFETY: `self.0` is a valid handle owned exclusively by `self`.
        unsafe { CloseHandle(self.0) };
    }
}
