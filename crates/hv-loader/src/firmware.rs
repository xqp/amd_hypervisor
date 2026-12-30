//! Everything the loader asks of firmware.
//!
//! Boot services are only available while the loader runs, so every use of them
//! is gathered here: the loader's own image, the reserved chunk, the hypervisor
//! image's file, and firmware's memory map. Nothing in this module knows how a
//! page table or a PE image is built, and nothing outside it calls a boot
//! service.
//!
//! Firmware objects are closed explicitly rather than dropped, because the
//! loader ends by jumping into the hypervisor and never returns: no destructor
//! at the end of `main` will ever run.

extern crate alloc;

pub mod console;

use alloc::{string::ToString, vec::Vec};

use clock::{Civil, Wall};
use log::{info, warn};
use menu::{Guest, Kind, Saved};
use paging::{Ram, as_usize};
use uefi::{
    Guid, Handle, Status,
    boot::{
        self, AllocateType, LoadImageSource, MemoryDescriptor, MemoryType, OpenProtocolAttributes,
        OpenProtocolParams, ScopedProtocol,
    },
    cstr16,
    mem::memory_map::{MemoryMap, MemoryMapMut},
    proto::{
        BootPolicy,
        console::gop::{GraphicsOutput, PixelFormat},
        device_path::{DevicePath, DevicePathNodeEnum, build, media::PartitionSignature},
        loaded_image::LoadedImage,
        media::{
            file::{File, FileAttribute, FileInfo, FileMode, RegularFile},
            fs::SimpleFileSystem,
        },
    },
    runtime, system,
    table::cfg::ConfigTableEntry,
};
use x86_64::PhysAddr;

use crate::{
    error::{Context, LoaderError},
    wide,
};

/// Path of the hypervisor image on the boot volume.
///
/// The Windows boot manager's own place, so a machine whose firmware boots
/// Windows by default finds the hypervisor where it was already looking:
/// the loader is staged as the removable-media boot program, and the core
/// under the path this names.
const IMAGE_PATH: &uefi::CStr16 = cstr16!("\\pulzar.efi");

/// Path of the boot menu's choices on the boot volume, beside the image.
const SETTINGS_PATH: &uefi::CStr16 = cstr16!("\\pulzar.cfg");

/// Path of the TPM's saved NV memory on the boot volume, beside the image.
const NV_PATH: &uefi::CStr16 = cstr16!("\\pulzar.nv");

/// Bytes of that file that are read. It takes a couple of hundred.
const SETTINGS_BYTES: usize = 4096;

/// The guest this loader starts where nobody chose one.
pub const BUILT_FOR: Kind = if cfg!(feature = "windows-guest") {
    Kind::Windows
} else if cfg!(feature = "cachyos-guest") {
    Kind::Limine
} else {
    Kind::Ubuntu
};

/// UEFI path of the image that starts a guest of `kind`.
const fn guest_path(kind: Kind) -> &'static uefi::CStr16 {
    match kind {
        Kind::Windows => cstr16!("\\EFI\\Microsoft\\Boot\\bootmgfw.efi"),
        Kind::Ubuntu => cstr16!("\\EFI\\ubuntu\\shimx64.efi"),
        Kind::Limine => cstr16!("\\EFI\\limine\\limine_x64.efi"),
    }
}

/// The loader's own image, as firmware describes it.
///
/// Its handle remains the parent of the preloaded guest image through
/// `StartImage`, while its range remains part of the firmware snapshot handed
/// to the guest.
#[derive(Clone, Copy, Debug)]
pub struct Loader {
    /// Handle firmware created when it loaded this image.
    pub handle: Handle,
    /// Base address of the loaded image. Firmware's identity map makes this
    /// both its physical and its virtual address.
    pub base: u64,
    /// Bytes the image occupies, rounded up to a whole number of pages —
    /// firmware allocated it in pages, so the rounding stays inside the
    /// allocation and the tail gets wiped with the rest.
    pub size: u64,
}

/// An EFI image that firmware has loaded but not started.
#[derive(Clone, Copy, Debug)]
pub struct GuestImage {
    /// Handle firmware assigned to the loaded image.
    pub handle: Handle,
}

/// A guest this machine has, and where.
#[derive(Clone, Copy, Debug)]
pub struct Found {
    /// Which guest it is.
    pub guest: Guest,
    /// The volume its image is on.
    volume: Handle,
}

/// Finds every guest this loader knows how to start.
///
/// Every Simple File System volume is searched, because firmware gives their
/// handles no meaningful order. For the same reason nothing is chosen here: a
/// boot decision made from handle order would not be reproducible.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if the volumes cannot be listed or one of them
/// cannot be searched.
pub fn find_guests() -> Result<Vec<Found>, LoaderError> {
    let volumes =
        boot::find_handles::<SimpleFileSystem>().context("enumerate filesystem volumes")?;
    let mut found = Vec::new();
    for kind in Kind::ALL {
        for &volume in &volumes {
            if contains_guest(volume, kind)? {
                let partition = partition_of(volume);
                let guest = Guest { kind, partition };
                info!("loader: found the guest {guest}");
                found.push(Found { guest, volume });
            }
        }
    }
    Ok(found)
}

/// Asks firmware to load the image of `found`.
///
/// # Errors
///
/// [`LoaderError::GuestPath`] if its path cannot be put together, or
/// [`LoaderError::Firmware`] if firmware will not load it.
pub fn load_guest(found: &Found) -> Result<GuestImage, LoaderError> {
    info!("loader: loading the guest {}", found.guest);
    Ok(GuestImage {
        handle: load_from(found)?,
    })
}

/// The identifier of the partition `volume` is, where it is one of a GUID
/// partition table's.
fn partition_of(volume: Handle) -> Option<Guid> {
    // SAFETY: as in `contains_guest`: whatever `volume` publishes stays
    // installed for the whole boot-services phase, and this `ScopedProtocol`
    // is gone when the function returns.
    let device = unsafe {
        boot::open_protocol::<DevicePath>(
            OpenProtocolParams {
                handle: volume,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .ok()?;
    device.node_iter().find_map(|node| match node.as_enum() {
        Ok(DevicePathNodeEnum::MediaHardDrive(partition)) => {
            match partition.partition_signature() {
                PartitionSignature::Guid(guid) => Some(guid),
                _ => None,
            }
        }
        _ => None,
    })
}

/// What the boot menu was last told, or nothing where it never was.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if there is a file and it cannot be read.
pub fn read_settings() -> Result<Saved, LoaderError> {
    let mut volume = boot::get_image_file_system(boot::image_handle())
        .context("open the boot volume for the boot menu's settings")?;
    let mut root = volume
        .open_volume()
        .context("open the boot volume's root directory for the boot menu's settings")?;
    let handle = match root.open(SETTINGS_PATH, FileMode::Read, FileAttribute::empty()) {
        Ok(handle) => handle,
        Err(error) if error.status() == Status::NOT_FOUND => return Ok(Saved::default()),
        Err(error) => return Err(error).context("open the boot menu's settings"),
    };
    let mut file = handle
        .into_regular_file()
        .ok_or(LoaderError::SettingsUnreadable)?;
    let mut bytes = alloc::vec![0; SETTINGS_BYTES];
    let read = file
        .read(&mut bytes)
        .context("read the boot menu's settings")?;
    // A full buffer is a file that may go on, whose last line may be half one.
    let text = (read < bytes.len())
        .then(|| str::from_utf8(&bytes[..read]).ok())
        .flatten()
        .ok_or(LoaderError::SettingsUnreadable)?;
    Ok(Saved::parse(text))
}

/// Keeps `saved` for the next boot, in place of what was there.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if the boot volume will not take it.
pub fn write_settings(saved: &Saved) -> Result<(), LoaderError> {
    let mut volume = boot::get_image_file_system(boot::image_handle())
        .context("open the boot volume to keep the boot menu's settings")?;
    let mut root = volume
        .open_volume()
        .context("open the boot volume's root directory to keep the boot menu's settings")?;
    // Written anew rather than over: a shorter text would leave the end of the
    // longer one behind it.
    match root.open(SETTINGS_PATH, FileMode::ReadWrite, FileAttribute::empty()) {
        Ok(old) => old
            .delete()
            .context("remove the boot menu's old settings")?,
        Err(error) if error.status() == Status::NOT_FOUND => {}
        Err(error) => return Err(error).context("open the boot menu's old settings"),
    }
    let mut file = root
        .open(
            SETTINGS_PATH,
            FileMode::CreateReadWrite,
            FileAttribute::empty(),
        )
        .context("create the boot menu's settings")?
        .into_regular_file()
        .ok_or(LoaderError::SettingsUnreadable)?;
    file.write(saved.to_string().as_bytes())
        .context("write the boot menu's settings")?;
    file.flush().context("keep the boot menu's settings")
}

/// Reads the TPM's saved NV memory from `\pulzar.nv` into a reserved run of
/// pages, and answers where it is and how large.
///
/// Nothing where there is no such file: the first boot, before the guest has
/// ever saved any, and every boot of an image built without the TPM. A file
/// that cannot be read, or whose pages firmware will not reserve, is nothing
/// too, logged — the TPM is then manufactured afresh rather than the boot
/// refused, which is what a machine without saved state does anyway.
///
/// The region is [`MemoryType::RESERVED`], as the chunk is and for the same
/// reason: it survives the loader being unloaded and `ExitBootServices`, and
/// nothing later reclaims it, so the hypervisor reaches the bytes through its
/// own map of RAM long after. The bytes are written through firmware's identity
/// map, under which the physical base is the pointer.
pub fn load_nv() -> Option<(PhysAddr, u64)> {
    let mut volume = boot::get_image_file_system(boot::image_handle())
        .map_err(|error| warn!("loader: the TPM's saved NV memory volume would not open ({error})"))
        .ok()?;
    let mut root = volume.open_volume().ok()?;
    let handle = match root.open(NV_PATH, FileMode::Read, FileAttribute::empty()) {
        Ok(handle) => handle,
        Err(error) if error.status() == Status::NOT_FOUND => return None,
        Err(error) => {
            warn!(
                "loader: the TPM's saved NV memory would not open ({error}); the TPM starts fresh"
            );
            return None;
        }
    };
    let mut file = handle.into_regular_file()?;
    let size = nv_size(&mut file)?;
    if size == 0 {
        return None;
    }
    let pages = as_usize(wide(size).div_ceil(paging::chunk::FRAME_SIZE));
    let base = boot::allocate_pages(AllocateType::AnyPages, MemoryType::RESERVED, pages)
        .or_else(|_| {
            boot::allocate_pages(AllocateType::AnyPages, MemoryType::RUNTIME_SERVICES_DATA, pages)
        })
        .map_err(|error| {
            warn!("loader: the TPM's saved NV memory would not fit a reservation ({error}); the TPM starts fresh");
        })
        .ok()?;
    // SAFETY: `allocate_pages` just handed out `pages` whole pages at `base`,
    // owned by nothing else, and firmware's identity map makes the physical
    // base a writable pointer. The buffer is `pages * FRAME_SIZE` bytes, which
    // is at least `size`.
    let buffer = unsafe {
        core::slice::from_raw_parts_mut(base.as_ptr(), pages * as_usize(paging::chunk::FRAME_SIZE))
    };
    let mut read = 0;
    while read < size {
        match file.read(&mut buffer[read..size]) {
            Ok(0) => break,
            Ok(got) => read += got,
            Err(error) => {
                warn!(
                    "loader: the TPM's saved NV memory would not read ({error}); the TPM starts fresh"
                );
                return None;
            }
        }
    }
    if read != size {
        warn!(
            "loader: the TPM's saved NV memory was shorter than its size says; the TPM starts fresh"
        );
        return None;
    }
    Some((PhysAddr::new(wide(base.addr().get())), wide(size)))
}

/// How many bytes a file is, from the information firmware keeps on it.
///
/// Nothing where firmware will not say, logged: the file is then left unread.
fn nv_size(file: &mut RegularFile) -> Option<usize> {
    let mut info = alloc::vec![0u8; 512];
    loop {
        match file.get_info::<FileInfo>(&mut info) {
            Ok(info) => break as_usize(info.file_size()),
            Err(error) if error.status() == Status::BUFFER_TOO_SMALL => {
                info.resize(error.data().unwrap_or(info.len() * 2), 0);
            }
            Err(error) => {
                warn!("loader: the TPM's saved NV memory size is unknown ({error}); the TPM starts fresh");
                return None;
            }
        }
    }
    .into()
}

/// Whether `volume` contains the image of a guest of `kind`.
///
/// A missing file is the ordinary answer for almost every volume. Any other
/// firmware error means the volume could not be inspected reliably and stops
/// the boot rather than making a selection from an incomplete search.
fn contains_guest(volume: Handle, kind: Kind) -> Result<bool, LoaderError> {
    // SAFETY: `volume` is a handle that publishes `SimpleFileSystem`, installed
    // by firmware's own driver and left in place for the whole boot-services
    // phase. A `GetProtocol` open is untracked, so the obligation is that the
    // interface is neither uninstalled nor reinstalled while the returned
    // `ScopedProtocol` is alive; nothing the loader or firmware does here does
    // so, and this runs on the boot processor alone.
    let mut filesystem = unsafe {
        boot::open_protocol::<SimpleFileSystem>(
            OpenProtocolParams {
                handle: volume,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .context("open a filesystem volume")?;
    let mut root = filesystem
        .open_volume()
        .context("open a filesystem root directory")?;
    match root.open(guest_path(kind), FileMode::Read, FileAttribute::empty()) {
        Ok(_) => Ok(true),
        Err(error) if error.status() == Status::NOT_FOUND => Ok(false),
        Err(error) => Err(LoaderError::Firmware {
            operation: "inspect a filesystem volume for the guest image",
            status: error.status(),
        }),
    }
}

/// Loads the image of `found` by its full device path.
///
/// `LoadImage` needs a device path rather than a filesystem handle. The volume
/// already publishes its hardware path, so the file node is appended to that
/// path instead of reconstructing a disk or partition path from guessed
/// firmware details.
fn load_from(found: &Found) -> Result<Handle, LoaderError> {
    // SAFETY: as in `contains_guest`: the volume publishes `DevicePath` for the
    // whole boot-services phase, and nothing uninstalls it while this
    // `ScopedProtocol` is alive on the single running boot processor.
    let device = unsafe {
        boot::open_protocol::<DevicePath>(
            OpenProtocolParams {
                handle: found.volume,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .context("open the guest volume device path")?;
    let mut storage = Vec::new();
    let mut builder = build::DevicePathBuilder::with_vec(&mut storage);
    for node in device.node_iter() {
        builder = builder.push(&node).map_err(|_| LoaderError::GuestPath)?;
    }
    let path = builder
        .push(&build::media::FilePath {
            path_name: guest_path(found.guest.kind),
        })
        .map_err(|_| LoaderError::GuestPath)?
        .finalize()
        .map_err(|_| LoaderError::GuestPath)?;
    boot::load_image(
        boot::image_handle(),
        LoadImageSource::FromDevicePath {
            device_path: path,
            boot_policy: BootPolicy::ExactMatch,
        },
    )
    .context("load the guest image")
}

/// Reports where firmware put the loader image.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if the loaded-image protocol cannot be opened,
/// which would mean firmware did not give us the handle it started us with.
pub fn loaded_self() -> Result<Loader, LoaderError> {
    let handle = boot::image_handle();
    // SAFETY: `handle` is the handle firmware created for this running image,
    // whose `LoadedImage` interface firmware installs and keeps for as long as
    // the image is loaded. Nothing reinstalls it while the returned
    // `ScopedProtocol` is alive, so the untracked `GetProtocol` open is sound.
    let mut image = unsafe {
        boot::open_protocol::<LoadedImage>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .context("open the loader's own loaded-image protocol")?;
    let (base, size) = image.info();
    // SAFETY: the callback is linked into this image and firmware invokes it
    // before releasing the image's pages, which satisfies `set_unload`'s
    // lifetime contract.
    unsafe { image.set_unload(unload_self) };
    Ok(Loader {
        handle,
        base: wide(base.addr()),
        size: size.next_multiple_of(paging::chunk::FRAME_SIZE),
    })
}

/// Accepts firmware's request to unload this image.
extern "efiapi" fn unload_self(_image: Handle) -> Status {
    Status::SUCCESS
}

/// The physical memory the loader acquires for the hypervisor handoff.
///
/// The chunk remains reserved for the hypervisor. The trampoline is held as
/// boot-services data until EBS succeeds; while the boot processor is stopped
/// at the success notification, the hypervisor starts the other processors and
/// clears the page before the guest can reclaim it.
#[derive(Clone, Copy, Debug)]
pub struct Reserved {
    /// Base of the hypervisor's chunk of [`paging::chunk::CHUNK_SIZE`] bytes,
    /// [`paging::chunk::CHUNK_ALIGN`] aligned and below 4 GiB.
    pub chunk: PhysAddr,
    /// Base of the page the other processors start executing on, below 1 MiB.
    pub trampoline: PhysAddr,
}

/// Acquires both regions.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if firmware cannot satisfy either request.
pub fn reserve() -> Result<Reserved, LoaderError> {
    Ok(Reserved {
        chunk: allocate_chunk()?,
        trampoline: allocate_trampoline()?,
    })
}

/// Reserves the one region of physical memory the hypervisor will own.
///
/// [`MemoryType::RESERVED`] is what keeps the region out of every later
/// consumer's hands, firmware's included, and unlike loader-owned memory it
/// survives the loader being unloaded — which it must, since it holds the page
/// tables the hypervisor is running on by then. Where firmware refuses to hand
/// memory out under that type, the request is retried as
/// [`MemoryType::RUNTIME_SERVICES_DATA`]: the type every implementation must
/// support, that also survives `ExitBootServices` and is never reclaimed, and
/// that pulzar owns outright anyway because it never calls the runtime
/// services.
///
/// Firmware only promises page alignment, so the request is one alignment
/// larger than the chunk and the base is rounded up inside it. The slack stays
/// reserved and unused: freeing it would hand a hole back in the middle of a
/// region whose whole purpose is to be untouchable.
///
/// The ceiling is not arbitrary. The hypervisor's PML4 is one of the chunk's
/// frames, and the last thing a processor being started does before it enters
/// long mode is load that address into `CR3` — while it is still in 32-bit
/// protected mode, where the register is 32 bits wide. A chunk above 4 GiB
/// would give it a page table it cannot name.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if firmware has no contiguous region that large
/// below 4 GiB.
fn allocate_chunk() -> Result<PhysAddr, LoaderError> {
    let span = paging::chunk::CHUNK_SIZE + paging::chunk::CHUNK_ALIGN;
    let pages = as_usize(span / paging::chunk::FRAME_SIZE);
    let base = match boot::allocate_pages(
        AllocateType::MaxAddress(FOUR_GIB),
        MemoryType::RESERVED,
        pages,
    ) {
        Ok(region) => region,
        Err(error) => {
            warn!(
                "loader: firmware refused to reserve the chunk as reserved memory ({error}); \
                 falling back to runtime-services data"
            );
            boot::allocate_pages(
                AllocateType::MaxAddress(FOUR_GIB),
                MemoryType::RUNTIME_SERVICES_DATA,
                pages,
            )
            .context("reserve the hypervisor's memory chunk below 4 GiB")?
        }
    };
    Ok(PhysAddr::new(
        wide(base.addr().get()).next_multiple_of(paging::chunk::CHUNK_ALIGN),
    ))
}

/// One past the highest physical address a 32-bit `CR3` can name.
const FOUR_GIB: u64 = 1 << 32;

/// Highest byte an eight-bit startup vector can address.
const LAST_SIPI_BYTE: u64 = (1 << 20) - 1;

/// Acquires the page the other processors will start executing on.
///
/// It has to be in the first megabyte because that is the only place a startup
/// interprocessor interrupt can point a processor at, and the first megabyte is
/// firmware's — it keeps its own idle processors parked somewhere in it. So the
/// page is asked for rather than picked out of the memory map, and firmware
/// answers with one nothing else is using.
///
/// [`MemoryType::BOOT_SERVICES_DATA`] keeps the page exclusively owned through
/// EBS without leaving a permanent reserved-memory hole in the final map.
///
/// One page, and nothing more: the startup sequence the hypervisor writes into
/// it must fit in 4 KiB, a contract this loader cannot check from here.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if firmware has no free page below 1 MiB, which
/// leaves no way to start another processor.
fn allocate_trampoline() -> Result<PhysAddr, LoaderError> {
    let base = boot::allocate_pages(
        AllocateType::MaxAddress(LAST_SIPI_BYTE),
        MemoryType::BOOT_SERVICES_DATA,
        1,
    )
    .context("allocate the application processors' trampoline page below 1 MiB")?;
    Ok(PhysAddr::new(wide(base.addr().get())))
}

/// The hypervisor image's file, open for reading.
///
/// The file system protocol is held alongside the file because closing it would
/// take the volume the file lives on with it.
#[derive(Debug)]
pub struct ImageFile {
    // Declared before the protocol it came from, so that dropping this closes
    // the file first and the volume second.
    file: RegularFile,
    // Never read: held only so the volume stays open for as long as a file on it
    // does, and closed by dropping it.
    _volume: ScopedProtocol<SimpleFileSystem>,
}

impl ImageFile {
    /// Opens the hypervisor image on the volume the loader was started from.
    ///
    /// # Errors
    ///
    /// [`LoaderError::Firmware`] if the volume cannot be opened or the image is
    /// not on it, or [`LoaderError::NotARegularFile`] if the path names
    /// something other than a file.
    pub fn open() -> Result<Self, LoaderError> {
        let mut volume = boot::get_image_file_system(boot::image_handle())
            .context("open the file system the loader was started from")?;
        let mut root = volume
            .open_volume()
            .context("open the root directory of the boot volume")?;
        let handle = root
            .open(IMAGE_PATH, FileMode::Read, FileAttribute::empty())
            .context("open the hypervisor image")?;
        let file = handle
            .into_regular_file()
            .ok_or(LoaderError::NotARegularFile)?;
        Ok(Self {
            file,
            _volume: volume,
        })
    }

    /// Reads up to `buffer.len()` bytes from `offset`, returning how many
    /// arrived.
    ///
    /// # Errors
    ///
    /// [`LoaderError::Firmware`] if the seek or the read fails.
    pub fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> Result<usize, LoaderError> {
        self.file
            .set_position(offset)
            .context("seek in the hypervisor image")?;
        self.file
            .read(buffer)
            .context("read from the hypervisor image")
    }

    /// Fills `buffer` from `offset`, refusing a short read.
    ///
    /// A read that stops early is reported by firmware as success, so leaving
    /// it unchecked would map a partly loaded section and fault somewhere
    /// far from the cause.
    ///
    /// # Errors
    ///
    /// As [`ImageFile::read_at`], plus [`LoaderError::ShortRead`] if the file
    /// ends inside the requested range.
    pub fn read_exact(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), LoaderError> {
        let wanted = buffer.len();
        let got = self.read_at(offset, buffer)?;
        if got == wanted {
            return Ok(());
        }
        Err(LoaderError::ShortRead {
            offset,
            wanted,
            got,
        })
    }
}

/// Physical address of the ACPI root pointer firmware published, or zero if it
/// published none.
///
/// UEFI advertises one configuration table entry per ACPI generation, and
/// firmware that supports ACPI 2.0 or later publishes both. The newer entry
/// wins where both exist: it leads to a root pointer that carries a revision
/// and a 64-bit table directory, while the 1.0 entry can only ever describe
/// tables below 4 GiB. What either entry holds is a physical address, because
/// firmware runs the boot services phase on an identity map.
///
/// A machine with no ACPI at all is reported as zero rather than refused here.
/// Which tables the hypervisor cannot do without is the hypervisor's judgement
/// to make, not the loader's.
pub fn acpi_rsdp() -> u64 {
    system::with_config_table(|entries| {
        [ConfigTableEntry::ACPI2_GUID, ConfigTableEntry::ACPI_GUID]
            .into_iter()
            .find_map(|wanted| {
                entries
                    .iter()
                    .find(|entry| entry.guid == wanted)
                    .map(|entry| wide(entry.address.addr()))
            })
            .unwrap_or_default()
    })
}

/// Physical addresses of the SMBIOS entry points firmware published, either
/// of them zero where it published none.
///
/// The two encodings name separate tables, not generations of one: a machine
/// that speaks the 3.0 encoding publishes only the newer entry, and a machine
/// whose firmware predates it publishes only the 2.x one. Both are looked
/// for regardless of the other, since a machine need have either. What either
/// entry holds is a physical address, because firmware runs the boot services
/// phase on an identity map.
///
/// A machine whose firmware publishes neither is answered as `(0, 0)` rather
/// than refused here. Whether a machine's identity is worth editing without
/// them is the hypervisor's judgement to make, not the loader's.
pub fn smbios_entry_points() -> (u64, u64) {
    system::with_config_table(|entries| {
        let named = |wanted: Guid| {
            entries
                .iter()
                .find(|entry| entry.guid == wanted)
                .map(|entry| wide(entry.address.addr()))
                .unwrap_or_default()
        };
        (
            named(ConfigTableEntry::SMBIOS3_GUID),
            named(ConfigTableEntry::SMBIOS_GUID),
        )
    })
}

/// The wall-clock time firmware's real-time clock reports, in UTC.
///
/// `GetTime` is a runtime service rather than a boot service, so it is one of
/// the few firmware calls that would still answer after boot services are gone.
/// It is made here all the same: the hypervisor drops the half of the address
/// space firmware's code lives in, so the reading has to be taken while that
/// half is still there and travel in the boot protocol instead.
///
/// The reading is normalized to UTC using the offset firmware states. The
/// daylight-saving flags beside it are not applied — they say whether the
/// reading has already been adjusted, not that it needs to be.
///
/// `None` where the machine has no real-time clock, firmware refuses the call,
/// or the answer is one the calendar does not admit, which is what a clock that
/// has lost its battery reports. That leaves the hypervisor with a monotonic
/// clock and no dates in its log, which is worth saying plainly and not worth
/// failing a boot over.
pub fn wall_clock() -> Option<Wall> {
    let time = runtime::get_time()
        .inspect_err(|error| warn!("loader: firmware would not report the time: {error}"))
        .ok()?;
    let wall = Wall::from_civil(Civil {
        year: time.year(),
        month: time.month(),
        day: time.day(),
        hour: time.hour(),
        minute: time.minute(),
        second: time.second(),
        nanosecond: time.nanosecond(),
        utc_offset_minutes: time.time_zone(),
    });
    match wall {
        Some(wall) => info!("loader: firmware's clock reads {wall}"),
        None => warn!("loader: firmware reported {time}, which is not a time"),
    }
    wall
}

/// The linear frame buffer firmware's console is drawing to.
///
/// This is the description that travels in the handoff and, where the logging
/// screen backend is compiled in, the one its writer draws through: under the
/// loader the bytes are reachable at their physical address, because firmware
/// runs this phase on an identity map. It has to be asked here rather than
/// reconstructed later — the mode is firmware's choice, and nothing promises it
/// survives firmware doing anything else.
///
/// A machine with no console, or one whose current mode is not a linear frame
/// buffer of a carried byte order, is reported as absent rather than refused:
/// a screen is a debugging nicety, and no failure here is worth a boot. The
/// same answer covers every firmware error on the way, each of which is noted
/// once.
pub fn framebuffer() -> handoff::Framebuffer {
    let default = || handoff::Framebuffer::default();
    let Ok(handle) = boot::get_handle_for_protocol::<GraphicsOutput>() else {
        return default();
    };
    // SAFETY: as in `contains_guest`: the handle publishes `GraphicsOutput`
    // for the whole boot-services phase, a `GetProtocol` open is untracked,
    // and nothing uninstalls or reopens it while the `ScopedProtocol` lives.
    let mut gop = match unsafe {
        boot::open_protocol::<GraphicsOutput>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    } {
        Ok(gop) => gop,
        Err(error) => {
            warn!("loader: firmware would not open its console: {error}");
            return default();
        }
    };

    let info = gop.current_mode_info();
    let format = match info.pixel_format() {
        PixelFormat::Rgb => handoff::Framebuffer::RGBX,
        PixelFormat::Bgr => handoff::Framebuffer::BGRX,
        // No carried byte order describes these modes' layouts, so bytes
        // written blind would draw noise; report no screen instead.
        PixelFormat::Bitmask | PixelFormat::BltOnly => {
            info!("loader: firmware's console mode names no carried pixel order");
            return default();
        }
    };
    let (width, height) = info.resolution();
    // Widening: the constant is `u32`, and `usize` carries no lossless
    // conversion from it on this target.
    let stride_bytes = info.stride() * handoff::Framebuffer::BYTES_PER_PIXEL as usize;
    let pitch = u32::try_from(stride_bytes).unwrap_or(0);
    let base = {
        // Refused above for the modes where this asserts, which is why it
        // cannot fire.
        let mut pixels = gop.frame_buffer();
        pixels.as_mut_ptr() as u64
    };
    let described = handoff::Framebuffer {
        base,
        pitch,
        width: u32::try_from(width).unwrap_or(0),
        height: u32::try_from(height).unwrap_or(0),
        format,
    };
    if !described.usable() {
        warn!("loader: firmware's console mode is not one bytes can be drawn in");
        return default();
    }
    described
}

/// What firmware's memory map told the loader.
#[derive(Clone, Copy, Debug)]
pub struct Memory {
    /// One past the highest physical address firmware describes as memory.
    /// Device apertures are excluded.
    pub top_of_ram: u64,
    /// Descriptors copied out of the map.
    pub entries: usize,
}

/// What firmware's memory map told the loader, and the memory it described.
///
/// The ranges travel beside the summary rather than inside it because the
/// summary is `Copy` and ends up in the handoff, while the ranges are only
/// needed for as long as it takes to build the direct map over them.
pub struct Survey {
    /// The two numbers the handoff carries.
    pub memory: Memory,
    /// Every run of memory firmware described, ascending and coalesced. What
    /// the direct map is built over, and nothing else is: the gaps between them
    /// are physical address space that answers to nothing, or that answers to a
    /// device, and a cached always-present alias of either is wrong.
    pub ram: Vec<Ram>,
}

/// Copies firmware's memory map into the chunk, finds the top of RAM, and
/// coalesces the runs of memory it describes.
///
/// The copy exists because firmware's own map lives in memory the hypervisor
/// stops being able to reach: it is allocated from the pool, in the half of the
/// address space that gets dropped. The stride is normalized to
/// [`MemoryDescriptor`]'s own size rather than firmware's, which is free to be
/// larger, so the hypervisor reads a plain array.
///
/// It is a snapshot, and boot services stay live afterwards — the pool
/// allocation this call itself makes and releases is not reflected in it. The
/// hypervisor uses it to know what memory exists, not what is currently free.
///
/// The map is sorted first, so the runs come out ascending and adjacent
/// descriptors of different types coalesce into one range. Both are what the
/// address space needs of them: it scans the runs to ask whether a whole page
/// is memory, and a scan wants an order.
///
/// Reserved, unusable and not-yet-accepted ranges all count as memory — they
/// are RAM whoever owns them, and counting reserved memory is what puts the
/// chunk itself under the direct map.
///
/// Device memory does not count, and that is the point of computing this at
/// all. The direct map exists to make reads and writes of RAM cheap; a device
/// aperture can sit terabytes above the last stick of RAM, and sizing the
/// direct map to reach it would cost page tables proportional to that gap for
/// ranges that must not be accessed through a cached, always-present mapping
/// anyway. Device registers are reached by mapping them explicitly, with the
/// caching and protection the device requires. So the three non-memory types
/// are left out: memory-mapped I/O and I/O port space, which belong to devices,
/// and Itanium processor code, which cannot occur here.
///
/// # Errors
///
/// [`LoaderError::Firmware`] if firmware will not produce a map,
/// [`LoaderError::MemoryMapTooLarge`] if it is larger than `capacity`
/// descriptors, or [`LoaderError::Paging`] if a descriptor describes a range
/// the address space cannot represent.
///
/// # Safety
///
/// `destination` must be writable for `capacity` descriptors.
pub unsafe fn capture_memory_map(
    destination: core::ptr::NonNull<MemoryDescriptor>,
    capacity: usize,
) -> Result<Survey, LoaderError> {
    /// Memory types whose descriptors describe something other than RAM.
    const NOT_MEMORY: [MemoryType; 3] = [
        MemoryType::MMIO,
        MemoryType::MMIO_PORT_SPACE,
        MemoryType::PAL_CODE,
    ];

    let mut map =
        boot::memory_map(MemoryType::LOADER_DATA).context("retrieve the UEFI memory map")?;
    // Ascending, so the runs below come out in the order the address space
    // wants to scan them and adjacent descriptors are adjacent here too.
    map.sort();
    let entries = map.len();
    if entries > capacity {
        return Err(LoaderError::MemoryMapTooLarge { entries, capacity });
    }
    let mut top_of_ram = 0;
    let mut ram: Vec<Ram> = Vec::new();
    for (index, descriptor) in map.entries().enumerate() {
        if !NOT_MEMORY.contains(&descriptor.ty) {
            let start = descriptor.phys_start;
            let end = start + descriptor.page_count * paging::chunk::FRAME_SIZE;
            top_of_ram = top_of_ram.max(end);
            match ram.last().copied() {
                // Firmware describes one stretch of memory as many descriptors,
                // one per owner. They are one range as far as the direct map is
                // concerned, and joining them here is what keeps it able to use
                // large pages across them.
                Some(last) if last.end() == start => {
                    let joined = Ram::new(last.start(), end)?;
                    let last = ram.len() - 1;
                    ram[last] = joined;
                }
                _ => ram.push(Ram::new(start, end)?),
            }
        }
        // SAFETY: `index` is below `entries`, which the check above holds to
        // `capacity`, so this stays inside the region the caller vouched for.
        // `write` does not read what was there, which matters because reserved
        // memory arrives holding whatever its last owner left.
        unsafe { destination.add(index).write(*descriptor) };
    }
    Ok(Survey {
        memory: Memory {
            top_of_ram,
            entries,
        },
        ram,
    })
}
