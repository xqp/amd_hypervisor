//! The screen, keyboard and mouse the boot menu is used with.
//!
//! All three are firmware's own drivers behind boot services, so the menu works
//! wherever firmware's setup does. The mouse is the one part a machine's
//! firmware may have no driver for, which is why nothing depends on it.

extern crate alloc;

use alloc::vec::Vec;
use core::{ptr::NonNull, time::Duration};

use display::{Colour, Depth, Format, Order, Surface};
use menu::{Event, Menu, Outcome, Travel, pointer};
use uefi::{
    Handle, Status,
    boot::{
        self, EventType, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, TimerTrigger,
        Tpl,
    },
    cstr16,
    proto::{
        ProtocolPointer,
        console::{
            gop::{BltOp, BltPixel, BltRegion, GraphicsOutput},
            pointer::Pointer,
            text::{Input, Key, Output, ScanCode},
        },
        usb::io::UsbIo,
    },
    table,
};
use uefi_raw::table::system::SystemTable;

use crate::error::{Context, LoaderError};

/// How long a boot waits for somebody to ask for the menu.
const ASKING: Duration = Duration::from_secs(2);

/// What is on firmware's console meanwhile.
const QUESTION: &uefi::CStr16 = cstr16!("pulzar: press any key for the boot menu\r\n");

/// Seconds firmware gives a boot program before it resets the machine, as the
/// UEFI specification sets them for whatever a boot manager starts.
const WATCHDOG_SECONDS: usize = 5 * 60;

/// The watchdog's code for a reset, the first firmware does not keep for its
/// own.
const WATCHDOG_CODE: u64 = 0x1_0000;

/// How the menu's pixels are laid out in memory, which is what
/// [`BltPixel::from`] takes a word for.
const FORMAT: Format = Format {
    depth: Depth::Bits8,
    order: Order::BlueLow,
};

/// Whether somebody presses a key while the boot waits for one.
///
/// A machine with no keyboard, or a firmware that refuses any of this, is one
/// nobody asks on.
///
/// # Errors
///
/// [`LoaderError::Firmware`] with the call firmware refused.
pub fn asked() -> Result<bool, LoaderError> {
    let mut keyboard = keyboard()?;
    // Only a courtesy: a key does the same whether or not this could be shown.
    if let Some(mut screen) =
        console_handle(|table| table.stdout_handle).and_then(|handle| open::<Output>(handle).ok())
    {
        let _ = screen.output_string(QUESTION);
    }
    // SAFETY: an event with no notification function, which is all that a
    // caller has to vouch for.
    let timer = unsafe { boot::create_event(EventType::TIMER, Tpl::APPLICATION, None, None) }
        .context("create the timer the boot menu is waited for with")?;
    let answer = boot::set_timer(&timer, TimerTrigger::Relative(ASKING))
        .context("start the timer the boot menu is waited for with")
        .and_then(|()| {
            let key = keyboard
                .wait_for_key_event()
                .context("wait for a key at the boot menu's question")?;
            // SAFETY: the copy is only waited on, and the timer outlives it.
            let mut events = [key, unsafe { timer.unsafe_clone() }];
            boot::wait_for_event(&mut events).context("wait at the boot menu's question")
        })
        .map(|index| index == 0);
    boot::close_event(timer).context("close the timer the boot menu was waited for with")?;
    let asked = answer?;
    if asked {
        // The key said all it had to; left in the queue it would be the menu's
        // first.
        while let Ok(Some(_)) = keyboard.read_key() {}
    }
    Ok(asked)
}

/// One mouse, and where its button was the last time it said.
struct Mouse {
    device: ScopedProtocol<Pointer>,
    travel: [Travel; 2],
    pressed: bool,
}

/// The machine's console while the menu is on it.
pub struct Console {
    screen: ScopedProtocol<GraphicsOutput>,
    keyboard: ScopedProtocol<Input>,
    mice: Vec<Mouse>,
    /// Columns and rows of the screen.
    size: (u32, u32),
    /// Where the mouse points.
    pointer: (u32, u32),
}

impl Console {
    /// Takes firmware's console for the menu, and stops firmware from resetting
    /// a machine whose menu nobody answers.
    ///
    /// # Errors
    ///
    /// [`LoaderError::Firmware`] if there is no screen or no keyboard.
    pub fn open() -> Result<Self, LoaderError> {
        let handle = boot::get_handle_for_protocol::<GraphicsOutput>()
            .context("find a screen for the boot menu")?;
        let screen = open::<GraphicsOutput>(handle).context("open the screen for the boot menu")?;
        let keyboard = keyboard()?;
        let (width, height) = screen.current_mode_info().resolution();
        let size = (pixels(width), pixels(height));
        // Firmware without a watchdog has none to stop.
        let _ = boot::set_watchdog_timer(0, WATCHDOG_CODE, None);
        Ok(Self {
            screen,
            keyboard,
            mice: mice(),
            size,
            pointer: (size.0 / 2, size.1 / 2),
        })
    }

    /// Columns and rows of the screen.
    pub const fn size(&self) -> (u32, u32) {
        self.size
    }

    /// Shows `menu` until somebody chooses a guest in it or leaves it.
    ///
    /// # Errors
    ///
    /// [`LoaderError::Firmware`] if firmware will not draw or wait.
    pub fn show(&mut self, menu: &mut Menu) -> Result<Option<usize>, LoaderError> {
        let mut panel = Panel::new(menu, self.size);
        self.fill(menu::BACKGROUND)?;
        self.present(&panel)?;
        loop {
            self.wait()?;
            let mut changed = false;
            let before = self.pointer;
            while let Some(event) = self.next(&panel) {
                match menu.on(event) {
                    Outcome::Unchanged => {}
                    Outcome::Changed => changed = true,
                    Outcome::Boot(guest) => return Ok(Some(guest)),
                    Outcome::Left => return Ok(None),
                }
            }
            if changed {
                panel.draw(menu);
                self.patch(&panel, before, false)?;
                self.present(&panel)?;
            } else if before != self.pointer {
                self.patch(&panel, before, false)?;
                self.patch(&panel, self.pointer, true)?;
            }
        }
    }

    /// Gives the console back: an empty screen, and the watchdog running as a
    /// boot manager starts it.
    ///
    /// # Errors
    ///
    /// [`LoaderError::Firmware`] if firmware will not clear the screen.
    pub fn close(mut self) -> Result<(), LoaderError> {
        // Firmware without a watchdog has none to start.
        let _ = boot::set_watchdog_timer(WATCHDOG_SECONDS, WATCHDOG_CODE, None);
        self.fill(Colour::BLACK)
    }

    /// Waits until the keyboard or a mouse has something to say.
    fn wait(&self) -> Result<(), LoaderError> {
        let mut events = Vec::with_capacity(1 + self.mice.len());
        events.push(
            self.keyboard
                .wait_for_key_event()
                .context("wait for a key in the boot menu")?,
        );
        events.extend(
            self.mice
                .iter()
                .filter_map(|mouse| mouse.device.wait_for_input_event().ok()),
        );
        boot::wait_for_event(&mut events)
            .context("wait in the boot menu")
            .map(|_| ())
    }

    /// The next thing somebody did, or `None` once there is nothing left to
    /// take in. Moves the pointer as the mice say.
    fn next(&mut self, panel: &Panel) -> Option<Event> {
        while let Ok(Some(key)) = self.keyboard.read_key() {
            if let Some(event) = event_of(key) {
                return Some(event);
            }
        }
        for mouse in &mut self.mice {
            while let Ok(Some(state)) = mouse.device.read_state() {
                let [x, y, _] = state.relative_movement;
                let [across, down] = &mut mouse.travel;
                self.pointer = (
                    across.moved(self.pointer.0, x, self.size.0),
                    down.moved(self.pointer.1, y, self.size.1),
                );
                let [button, _] = state.button;
                let clicked = button && !mouse.pressed;
                mouse.pressed = button;
                if let Some((x, y)) = panel.place(self.pointer) {
                    return Some(if clicked {
                        Event::Click { x, y }
                    } else {
                        Event::Point { x, y }
                    });
                }
            }
        }
        None
    }

    /// Fills the whole screen with `colour`.
    fn fill(&mut self, colour: Colour) -> Result<(), LoaderError> {
        self.screen
            .blt(BltOp::VideoFill {
                color: pixel(colour),
                dest: (0, 0),
                dims: (index(self.size.0), index(self.size.1)),
            })
            .context("clear the screen for the boot menu")
    }

    /// Puts the whole menu on the screen, and the pointer on top.
    fn present(&mut self, panel: &Panel) -> Result<(), LoaderError> {
        let picture: Vec<BltPixel> = panel.pixels.iter().copied().map(BltPixel::from).collect();
        self.screen
            .blt(BltOp::BufferToVideo {
                buffer: &picture,
                src: BltRegion::Full,
                dest: (index(panel.origin.0), index(panel.origin.1)),
                dims: (index(panel.width), index(panel.height)),
            })
            .context("draw the boot menu")?;
        self.patch(panel, self.pointer, true)
    }

    /// Redraws the part of the screen the pointer covers when it is `at`: with
    /// the pointer if it is `shown`, and with what is behind it if not. Nothing
    /// on a machine without a mouse.
    fn patch(&mut self, panel: &Panel, at: (u32, u32), shown: bool) -> Result<(), LoaderError> {
        if self.mice.is_empty() {
            return Ok(());
        }
        let width = pointer::WIDTH.min(self.size.0 - at.0);
        let height = pointer::HEIGHT.min(self.size.1 - at.1);
        let picture: Vec<BltPixel> = (0..height)
            .flat_map(|y| (0..width).map(move |x| (x, y)))
            .map(|(x, y)| {
                shown
                    .then(|| pointer::colour(x, y))
                    .flatten()
                    .map_or_else(|| panel.behind((at.0 + x, at.1 + y)), pixel)
            })
            .collect();
        self.screen
            .blt(BltOp::BufferToVideo {
                buffer: &picture,
                src: BltRegion::Full,
                dest: (index(at.0), index(at.1)),
                dims: (index(width), index(height)),
            })
            .context("draw the boot menu's pointer")
    }
}

/// The menu's picture, and where on the screen it is.
///
/// Kept in memory rather than drawn on the screen: what the pointer covers can
/// be put back from it, and nobody sees a half-drawn menu.
struct Panel {
    pixels: Vec<u32>,
    width: u32,
    height: u32,
    origin: (u32, u32),
}

impl Panel {
    /// The picture of `menu` in the middle of a screen of `size`.
    fn new(menu: &Menu, size: (u32, u32)) -> Self {
        let (width, height) = (menu.width(), menu.height());
        let mut panel = Self {
            pixels: alloc::vec![0; index(width) * index(height)],
            width,
            height,
            origin: ((size.0 - width) / 2, (size.1 - height) / 2),
        };
        panel.draw(menu);
        panel
    }

    /// Draws `menu` again as it is now.
    fn draw(&mut self, menu: &Menu) {
        let Some(base) = NonNull::new(self.pixels.as_mut_ptr()) else {
            return;
        };
        // SAFETY: the vector holds `height` rows of `width` four-byte pixels,
        // is borrowed for as long as the surface exists and is not touched
        // through anything else meanwhile.
        let surface = unsafe {
            Surface::new(
                base.cast(),
                self.width,
                self.height,
                self.width * FORMAT.bytes(),
                FORMAT,
            )
        };
        if let Some(mut surface) = surface {
            menu.draw(&mut surface);
        }
    }

    /// Where on the menu the place `at` on the screen is, if it is on it.
    fn place(&self, at: (u32, u32)) -> Option<(u32, u32)> {
        let x = at.0.checked_sub(self.origin.0)?;
        let y = at.1.checked_sub(self.origin.1)?;
        (x < self.width && y < self.height).then_some((x, y))
    }

    /// What the screen shows at `at` with no pointer there.
    fn behind(&self, at: (u32, u32)) -> BltPixel {
        self.place(at)
            .and_then(|(x, y)| self.pixels.get(index(y) * index(self.width) + index(x)))
            .map_or_else(|| pixel(menu::BACKGROUND), |&pixel| BltPixel::from(pixel))
    }
}

/// What a key asks of the menu.
fn event_of(key: Key) -> Option<Event> {
    match key {
        Key::Special(ScanCode::UP) => Some(Event::Up),
        Key::Special(ScanCode::DOWN) => Some(Event::Down),
        Key::Special(ScanCode::ESCAPE) => Some(Event::Leave),
        Key::Printable(character) => {
            matches!(char::from(character), '\r' | '\n' | ' ').then_some(Event::Activate)
        }
        Key::Special(_) => None,
    }
}

/// Every mouse firmware has a driver for.
///
/// Firmware that saw no use for a mouse may not have started its driver, so the
/// drivers are offered every USB device first. The console's own handle is left
/// out: what it reports is the movement of the others, taken from them, and a
/// button's release would then arrive at one and its press at the other.
fn mice() -> Vec<Mouse> {
    for device in boot::find_handles::<UsbIo>().unwrap_or_default() {
        // Refused for every device that has its driver or has none.
        let _ = boot::connect_controller(device, &[], None, false);
    }
    let console = console_handle(|table| table.stdin_handle);
    boot::find_handles::<Pointer>()
        .unwrap_or_default()
        .into_iter()
        .filter(|&handle| Some(handle) != console)
        .filter_map(|handle| open::<Pointer>(handle).ok())
        .map(|device| {
            let [x, y, _] = device.mode().resolution;
            Mouse {
                device,
                travel: [Travel::new(x), Travel::new(y)],
                pressed: false,
            }
        })
        .collect()
}

/// The keyboard firmware's console reads.
fn keyboard() -> Result<ScopedProtocol<Input>, LoaderError> {
    let handle = console_handle(|table| table.stdin_handle).ok_or(LoaderError::Firmware {
        operation: "find a keyboard for the boot menu",
        status: Status::NOT_FOUND,
    })?;
    open::<Input>(handle).context("open the keyboard for the boot menu")
}

/// The console handle `of` picks from the system table, if firmware has it.
fn console_handle(of: impl FnOnce(&SystemTable) -> uefi_raw::Handle) -> Option<Handle> {
    let table = table::system_table_raw()?;
    // SAFETY: firmware's system table is valid for the whole boot-services
    // phase, and nothing writes it while this borrows it.
    let handle = of(unsafe { table.as_ref() });
    // SAFETY: a handle out of the system table is one firmware made and keeps.
    unsafe { Handle::from_ptr(handle) }
}

/// Opens a protocol of `handle` beside whoever else uses it.
///
/// Not exclusively: that would take the screen and the keyboard away from
/// firmware's own console, which the guest goes on using.
fn open<P: ProtocolPointer + ?Sized>(handle: Handle) -> uefi::Result<ScopedProtocol<P>> {
    // SAFETY: this is used for the console's screen, keyboard and mice, whose
    // drivers keep the interface installed while the loader runs: nothing here
    // disconnects a driver, and the loader is all that runs.
    unsafe {
        boot::open_protocol::<P>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
}

/// `colour` as firmware draws it.
const fn pixel(colour: Colour) -> BltPixel {
    BltPixel::new(colour.red, colour.green, colour.blue)
}

/// A count of pixels as firmware's calls take it.
const fn index(pixels: u32) -> usize {
    pixels as usize
}

/// A count of pixels as firmware reports it, which it holds in 32 bits itself.
fn pixels(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}
