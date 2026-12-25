//! What the menu shows, and what a key or the mouse does to it.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use display::{
    Colour, Rect, Surface,
    text::{self, Size},
};
use handoff::Switches;

use crate::saved::Guest;

/// What the screen around the menu is filled with.
pub const BACKGROUND: Colour = Colour::new(0x12, 0x16, 0x1E);
/// What the menu itself is drawn on.
const PANEL: Colour = Colour::new(0x1C, 0x22, 0x2E);
/// The line under the title, and the frame of a switch.
const LINE: Colour = Colour::new(0x4A, 0x56, 0x6B);
/// Text.
const TEXT: Colour = Colour::new(0xE4, 0xE8, 0xEF);
/// Text that explains rather than names.
const FAINT: Colour = Colour::new(0x94, 0xA0, 0xB4);
/// The selected row, and a switch that is on.
const ACCENT: Colour = Colour::new(0x2F, 0x6F, 0xD0);
/// The line that says what went wrong.
const ALARM: Colour = Colour::new(0xF0, 0x9A, 0x5A);

/// Columns the menu takes where the screen has them.
const WIDTH: u32 = 680;
/// Pixels kept clear along the menu's edges.
const MARGIN: u32 = 24;
/// Pixels one row is tall.
const ROW: u32 = 30;
/// Pixels above the first row: the title and the line under it.
const HEADER: u32 = MARGIN + 24 + 20;
/// Pixels under the last row: a line of status and a line of help.
const FOOTER: u32 = 2 * ROW + MARGIN / 2;
/// Pixels a switch's box is wide and tall.
const BOX: u32 = 16;

/// What the keys do, at the foot of the menu.
const HELP: &str = "Up/Down or mouse: select   Enter/click: boot or switch   Esc: leave";

/// Something the person in front of the menu did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Asked for the row above.
    Up,
    /// Asked for the row below.
    Down,
    /// Asked for what the selected row does.
    Activate,
    /// Asked to go on without choosing.
    Leave,
    /// Moved the mouse to a place on the menu, from its top left corner.
    Point {
        /// Columns from the left.
        x: u32,
        /// Rows from the top.
        y: u32,
    },
    /// Pressed the mouse's button there.
    Click {
        /// Columns from the left.
        x: u32,
        /// Rows from the top.
        y: u32,
    },
}

/// What came of an [`Event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing that shows.
    Unchanged,
    /// The menu looks different and has to be drawn again.
    Changed,
    /// The guest with this index was chosen, with the switches as they are.
    Boot(usize),
    /// The menu is to be left with nothing chosen.
    Left,
}

/// One line of the menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Title(&'static str),
    Guest(usize),
    Switch(Switches),
}

/// The menu.
#[derive(Debug)]
pub struct Menu {
    guests: Vec<Guest>,
    rows: Vec<Row>,
    /// Index into `rows`, never of a [`Row::Title`] while there is a guest.
    selected: usize,
    switches: Switches,
    status: String,
    width: u32,
    height: u32,
}

impl Menu {
    /// A menu of `guests` with the one at `selected` selected, and of the
    /// `offered` switches as they are in `switches`, for a screen of `width` by
    /// `height` pixels.
    #[must_use]
    pub fn new(
        guests: Vec<Guest>,
        selected: usize,
        offered: Switches,
        switches: Switches,
        (width, height): (u32, u32),
    ) -> Self {
        let mut rows = Vec::new();
        rows.push(Row::Title("Boot"));
        rows.extend((0..guests.len()).map(Row::Guest));
        if !offered.is_empty() {
            rows.push(Row::Title("Settings"));
            rows.extend(offered.iter().map(Row::Switch));
        }
        let selected = rows
            .iter()
            .position(|&row| row == Row::Guest(selected))
            .unwrap_or(1);
        let lines = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        Self {
            guests,
            rows,
            selected,
            switches: switches & offered,
            status: String::new(),
            width: width.min(WIDTH),
            height: lines
                .saturating_mul(ROW)
                .saturating_add(HEADER + FOOTER)
                .min(height),
        }
    }

    /// Columns the menu takes.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Rows of pixels the menu takes.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The switches that are on.
    #[must_use]
    pub const fn switches(&self) -> Switches {
        self.switches
    }

    /// Shows `status` at the foot of the menu until something else is chosen.
    pub fn say(&mut self, status: String) {
        self.status = status;
    }

    /// Takes in what somebody did.
    pub fn on(&mut self, event: Event) -> Outcome {
        match event {
            Event::Up => self.select((0..self.selected).rev()),
            Event::Down => self.select(self.selected + 1..self.rows.len()),
            Event::Activate => self.activate(),
            Event::Leave => Outcome::Left,
            Event::Point { x, y } => self
                .at(x, y)
                .map_or(Outcome::Unchanged, |row| self.select(row..=row)),
            Event::Click { x, y } => match self.at(x, y) {
                Some(row) => {
                    self.selected = row;
                    self.activate()
                }
                None => Outcome::Unchanged,
            },
        }
    }

    /// Selects the first of `rows` that can be.
    fn select(&mut self, mut rows: impl Iterator<Item = usize>) -> Outcome {
        match rows.find(|&row| self.selectable(row)) {
            Some(row) if row != self.selected => {
                self.selected = row;
                Outcome::Changed
            }
            _ => Outcome::Unchanged,
        }
    }

    /// Whether `row` is one that does something.
    fn selectable(&self, row: usize) -> bool {
        matches!(self.rows.get(row), Some(Row::Guest(_) | Row::Switch(_)))
    }

    /// Does what the selected row does.
    fn activate(&mut self) -> Outcome {
        match self.rows.get(self.selected) {
            Some(&Row::Guest(guest)) => Outcome::Boot(guest),
            Some(&Row::Switch(switch)) => {
                self.switches.toggle(switch);
                self.status.clear();
                Outcome::Changed
            }
            Some(Row::Title(_)) | None => Outcome::Unchanged,
        }
    }

    /// The row that does something at `x`, `y`.
    fn at(&self, x: u32, y: u32) -> Option<usize> {
        if x >= self.width {
            return None;
        }
        let line = usize::try_from(y.checked_sub(HEADER)? / ROW).ok()?;
        let visible = self.visible();
        let row = visible.start + line;
        (visible.contains(&row) && self.selectable(row)).then_some(row)
    }

    /// The rows there is room for: from the first, or on a screen too small for
    /// all of them, as many as end with the selected one.
    fn visible(&self) -> core::ops::Range<usize> {
        let room = usize::try_from(self.height.saturating_sub(HEADER + FOOTER) / ROW)
            .unwrap_or(usize::MAX)
            .max(1);
        let first = (self.selected + 1).saturating_sub(room);
        first..self.rows.len().min(first.saturating_add(room))
    }

    /// Draws the menu over the whole of `surface`, which is as large as it is.
    pub fn draw(&self, surface: &mut Surface) {
        let whole = Rect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        };
        surface.fill(whole, PANEL);
        text::draw(
            surface,
            MARGIN,
            MARGIN,
            "pulzar",
            Size::Heading,
            TEXT,
            PANEL,
        );
        surface.fill(
            Rect {
                x: MARGIN,
                y: HEADER - 12,
                width: self.width.saturating_sub(2 * MARGIN),
                height: 1,
            },
            LINE,
        );
        let mut y = HEADER;
        for index in self.visible() {
            self.draw_row(surface, y, index);
            y += ROW;
        }
        let foot = self.height.saturating_sub(FOOTER);
        let line = |surface: &mut Surface, y, what, colour| {
            text::draw(surface, MARGIN, y, what, Size::Body, colour, PANEL);
        };
        line(surface, foot + ROW / 2, &self.status, ALARM);
        line(surface, foot + ROW + ROW / 2, HELP, FAINT);
    }

    /// Draws the row at `index` with its top at `y`.
    fn draw_row(&self, surface: &mut Surface, y: u32, index: usize) {
        let Some(&row) = self.rows.get(index) else {
            return;
        };
        let behind = if index == self.selected {
            ACCENT
        } else {
            PANEL
        };
        surface.fill(
            Rect {
                x: MARGIN / 2,
                y,
                width: self.width.saturating_sub(MARGIN),
                height: ROW,
            },
            behind,
        );
        let baseline = y + (ROW - Size::Body.line_height()) / 2;
        let mut write = |x, what: &str, colour| {
            x + text::draw(surface, x, baseline, what, Size::Body, colour, behind)
                * Size::Body.cell_width()
        };
        match row {
            Row::Title(title) => {
                write(MARGIN, title, FAINT);
            }
            Row::Guest(guest) => {
                let Some(guest) = self.guests.get(guest) else {
                    return;
                };
                let end = write(2 * MARGIN, guest.kind.label(), TEXT);
                if let Some(partition) = guest.partition {
                    let colour = if index == self.selected { TEXT } else { FAINT };
                    write(end + MARGIN, &partition.to_string(), colour);
                }
            }
            Row::Switch(switch) => {
                write(2 * MARGIN + BOX + MARGIN / 2, describe(switch), TEXT);
                let on = self.switches.contains(switch);
                draw_box(surface, 2 * MARGIN, y + (ROW - BOX) / 2, on);
            }
        }
    }
}

/// Draws a switch's box with its top left corner at `x`, `y`, filled if it is
/// `on`.
fn draw_box(surface: &mut Surface, x: u32, y: u32, on: bool) {
    let mut square = |inset: u32, colour| {
        surface.fill(
            Rect {
                x: x + inset,
                y: y + inset,
                width: BOX - 2 * inset,
                height: BOX - 2 * inset,
            },
            colour,
        );
    };
    square(0, TEXT);
    square(2, PANEL);
    if on {
        square(4, TEXT);
    }
}

/// What the menu calls one switch.
const fn describe(switch: Switches) -> &'static str {
    match switch {
        Switches::AVIC => "Hardware interrupt delivery (AVIC)",
        Switches::PMU => "Virtual performance counters",
        Switches::NESTED => "Nested virtualization (SVM in the guest)",
        Switches::VTPM => "Virtual TPM 2.0",
        Switches::XHCI => "USB controller takeover (xHCI)",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    //! What each key and the mouse select and do, that titles are passed over,
    //! and that every row can be reached however small the screen is.

    use alloc::{vec, vec::Vec};
    use core::ptr::NonNull;

    use display::{Depth, Format, Order, Surface};
    use handoff::Switches;

    use super::{Event, HEADER, Menu, Outcome, ROW, Row, describe};
    use crate::saved::{Guest, Kind};

    /// A screen with room for everything.
    const SCREEN: (u32, u32) = (1024, 768);

    /// A menu of three guests and two switches, the second guest selected and
    /// only the first switch on.
    fn menu(screen: (u32, u32)) -> Menu {
        let guests = Kind::ALL
            .into_iter()
            .map(|kind| Guest {
                kind,
                partition: None,
            })
            .collect();
        Menu::new(
            guests,
            1,
            Switches::AVIC | Switches::PMU,
            Switches::AVIC | Switches::VTPM,
            screen,
        )
    }

    /// The middle of the line `line` rows from the first.
    const fn line(line: u32) -> (u32, u32) {
        (100, HEADER + line * ROW + ROW / 2)
    }

    #[test]
    fn every_switch_has_a_description() {
        assert!(
            Switches::all()
                .iter()
                .all(|each| !describe(each).is_empty())
        );
    }

    #[test]
    fn a_switch_nobody_offered_is_not_on() {
        assert_eq!(menu(SCREEN).switches(), Switches::AVIC);
    }

    #[test]
    fn the_guest_it_was_opened_with_is_what_enter_boots() {
        assert_eq!(menu(SCREEN).on(Event::Activate), Outcome::Boot(1));
    }

    #[test]
    fn the_keys_pass_over_titles_and_stop_at_the_ends() {
        let mut menu = menu(SCREEN);
        assert_eq!(menu.on(Event::Up), Outcome::Changed);
        assert_eq!(menu.on(Event::Up), Outcome::Unchanged);
        assert_eq!(menu.on(Event::Activate), Outcome::Boot(0));
        for _ in 0..3 {
            assert_eq!(menu.on(Event::Down), Outcome::Changed);
        }
        assert_eq!(menu.rows[menu.selected], Row::Switch(Switches::AVIC));
        assert_eq!(menu.on(Event::Activate), Outcome::Changed);
        assert_eq!(menu.switches(), Switches::empty());
        assert_eq!(menu.on(Event::Down), Outcome::Changed);
        assert_eq!(menu.on(Event::Down), Outcome::Unchanged);
    }

    #[test]
    fn the_mouse_selects_what_it_is_on_and_a_click_does_it() {
        let mut menu = menu(SCREEN);
        let (x, y) = line(3);
        assert_eq!(menu.on(Event::Point { x, y }), Outcome::Changed);
        assert_eq!(menu.on(Event::Point { x, y }), Outcome::Unchanged);
        assert_eq!(menu.on(Event::Click { x, y }), Outcome::Boot(2));
        let (x, y) = line(6);
        assert_eq!(menu.on(Event::Click { x, y }), Outcome::Changed);
        assert_eq!(menu.switches(), Switches::AVIC | Switches::PMU);
    }

    #[test]
    fn a_click_on_nothing_does_nothing() {
        let mut menu = menu(SCREEN);
        let (x, title) = line(0);
        let (_, below) = line(7);
        for (x, y) in [(x, title), (x, below), (x, 0), (SCREEN.0, line(1).1)] {
            assert_eq!(menu.on(Event::Click { x, y }), Outcome::Unchanged);
        }
        assert_eq!(menu.on(Event::Activate), Outcome::Boot(1));
    }

    #[test]
    fn on_a_small_screen_the_rows_move_so_that_the_selected_one_shows() {
        let mut menu = menu((320, 240));
        assert!(menu.width() <= 320 && menu.height() <= 240);
        loop {
            assert!(menu.visible().contains(&menu.selected));
            if menu.on(Event::Down) == Outcome::Unchanged {
                break;
            }
        }
        assert_eq!(menu.selected, menu.rows.len() - 1);
    }

    #[test]
    fn drawing_covers_the_menu_and_shows_what_changed() {
        let mut menu = menu(SCREEN);
        let picture = |menu: &Menu| -> Vec<u32> {
            let (width, height) = (menu.width(), menu.height());
            let count = usize::try_from(width * height).expect("a small picture");
            let mut pixels = vec![0_u32; count];
            let base = NonNull::new(pixels.as_mut_ptr()).expect("a vector's pixels");
            // SAFETY: the vector holds `height` rows of `width` four-byte
            // pixels, and nothing else touches it while the surface exists.
            let surface = unsafe {
                Surface::new(
                    base.cast(),
                    width,
                    height,
                    width * 4,
                    Format {
                        depth: Depth::Bits8,
                        order: Order::BlueLow,
                    },
                )
            };
            menu.draw(&mut surface.expect("the pitch is a row"));
            pixels
        };
        let before = picture(&menu);
        assert!(before.iter().all(|&pixel| pixel != 0));
        menu.on(Event::Down);
        assert_ne!(before, picture(&menu));
    }
}
