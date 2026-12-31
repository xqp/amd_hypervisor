//! Interactive hex viewer tab for one process's virtual address space.
//!
//! Reads pages directly through `hypercall::read_gva` using the process's
//! tracked `CR3`, translates the current base address via
//! `hypercall::translate_gva`, and offers history navigation, PE-section /
//! module quick jumps, byte/ASCII search, and a typed data inspector with
//! one-click 64-bit pointer dereferencing.

use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Key, RichText, ScrollArea, TextEdit};

use crate::{
    backend::{
        GvaTranslation, PeSection, ProcessEntry, format_bytes, is_canonical_nonzero, load_modules,
        load_pe_sections, parse_hex_pattern, parse_hex_u64, read_process_memory,
        translate_process_va,
    },
    win32::ModuleInfo,
};

/// Bytes per hex row.
const COLS: usize = 16;

/// Default memory window read per refresh (4 KiB = 1 page = 256 rows).
const WINDOW_BYTES: usize = 4096;

/// Live auto-refresh cadence when enabled.
const LIVE_INTERVAL: Duration = Duration::from_millis(500);

/// Search interpretation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchMode {
    Hex,
    Ascii,
}

/// State of one open process hex-view tab.
pub struct HexTab {
    /// Process identifier.
    pub pid: u64,
    /// Process display name.
    pub name: String,
    /// Image base virtual address (`SectionBaseAddress`).
    image_base: u64,
    /// Kernel `_EPROCESS` virtual address, if known.
    eprocess: u64,
    /// Known non-zero `CR3` roots for this process.
    cr3s: Vec<u64>,
    /// Index into `cr3s` currently used for memory reads.
    cr3_index: usize,
    /// Current window base virtual address.
    base_va: u64,
    /// Navigation history stack.
    history: Vec<u64>,
    /// Current index in `history`.
    history_pos: usize,
    /// Editable Go-to-VA field.
    goto_input: String,
    /// Last read buffer (`WINDOW_BYTES`).
    data: Vec<u8>,
    /// Number of valid leading bytes in `data`.
    valid_len: usize,
    /// Last GVA → GPA translation for `base_va`.
    translation: Option<GvaTranslation>,
    /// Last read error message, if any.
    error: Option<String>,
    /// Currently selected byte offset within `data`.
    selected: Option<usize>,
    /// Parsed PE sections from `image_base`.
    sections: Vec<PeSection>,
    /// Enumerated Win32 modules (when accessible).
    modules: Vec<ModuleInfo>,
    /// Search query string.
    search_input: String,
    /// Search mode (Hex bytes or ASCII text).
    search_mode: SearchMode,
    /// Status message from last search.
    search_status: Option<String>,
    /// Whether to automatically re-read the current window every 500 ms.
    live_refresh: bool,
    /// Timestamp of last memory read.
    last_read: Instant,
    /// Whether hypercalls are enabled.
    use_hypervisor: bool,
}

impl HexTab {
    /// Opens a new hex view tab for `proc`, positioned at its default VA.
    #[must_use]
    pub fn open(proc: &ProcessEntry, use_hypervisor: bool) -> Self {
        let cr3s = proc.active_cr3s();
        let cr3 = cr3s.first().copied().unwrap_or(0);
        let base_va = proc.default_va();
        let sections = load_pe_sections(use_hypervisor, cr3, proc.image_base);
        let modules = load_modules(proc.pid);

        let mut tab = Self {
            pid: proc.pid,
            name: proc.name.clone(),
            image_base: proc.image_base,
            eprocess: proc.eprocess,
            cr3s,
            cr3_index: 0,
            base_va,
            history: vec![base_va],
            history_pos: 0,
            goto_input: format!("{base_va:#018x}"),
            data: vec![0_u8; WINDOW_BYTES],
            valid_len: 0,
            translation: None,
            error: None,
            selected: Some(0),
            sections,
            modules,
            search_input: String::new(),
            search_mode: SearchMode::Hex,
            search_status: None,
            live_refresh: false,
            last_read: Instant::now(),
            use_hypervisor,
        };
        tab.refresh();
        tab
    }

    /// Updates tracked CR3s / image base from a fresh process snapshot.
    pub fn sync_process(&mut self, proc: &ProcessEntry) {
        let active = proc.active_cr3s();
        if !active.is_empty() {
            let current = self.current_cr3();
            self.cr3s = active;
            self.cr3_index = self.cr3s.iter().position(|&c| c == current).unwrap_or(0);
        }
        if self.image_base == 0 && proc.image_base != 0 {
            self.image_base = proc.image_base;
            self.sections =
                load_pe_sections(self.use_hypervisor, self.current_cr3(), self.image_base);
        }
        if self.eprocess == 0 && proc.eprocess != 0 {
            self.eprocess = proc.eprocess;
        }
    }

    /// Tab label shown in the top bar.
    #[must_use]
    pub fn title(&self) -> String {
        format!("{} ({})", self.name, self.pid)
    }

    fn current_cr3(&self) -> u64 {
        self.cr3s.get(self.cr3_index).copied().unwrap_or(0)
    }

    /// Navigates to `va`, pushing onto the back/forward history stack.
    pub fn navigate_to(&mut self, va: u64) {
        let aligned = va & !0xF_u64;
        let offset = usize::try_from(va & 0xF_u64).unwrap_or(0);
        if self.history.get(self.history_pos).copied() != Some(aligned) {
            self.history.truncate(self.history_pos + 1);
            self.history.push(aligned);
            self.history_pos = self.history.len() - 1;
        }
        self.base_va = aligned;
        self.goto_input = format!("{aligned:#018x}");
        self.selected = Some(offset);
        self.refresh();
    }

    /// Steps the current view by a signed byte delta without polluting history
    /// on small scrolls.
    fn step_by(&mut self, delta: i64) {
        let next = if delta >= 0 {
            self.base_va.saturating_add(delta.unsigned_abs())
        } else {
            self.base_va.saturating_sub(delta.unsigned_abs())
        };
        self.base_va = next & !0xF_u64;
        self.goto_input = format!("{:#018x}", self.base_va);
        self.refresh();
    }

    fn go_back(&mut self) {
        if self.history_pos > 0 {
            self.history_pos -= 1;
            self.base_va = self.history[self.history_pos];
            self.goto_input = format!("{:#018x}", self.base_va);
            self.selected = Some(0);
            self.refresh();
        }
    }

    fn go_forward(&mut self) {
        if self.history_pos + 1 < self.history.len() {
            self.history_pos += 1;
            self.base_va = self.history[self.history_pos];
            self.goto_input = format!("{:#018x}", self.base_va);
            self.selected = Some(0);
            self.refresh();
        }
    }

    /// Re-reads the current 4 KiB window and GVA→GPA translation from the
    /// hypervisor.
    pub fn refresh(&mut self) {
        let cr3 = self.current_cr3();
        let read = read_process_memory(self.use_hypervisor, cr3, self.base_va, WINDOW_BYTES);
        self.data = read.data;
        self.valid_len = read.valid_len;
        self.error = read.error;
        self.translation = translate_process_va(self.use_hypervisor, cr3, self.base_va);
        self.last_read = Instant::now();
    }

    /// Searches forward in the current window for the configured pattern.
    fn find_next(&mut self) {
        let needle = match self.search_mode {
            SearchMode::Hex => {
                let Some(bytes) = parse_hex_pattern(&self.search_input) else {
                    self.search_status = Some("Invalid hex bytes".to_owned());
                    return;
                };
                bytes
            }
            SearchMode::Ascii => {
                if self.search_input.is_empty() {
                    self.search_status = Some("Empty search text".to_owned());
                    return;
                }
                self.search_input.as_bytes().to_vec()
            }
        };
        let hay = &self.data[..self.valid_len];
        if needle.len() > hay.len() {
            self.search_status = Some("Not found in current 4 KiB window".to_owned());
            return;
        }
        let start = self.selected.map_or(0, |s| (s + 1).min(hay.len()));
        let found = hay[start..]
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .map(|pos| start + pos)
            .or_else(|| {
                hay.windows(needle.len())
                    .position(|w| w == needle.as_slice())
            });
        if let Some(off) = found {
            self.selected = Some(off);
            self.search_status = Some(format!(
                "Match at {:#018x} (+{off:#x})",
                self.base_va.wrapping_add(off as u64)
            ));
        } else {
            self.search_status = Some("Not found in current 4 KiB window".to_owned());
        }
    }

    /// Renders the complete hex-view tab UI.
    pub fn show(&mut self, ui: &mut egui::Ui) {
        if self.live_refresh && self.last_read.elapsed() >= LIVE_INTERVAL {
            self.refresh();
        }
        if self.live_refresh {
            ui.ctx().request_repaint_after(LIVE_INTERVAL);
        }

        self.handle_keyboard(ui);
        self.show_toolbar(ui);
        ui.separator();

        egui::SidePanel::left(format!("hex_sidebar_{}", self.pid))
            .resizable(true)
            .default_width(210.0)
            .min_width(160.0)
            .show_inside(ui, |ui| self.show_sidebar(ui));

        egui::TopBottomPanel::bottom(format!("hex_inspector_{}", self.pid))
            .resizable(false)
            .show_inside(ui, |ui| self.show_bottom_bar(ui));

        egui::CentralPanel::default().show_inside(ui, |ui| self.show_hex_grid(ui));
    }

    fn handle_keyboard(&mut self, ui: &egui::Ui) {
        if ui.ctx().wants_keyboard_input() {
            return;
        }
        ui.input(|i| {
            if i.key_pressed(Key::PageDown) {
                self.step_by(0x1000);
            } else if i.key_pressed(Key::PageUp) {
                self.step_by(-0x1000);
            } else if i.key_pressed(Key::ArrowDown) {
                self.step_by(0x100);
            } else if i.key_pressed(Key::ArrowUp) {
                self.step_by(-0x100);
            }
        });
    }

    fn show_toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.history_pos > 0, egui::Button::new("◀"))
                .on_hover_text("Back")
                .clicked()
            {
                self.go_back();
            }
            if ui
                .add_enabled(
                    self.history_pos + 1 < self.history.len(),
                    egui::Button::new("▶"),
                )
                .on_hover_text("Forward")
                .clicked()
            {
                self.go_forward();
            }

            ui.label("VA:");
            let resp = ui.add(
                TextEdit::singleline(&mut self.goto_input)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(160.0),
            );
            let submit = ui.button("Go").clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)));
            if submit && let Some(va) = parse_hex_u64(&self.goto_input) {
                self.navigate_to(va);
            }

            if ui.button("-4K").clicked() {
                self.step_by(-0x1000);
            }
            if ui.button("-256").clicked() {
                self.step_by(-0x100);
            }
            if ui.button("+256").clicked() {
                self.step_by(0x100);
            }
            if ui.button("+4K").clicked() {
                self.step_by(0x1000);
            }

            ui.separator();

            if !self.cr3s.is_empty() {
                let current_label = format!("CR3 {:#x}", self.current_cr3());
                let mut changed = false;
                egui::ComboBox::from_id_salt(format!("cr3_combo_{}", self.pid))
                    .selected_text(RichText::new(current_label).monospace())
                    .show_ui(ui, |ui| {
                        for (idx, &cr3) in self.cr3s.iter().enumerate() {
                            if ui
                                .selectable_value(
                                    &mut self.cr3_index,
                                    idx,
                                    RichText::new(format!("#{idx}: {cr3:#018x}")).monospace(),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
                if changed {
                    self.refresh();
                }
            }

            if ui.button("Refresh").clicked() {
                self.refresh();
            }
            ui.checkbox(&mut self.live_refresh, "Live");

            ui.separator();
            match self.translation {
                Some(t) => {
                    ui.colored_label(
                        Color32::from_rgb(100, 220, 140),
                        RichText::new(format!("GPA {:#x} ({})", t.gpa, format_bytes(t.span)))
                            .monospace(),
                    );
                }
                None => {
                    ui.colored_label(
                        Color32::from_rgb(235, 130, 100),
                        RichText::new("GPA unmapped").monospace(),
                    );
                }
            }
        });

        if let Some(err) = &self.error {
            ui.colored_label(Color32::from_rgb(240, 110, 110), err);
        }
    }

    fn show_sidebar(&mut self, ui: &mut egui::Ui) {
        let mut jump: Option<u64> = None;

        ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Quick Jump");
            if self.image_base != 0
                && ui
                    .selectable_label(
                        self.base_va == (self.image_base & !0xF),
                        RichText::new(format!("ImageBase\n{:#018x}", self.image_base))
                            .monospace()
                            .small(),
                    )
                    .clicked()
            {
                jump = Some(self.image_base);
            }
            if self.eprocess != 0
                && ui
                    .selectable_label(
                        self.base_va == (self.eprocess & !0xF),
                        RichText::new(format!("_EPROCESS\n{:#018x}", self.eprocess))
                            .monospace()
                            .small(),
                    )
                    .clicked()
            {
                jump = Some(self.eprocess);
            }

            if !self.sections.is_empty() {
                ui.add_space(6.0);
                ui.strong(format!("PE Sections ({})", self.sections.len()));
                for sec in &self.sections {
                    let label = format!(
                        "{:<8} [{}] {}\n{:#018x}",
                        sec.name,
                        sec.perms(),
                        format_bytes(u64::from(sec.virtual_size)),
                        sec.va
                    );
                    if ui
                        .selectable_label(
                            self.base_va == (sec.va & !0xF),
                            RichText::new(label).monospace().small(),
                        )
                        .clicked()
                    {
                        jump = Some(sec.va);
                    }
                }
            }

            if !self.modules.is_empty() {
                ui.add_space(6.0);
                ui.strong(format!("Modules ({})", self.modules.len()));
                for m in &self.modules {
                    let label = format!(
                        "{}\n{:#018x} ({})",
                        m.name,
                        m.base,
                        format_bytes(u64::from(m.size))
                    );
                    if ui
                        .selectable_label(
                            self.base_va == (m.base & !0xF),
                            RichText::new(label).monospace().small(),
                        )
                        .clicked()
                    {
                        jump = Some(m.base);
                    }
                }
            }
        });

        if let Some(va) = jump {
            self.navigate_to(va);
        }
    }

    fn show_hex_grid(&mut self, ui: &mut egui::Ui) {
        let rows = self.data.len() / COLS;

        // Column header
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(
                    "Virtual Address     00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F   ASCII",
                )
                .monospace()
                .strong()
                .color(Color32::from_rgb(150, 175, 215)),
            );
        });
        ui.separator();

        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
        ScrollArea::both().auto_shrink([false, false]).show_rows(
            ui,
            row_height,
            rows,
            |ui, row_range| {
                ui.style_mut().spacing.item_spacing.x = 4.0;
                for row in row_range {
                    let row_off = row * COLS;
                    let row_va = self.base_va.wrapping_add(row_off as u64);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{row_va:016x}  "))
                                .monospace()
                                .color(Color32::from_rgb(130, 165, 210)),
                        );

                        for col in 0..COLS {
                            if col == 8 {
                                ui.add_space(4.0);
                            }
                            let idx = row_off + col;
                            let is_sel = self.selected == Some(idx);
                            let (text, color) = if idx < self.valid_len {
                                let b = self.data[idx];
                                let c = if b == 0 {
                                    Color32::from_rgb(110, 115, 125)
                                } else {
                                    Color32::from_rgb(225, 230, 240)
                                };
                                (format!("{b:02x}"), c)
                            } else {
                                ("??".to_owned(), Color32::from_rgb(180, 85, 85))
                            };
                            let mut rich = RichText::new(text).monospace().color(color);
                            if is_sel {
                                rich = rich
                                    .background_color(Color32::from_rgb(50, 105, 175))
                                    .color(Color32::WHITE);
                            }
                            if ui.selectable_label(is_sel, rich).clicked() {
                                self.selected = Some(idx);
                            }
                        }

                        ui.add_space(8.0);
                        let mut ascii = String::with_capacity(COLS);
                        for col in 0..COLS {
                            let idx = row_off + col;
                            if idx < self.valid_len {
                                let b = self.data[idx];
                                ascii.push(if b.is_ascii_graphic() || b == b' ' {
                                    char::from(b)
                                } else {
                                    '.'
                                });
                            } else {
                                ascii.push('?');
                            }
                        }
                        ui.label(
                            RichText::new(ascii)
                                .monospace()
                                .color(Color32::from_rgb(180, 210, 165)),
                        );
                    });
                }
            },
        );
    }

    fn show_bottom_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Find:");
            ui.selectable_value(&mut self.search_mode, SearchMode::Hex, "Hex");
            ui.selectable_value(&mut self.search_mode, SearchMode::Ascii, "ASCII");
            let resp = ui.add(
                TextEdit::singleline(&mut self.search_input)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(180.0),
            );
            if ui.button("Next").clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
            {
                self.find_next();
            }
            if let Some(status) = &self.search_status {
                ui.label(RichText::new(status).small().monospace());
            }
        });

        ui.separator();

        let Some(off) = self.selected else {
            return;
        };
        let sel_va = self.base_va.wrapping_add(off as u64);
        let avail = self.valid_len.saturating_sub(off);

        let mut follow_ptr: Option<u64> = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Sel: {sel_va:#018x} (+{off:#x})"))
                    .monospace()
                    .strong(),
            );
            if avail >= 1 {
                let b = self.data[off];
                ui.label(RichText::new(format!("u8={b:#04x} ({b})")).monospace());
            }
            if avail >= 2 {
                let v = u16::from_le_bytes([self.data[off], self.data[off + 1]]);
                ui.label(RichText::new(format!("u16={v:#06x} ({v})")).monospace());
            }
            if avail >= 4 {
                let v = u32::from_le_bytes([
                    self.data[off],
                    self.data[off + 1],
                    self.data[off + 2],
                    self.data[off + 3],
                ]);
                ui.label(RichText::new(format!("u32={v:#010x}")).monospace());
            }
            if avail >= 8 {
                let v = u64::from_le_bytes([
                    self.data[off],
                    self.data[off + 1],
                    self.data[off + 2],
                    self.data[off + 3],
                    self.data[off + 4],
                    self.data[off + 5],
                    self.data[off + 6],
                    self.data[off + 7],
                ]);
                ui.label(RichText::new(format!("u64={v:#018x}")).monospace());
                if is_canonical_nonzero(v)
                    && ui
                        .button("Follow Ptr →")
                        .on_hover_text(format!("Jump hex view to {v:#018x}"))
                        .clicked()
                {
                    follow_ptr = Some(v);
                }
            }
        });
        if let Some(target) = follow_ptr {
            self.navigate_to(target);
        }
    }
}
