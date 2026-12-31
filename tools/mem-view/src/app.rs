//! Main `eframe::App` hosting the process memory table and open hex-view tabs.

use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, ScrollArea, Sense, TextEdit};

use crate::{
    backend::{HypervisorStatus, ProcessEntry, format_bytes, snapshot_processes},
    hex_view::HexTab,
};

/// Auto-refresh interval for the process list when enabled.
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Which column the process table is sorted by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortColumn {
    Pid,
    Name,
    ImageBase,
    Cr3,
    Switches,
    WorkingSet,
    PrivateBytes,
    PageFaults,
    Threads,
}

/// Sort direction for the process table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortOrder {
    Asc,
    Desc,
}

/// Active tab selection in the main window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveTab {
    Processes,
    Hex(usize),
}

/// Root GUI application state.
pub struct MemViewApp {
    use_hypervisor: bool,
    processes: Vec<ProcessEntry>,
    hv_status: HypervisorStatus,
    filter: String,
    only_hv: bool,
    sort_col: SortColumn,
    sort_order: SortOrder,
    selected_pid: Option<u64>,
    hex_tabs: Vec<HexTab>,
    active_tab: ActiveTab,
    auto_refresh: bool,
    last_refresh: Instant,
}

impl MemViewApp {
    /// Creates the application and performs an initial process snapshot.
    #[must_use]
    pub fn new(use_hypervisor: bool) -> Self {
        let mut app = Self {
            use_hypervisor,
            processes: Vec::new(),
            hv_status: HypervisorStatus::default(),
            filter: String::new(),
            only_hv: false,
            sort_col: SortColumn::WorkingSet,
            sort_order: SortOrder::Desc,
            selected_pid: None,
            hex_tabs: Vec::new(),
            active_tab: ActiveTab::Processes,
            auto_refresh: false,
            last_refresh: Instant::now(),
        };
        app.refresh_processes();
        app
    }

    fn refresh_processes(&mut self) {
        let snap = snapshot_processes(self.use_hypervisor);
        self.processes = snap.processes;
        self.hv_status = snap.status;
        self.last_refresh = Instant::now();

        for tab in &mut self.hex_tabs {
            if let Some(proc) = self.processes.iter().find(|p| p.pid == tab.pid) {
                tab.sync_process(proc);
            }
        }
    }

    /// Opens an existing or new hex-view tab for `proc` and focuses it.
    fn open_hex_for(&mut self, proc: &ProcessEntry) {
        if let Some(idx) = self.hex_tabs.iter().position(|t| t.pid == proc.pid) {
            self.active_tab = ActiveTab::Hex(idx);
            return;
        }
        let tab = HexTab::open(proc, self.use_hypervisor);
        self.hex_tabs.push(tab);
        self.active_tab = ActiveTab::Hex(self.hex_tabs.len() - 1);
    }

    fn toggle_sort(&mut self, col: SortColumn) {
        if self.sort_col == col {
            self.sort_order = match self.sort_order {
                SortOrder::Asc => SortOrder::Desc,
                SortOrder::Desc => SortOrder::Asc,
            };
        } else {
            self.sort_col = col;
            self.sort_order = if matches!(col, SortColumn::Pid | SortColumn::Name) {
                SortOrder::Asc
            } else {
                SortOrder::Desc
            };
        }
    }

    fn filtered_sorted_indices(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = self
            .processes
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                if self.only_hv && !p.in_hypervisor {
                    return false;
                }
                if needle.is_empty() {
                    return true;
                }
                p.name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
                    || format!("{:#x}", p.primary_cr3()).contains(&needle)
                    || format!("{:#x}", p.image_base).contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();

        indices.sort_by(|&a, &b| {
            let pa = &self.processes[a];
            let pb = &self.processes[b];
            let ord = match self.sort_col {
                SortColumn::Pid => pa.pid.cmp(&pb.pid),
                SortColumn::Name => pa
                    .name
                    .to_ascii_lowercase()
                    .cmp(&pb.name.to_ascii_lowercase()),
                SortColumn::ImageBase => pa.image_base.cmp(&pb.image_base),
                SortColumn::Cr3 => pa.primary_cr3().cmp(&pb.primary_cr3()),
                SortColumn::Switches => pa.switches.cmp(&pb.switches),
                SortColumn::WorkingSet => pa.working_set.cmp(&pb.working_set),
                SortColumn::PrivateBytes => pa.private_bytes.cmp(&pb.private_bytes),
                SortColumn::PageFaults => pa.page_faults.cmp(&pb.page_faults),
                SortColumn::Threads => pa.threads.cmp(&pb.threads),
            };
            match self.sort_order {
                SortOrder::Asc => ord,
                SortOrder::Desc => ord.reverse(),
            }
        });
        indices
    }

    fn show_top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_tabs").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(
                        self.active_tab == ActiveTab::Processes,
                        RichText::new(format!("Processes ({})", self.processes.len())).strong(),
                    )
                    .clicked()
                {
                    self.active_tab = ActiveTab::Processes;
                }

                let mut close_idx: Option<usize> = None;
                for (idx, tab) in self.hex_tabs.iter().enumerate() {
                    let is_active = self.active_tab == ActiveTab::Hex(idx);
                    if ui.selectable_label(is_active, tab.title()).clicked() {
                        self.active_tab = ActiveTab::Hex(idx);
                    }
                    if ui.small_button("×").on_hover_text("Close tab").clicked() {
                        close_idx = Some(idx);
                    }
                }
                if let Some(idx) = close_idx {
                    self.hex_tabs.remove(idx);
                    self.active_tab = match self.active_tab {
                        ActiveTab::Hex(cur) if cur == idx => ActiveTab::Processes,
                        ActiveTab::Hex(cur) if cur > idx => ActiveTab::Hex(cur - 1),
                        other => other,
                    };
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let status_color = if self.hv_status.tracking {
                        Color32::from_rgb(100, 220, 140)
                    } else if self.hv_status.enabled {
                        Color32::from_rgb(240, 190, 90)
                    } else {
                        Color32::from_rgb(150, 155, 165)
                    };
                    ui.colored_label(status_color, RichText::new(&self.hv_status.summary).small());
                });
            });
        });
    }

    fn show_processes_tab(&mut self, ui: &mut egui::Ui) {
        self.show_process_controls(ui);
        ui.separator();

        let indices = self.filtered_sorted_indices();
        let mut to_open: Option<ProcessEntry> = None;

        // Bottom detail strip for selected process
        if let Some(sel_pid) = self.selected_pid
            && let Some(proc) = self.processes.iter().find(|p| p.pid == sel_pid).cloned()
        {
            egui::TopBottomPanel::bottom("proc_details")
                .resizable(false)
                .show_inside(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("{} (PID {})", proc.name, proc.pid));
                        if let Some(path) = &proc.path {
                            ui.label(RichText::new(path).small().color(Color32::GRAY));
                        }
                        if ui.button("Open Hex View").clicked() {
                            to_open = Some(proc.clone());
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "ImageBase: {:#018x} | EPROCESS: {:#018x} | CR3[0]: {:#018x} | CR3[1]: {:#018x}",
                                proc.image_base, proc.eprocess, proc.cr3s[0], proc.cr3s[1]
                            ))
                            .monospace()
                            .small(),
                        );
                        if let Some(ppid) = proc.parent_pid {
                            ui.label(RichText::new(format!("PPID: {ppid}")).small());
                        }
                        if let Some(peak) = proc.peak_working_set {
                            ui.label(
                                RichText::new(format!("Peak WS: {}", format_bytes(peak)))
                                    .small(),
                            );
                        }
                        if let Some(pf) = proc.pagefile_usage {
                            ui.label(
                                RichText::new(format!("Pagefile: {}", format_bytes(pf))).small(),
                            );
                        }
                    });
                });
        }

        // Process table
        egui::CentralPanel::default().show_inside(ui, |ui| {
            self.show_process_table(ui, &indices, &mut to_open);
        });

        if let Some(proc) = to_open {
            self.open_hex_for(&proc);
        }
    }

    fn show_process_controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Filter:");
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .hint_text("name, PID, CR3, or ImageBase...")
                    .desired_width(220.0),
            );
            if ui.button("Refresh").clicked() {
                self.refresh_processes();
            }
            ui.checkbox(&mut self.auto_refresh, "Auto (1s)");
            ui.checkbox(&mut self.only_hv, "HV-tracked only");

            ui.separator();
            let hv_count = self.processes.iter().filter(|p| p.in_hypervisor).count();
            let ppl_count = self.processes.iter().filter(|p| p.protected).count();
            let total_ws: u64 = self.processes.iter().filter_map(|p| p.working_set).sum();
            let total_priv: u64 = self.processes.iter().filter_map(|p| p.private_bytes).sum();
            ui.label(
                RichText::new(format!(
                    "HV: {hv_count} | Protected: {ppl_count} | Total WS: {} | Total Private: {}  (Double-click a process to open Hex View)",
                    format_bytes(total_ws),
                    format_bytes(total_priv)
                ))
                .small()
                .color(Color32::from_rgb(170, 180, 195)),
            );
        });
    }

    fn show_process_table(
        &mut self,
        ui: &mut egui::Ui,
        indices: &[usize],
        to_open: &mut Option<ProcessEntry>,
    ) {
        // Header row
        ui.horizontal(|ui| {
            self.sort_header(ui, "PID", SortColumn::Pid, 62.0);
            self.sort_header(ui, "Process Name", SortColumn::Name, 185.0);
            self.sort_header(ui, "Image Base", SortColumn::ImageBase, 145.0);
            self.sort_header(ui, "CR3", SortColumn::Cr3, 145.0);
            self.sort_header(ui, "Working Set", SortColumn::WorkingSet, 92.0);
            self.sort_header(ui, "Private", SortColumn::PrivateBytes, 92.0);
            self.sort_header(ui, "Faults", SortColumn::PageFaults, 72.0);
            self.sort_header(ui, "Thr", SortColumn::Threads, 42.0);
            self.sort_header(ui, "Switches", SortColumn::Switches, 78.0);
            ui.label(RichText::new("Source").strong());
        });
        ui.separator();

        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 6.0;
        ScrollArea::both().auto_shrink([false, false]).show_rows(
            ui,
            row_height,
            indices.len(),
            |ui, row_range| {
                for visible_idx in row_range {
                    let proc = &self.processes[indices[visible_idx]];
                    show_process_row(
                        ui,
                        proc,
                        visible_idx,
                        row_height,
                        &mut self.selected_pid,
                        to_open,
                    );
                }
            },
        );
    }

    fn sort_header(&mut self, ui: &mut egui::Ui, label: &str, col: SortColumn, width: f32) {
        let arrow = if self.sort_col == col {
            match self.sort_order {
                SortOrder::Asc => " ▲",
                SortOrder::Desc => " ▼",
            }
        } else {
            ""
        };
        if ui
            .add_sized(
                [width, 20.0],
                egui::Button::new(RichText::new(format!("{label}{arrow}")).strong()).frame(false),
            )
            .clicked()
        {
            self.toggle_sort(col);
        }
    }
}

impl eframe::App for MemViewApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.auto_refresh && self.last_refresh.elapsed() >= REFRESH_INTERVAL {
            self.refresh_processes();
        }
        if self.auto_refresh {
            ctx.request_repaint_after(REFRESH_INTERVAL);
        }

        self.show_top_bar(ctx);

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
            ActiveTab::Processes => self.show_processes_tab(ui),
            ActiveTab::Hex(idx) => {
                if let Some(tab) = self.hex_tabs.get_mut(idx) {
                    tab.show(ui);
                } else {
                    self.active_tab = ActiveTab::Processes;
                }
            }
        });
    }
}

fn show_process_row(
    ui: &mut egui::Ui,
    proc: &ProcessEntry,
    visible_idx: usize,
    row_height: f32,
    selected_pid: &mut Option<u64>,
    to_open: &mut Option<ProcessEntry>,
) {
    let is_selected = *selected_pid == Some(proc.pid);
    let bg = if is_selected {
        Color32::from_rgb(42, 74, 118)
    } else if visible_idx % 2 == 1 {
        Color32::from_rgb(28, 31, 38)
    } else {
        Color32::TRANSPARENT
    };

    let row_resp = ui
        .horizontal(|ui| {
            egui::Frame::NONE.fill(bg).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    fixed_mono(ui, &format!("{:>6}", proc.pid), 62.0, Color32::LIGHT_GRAY);

                    let name_color = if proc.in_hypervisor && proc.protected {
                        Color32::from_rgb(255, 195, 100)
                    } else if proc.in_hypervisor {
                        Color32::from_rgb(135, 225, 165)
                    } else {
                        Color32::from_rgb(210, 215, 225)
                    };
                    let name_resp = ui.add_sized(
                        [185.0, row_height - 4.0],
                        egui::Label::new(RichText::new(&proc.name).color(name_color).strong())
                            .truncate()
                            .sense(Sense::click()),
                    );
                    if name_resp.double_clicked() {
                        *to_open = Some(proc.clone());
                    } else if name_resp.clicked() {
                        *selected_pid = Some(proc.pid);
                    }

                    let base_str = if proc.image_base != 0 {
                        format!("{:#018x}", proc.image_base)
                    } else {
                        "-".to_owned()
                    };
                    fixed_mono(ui, &base_str, 145.0, Color32::from_rgb(155, 195, 240));

                    let cr3 = proc.primary_cr3();
                    let cr3_str = if cr3 != 0 {
                        format!("{cr3:#018x}")
                    } else {
                        "-".to_owned()
                    };
                    fixed_mono(ui, &cr3_str, 145.0, Color32::from_rgb(190, 170, 235));

                    let ws_str = proc
                        .working_set
                        .map_or_else(|| "-".to_owned(), format_bytes);
                    fixed_mono(ui, &ws_str, 92.0, Color32::LIGHT_GRAY);

                    let priv_str = proc
                        .private_bytes
                        .map_or_else(|| "-".to_owned(), format_bytes);
                    fixed_mono(ui, &priv_str, 92.0, Color32::LIGHT_GRAY);

                    let pf_str = proc
                        .page_faults
                        .map_or_else(|| "-".to_owned(), |n| n.to_string());
                    fixed_mono(ui, &pf_str, 72.0, Color32::GRAY);

                    let thr_str = proc
                        .threads
                        .map_or_else(|| "-".to_owned(), |n| n.to_string());
                    fixed_mono(ui, &thr_str, 42.0, Color32::GRAY);

                    let sw_str = if proc.in_hypervisor {
                        proc.switches.to_string()
                    } else {
                        "-".to_owned()
                    };
                    fixed_mono(ui, &sw_str, 78.0, Color32::GRAY);

                    let (src_text, src_color) = match (proc.in_hypervisor, proc.protected) {
                        (true, true) => ("HV (PPL)", Color32::from_rgb(255, 190, 90)),
                        (true, false) => ("HV+Win32", Color32::from_rgb(110, 220, 145)),
                        (false, true) => ("Protected", Color32::from_rgb(190, 110, 110)),
                        (false, false) => ("Win32", Color32::GRAY),
                    };
                    ui.colored_label(src_color, RichText::new(src_text).small());
                });
            });
        })
        .response
        .interact(Sense::click());

    if row_resp.double_clicked() {
        *to_open = Some(proc.clone());
    } else if row_resp.clicked() {
        *selected_pid = Some(proc.pid);
    }
}

fn fixed_mono(ui: &mut egui::Ui, text: &str, width: f32, color: Color32) {
    ui.add_sized(
        [width, 18.0],
        egui::Label::new(RichText::new(text).monospace().color(color)).truncate(),
    );
}
