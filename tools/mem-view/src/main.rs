//! Interactive Windows GUI for inspecting per-process memory information and
//! navigating live process virtual memory in a hex viewer via pulzar
//! hypercalls.
//!
//! Run inside a pulzar guest (after `ntos track` for full CR3/ImageBase/Hex
//! inspection), or pass `--no-hypervisor` to inspect Win32 process metrics on
//! a host without issuing `VMMCALL`.

mod app;
mod backend;
mod hex_view;
mod win32;

use std::process::ExitCode;

use eframe::egui;

use crate::app::MemViewApp;

fn main() -> ExitCode {
    let use_hypervisor = !std::env::args().any(|arg| arg == "--no-hypervisor");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Pulzar Process Memory Explorer")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([900.0, 560.0]),
        ..eframe::NativeOptions::default()
    };

    match eframe::run_native(
        "Pulzar Process Memory Explorer",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(MemViewApp::new(use_hypervisor)))
        }),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mem-view: failed to start UI: {err}");
            ExitCode::FAILURE
        }
    }
}
