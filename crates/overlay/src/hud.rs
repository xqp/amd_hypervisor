//! Compact translucent Status/Debug HUD rendered into a [`Canvas`].

use alloc::string::String;
use core::fmt::Write as _;

use crate::canvas::{Canvas, Rgba};

/// HUD width in pixels (multiple of 16 for hardware scanout pitch alignment).
pub const HUD_WIDTH: u32 = 288;
/// HUD height in pixels.
pub const HUD_HEIGHT: u32 = 104;
/// Margin from the top and right edges of the screen.
pub const HUD_MARGIN: u32 = 16;

/// Translucent dark slate background.
const BACKGROUND: Rgba = Rgba::new(14, 18, 26, 210);
/// Subtle cyan accent border.
const BORDER: Rgba = Rgba::new(72, 168, 240, 240);
/// Header bar tint.
const HEADER_BG: Rgba = Rgba::new(24, 34, 50, 230);
/// Accent title text.
const TITLE_COLOUR: Rgba = Rgba::new(110, 205, 255, 255);
/// Primary body text.
const TEXT_COLOUR: Rgba = Rgba::new(235, 240, 248, 255);
/// Muted label text.
const LABEL_COLOUR: Rgba = Rgba::new(150, 165, 185, 255);

/// Live hypervisor metrics displayed on the HUD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Active overlay backend label (`"QEMU"` or `"AMD DCN"`).
    pub backend: &'static str,
    /// Whole seconds since hypervisor boot.
    pub uptime_secs: u64,
    /// Number of online processors.
    pub cpus: usize,
    /// Total guest VM-exits observed.
    pub exits: u64,
}

/// Renders `stats` into `canvas`.
pub fn render(canvas: &mut Canvas, stats: Stats) {
    canvas.clear(BACKGROUND);
    canvas.fill_rect(1, 1, canvas.width().saturating_sub(2), 24, HEADER_BG);
    canvas.stroke_rect(0, 0, canvas.width(), canvas.height(), BORDER);

    let mut line = String::with_capacity(48);

    let _ = write!(line, "PULZAR HV  [{}]", stats.backend);
    canvas.draw_text(10, 5, &line, TITLE_COLOUR);

    let hours = stats.uptime_secs / 3600;
    let minutes = (stats.uptime_secs / 60) % 60;
    let seconds = stats.uptime_secs % 60;

    line.clear();
    let _ = write!(line, "{hours:02}:{minutes:02}:{seconds:02}");
    canvas.draw_text(10, 32, "UPTIME", LABEL_COLOUR);
    canvas.draw_text(92, 32, &line, TEXT_COLOUR);

    line.clear();
    let _ = write!(line, "{}", stats.cpus);
    canvas.draw_text(10, 54, "CPUS", LABEL_COLOUR);
    canvas.draw_text(92, 54, &line, TEXT_COLOUR);

    line.clear();
    let _ = write!(line, "{}", stats.exits);
    canvas.draw_text(10, 76, "EXITS", LABEL_COLOUR);
    canvas.draw_text(92, 76, &line, TEXT_COLOUR);
}

#[cfg(test)]
mod tests {
    use super::{HUD_HEIGHT, HUD_WIDTH, Stats, render};
    use crate::canvas::Canvas;

    #[test]
    fn hud_renders_non_empty_pixels() {
        let mut canvas = Canvas::new(HUD_WIDTH, HUD_HEIGHT);
        render(
            &mut canvas,
            Stats {
                backend: "QEMU",
                uptime_secs: 3723,
                cpus: 8,
                exits: 123_456,
            },
        );
        assert!(canvas.pixels().iter().any(|&pixel| pixel != 0));
    }
}
