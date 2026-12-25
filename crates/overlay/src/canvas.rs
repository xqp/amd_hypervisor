//! Alpha-capable ARGB8888 offscreen canvas for the live hypervisor overlay.
//!
//! Pixels are stored in host RAM as little-endian `0xAARRGGBB` (`[B, G, R, A]`
//! in memory), which matches both AMD DCN linear `ARGB8888` scanout and fast
//! software alpha-blending over QEMU Bochs linear framebuffers.

use alloc::{vec, vec::Vec};

use noto_sans_mono_bitmap::{FontWeight, RasterHeight, get_raster, get_raster_width};

/// An RGBA colour with 8-bit channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgba {
    /// Red channel.
    pub red: u8,
    /// Green channel.
    pub green: u8,
    /// Blue channel.
    pub blue: u8,
    /// Alpha channel (`0` = transparent, `255` = opaque).
    pub alpha: u8,
}

impl Rgba {
    /// Fully transparent black.
    pub const TRANSPARENT: Self = Self::new(0, 0, 0, 0);

    /// Constructs a colour from its four channels.
    #[must_use]
    pub const fn new(red: u8, green: u8, blue: u8, alpha: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha,
        }
    }

    /// Encodes this colour as little-endian `0xAARRGGBB`.
    #[must_use]
    pub const fn to_argb(self) -> u32 {
        ((self.alpha as u32) << 24)
            | ((self.red as u32) << 16)
            | ((self.green as u32) << 8)
            | (self.blue as u32)
    }

    /// Decodes a little-endian `0xAARRGGBB` pixel.
    #[must_use]
    pub const fn from_argb(argb: u32) -> Self {
        let [blue, green, red, alpha] = argb.to_le_bytes();
        Self {
            red,
            green,
            blue,
            alpha,
        }
    }
}

/// An offscreen `ARGB8888` pixel buffer.
#[derive(Clone, Debug)]
pub struct Canvas {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
}

impl Canvas {
    /// Allocates a transparent `width` by `height` canvas.
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![0; len],
        }
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Raw `ARGB8888` pixel slice, row-major with pitch `width * 4` bytes.
    #[must_use]
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Fills the entire canvas with `colour`.
    pub fn clear(&mut self, colour: Rgba) {
        self.pixels.fill(colour.to_argb());
    }

    /// Fills a rectangle clipped to the canvas bounds.
    pub fn fill_rect(&mut self, x: u32, y: u32, width: u32, height: u32, colour: Rgba) {
        let x_end = x.saturating_add(width).min(self.width);
        let y_end = y.saturating_add(height).min(self.height);
        let encoded = colour.to_argb();
        for row in y..y_end {
            let start = (row as usize) * (self.width as usize) + (x as usize);
            let end = (row as usize) * (self.width as usize) + (x_end as usize);
            if let Some(slice) = self.pixels.get_mut(start..end) {
                slice.fill(encoded);
            }
        }
    }

    /// Draws a 1-pixel border around a rectangle.
    pub fn stroke_rect(&mut self, x: u32, y: u32, width: u32, height: u32, colour: Rgba) {
        if width == 0 || height == 0 {
            return;
        }
        self.fill_rect(x, y, width, 1, colour);
        self.fill_rect(x, y.saturating_add(height - 1), width, 1, colour);
        self.fill_rect(x, y, 1, height, colour);
        self.fill_rect(x.saturating_add(width - 1), y, 1, height, colour);
    }

    /// Draws anti-aliased monospaced text at `(x, y)` using Noto Sans Mono 16
    /// px.
    ///
    /// Glyph coverage is blended over the existing canvas pixels so text
    /// composites cleanly over translucent backgrounds.
    pub fn draw_text(&mut self, x: u32, y: u32, text: &str, colour: Rgba) {
        let cell_width =
            u32::try_from(get_raster_width(FontWeight::Regular, RasterHeight::Size16)).unwrap_or(8);
        let mut column = 0_u32;
        for character in text.chars() {
            let left = x.saturating_add(column.saturating_mul(cell_width));
            if left >= self.width {
                break;
            }
            let glyph = get_raster(character, FontWeight::Regular, RasterHeight::Size16)
                .or_else(|| get_raster('?', FontWeight::Regular, RasterHeight::Size16));
            if let Some(glyph) = glyph {
                for (dy, row) in glyph.raster().iter().enumerate() {
                    let py = y.saturating_add(u32::try_from(dy).unwrap_or(u32::MAX));
                    if py >= self.height {
                        break;
                    }
                    for (dx, &coverage) in row.iter().enumerate() {
                        if coverage == 0 {
                            continue;
                        }
                        let px = left.saturating_add(u32::try_from(dx).unwrap_or(u32::MAX));
                        if px >= self.width {
                            break;
                        }
                        let eff_alpha = mul_channel(colour.alpha, coverage);
                        self.blend_pixel(
                            px,
                            py,
                            Rgba::new(colour.red, colour.green, colour.blue, eff_alpha),
                        );
                    }
                }
            }
            column = column.saturating_add(1);
        }
    }

    /// Alpha-blends `src` over the pixel currently at `(x, y)`.
    fn blend_pixel(&mut self, x: u32, y: u32, src: Rgba) {
        let index = (y as usize) * (self.width as usize) + (x as usize);
        let Some(slot) = self.pixels.get_mut(index) else {
            return;
        };
        if src.alpha == 255 {
            *slot = src.to_argb();
            return;
        }
        let dst = Rgba::from_argb(*slot);
        let inv = 255 - src.alpha;
        let out_red = mix_channel(dst.red, src.red, src.alpha);
        let out_green = mix_channel(dst.green, src.green, src.alpha);
        let out_blue = mix_channel(dst.blue, src.blue, src.alpha);
        let out_alpha = src.alpha.saturating_add(mul_channel(dst.alpha, inv));
        *slot = Rgba::new(out_red, out_green, out_blue, out_alpha).to_argb();
    }
}

/// Blends an `ARGB8888` overlay pixel over a `BGRX` (`[B, G, R, X]`)
/// destination pixel in little-endian `u32` form.
#[inline]
#[must_use]
pub const fn blend_over_bgrx(dst_bgrx: u32, src_argb: u32) -> u32 {
    let [sb, sg, sr, sa] = src_argb.to_le_bytes();
    if sa == 0 {
        return dst_bgrx;
    }
    if sa == 255 {
        return u32::from_le_bytes([sb, sg, sr, 0]);
    }
    let [db, dg, dr, _] = dst_bgrx.to_le_bytes();
    u32::from_le_bytes([
        mix_channel(db, sb, sa),
        mix_channel(dg, sg, sa),
        mix_channel(dr, sr, sa),
        0,
    ])
}

/// Blends an `ARGB8888` overlay pixel over an `RGBX` (`[R, G, B, X]`)
/// destination pixel in little-endian `u32` form.
#[inline]
#[must_use]
pub const fn blend_over_rgbx(dst_rgbx: u32, src_argb: u32) -> u32 {
    let [sb, sg, sr, sa] = src_argb.to_le_bytes();
    if sa == 0 {
        return dst_rgbx;
    }
    if sa == 255 {
        return u32::from_le_bytes([sr, sg, sb, 0]);
    }
    let [dr, dg, db, _] = dst_rgbx.to_le_bytes();
    u32::from_le_bytes([
        mix_channel(dr, sr, sa),
        mix_channel(dg, sg, sa),
        mix_channel(db, sb, sa),
        0,
    ])
}

/// Computes `(a * b) / 255` using integer arithmetic.
#[inline]
const fn mul_channel(a: u8, b: u8) -> u8 {
    let product = (a as u32) * (b as u32) + 127;
    let [low, ..] = (product / 255).to_le_bytes();
    low
}

/// Linearly blends `dst` toward `src` by `alpha` (`0..=255`).
#[inline]
const fn mix_channel(dst: u8, src: u8, alpha: u8) -> u8 {
    let a = alpha as u32;
    let mixed = ((dst as u32) * (255 - a) + (src as u32) * a + 127) / 255;
    let [low, ..] = mixed.to_le_bytes();
    low
}

#[cfg(test)]
mod tests {
    use super::{Canvas, Rgba, blend_over_bgrx, blend_over_rgbx};

    #[test]
    fn transparent_source_leaves_destination_unchanged() {
        let dst = 0x0011_2233;
        assert_eq!(blend_over_bgrx(dst, Rgba::TRANSPARENT.to_argb()), dst);
        assert_eq!(blend_over_rgbx(dst, Rgba::TRANSPARENT.to_argb()), dst);
    }

    #[test]
    fn opaque_source_replaces_destination_with_correct_channel_order() {
        let red = Rgba::new(0xFF, 0x00, 0x00, 0xFF).to_argb();
        assert_eq!(blend_over_bgrx(0, red), 0x00FF_0000);
        assert_eq!(blend_over_rgbx(0, red), 0x0000_00FF);
    }

    #[test]
    fn half_alpha_blends_channels_evenly() {
        let white_half = Rgba::new(0xFF, 0xFF, 0xFF, 0x80).to_argb();
        let blended = blend_over_bgrx(0x0000_0000, white_half);
        let [b, g, r, _] = blended.to_le_bytes();
        assert!((127..=129).contains(&r));
        assert_eq!(r, g);
        assert_eq!(g, b);
    }

    #[test]
    fn canvas_draws_text_and_rectangles_within_bounds() {
        let mut canvas = Canvas::new(120, 40);
        canvas.fill_rect(0, 0, 120, 40, Rgba::new(16, 20, 28, 200));
        canvas.stroke_rect(0, 0, 120, 40, Rgba::new(90, 180, 255, 255));
        canvas.draw_text(8, 10, "PULZAR", Rgba::new(255, 255, 255, 255));
        assert_eq!(canvas.pixels()[0], Rgba::new(90, 180, 255, 255).to_argb());
    }
}
