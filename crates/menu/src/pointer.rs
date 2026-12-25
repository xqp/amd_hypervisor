//! The mouse on the screen: how far it moved, and what it looks like.

use display::Colour;

/// Pixels the pointer moves for every millimetre the mouse does.
///
/// Firmware's drivers call a common mouse one of eight counts per millimetre,
/// so this is a pixel for each of its counts.
const PIXELS_PER_MM: i64 = 8;

/// One axis of a mouse's movement, turned from its counts into pixels.
///
/// What is left over of a pixel is carried into the next movement, so that a
/// slow hand on a fine mouse still arrives.
#[derive(Clone, Copy, Debug)]
pub struct Travel {
    counts_per_mm: i64,
    left_over: i64,
}

impl Travel {
    /// An axis of a mouse that counts `counts_per_mm`. Zero is firmware's word
    /// for a mouse without the axis, which then never moves.
    #[must_use]
    pub fn new(counts_per_mm: u64) -> Self {
        Self {
            counts_per_mm: i64::try_from(counts_per_mm).unwrap_or(i64::MAX),
            left_over: 0,
        }
    }

    /// Where a pointer at `from` is after the mouse counted `counts`, on an
    /// axis of `extent` pixels it cannot leave.
    #[must_use]
    pub fn moved(&mut self, from: u32, counts: i32, extent: u32) -> u32 {
        if self.counts_per_mm == 0 {
            return from;
        }
        let scaled = i64::from(counts) * PIXELS_PER_MM + self.left_over;
        self.left_over = scaled % self.counts_per_mm;
        let last = i64::from(extent.saturating_sub(1));
        let to = (i64::from(from) + scaled / self.counts_per_mm).clamp(0, last);
        u32::try_from(to).unwrap_or(from)
    }
}

/// Columns the pointer's picture has.
pub const WIDTH: u32 = 12;

/// Rows the pointer's picture has.
pub const HEIGHT: u32 = 17;

/// The colour of the pointer's picture at column `x` and row `y`, or `None`
/// where what is behind it shows: a white arrow outlined in black, whose tip is
/// its top left corner.
#[must_use]
pub fn colour(x: u32, y: u32) -> Option<Colour> {
    if !inside(x, y) {
        return None;
    }
    let edge = x == 0 || !inside(x + 1, y) || !inside(x, y + 1) || !inside(x + 1, y + 1);
    Some(if edge { Colour::BLACK } else { Colour::WHITE })
}

/// Whether the arrow covers column `x` of row `y`: the triangle between the
/// left edge, the diagonal down from the tip and the line that cuts it off from
/// the bottom left corner up to the last column.
const fn inside(x: u32, y: u32) -> bool {
    x < WIDTH && x <= y && y * 2 + x < HEIGHT * 2
}

#[cfg(test)]
mod tests {
    //! Movement adds up whatever the mouse counts in, and stays on the screen.

    use super::{HEIGHT, Travel, WIDTH, colour};

    #[test]
    fn a_common_mouse_moves_a_pixel_for_each_count() {
        let mut travel = Travel::new(8);
        assert_eq!(travel.moved(100, 5, 1000), 105);
        assert_eq!(travel.moved(100, -5, 1000), 95);
    }

    #[test]
    fn counts_too_fine_for_a_pixel_add_up_to_one() {
        let mut travel = Travel::new(32);
        let mut at = 10;
        for _ in 0..8 {
            at = travel.moved(at, 1, 1000);
        }
        assert_eq!(at, 12);
    }

    #[test]
    fn the_pointer_stays_on_the_screen() {
        let mut travel = Travel::new(1);
        assert_eq!(travel.moved(5, i32::MIN, 800), 0);
        assert_eq!(travel.moved(5, i32::MAX, 800), 799);
        assert_eq!(travel.moved(0, 1, 0), 0);
    }

    #[test]
    fn an_axis_the_mouse_does_not_have_never_moves() {
        assert_eq!(Travel::new(0).moved(7, 100, 800), 7);
    }

    #[test]
    fn the_arrow_has_its_tip_in_the_corner_and_shows_what_is_behind_it() {
        assert!(colour(0, 0).is_some());
        assert!(colour(WIDTH - 1, 0).is_none());
        assert!(colour(0, HEIGHT).is_none());
    }
}
