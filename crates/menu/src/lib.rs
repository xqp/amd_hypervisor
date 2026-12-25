//! The loader's boot menu, with nothing of firmware in it.
//!
//! Somebody starting the machine can choose which operating system runs as the
//! guest and which parts of the hypervisor this boot goes without. This crate
//! is everything about that which can be decided without a machine:
//!
//! - [`Menu`] is what is on the screen, what a key or the mouse does to it, and
//!   how it is drawn on a [`display::Surface`].
//! - [`Saved`] is the choice as it is kept in a file between boots, and which
//!   guest it means among those a machine has.
//! - [`Travel`] turns what a mouse counts into pixels, and [`pointer`] draws
//!   it.
//!
//! The loader brings the screen, the keyboard, the mouse and the file.

#![no_std]

extern crate alloc;

pub mod pointer;
mod saved;
mod view;

pub use crate::{
    pointer::Travel,
    saved::{Guest, Kind, Saved, Unresolved},
    view::{BACKGROUND, Event, Menu, Outcome},
};
