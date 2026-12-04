#![forbid(unsafe_code)]
//! Linux platform interfaces for capture and input.
//!
//! Phase 1 ships no real capture or injection backend. Implementations live
//! behind these traits so the session layer never depends on X11, Wayland, or
//! a compositor-specific API.

pub mod capture;
pub mod input;

pub use capture::{CaptureError, CaptureFrame, CaptureSource};
pub use input::{InputError, InputEvent, InputSink};
