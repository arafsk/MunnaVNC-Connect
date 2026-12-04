#![forbid(unsafe_code)]
//! Viewer-side framebuffer state with bounds-checked updates.

pub mod framebuffer;

pub use framebuffer::{Framebuffer, ViewerError};
