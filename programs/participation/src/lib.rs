//! The participation program's actor handlers.

pub use participation_core as core;
use lee_core::program::{ReceiveInput, Response};

/// Handles one delivery to any of the program's actors.
#[must_use]
pub fn handle(_input: &ReceiveInput) -> Response {
    panic!("the participation program handles no messages yet")
}
