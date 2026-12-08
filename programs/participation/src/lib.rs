//! The participation program's actor handlers.

use lee_core::program::{ReceiveInput, Response};
pub use participation_core as core;

/// Handles one delivery to any of the program's actors.
#[must_use]
pub fn handle(_input: &ReceiveInput) -> Response {
    panic!("the participation program handles no messages yet")
}
