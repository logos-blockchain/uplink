//! The participation program's actor handlers.

use lee_core::program::{ReceiveInput, Response};
pub use participation_core as core;
use participation_core::Message;

mod period;
#[cfg(test)]
mod test_support;

/// Handles one delivery to any of the program's actors; each message has one kind of receiver.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the entry point hands each delivery its decoded message by value"
)]
pub fn handle(input: &ReceiveInput, message: Message) -> Response {
    match message {
        Message::Publish {
            period,
            root,
            leaf_count,
            signature,
        } => period::publish(input, period, root, leaf_count, &signature),
        Message::ProveClaim { .. } | Message::Claim { .. } | Message::Spend { .. } => {
            panic!("claims are not handled yet")
        }
    }
}
