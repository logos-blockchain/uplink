//! The participation program's actor handlers.

use lee_core::program::{ReceiveInput, Response};
pub use participation_core as core;
use participation_core::Message;

mod nullifier;
mod participant;
mod period;
#[cfg(test)]
mod test_support;

/// Handles one delivery to any of the program's actors; each message has one kind of receiver.
pub fn handle(input: &ReceiveInput, message: Message) -> Response {
    match message {
        Message::Publish {
            period,
            root,
            leaf_count,
            signature,
        } => period::publish(input, period, root, leaf_count, &signature),
        Message::ProveClaim {
            period,
            root,
            leaf_count,
            openings,
        } => participant::prove_claim(input, period, root, leaf_count, &openings),
        Message::Claim {
            period,
            root,
            leaf_count,
            nullifiers,
        } => period::claim(input, period, root, leaf_count, nullifiers),
        Message::Spend { period } => nullifier::spend(input, period),
        Message::ConfirmPublished { period } => period::confirm_published(input, period),
        Message::Close { period } => period::close(input, period),
    }
}
