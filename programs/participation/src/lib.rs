//! The participation program's actor handlers.

use clock_core::{Reply, clock_actor};
use lee_core::program::{ReceiveInput, Response};
use participation_core::Message;

mod nullifier;
mod participant;
mod period;
mod recipient;
#[cfg(test)]
mod test_support;

/// Handles one delivery to any of the program's actors: a clock reply, or one of the program's
/// messages.
pub fn receive(input: &ReceiveInput) -> Response {
    if input.from == Some(clock_actor()) {
        return period::clock_reply(input, Reply::from_message(&input.message));
    }
    let message = borsh::from_slice(&input.message).expect("message must decode from borsh");
    handle(input, message)
}

/// Handles one of the program's messages; each has one kind of receiver.
pub fn handle(input: &ReceiveInput, message: Message) -> Response {
    match message {
        Message::Publish {
            period,
            published,
            signature,
        } => period::publish(input, period, published, &signature),
        Message::ProveClaim {
            period,
            root,
            leaf_count,
            openings,
            recipient,
            recipient_key,
            peer_id,
        } => participant::prove_claim(
            input,
            participant::Claim {
                period,
                root,
                leaf_count,
                openings: &openings,
                recipient,
                recipient_key,
                peer_id,
            },
        ),
        Message::Claim {
            period,
            root,
            leaf_count,
            nullifiers,
        } => period::claim(input, period, root, leaf_count, nullifiers),
        Message::Spend { period } => nullifier::spend(input, period),
        Message::ConfirmPublished { period } => period::confirm_published(input, period),
        Message::Credit { period, points } => recipient::credit(input, period, points),
    }
}
