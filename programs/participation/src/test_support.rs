//! Deliveries and oracle signatures for the handlers' unit tests.

use std::collections::BTreeSet;

use ed25519_dalek::{Signer as _, SigningKey};
use lee_core::{
    account::{AccountId, Actor, ActorState},
    program::ReceiveInput,
};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Period, Revision, Signature, encode,
    oracle::{Publication, publication_message},
};

pub const PROGRAM: AccountId = AccountId::new([9; 32]);
/// The development oracle key's seed.
pub const ORACLE_SEED: [u8; 32] = [1; 32];

pub fn deliver(
    receiver: Actor,
    from: Option<Actor>,
    pre_state: &[u8],
    message: &Message,
) -> ReceiveInput {
    ReceiveInput {
        receiver,
        from,
        grants: BTreeSet::new(),
        pre_state: ActorState::from(pre_state.to_vec()),
        message: encode(message),
    }
}

pub fn sign(
    period: Period,
    revision: Revision,
    root: MerkleNode,
    leaf_count: MerkleIndex,
) -> Signature {
    let publication = Publication {
        program: PROGRAM,
        period,
        revision,
        root,
        leaf_count,
    };
    SigningKey::from_bytes(&ORACLE_SEED)
        .sign(&publication_message(&publication))
        .to_bytes()
}
