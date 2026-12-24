//! Deliveries and oracle signatures for the handlers' unit tests.

use std::collections::BTreeSet;

use clock_core::{Reply, clock_actor};
use ed25519_dalek::{Signer as _, SigningKey};
use lee_core::{
    account::{AccountId, Actor, ActorState},
    program::ReceiveInput,
};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Opening, Period, Published, Revision, Signature,
    VoucherSecret, encode,
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    voucher::voucher_commitment,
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

/// The clock's `reply` to `receiver`.
pub fn deliver_reply(receiver: Actor, pre_state: &[u8], reply: Reply) -> ReceiveInput {
    ReceiveInput {
        receiver,
        from: Some(clock_actor()),
        grants: BTreeSet::new(),
        pre_state: ActorState::from(pre_state.to_vec()),
        message: encode(&reply),
    }
}

/// `deliver`, carrying a grant over the receiver, as an owner's authorization does.
pub fn deliver_authorized(receiver: Actor, pre_state: &[u8], message: &Message) -> ReceiveInput {
    ReceiveInput {
        grants: BTreeSet::from([receiver]),
        ..deliver(receiver, None, pre_state, message)
    }
}

/// A canonical secret: its top byte is clear, so it is below the field modulus.
pub fn secret(i: u8) -> VoucherSecret {
    let mut bytes = [i; 32];
    bytes[31] = 0;
    VoucherSecret(bytes)
}

/// A period's tree over the vouchers of `secrets`, in order.
pub fn tree(secrets: &[VoucherSecret]) -> MerkleTree {
    MerkleTree::build(
        &secrets
            .iter()
            .map(|secret| voucher_commitment(secret).unwrap())
            .collect::<Vec<_>>(),
    )
}

/// The openings of the vouchers at `indices` in `tree`, whose secrets are `secrets`.
pub fn openings(
    tree: &MerkleTree,
    secrets: &[VoucherSecret],
    indices: &[MerkleIndex],
) -> Vec<Opening> {
    indices
        .iter()
        .map(|&index| Opening {
            secret: secrets[usize::try_from(index).unwrap()],
            path: tree.path(index),
        })
        .collect()
}

/// A publication of `root` over 10 vouchers, open for 100 blocks.
pub const fn published(root: MerkleNode) -> Published {
    Published {
        root,
        leaf_count: 10,
        last_slot: 100,
        window: 100,
    }
}

pub fn sign(period: Period, revision: Revision, published: Published) -> Signature {
    let publication = Publication {
        program: PROGRAM,
        period,
        revision,
        published,
    };
    SigningKey::from_bytes(&ORACLE_SEED)
        .sign(&publication_message(&publication))
        .to_bytes()
}
