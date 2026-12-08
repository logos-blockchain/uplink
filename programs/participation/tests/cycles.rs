//! Cycle counts of the built guest, run directly in the RISC Zero executor as LEE runs it: the
//! claim size the program can afford, and a regression check that fails if handlers grow more
//! expensive. The figures are for the toy voucher opening.
#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::integer_division_remainder_used,
    clippy::print_stdout,
    reason = "a measurement over small known values, printing what it measures"
)]

use std::collections::BTreeSet;

use ed25519_dalek::{Signer as _, SigningKey};
use lee_core::{
    account::{AccountId, Actor, ActorState},
    program::ReceiveInput,
    to_frame,
};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MerkleIndex, Message, Nullifier, Opening, PeriodState, VoucherSecret,
    actors::{nullifier_actor, period_actor},
    encode,
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    voucher::voucher_commitment,
};
use risc0_zkvm::{ExecutorEnv, ExitCode, default_executor};

/// LEE's default per-transaction public budget, `DEFAULT_PUBLIC_CYCLE_BUDGET`; private program
/// runs default to it too.
const CYCLE_BUDGET: u64 = 32 * 1024 * 1024;
/// A full claim must fit in this share of the budget, leaving room for the transaction's own
/// execution and for the real, costlier voucher opening.
const CLAIM_SHARE_OF_BUDGET: u64 = 4;
/// 2^20 leaves: about a million blocks in one period.
const TREE_LEAVES: u32 = 1 << 20;
const PERIOD: u32 = 3;

fn program_id() -> AccountId {
    AccountId::from_builtin_program(participation_methods::participation().id())
}

/// The guest's user cycles for one delivery; panics if it doesn't halt successfully.
fn cycles(input: &ReceiveInput) -> u64 {
    let env = ExecutorEnv::builder()
        .write_slice(&to_frame(&borsh::to_vec(input).unwrap()))
        .build()
        .unwrap();
    let session = default_executor()
        .execute(env, participation_methods::participation().elf())
        .unwrap();
    assert_eq!(
        session.exit_code,
        ExitCode::Halted(0),
        "the delivery must succeed"
    );
    session.cycles()
}

fn deliver(
    receiver: Actor,
    from: Option<Actor>,
    authorized: bool,
    pre_state: Vec<u8>,
    message: &Message,
) -> ReceiveInput {
    ReceiveInput {
        receiver,
        from,
        grants: if authorized {
            BTreeSet::from([receiver])
        } else {
            BTreeSet::new()
        },
        pre_state: ActorState::from(pre_state),
        message: encode(message),
    }
}

fn big_tree() -> (Vec<VoucherSecret>, MerkleTree) {
    let secrets: Vec<VoucherSecret> = (0..TREE_LEAVES)
        .map(|i| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            VoucherSecret(bytes)
        })
        .collect();
    let tree = MerkleTree::build(&secrets.iter().map(voucher_commitment).collect::<Vec<_>>());
    (secrets, tree)
}

fn prove_claim_cycles(secrets: &[VoucherSecret], tree: &MerkleTree, count: usize) -> u64 {
    let step = TREE_LEAVES / u32::try_from(count).unwrap();
    let openings: Vec<Opening> = (0..count)
        .map(|i| {
            let index: MerkleIndex = u32::try_from(i).unwrap() * step;
            Opening {
                secret: secrets[usize::try_from(index).unwrap()],
                path: tree.path(index),
            }
        })
        .collect();
    let message = Message::ProveClaim {
        period: PERIOD,
        root: tree.root(),
        leaf_count: tree.leaf_count(),
        openings,
    };
    cycles(&deliver(
        Actor::new(AccountId::new([4; 32]), program_id()),
        None,
        true,
        Vec::new(),
        &message,
    ))
}

fn period_claim_cycles(count: usize, root: [u8; 32]) -> u64 {
    let nullifiers: Vec<Nullifier> = (0..count)
        .map(|i| Nullifier([u8::try_from(i).unwrap(); 32]))
        .collect();
    let state = PeriodState {
        period: PERIOD,
        revision: 0,
        root,
        leaf_count: TREE_LEAVES,
    };
    let message = Message::Claim {
        period: PERIOD,
        root,
        leaf_count: TREE_LEAVES,
        nullifiers,
    };
    cycles(&deliver(
        period_actor(program_id(), PERIOD),
        Some(Actor::new(AccountId::new([4; 32]), program_id())),
        false,
        encode(&state),
        &message,
    ))
}

#[test]
fn a_full_claim_fits_the_budget_with_margin() {
    let (secrets, tree) = big_tree();
    let limit = CYCLE_BUDGET / CLAIM_SHARE_OF_BUDGET;

    for count in [1, 8, 32, MAX_CLAIM_VOUCHERS] {
        let private = prove_claim_cycles(&secrets, &tree, count);
        let public = period_claim_cycles(count, tree.root());
        println!(
            "ProveClaim {count:>2} vouchers: {private:>10} cycles; period Claim: {public:>10} cycles"
        );
        assert!(
            private < limit,
            "{count} openings take {private} cycles, over {limit}"
        );
        assert!(
            public < limit,
            "a claim of {count} takes {public} public cycles, over {limit}"
        );
    }

    let spend = cycles(&deliver(
        nullifier_actor(program_id(), &Nullifier([6; 32])),
        Some(period_actor(program_id(), PERIOD)),
        false,
        Vec::new(),
        &Message::Spend { period: PERIOD },
    ));
    println!("Spend: {spend} cycles each");
    let full_public = period_claim_cycles(MAX_CLAIM_VOUCHERS, tree.root())
        + spend * u64::try_from(MAX_CLAIM_VOUCHERS).unwrap();
    println!("public part of a full claim: {full_public} cycles");
    assert!(full_public < limit);
}

#[test]
fn a_publication_fits_the_budget() {
    let root = [7; 32];
    let publication = Publication {
        program: program_id(),
        period: PERIOD,
        revision: 0,
        root,
        leaf_count: TREE_LEAVES,
    };
    let signature = SigningKey::from_bytes(&[1; 32])
        .sign(&publication_message(&publication))
        .to_bytes();
    let message = Message::Publish {
        period: PERIOD,
        root,
        leaf_count: TREE_LEAVES,
        signature,
    };
    let publish = cycles(&deliver(
        period_actor(program_id(), PERIOD),
        None,
        false,
        Vec::new(),
        &message,
    ));
    println!("Publish: {publish} cycles");
    assert!(publish < CYCLE_BUDGET / CLAIM_SHARE_OF_BUDGET);
}
