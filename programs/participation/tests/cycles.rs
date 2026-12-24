//! Cycle counts of the built guest, run directly in the RISC Zero executor as LEE runs it: the
//! claim size the program can afford, and a regression check that fails if handlers grow more
//! expensive. `docs/cycles.md` records the figures.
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
    signing_key::{KeyType, SigningKeyState},
    to_frame,
};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MerkleIndex, MerkleNode, Message, Nullifier, Opening, ParticipationState,
    PeerId, PeriodState, PublicPoints, Published, VoucherCm, VoucherSecret,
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
/// 2^20 leaves: far more than a period's blocks, so the paths are longer than any real one.
const TREE_LEAVES: u32 = 1 << 20;
const PERIOD: u32 = 3;
const RECIPIENT_KEY: SigningKeyState = SigningKeyState {
    key_type: KeyType::Schnorr,
    key_commitment: [7; 32],
};

/// CPU proving time per proved cycle, measured by proving a one-voucher claim for real
/// (`tools/prove_bench`) on an i7-1270P: 652 s for about 2.36M proved cycles. LEZ's own benchmark
/// gives about 50 µs on an Apple M5 Pro; scale by the machine that will prove.
const PROVE_MICROS_PER_CYCLE: u64 = 276;

/// One delivery's cost: the user cycles, and what proving pays for (each segment rounded up to its
/// power of two).
struct Cost {
    user: u64,
    segments: usize,
    proved: u64,
}

impl Cost {
    const fn prove_seconds(&self) -> u64 {
        self.proved * PROVE_MICROS_PER_CYCLE / 1_000_000
    }
}

const fn published(root: MerkleNode) -> Published {
    Published {
        root,
        leaf_count: TREE_LEAVES,
        last_slot: 1_000,
        window: 2_000,
    }
}

fn program_id() -> AccountId {
    AccountId::from_builtin_program(participation_methods::participation().id())
}

fn recipient() -> AccountId {
    AccountId::for_initial_key(&RECIPIENT_KEY).unwrap()
}

/// A peer id as long as an Ed25519 libp2p one.
fn peer() -> PeerId {
    PeerId(vec![1; 38])
}

fn prove_claim(root: MerkleNode, leaf_count: MerkleIndex, openings: Vec<Opening>) -> Message {
    Message::ProveClaim {
        period: PERIOD,
        root,
        leaf_count,
        openings,
        recipient: recipient(),
        recipient_key: RECIPIENT_KEY,
        peer_id: peer(),
    }
}

/// A participant's record of `periods` periods, or a recipient's points over them.
fn recorded(periods: u32) -> ParticipationState {
    ParticipationState {
        peer_id: peer(),
        points: (0..periods).map(|period| (period, 3)).collect(),
    }
}

/// The guest's cost for one delivery; panics if it doesn't halt successfully.
fn run(input: &ReceiveInput) -> Cost {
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
    Cost {
        user: session.cycles(),
        segments: session.segments.len(),
        proved: session
            .segments
            .iter()
            .map(|segment| 1_u64 << segment.po2)
            .sum(),
    }
}

fn cycles(input: &ReceiveInput) -> u64 {
    run(input).user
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

/// A 2^20-leaf tree whose leaves at multiples of `TREE_LEAVES / MAX_CLAIM_VOUCHERS` are real
/// vouchers, the ones the claims open; the rest are filler, so the host needn't compute a million
/// Poseidon2 commitments. Paths are as deep as in a full tree.
fn big_tree() -> (Vec<VoucherSecret>, MerkleTree) {
    let spacing = TREE_LEAVES / MerkleIndex::try_from(MAX_CLAIM_VOUCHERS).unwrap();
    let secrets: Vec<VoucherSecret> = (0..TREE_LEAVES)
        .map(|i| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            VoucherSecret(bytes)
        })
        .collect();
    let cms: Vec<VoucherCm> = (0..TREE_LEAVES)
        .zip(&secrets)
        .map(|(i, secret)| {
            if i % spacing == 0 {
                voucher_commitment(secret).unwrap()
            } else {
                VoucherCm(secret.0)
            }
        })
        .collect();
    (secrets, MerkleTree::build(&cms))
}

fn prove_claim_cost(secrets: &[VoucherSecret], tree: &MerkleTree, count: usize) -> Cost {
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
    let message = prove_claim(tree.root(), tree.leaf_count(), openings);
    run(&deliver(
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
        published: published(root),
        published_at: Some(2_000),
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

    for count in [1, 4, 8, MAX_CLAIM_VOUCHERS] {
        let private = prove_claim_cost(&secrets, &tree, count);
        let public = period_claim_cycles(count, tree.root());
        println!(
            "ProveClaim {count:>2} vouchers: {:>10} user cycles, {:>2} segments, {:>10} proved \
             cycles, about {:>4} s to prove on the i7-1270P; period Claim: {public:>8} cycles",
            private.user,
            private.segments,
            private.proved,
            private.prove_seconds()
        );
        assert!(
            private.user < limit,
            "{count} openings take {} cycles, over {limit}",
            private.user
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
    let credit = cycles(&deliver(
        Actor::new(recipient(), program_id()),
        Some(Actor::new(AccountId::new([4; 32]), program_id())),
        true,
        Vec::new(),
        &Message::Credit {
            period: PERIOD,
            points: 16,
        },
    ));
    println!("Credit to a fresh recipient: {credit} cycles");
    let full_public = period_claim_cycles(MAX_CLAIM_VOUCHERS, tree.root())
        + spend * u64::try_from(MAX_CLAIM_VOUCHERS).unwrap()
        + credit;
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
        published: published(root),
    };
    let signature = SigningKey::from_bytes(&[1; 32])
        .sign(&publication_message(&publication))
        .to_bytes();
    let message = Message::Publish {
        period: PERIOD,
        published: published(root),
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

// A claim rewrites the participant's record and the recipient's points, which hold every period
// claimed in, so its cost grows with them: at 14-day periods, a year is 26, and 1,000 periods is
// about 38 years.
#[test]
fn a_claim_fits_the_budget_however_many_periods_are_recorded() {
    let limit = CYCLE_BUDGET / CLAIM_SHARE_OF_BUDGET;
    let secret = VoucherSecret([5; 32]);
    let tree = MerkleTree::build(&[voucher_commitment(&secret).unwrap()]);
    for periods in [1_u32, 1_000, 10_000] {
        let message = prove_claim(
            tree.root(),
            tree.leaf_count(),
            vec![Opening {
                secret,
                path: tree.path(0),
            }],
        );
        let private = run(&deliver(
            Actor::new(AccountId::new([4; 32]), program_id()),
            None,
            true,
            encode(&recorded(periods)),
            &message,
        ));
        let credit = cycles(&deliver(
            Actor::new(recipient(), program_id()),
            Some(Actor::new(AccountId::new([4; 32]), program_id())),
            true,
            encode(&PublicPoints {
                points: recorded(periods).points,
            }),
            &Message::Credit {
                period: PERIOD,
                points: 1,
            },
        ));
        println!(
            "ProveClaim over {periods:>6} recorded periods: {:>10} user cycles, {:>2} segments, \
             {:>10} proved cycles, about {:>4} s to prove on the i7-1270P; Credit: {credit:>8} \
             cycles",
            private.user,
            private.segments,
            private.proved,
            private.prove_seconds()
        );
        assert!(
            private.user < limit,
            "a claim over {periods} recorded periods takes {} cycles, over {limit}",
            private.user
        );
        assert!(
            credit < limit,
            "a credit over {periods} periods takes {credit} cycles, over {limit}"
        );
    }
}

// One voucher on a 20-level path, its root folded from the path itself: the guest does the same
// work as against a full 2^20-leaf tree, without building one on the host.
#[test]
fn one_voucher() {
    let secret = VoucherSecret([5; 32]);
    let cm = voucher_commitment(&secret).unwrap();
    let siblings: Vec<[u8; 32]> = (0..20_u8).map(|level| [level; 32]).collect();
    let index = 0x5_5555;
    let mut root = participation_core::merkle::leaf_hash(&cm);
    for (level, sibling) in siblings.iter().enumerate() {
        root = if (index >> level) & 1 == 0 {
            participation_core::merkle::node_hash(&root, sibling)
        } else {
            participation_core::merkle::node_hash(sibling, &root)
        };
    }
    let message = prove_claim(
        root,
        TREE_LEAVES,
        vec![Opening {
            secret,
            path: participation_core::MerklePath { index, siblings },
        }],
    );
    let cost = run(&deliver(
        Actor::new(AccountId::new([4; 32]), program_id()),
        None,
        true,
        Vec::new(),
        &message,
    ));
    println!(
        "ProveClaim, 1 voucher: {} user cycles, {} segments, {} proved cycles, about {} s to \
         prove on the i7-1270P",
        cost.user,
        cost.segments,
        cost.proved,
        cost.prove_seconds()
    );
}
