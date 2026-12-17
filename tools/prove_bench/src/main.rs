//! Real proving of a private claim of N vouchers (default 1): the participation guest and LEZ's
//! privacy circuit, through `execute_and_prove` as a wallet runs it. A release binary, since LEZ
//! refuses its `test-utils` feature in release; run it alone, without `RISC0_DEV_MODE`, under a
//! memory cap:
//!
//! ```sh
//! cargo build --release -p prove_bench -j 4
//! systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 target/release/prove_bench 4
//! ```
#![expect(
    clippy::print_stdout,
    reason = "a measurement, printing what it measures"
)]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::integer_division_remainder_used,
    reason = "a measurement over small known values"
)]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Instant,
};

use ed25519_dalek::{Signer as _, SigningKey};
use lee::{
    Actor, GenesisBuilder, PrivacyPreservingTransaction, PublicAccountEvidence, PublicTransaction,
    SenderPresentation, Simulation, execute_and_prove_with_stats,
    privacy_preserving_transaction::{circuit::ProgramCatalog, message::Message as PrivateMessage},
    program::Program,
    public_transaction,
    test_utils::{
        TestPrivateKeys, TestSigner, init_witness, no_seal, privacy_witness_for, signed_by,
        signer_nonces,
    },
};
use lee_core::{
    AuthorizationSecretKey, PrivateWitness, ProvingInput, RootCall,
    account::{AccountId, ActorState, Nonce},
    execution_state::{PublicExecutionContext, TransactionEntry},
    program::ReceiveInput,
    to_frame,
};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MerkleIndex, Message, Opening, PeerId, Period, VoucherCm, VoucherSecret,
    actors::{nullifier_actor, period_actor, period_seed},
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    voucher::{nullifier, voucher_commitment},
};
use risc0_zkvm::{ExecutorEnv, default_executor};

// The first period: published without a predecessor.
const PERIOD: Period = 0;
const TREE_LEAVES: MerkleIndex = 1 << 20;
const CLAIMS_CLOSE_AT: u64 = 1_000_000;

const fn guest() -> Program {
    participation_methods::participation()
}

fn program_id() -> AccountId {
    AccountId::from_builtin_program(guest().id())
}

fn main() {
    assert!(
        std::env::var("RISC0_DEV_MODE").is_err(),
        "unset RISC0_DEV_MODE to prove for real"
    );

    let count: usize = std::env::args()
        .nth(1)
        .map_or(1, |arg| arg.parse().expect("the voucher count is a number"));
    assert!(
        (1..=MAX_CLAIM_VOUCHERS).contains(&count),
        "a claim opens 1 to {MAX_CLAIM_VOUCHERS} vouchers"
    );

    // A 2^20-leaf tree whose leaves at multiples of TREE_LEAVES / MAX_CLAIM_VOUCHERS are real
    // vouchers; the claim opens the first `count` of them. Paths are 20 levels deep.
    let spacing = TREE_LEAVES / MerkleIndex::try_from(MAX_CLAIM_VOUCHERS).unwrap();
    let secret_at = |i: MerkleIndex| {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&i.to_le_bytes());
        VoucherSecret(bytes)
    };
    let cms: Vec<VoucherCm> = (0..TREE_LEAVES)
        .map(|i| {
            if i % spacing == 0 {
                voucher_commitment(&secret_at(i)).unwrap()
            } else {
                VoucherCm(secret_at(i).0)
            }
        })
        .collect();
    let tree = MerkleTree::build(&cms);
    let root = tree.root();
    let openings: Vec<Opening> = (0..MerkleIndex::try_from(count).unwrap())
        .map(|k| {
            let index = k * spacing;
            Opening {
                secret: secret_at(index),
                path: tree.path(index),
            }
        })
        .collect();

    // Publish the period (public execution: nothing to prove).
    let mut state = GenesisBuilder::new()
        .with_programs_at([(program_id(), guest(), true)])
        .build();
    let period = period_actor(program_id(), PERIOD);
    let publication = Publication {
        program: program_id(),
        period: PERIOD,
        revision: 0,
        root,
        leaf_count: TREE_LEAVES,
        claims_close_at: CLAIMS_CLOSE_AT,
    };
    let signature = SigningKey::from_bytes(&[1; 32])
        .sign(&publication_message(&publication))
        .to_bytes();
    let publish = Message::Publish {
        period: PERIOD,
        root,
        leaf_count: TREE_LEAVES,
        claims_close_at: CLAIMS_CLOSE_AT,
        signature,
    };
    let mut publish_message = public_transaction::Message::try_new(
        period,
        signed_by([period], []),
        BTreeMap::new(),
        &publish,
    )
    .unwrap();
    publish_message.admission_evidence = vec![PublicAccountEvidence::Pda {
        program: program_id(),
        seed: period_seed(PERIOD),
    }];
    let publish_witness = public_transaction::WitnessSet::sign(&publish_message, &[0; 32], &[]);
    state
        .transition_from_public_transaction(
            &PublicTransaction::new(publish_message, publish_witness),
            1,
            0,
        )
        .unwrap();

    // The claim, as a wallet builds it: the participant fresh, blinded and signing for the program;
    // the period, the nullifier actors and the recipient, signing, declared.
    let keys = TestPrivateKeys {
        ask: AuthorizationSecretKey([7; 32]),
        d: [107; 32],
        z: [207; 32],
    };
    let participant = Actor::new(keys.account_id(), program_id());
    let recipient = TestSigner::new(0x5e);
    let to = Actor::new(recipient.account_id(), program_id());
    let claim = Message::ProveClaim {
        period: PERIOD,
        root,
        leaf_count: TREE_LEAVES,
        openings: openings.clone(),
        recipient: recipient.account_id(),
        recipient_key: recipient.key_state(Nonce(0)),
        peer_id: PeerId(vec![1; 38]),
    };
    let public_actors: Vec<Actor> = std::iter::once(period)
        .chain(
            openings
                .iter()
                .map(|opening| nullifier_actor(program_id(), &nullifier(&opening.secret))),
        )
        .chain(std::iter::once(to))
        .collect();

    // The guest's own run, for its cycles and segments.
    let delivery = ReceiveInput {
        receiver: participant,
        from: None,
        grants: BTreeSet::from([participant]),
        pre_state: ActorState::empty(),
        message: borsh::to_vec(&claim).unwrap(),
    };
    let env = ExecutorEnv::builder()
        .write_slice(&to_frame(&borsh::to_vec(&delivery).unwrap()))
        .build()
        .unwrap();
    let session = default_executor().execute(env, guest().elf()).unwrap();
    let proved: u64 = session
        .segments
        .iter()
        .map(|segment| 1_u64 << segment.po2)
        .sum();
    println!(
        "{count} vouchers; guest: {} user cycles, {} proved cycles, {} segments",
        session.cycles(),
        proved,
        session.segments.len()
    );
    let period_state = state
        .get_account_by_id(period.account_id)
        .data
        .actor_state(program_id())
        .clone();
    let input = ProvingInput {
        claims: Vec::new(),
        root: TransactionEntry::Sync(RootCall {
            to: participant,
            message: borsh::to_vec(&claim).unwrap(),
        }),
        public_context: PublicExecutionContext::new(
            signed_by(public_actors, [recipient.account_id()]),
            [recipient.account_id()],
        ),
        private_witnesses: vec![PrivateWitness {
            address_openings: BTreeSet::from([[42; 32]]),
            signer_programs: BTreeSet::from([program_id()]),
            ..init_witness(&keys)
        }],
        dummy_inputs: Vec::new(),
        ciphertext_padding: None,
        recoveries: Vec::new(),
        private_promotions: BTreeSet::new(),
        fee: None,
    };
    let simulation = Simulation {
        public_actor_states: HashMap::from([
            (period, ActorState::from(period_state.to_vec())),
            (to, ActorState::empty()),
        ]),
        admitted_accounts: None,
    };

    let started = Instant::now();
    let (output, proof, circuit) = execute_and_prove_with_stats(
        input,
        &simulation,
        &ProgramCatalog::from([(program_id(), guest())]),
        |_| SenderPresentation::Blinded([42; 32]),
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let elapsed = started.elapsed();

    println!(
        "privacy circuit: {} user cycles, {} total (proved) cycles, {} segments",
        circuit.user_cycles, circuit.total_cycles, circuit.segments
    );
    println!(
        "execute_and_prove (participation guest + circuit, to a succinct receipt): {:.1} s",
        elapsed.as_secs_f64()
    );

    // The real proof settles.
    let message = PrivateMessage::from_circuit_output(
        signer_nonces(&[&recipient], vec![Nonce::default()]),
        output,
    );
    let witness_set = privacy_witness_for(&message, proof, &[&recipient]);
    state
        .transition_from_privacy_preserving_transaction(
            &PrivacyPreservingTransaction::new(message, witness_set),
            2,
            0,
        )
        .unwrap();
    println!("the proof verified and the claim settled");
}
