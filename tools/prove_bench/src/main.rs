//! Real proving of a one-voucher private claim: the participation guest and LEZ's privacy circuit,
//! through `execute_and_prove` as a wallet runs it. A release binary, since LEZ refuses its
//! `test-utils` feature in release; run it alone, without `RISC0_DEV_MODE`, under a memory cap:
//!
//! ```sh
//! cargo build --release -p prove_bench -j 4
//! systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 target/release/prove_bench
//! ```
#![expect(
    clippy::print_stdout,
    reason = "a measurement, printing what it measures"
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
    test_utils::{TestPrivateKeys, init_witness, no_seal, privacy_witness_for, signed_by},
};
use lee_core::{
    AuthorizationSecretKey, PrivateWitness, ProvingInput, RootCall,
    account::{AccountId, ActorState},
    execution_state::{PublicExecutionContext, TransactionEntry},
};
use participation_core::{
    MerkleIndex, MerklePath, Message, Opening, Period, VoucherSecret,
    actors::{nullifier_actor, period_actor, period_seed},
    merkle::{leaf_hash, node_hash},
    oracle::{Publication, publication_message},
    voucher::{nullifier, voucher_commitment},
};

// The first period: published without a predecessor.
const PERIOD: Period = 0;
const TREE_LEAVES: MerkleIndex = 1 << 20;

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

    // One voucher on a 20-level path, its root folded from the path.
    let secret = VoucherSecret([5; 32]);
    let cm = voucher_commitment(&secret).unwrap();
    let index: MerkleIndex = 0x5_5555;
    let siblings: Vec<[u8; 32]> = (0..20_u8).map(|level| [level; 32]).collect();
    let mut root = leaf_hash(&cm);
    for (level, sibling) in siblings.iter().enumerate() {
        root = if (index >> level) & 1 == 0 {
            node_hash(&root, sibling)
        } else {
            node_hash(sibling, &root)
        };
    }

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
    };
    let signature = SigningKey::from_bytes(&[1; 32])
        .sign(&publication_message(&publication))
        .to_bytes();
    let publish = Message::Publish {
        period: PERIOD,
        root,
        leaf_count: TREE_LEAVES,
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
    // the period and the nullifier actor declared.
    let keys = TestPrivateKeys {
        ask: AuthorizationSecretKey([7; 32]),
        d: [107; 32],
        z: [207; 32],
    };
    let participant = Actor::new(keys.account_id(), program_id());
    let claim = Message::ProveClaim {
        period: PERIOD,
        root,
        leaf_count: TREE_LEAVES,
        openings: vec![Opening {
            secret,
            path: MerklePath { index, siblings },
        }],
    };
    let public_actors = vec![period, nullifier_actor(program_id(), &nullifier(&secret))];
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
        public_context: PublicExecutionContext::new(signed_by(public_actors, []), []),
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
        public_actor_states: HashMap::from([(period, ActorState::from(period_state.to_vec()))]),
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
    let message = PrivateMessage::from_circuit_output(BTreeMap::new(), output);
    let witness_set = privacy_witness_for(&message, proof, &[]);
    state
        .transition_from_privacy_preserving_transaction(
            &PrivacyPreservingTransaction::new(message, witness_set),
            2,
            0,
        )
        .unwrap();
    println!("the proof verified and the claim settled");
}
