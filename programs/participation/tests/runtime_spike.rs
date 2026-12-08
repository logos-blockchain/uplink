//! Runtime spike: confirms the `v0.4.1` behaviours the participation program relies on, using LEZ's
//! `scripted` test guest in place of the participation guest. Removed once commits 4 and 5's
//! runtime tests cover the same behaviour.

#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

use std::collections::{BTreeMap, BTreeSet};

use lee::{
    Actor, BoundaryStep, PrivacyPreservingTransaction, PublicAccountEvidence,
    PublicExecutionContext, PublicTransaction, SenderPresentation, Simulation, V03State,
    error::{InvalidProgramBehaviorError, LeeError},
    execute_and_prove,
    privacy_preserving_transaction::{circuit::ProgramCatalog, message::Message},
    program::Program,
    public_transaction,
    test_utils::{TestPrivateKeys, init_witness, no_seal, privacy_witness_for, signed_by},
};
use lee_core::{
    AuthorizationSecretKey, PrivateWitness, ProvingInput, RootCall,
    account::AccountId,
    execution_state::{ExecutionError, TransactionEntry},
    program::{PdaSeed, SyncMessage},
};
use test_guest_core::Script;

const BLINDING: [u8; 32] = [42; 32];

const fn scripted() -> Program {
    test_programs::scripted()
}

fn program_id() -> AccountId {
    AccountId::from_builtin_program(scripted().id())
}

fn catalog() -> ProgramCatalog {
    ProgramCatalog::from([(program_id(), scripted())])
}

fn state() -> V03State {
    V03State::new().with_programs([scripted()])
}

fn pda(seed: u8) -> (PdaSeed, Actor) {
    let seed = PdaSeed::new([seed; 32]);
    let actor = Actor::new(
        AccountId::for_public_pda(&program_id(), &seed),
        program_id(),
    );
    (seed, actor)
}

const fn keys() -> TestPrivateKeys {
    TestPrivateKeys {
        ask: AuthorizationSecretKey([13; 32]),
        d: [31; 32],
        z: [32; 32],
    }
}

fn participant() -> Actor {
    Actor::new(keys().account_id(), program_id())
}

/// A fresh private account, authorized as a signer for `signer_programs` and opening `BLINDING`.
fn witness(signer_programs: BTreeSet<AccountId>) -> PrivateWitness {
    PrivateWitness {
        address_openings: BTreeSet::from([BLINDING]),
        signer_programs,
        ..init_witness(&keys())
    }
}

/// Proves `script` run by the fresh private participant, presented blinded, with `public_actors`
/// declared.
fn prove_private(
    script: &Script,
    public_actors: Vec<Actor>,
    signer_programs: BTreeSet<AccountId>,
) -> Result<PrivacyPreservingTransaction, LeeError> {
    let input = ProvingInput {
        claims: Vec::new(),
        root: TransactionEntry::Sync(RootCall {
            to: participant(),
            message: borsh::to_vec(script).unwrap(),
        }),
        public_context: PublicExecutionContext::new(signed_by(public_actors, []), []),
        private_witnesses: vec![witness(signer_programs)],
        dummy_inputs: Vec::new(),
        ciphertext_padding: None,
        recoveries: Vec::new(),
        private_promotions: BTreeSet::new(),
        fee: None,
    };
    let (output, proof) = execute_and_prove(
        input,
        &Simulation::default(),
        &catalog(),
        |_| SenderPresentation::Blinded(BLINDING),
        |_, _| false,
        no_seal,
    )?;
    let message = Message::from_circuit_output(BTreeMap::new(), output);
    let witness_set = privacy_witness_for(&message, proof, &[]);
    Ok(PrivacyPreservingTransaction::new(message, witness_set))
}

/// A fee-exempt public root call to `to`, with no signer, carrying `evidence`.
fn public_root(
    to: Actor,
    script: &Script,
    evidence: Vec<PublicAccountEvidence>,
) -> PublicTransaction {
    let mut message =
        public_transaction::Message::try_new(to, signed_by([to], []), BTreeMap::new(), script)
            .unwrap();
    message.admission_evidence = evidence;
    let witness_set = public_transaction::WitnessSet::sign(&message, &[0; 32], &[]);
    PublicTransaction::new(message, witness_set)
}

fn execution_error<T: std::fmt::Debug>(result: Result<T, LeeError>) -> ExecutionError {
    match result {
        Err(LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::Execution(error))) => {
            error
        }
        other => panic!("expected an execution-state rejection, got {other:?}"),
    }
}

fn actor_state(state: &V03State, actor: Actor) -> Vec<u8> {
    state
        .get_account_by_id(actor.account_id)
        .data
        .actor_state(actor.program_account_id)
        .as_ref()
        .to_vec()
}

fn own_program() -> BTreeSet<AccountId> {
    BTreeSet::from([program_id()])
}

// Check 1, and check 2's sync route: the private root sets its own state and, in the same turn,
// creates a new public PDA's state through a seeded sync message; the PDA sees its own program as
// the sender, and the participant crosses the boundary blinded.
#[test]
fn a_private_root_writes_itself_and_a_seeded_pda() {
    let mut state = state();
    let (seed, period) = pda(1);
    let script = Script::write(vec![1]).authorized().send(
        SyncMessage::new(period, &Script::write(vec![2]).from(program_id())).with_pda_seeds([seed]),
    );

    let tx = prove_private(&script, vec![period], own_program()).unwrap();

    let crossings: Vec<_> = tx
        .message
        .execution
        .boundary
        .iter()
        .filter_map(|step| {
            if let BoundaryStep::PrivateToPublic(delivery) = step {
                Some(delivery.envelope.from)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(crossings.len(), 1);
    assert_eq!(crossings[0].program_account_id, program_id());
    assert_eq!(
        crossings[0].account_id,
        participant().account_id.blinded(&BLINDING)
    );

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();
    assert_eq!(actor_state(&state, period), vec![2]);
}

// Check 1: without the program among its signer programs, the participant isn't authorized.
#[test]
fn a_participant_not_signing_for_the_program_is_not_authorized() {
    let (_, period) = pda(2);
    let script = Script::write(vec![1]).authorized();

    assert!(prove_private(&script, vec![period], BTreeSet::new()).is_err());
}

// Check 2, sync route: a new PDA reached without its seed is not admitted.
#[test]
fn a_new_pda_without_its_seed_is_not_admitted() {
    let mut state = state();
    let (_, period) = pda(3);
    let script = Script::write(vec![1]).send_sync(period, &Script::write(vec![2]));

    let tx = prove_private(&script, vec![period], own_program()).unwrap();

    assert!(matches!(
        execution_error(state.transition_from_privacy_preserving_transaction(&tx, 1, 0)),
        ExecutionError::UnadmittedPublicActor { .. }
    ));
}

// Check 2, root-call route: a root call creates a new PDA's state with `Pda` evidence and is
// refused without it; evidence for an account that already exists is accepted.
#[test]
fn a_root_call_reaches_a_new_pda_only_with_evidence() {
    let mut state = state();
    let (seed, period) = pda(4);
    let (_, other) = pda(5);
    let evidence = PublicAccountEvidence::Pda {
        program: program_id(),
        seed,
    };

    assert!(matches!(
        execution_error(state.transition_from_public_transaction(
            &public_root(other, &Script::write(vec![9]), vec![]),
            1,
            0,
        )),
        ExecutionError::UnadmittedPublicActor { .. }
    ));

    state
        .transition_from_public_transaction(
            &public_root(period, &Script::write(vec![3]), vec![evidence.clone()]),
            1,
            0,
        )
        .unwrap();
    assert_eq!(actor_state(&state, period), vec![3]);

    state
        .transition_from_public_transaction(
            &public_root(period, &Script::write(vec![4]), vec![evidence]),
            2,
            0,
        )
        .unwrap();
    assert_eq!(actor_state(&state, period), vec![4]);
}

// Check 3: a public failure after the participant and one PDA were written reverts all of it.
#[test]
fn a_failing_public_step_reverts_the_whole_claim() {
    let mut state = state();
    let (seed_a, first) = pda(6);
    let (seed_b, second) = pda(7);
    let script = Script::write(vec![1])
        .send(SyncMessage::new(first, &Script::write(vec![2])).with_pda_seeds([seed_a]))
        .send(
            SyncMessage::new(
                second,
                &Script::write(vec![3]).from(AccountId::new([0xee; 32])),
            )
            .with_pda_seeds([seed_b]),
        );
    let root_before = state.commitment_root();

    let tx = prove_private(&script, vec![first, second], own_program());
    // The prover simulates the public part too, so it may already refuse; either way nothing lands.
    if let Ok(tx) = tx {
        assert!(
            state
                .transition_from_privacy_preserving_transaction(&tx, 1, 0)
                .is_err()
        );
    }

    assert!(actor_state(&state, first).is_empty());
    assert!(actor_state(&state, second).is_empty());
    assert_eq!(state.commitment_root(), root_before);
}
