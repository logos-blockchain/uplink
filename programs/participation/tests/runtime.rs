//! The participation guest run through LEE's state machine in-process, in dev mode: what depends on
//! the runtime rather than on the handlers alone.

#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

use std::collections::BTreeMap;

use ed25519_dalek::{Signer as _, SigningKey};
use lee::{
    PublicAccountEvidence, PublicTransaction, V03State,
    error::{InvalidProgramBehaviorError, LeeError},
    program::Program,
    public_transaction,
    test_utils::signed_by,
};
use lee_core::{account::AccountId, execution_state::ExecutionError};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Period, PeriodState, Revision,
    actors::{period_actor, period_seed},
    decode,
    oracle::{Publication, publication_message},
};

const ORACLE_SEED: [u8; 32] = [1; 32];

const fn guest() -> Program {
    participation_methods::participation()
}

fn program_id() -> AccountId {
    AccountId::from_builtin_program(guest().id())
}

fn state() -> V03State {
    V03State::new().with_programs([guest()])
}

fn publish_tx(
    period: Period,
    revision: Revision,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    with_evidence: bool,
) -> PublicTransaction {
    let publication = Publication {
        program: program_id(),
        period,
        revision,
        root,
        leaf_count,
    };
    let signature = SigningKey::from_bytes(&ORACLE_SEED)
        .sign(&publication_message(&publication))
        .to_bytes();
    let to = period_actor(program_id(), period);
    let message = Message::Publish {
        period,
        root,
        leaf_count,
        signature,
    };
    let mut tx_message =
        public_transaction::Message::try_new(to, signed_by([to], []), BTreeMap::new(), &message)
            .unwrap();
    if with_evidence {
        tx_message.admission_evidence = vec![PublicAccountEvidence::Pda {
            program: program_id(),
            seed: period_seed(period),
        }];
    }
    let witness_set = public_transaction::WitnessSet::sign(&tx_message, &[0; 32], &[]);
    PublicTransaction::new(tx_message, witness_set)
}

fn period_state(state: &V03State, period: Period) -> Option<PeriodState> {
    let actor = period_actor(program_id(), period);
    decode(
        state
            .get_account_by_id(actor.account_id)
            .data
            .actor_state(actor.program_account_id),
    )
}

fn execution_error<T: std::fmt::Debug>(result: Result<T, LeeError>) -> ExecutionError {
    match result {
        Err(LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::Execution(error))) => {
            error
        }
        other => panic!("expected an execution-state rejection, got {other:?}"),
    }
}

#[test]
fn a_first_publication_needs_the_period_evidence() {
    let mut state = state();

    assert!(matches!(
        execution_error(state.transition_from_public_transaction(
            &publish_tx(3, 0, [1; 32], 10, false),
            1,
            0
        )),
        ExecutionError::UnadmittedPublicActor { .. }
    ));
    assert_eq!(period_state(&state, 3), None);

    state
        .transition_from_public_transaction(&publish_tx(3, 0, [1; 32], 10, true), 1, 0)
        .unwrap();
    assert_eq!(
        period_state(&state, 3),
        Some(PeriodState {
            period: 3,
            revision: 0,
            root: [1; 32],
            leaf_count: 10,
        })
    );
}

#[test]
fn a_fix_carrying_the_evidence_replaces_the_root() {
    let mut state = state();
    state
        .transition_from_public_transaction(&publish_tx(3, 0, [1; 32], 10, true), 1, 0)
        .unwrap();
    state
        .transition_from_public_transaction(&publish_tx(3, 1, [2; 32], 11, true), 2, 0)
        .unwrap();

    let stored = period_state(&state, 3).unwrap();
    assert_eq!(
        (stored.revision, stored.root, stored.leaf_count),
        (1, [2; 32], 11)
    );
}

#[test]
fn a_resent_first_publication_is_refused_after_a_fix() {
    let mut state = state();
    let first = publish_tx(3, 0, [1; 32], 10, true);
    state
        .transition_from_public_transaction(&first, 1, 0)
        .unwrap();
    state
        .transition_from_public_transaction(&publish_tx(3, 1, [2; 32], 11, true), 2, 0)
        .unwrap();

    assert!(
        state
            .transition_from_public_transaction(&first, 3, 0)
            .is_err()
    );
    assert_eq!(period_state(&state, 3).unwrap().root, [2; 32]);
}
