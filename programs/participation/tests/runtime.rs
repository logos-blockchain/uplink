//! The participation guest run through LEE's state machine in-process, in dev mode: what depends on
//! the runtime rather than on the handlers alone.

#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ed25519_dalek::{Signer as _, SigningKey};
use lee::{
    Actor, BoundaryStep, PrivacyPreservingTransaction, PublicAccountEvidence, PublicTransaction,
    SenderPresentation, Simulation, V03State,
    error::{InvalidProgramBehaviorError, LeeError},
    execute_and_prove,
    privacy_preserving_transaction::{circuit::ProgramCatalog, message::Message as PrivateMessage},
    program::Program,
    public_transaction,
    test_utils::{
        TestPrivateKeys, TestSigner, init_witness, no_seal, privacy_witness_for, signed_by,
        signer_nonces, update_witness,
    },
};
use lee_core::{
    AuthorizationSecretKey, Commitment, Nullifier as PrivateNullifier, PrivateWitness,
    ProvingInput, RootCall,
    account::{Account, AccountId, ActorState, Nonce},
    execution_state::{ExecutionError, PublicExecutionContext, TransactionEntry},
};
use participation_core::{
    FIRST_PERIOD, MerkleIndex, MerkleNode, Message, Nullifier, Opening, ParticipationState, Period,
    PeriodState, PublicPoints, Revision, Spent, VoucherSecret,
    actors::{nullifier_actor, period_actor, period_seed},
    closed_by, decode, encode,
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    predecessor,
    voucher::{nullifier, voucher_commitment},
};

const ORACLE_SEED: [u8; 32] = [1; 32];
const BLINDING: [u8; 32] = [42; 32];
const RECIPIENT: TestSigner = TestSigner::new(0x5e);

struct Claim<'claim> {
    keys: TestPrivateKeys,
    period: Period,
    tree: &'claim MerkleTree,
    secrets: &'claim [VoucherSecret],
    indices: &'claim [MerkleIndex],
}

impl Claim<'_> {
    fn nullifiers(&self) -> Vec<Nullifier> {
        self.indices
            .iter()
            .map(|&i| nullifier(&self.secrets[usize::try_from(i).unwrap()]))
            .collect()
    }

    /// Proves the claim as a wallet would: the participant blinded and signing for the program, the
    /// period and every nullifier actor declared, and the period's live state simulated.
    fn prove(
        &self,
        state: &V03State,
        declared_nullifiers: usize,
    ) -> Result<PrivacyPreservingTransaction, LeeError> {
        let participant = Actor::new(self.keys.account_id(), program_id());
        let period = period_actor(program_id(), self.period);
        let openings: Vec<Opening> = self
            .indices
            .iter()
            .map(|&i| Opening {
                secret: self.secrets[usize::try_from(i).unwrap()],
                path: self.tree.path(i),
            })
            .collect();
        let message = Message::ProveClaim {
            period: self.period,
            root: self.tree.root(),
            leaf_count: self.tree.leaf_count(),
            openings,
        };
        let public_actors: Vec<Actor> = std::iter::once(period)
            .chain(
                self.nullifiers()
                    .iter()
                    .take(declared_nullifiers)
                    .map(|nf| nullifier_actor(program_id(), nf)),
            )
            .collect();
        let period_state = state
            .get_account_by_id(period.account_id)
            .data
            .actor_state(program_id())
            .clone();
        let input = ProvingInput {
            claims: Vec::new(),
            root: TransactionEntry::Sync(RootCall {
                to: participant,
                message: borsh::to_vec(&message).unwrap(),
            }),
            public_context: PublicExecutionContext::new(signed_by(public_actors, []), []),
            private_witnesses: vec![PrivateWitness {
                address_openings: BTreeSet::from([BLINDING]),
                signer_programs: BTreeSet::from([program_id()]),
                ..init_witness(&self.keys)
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
        let (output, proof) = execute_and_prove(
            input,
            &simulation,
            &ProgramCatalog::from([(program_id(), guest())]),
            |_| SenderPresentation::Blinded(BLINDING),
            |_, _| false,
            no_seal,
        )?;
        let tx_message = PrivateMessage::from_circuit_output(BTreeMap::new(), output);
        let witness_set = privacy_witness_for(&tx_message, proof, &[]);
        Ok(PrivacyPreservingTransaction::new(tx_message, witness_set))
    }

    /// Proves and settles the claim, declaring every nullifier; whether it landed.
    fn submit(&self, state: &mut V03State) -> bool {
        self.prove(state, self.indices.len()).is_ok_and(|tx| {
            state
                .transition_from_privacy_preserving_transaction(&tx, 1, 0)
                .is_ok()
        })
    }
}

/// A private participant account holding points, as its claims left them.
struct Holder {
    keys: TestPrivateKeys,
    account: Account,
}

impl Holder {
    /// Adds the participant's account to `state` as a committed private account.
    fn committed(
        state: V03State,
        keys: TestPrivateKeys,
        points: &ParticipationState,
    ) -> (V03State, Self) {
        let account =
            Account::default().with_actor_state(program_id(), ActorState::from(encode(points)));
        let account_id = keys.account_id();
        let state = state.with_private_accounts([(
            Commitment::new(&account_id, &account),
            PrivateNullifier::for_account_initialization(&account_id, &keys.nsk()),
        )]);
        (state, Self { keys, account })
    }

    /// Proves a redemption as a wallet would: the participant blinded and signing for the program,
    /// and the recipient declared with its live state, signing when `signer` is given.
    fn prove_redeem(
        &self,
        state: &V03State,
        recipient: AccountId,
        signer: Option<&TestSigner>,
        points: u64,
    ) -> Result<PrivacyPreservingTransaction, LeeError> {
        let participant = Actor::new(self.keys.account_id(), program_id());
        let to = Actor::new(recipient, program_id());
        let signer_ids: Vec<AccountId> = signer.map(TestSigner::account_id).into_iter().collect();
        let commitment = Commitment::new(&self.keys.account_id(), &self.account);
        let input = ProvingInput {
            claims: Vec::new(),
            root: TransactionEntry::Sync(RootCall {
                to: participant,
                message: borsh::to_vec(&Message::Redeem { recipient, points }).unwrap(),
            }),
            public_context: PublicExecutionContext::new(
                signed_by([to], signer_ids.iter().copied()),
                signer_ids.iter().copied(),
            ),
            private_witnesses: vec![PrivateWitness {
                address_openings: BTreeSet::from([BLINDING]),
                signer_programs: BTreeSet::from([program_id()]),
                ..update_witness(
                    &self.keys,
                    self.account.clone(),
                    state
                        .get_proof_for_commitment(&commitment)
                        .expect("the participant is committed"),
                )
            }],
            dummy_inputs: Vec::new(),
            ciphertext_padding: None,
            recoveries: Vec::new(),
            private_promotions: BTreeSet::new(),
            fee: None,
        };
        let recipient_state = state
            .get_account_by_id(recipient)
            .data
            .actor_state(program_id())
            .clone();
        let simulation = Simulation {
            public_actor_states: HashMap::from([(to, recipient_state)]),
            admitted_accounts: None,
        };
        let (output, proof) = execute_and_prove(
            input,
            &simulation,
            &ProgramCatalog::from([(program_id(), guest())]),
            |_| SenderPresentation::Blinded(BLINDING),
            |_, _| false,
            no_seal,
        )?;
        let signers: Vec<&TestSigner> = signer.into_iter().collect();
        let nonces = signer_nonces(
            &signers,
            signers
                .iter()
                .map(|key| state.get_account_by_id(key.account_id()).nonce)
                .collect(),
        );
        let tx_message = PrivateMessage::from_circuit_output(nonces, output);
        let witness_set = privacy_witness_for(&tx_message, proof, &signers);
        Ok(PrivacyPreservingTransaction::new(tx_message, witness_set))
    }

    /// Proves and settles a redemption signed by `recipient`, then follows the participant's
    /// account to its new state.
    fn redeem(&mut self, state: &mut V03State, recipient: &TestSigner, points: u64) {
        let tx = self
            .prove_redeem(state, recipient.account_id(), Some(recipient), points)
            .unwrap();
        state
            .transition_from_privacy_preserving_transaction(&tx, 1, 0)
            .unwrap();
        let mut participation: ParticipationState =
            decode(self.account.data.actor_state(program_id())).unwrap();
        participation.redeemed = participation.redeemed.checked_add(points).unwrap();
        self.account = Account {
            nonce: self
                .account
                .nonce
                .private_account_nonce_increment(&self.keys.nsk()),
            ..self.account.clone()
        }
        .with_actor_state(program_id(), ActorState::from(encode(&participation)));
        assert!(
            state
                .get_proof_for_commitment(&Commitment::new(&self.keys.account_id(), &self.account))
                .is_some(),
            "the participant's new state is committed"
        );
    }
}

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
    // A first publication also messages its predecessor and the period it closes.
    let others: Vec<Period> = if revision == 0 {
        predecessor(period)
            .into_iter()
            .chain(closed_by(period))
            .collect()
    } else {
        Vec::new()
    };
    let declared: Vec<_> = std::iter::once(to)
        .chain(
            others
                .iter()
                .map(|other| period_actor(program_id(), *other)),
        )
        .collect();
    let mut tx_message = public_transaction::Message::try_new(
        to,
        signed_by(declared, []),
        BTreeMap::new(),
        &message,
    )
    .unwrap();
    tx_message.admission_evidence = others
        .iter()
        .copied()
        .chain(with_evidence.then_some(period))
        .map(|evidenced| PublicAccountEvidence::Pda {
            program: program_id(),
            seed: period_seed(evidenced),
        })
        .collect();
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
            &publish_tx(0, 0, [1; 32], 10, false),
            1,
            0
        )),
        ExecutionError::UnadmittedPublicActor { .. }
    ));
    assert_eq!(period_state(&state, 0), None);

    state
        .transition_from_public_transaction(&publish_tx(0, 0, [1; 32], 10, true), 1, 0)
        .unwrap();
    assert_eq!(
        period_state(&state, 0),
        Some(PeriodState {
            period: 0,
            revision: 0,
            root: [1; 32],
            leaf_count: 10,
            closed: false,
        })
    );
}

#[test]
fn a_fix_carrying_the_evidence_replaces_the_root() {
    let mut state = state();
    state
        .transition_from_public_transaction(&publish_tx(0, 0, [1; 32], 10, true), 1, 0)
        .unwrap();
    state
        .transition_from_public_transaction(&publish_tx(0, 1, [2; 32], 11, true), 2, 0)
        .unwrap();

    let stored = period_state(&state, 0).unwrap();
    assert_eq!(
        (stored.revision, stored.root, stored.leaf_count),
        (1, [2; 32], 11)
    );
}

#[test]
fn a_resent_first_publication_is_refused_after_a_fix() {
    let mut state = state();
    let first = publish_tx(0, 0, [1; 32], 10, true);
    state
        .transition_from_public_transaction(&first, 1, 0)
        .unwrap();
    state
        .transition_from_public_transaction(&publish_tx(0, 1, [2; 32], 11, true), 2, 0)
        .unwrap();

    assert!(
        state
            .transition_from_public_transaction(&first, 3, 0)
            .is_err()
    );
    assert_eq!(period_state(&state, 0).unwrap().root, [2; 32]);
}

// ── Claims ──

/// A canonical secret: its top byte is clear, so it is below the field modulus.
const fn secret(i: u8) -> VoucherSecret {
    let mut bytes = [i; 32];
    bytes[31] = 0;
    VoucherSecret(bytes)
}

fn tree(secrets: &[VoucherSecret]) -> MerkleTree {
    MerkleTree::build(
        &secrets
            .iter()
            .map(|secret| voucher_commitment(secret).unwrap())
            .collect::<Vec<_>>(),
    )
}

/// A distinct, fresh private account per claim.
const fn keys(n: u8) -> TestPrivateKeys {
    TestPrivateKeys {
        ask: AuthorizationSecretKey([n; 32]),
        d: [n.wrapping_add(100); 32],
        z: [n.wrapping_add(200); 32],
    }
}

/// Publishes `tree` as `period`'s `revision`, after publishing any earlier period still missing
/// (with a filler root), as the oracle publishes in order.
fn publish(state: &mut V03State, period: Period, revision: Revision, tree: &MerkleTree) {
    for earlier in FIRST_PERIOD..period {
        if period_state(state, earlier).is_none() {
            state
                .transition_from_public_transaction(
                    &publish_tx(earlier, 0, [0xee; 32], 1, true),
                    1,
                    0,
                )
                .unwrap();
        }
    }
    state
        .transition_from_public_transaction(
            &publish_tx(period, revision, tree.root(), tree.leaf_count(), true),
            1,
            0,
        )
        .unwrap();
}

fn spent(state: &V03State, nf: &Nullifier) -> Option<Spent> {
    let actor = nullifier_actor(program_id(), nf);
    decode(
        state
            .get_account_by_id(actor.account_id)
            .data
            .actor_state(program_id()),
    )
}

#[test]
fn a_claim_spends_each_voucher_and_hides_the_participant() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let claim = Claim {
        keys: keys(1),
        period: 3,
        tree: &tree,
        secrets: &secrets,
        indices: &[0, 2],
    };

    let tx = claim.prove(&state, 2).unwrap();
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
    assert_ne!(crossings[0].account_id, claim.keys.account_id());
    assert_eq!(crossings[0].program_account_id, program_id());

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();
    for nf in claim.nullifiers() {
        assert_eq!(spent(&state, &nf), Some(Spent { period: 3 }));
    }
    assert_eq!(spent(&state, &nullifier(&secrets[1])), None);
    assert_eq!(period_state(&state, 3).unwrap().root, tree.root());
}

#[test]
fn a_spent_voucher_reverts_the_whole_claim() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    assert!(
        Claim {
            keys: keys(1),
            period: 3,
            tree: &tree,
            secrets: &secrets,
            indices: &[0]
        }
        .submit(&mut state)
    );

    let commitments = state.commitment_root();
    let again = Claim {
        keys: keys(2),
        period: 3,
        tree: &tree,
        secrets: &secrets,
        indices: &[1, 0],
    };
    assert!(!again.submit(&mut state));
    assert_eq!(spent(&state, &nullifier(&secrets[1])), None);
    assert_eq!(state.commitment_root(), commitments);
}

#[test]
fn a_fix_supersedes_old_claims_and_adds_missed_vouchers() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let first = tree(&secrets[..3]);
    let fixed = tree(&secrets);
    publish(&mut state, 3, 0, &first);
    assert!(
        Claim {
            keys: keys(1),
            period: 3,
            tree: &first,
            secrets: &secrets,
            indices: &[0]
        }
        .submit(&mut state)
    );
    publish(&mut state, 3, 1, &fixed);

    assert!(
        !Claim {
            keys: keys(2),
            period: 3,
            tree: &first,
            secrets: &secrets,
            indices: &[1]
        }
        .submit(&mut state)
    );
    assert!(
        !Claim {
            keys: keys(3),
            period: 3,
            tree: &fixed,
            secrets: &secrets,
            indices: &[0]
        }
        .submit(&mut state)
    );
    assert!(
        Claim {
            keys: keys(4),
            period: 3,
            tree: &fixed,
            secrets: &secrets,
            indices: &[3]
        }
        .submit(&mut state)
    );
}

#[test]
fn a_voucher_in_two_periods_counts_once() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    publish(&mut state, 4, 0, &tree);

    assert!(
        Claim {
            keys: keys(1),
            period: 3,
            tree: &tree,
            secrets: &secrets,
            indices: &[0]
        }
        .submit(&mut state)
    );
    assert!(
        !Claim {
            keys: keys(2),
            period: 4,
            tree: &tree,
            secrets: &secrets,
            indices: &[0]
        }
        .submit(&mut state)
    );
}

#[test]
fn a_claim_to_an_unpublished_period_does_not_land() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);

    assert!(
        !Claim {
            keys: keys(1),
            period: 3,
            tree: &tree,
            secrets: &secrets,
            indices: &[0]
        }
        .submit(&mut state)
    );
}

#[test]
fn a_claim_must_declare_every_nullifier_actor() {
    let mut state = state();
    let secrets: Vec<_> = (1..=3).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let claim = Claim {
        keys: keys(1),
        period: 3,
        tree: &tree,
        secrets: &secrets,
        indices: &[0, 1],
    };

    let landed = claim.prove(&state, 1).is_ok_and(|tx| {
        state
            .transition_from_privacy_preserving_transaction(&tx, 1, 0)
            .is_ok()
    });
    assert!(!landed);
    assert_eq!(spent(&state, &nullifier(&secrets[0])), None);
}

#[test]
fn a_claim_sent_straight_to_the_period_fails() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let to = period_actor(program_id(), 3);
    let message = Message::Claim {
        period: 3,
        root: tree.root(),
        leaf_count: tree.leaf_count(),
        nullifiers: vec![nullifier(&secrets[0])],
    };
    let tx_message =
        public_transaction::Message::try_new(to, signed_by([to], []), BTreeMap::new(), &message)
            .unwrap();
    let witness_set = public_transaction::WitnessSet::sign(&tx_message, &[0; 32], &[]);

    assert!(
        state
            .transition_from_public_transaction(
                &PublicTransaction::new(tx_message, witness_set),
                2,
                0
            )
            .is_err()
    );
    assert_eq!(spent(&state, &nullifier(&secrets[0])), None);
}

#[test]
fn a_period_cannot_be_published_before_its_predecessor() {
    let mut state = state();
    assert!(
        state
            .transition_from_public_transaction(&publish_tx(1, 0, [1; 32], 10, true), 1, 0)
            .is_err()
    );
    assert_eq!(period_state(&state, 1), None);
}

// Period k's vouchers are claimable while k + 1 and k + 2 run: until k + 2 is published.
#[test]
fn claims_close_when_the_period_two_later_is_published() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    let claim = |keys, index: &'static [MerkleIndex]| Claim {
        keys,
        period: 0,
        tree: &tree,
        secrets: &secrets,
        indices: index,
    };
    publish(&mut state, 0, 0, &tree);
    assert!(claim(keys(1), &[0]).submit(&mut state));

    publish(&mut state, 1, 0, &tree);
    assert!(claim(keys(2), &[1]).submit(&mut state));
    assert!(!period_state(&state, 0).unwrap().closed);

    publish(&mut state, 2, 0, &tree);
    assert!(period_state(&state, 0).unwrap().closed);
    assert!(!claim(keys(3), &[2]).submit(&mut state));
    assert_eq!(spent(&state, &nullifier(&secrets[2])), None);
    assert!(
        state
            .transition_from_public_transaction(&publish_tx(0, 1, [9; 32], 4, true), 4, 0)
            .is_err()
    );
}

// A claim proved while its period was open, but included after the period closed, reverts whole.
#[test]
fn a_claim_proved_before_the_deadline_but_included_after_reverts() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 0, 0, &tree);
    publish(&mut state, 1, 0, &tree);
    let claim = Claim {
        keys: keys(1),
        period: 0,
        tree: &tree,
        secrets: &secrets,
        indices: &[0, 1],
    };
    let tx = claim.prove(&state, 2).unwrap();

    publish(&mut state, 2, 0, &tree);
    let commitments = state.commitment_root();
    assert!(
        state
            .transition_from_privacy_preserving_transaction(&tx, 3, 0)
            .is_err()
    );
    for nf in claim.nullifiers() {
        assert_eq!(spent(&state, &nf), None);
    }
    assert_eq!(state.commitment_root(), commitments);
}

// Closing period k leaves k + 1 open until k + 3 is published.
#[test]
fn closing_a_period_leaves_the_next_one_open() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    for period in 0..=2 {
        publish(&mut state, period, 0, &tree);
    }
    assert!(period_state(&state, 0).unwrap().closed);
    assert!(!period_state(&state, 1).unwrap().closed);
    assert!(
        Claim {
            keys: keys(1),
            period: 1,
            tree: &tree,
            secrets: &secrets,
            indices: &[0],
        }
        .submit(&mut state)
    );

    publish(&mut state, 3, 0, &tree);
    assert!(period_state(&state, 1).unwrap().closed);
    assert!(
        !Claim {
            keys: keys(2),
            period: 1,
            tree: &tree,
            secrets: &secrets,
            indices: &[1],
        }
        .submit(&mut state)
    );
}

fn earned(points: &[(Period, u32)]) -> ParticipationState {
    ParticipationState {
        points: points.iter().copied().collect(),
        redeemed: 0,
    }
}

fn public_points(state: &V03State, recipient: AccountId) -> Option<PublicPoints> {
    decode(
        state
            .get_account_by_id(recipient)
            .data
            .actor_state(program_id()),
    )
}

#[test]
fn a_redemption_credits_a_fresh_recipient_and_hides_the_participant() {
    let (mut state, mut holder) = Holder::committed(state(), keys(1), &earned(&[(3, 4), (4, 3)]));
    assert_eq!(
        state.get_account_by_id(RECIPIENT.account_id()),
        Account::default()
    );

    let tx = holder
        .prove_redeem(&state, RECIPIENT.account_id(), Some(&RECIPIENT), 5)
        .unwrap();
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
    assert_ne!(crossings[0].account_id, holder.keys.account_id());
    assert_eq!(crossings[0].program_account_id, program_id());

    holder.redeem(&mut state, &RECIPIENT, 5);
    assert_eq!(
        public_points(&state, RECIPIENT.account_id()),
        Some(PublicPoints { points: 5 })
    );
}

#[test]
fn redemptions_add_up_at_a_reused_recipient() {
    let (state, mut first) = Holder::committed(state(), keys(1), &earned(&[(3, 4), (4, 3)]));
    let (mut state, mut second) = Holder::committed(state, keys(2), &earned(&[(4, 2)]));

    first.redeem(&mut state, &RECIPIENT, 5);
    first.redeem(&mut state, &RECIPIENT, 2);
    second.redeem(&mut state, &RECIPIENT, 2);
    assert_eq!(
        public_points(&state, RECIPIENT.account_id()),
        Some(PublicPoints { points: 9 })
    );
}

#[test]
fn a_participant_cannot_redeem_more_than_it_earned() {
    let (mut state, mut holder) = Holder::committed(state(), keys(1), &earned(&[(3, 4)]));
    holder.redeem(&mut state, &RECIPIENT, 3);
    assert!(
        holder
            .prove_redeem(&state, RECIPIENT.account_id(), Some(&RECIPIENT), 2)
            .is_err()
    );
    assert_eq!(
        public_points(&state, RECIPIENT.account_id()),
        Some(PublicPoints { points: 3 })
    );
}

#[test]
fn a_redemption_the_recipient_did_not_sign_fails() {
    let (state, holder) = Holder::committed(state(), keys(1), &earned(&[(3, 4)]));
    assert!(matches!(
        execution_error(holder.prove_redeem(&state, RECIPIENT.account_id(), None, 1)),
        ExecutionError::UnheldGrant { .. }
    ));
    assert_eq!(public_points(&state, RECIPIENT.account_id()), None);
}

// A period's actor can't sign, so no redemption can write into it and stall publication.
#[test]
fn a_redemption_to_a_period_actor_fails() {
    let (state, holder) = Holder::committed(state(), keys(1), &earned(&[(3, 4)]));
    let period = period_actor(program_id(), 5).account_id;
    assert!(matches!(
        execution_error(holder.prove_redeem(&state, period, None, 1)),
        ExecutionError::UnheldGrant { .. }
    ));
    assert_eq!(period_state(&state, 5), None);
}

#[test]
fn a_credit_sent_straight_to_a_recipient_fails() {
    let mut state = state();
    let to = Actor::new(RECIPIENT.account_id(), program_id());
    let tx_message = public_transaction::Message::try_new(
        to,
        signed_by([to], [RECIPIENT.account_id()]),
        signer_nonces(&[&RECIPIENT], vec![Nonce::default()]),
        &Message::Credit { points: 1_000 },
    )
    .unwrap();
    let witness_set = lee::test_utils::witness_for(&tx_message, &[&RECIPIENT]);
    let tx = PublicTransaction::new(tx_message, witness_set);
    assert!(state.transition_from_public_transaction(&tx, 1, 0).is_err());
    assert_eq!(public_points(&state, RECIPIENT.account_id()), None);
}
