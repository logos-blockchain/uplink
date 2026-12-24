//! The participation guest run through LEE's state machine in-process, in dev mode: what depends on
//! the runtime rather than on the handlers alone.

#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};

use clock_core::{ClockAccountData, clock_actor};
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
    AuthorizationSecretKey, Commitment, PrivateWitness, ProvingInput, RootCall,
    account::{Account, AccountId, ActorState, Nonce},
    execution_state::{ExecutionError, PublicExecutionContext, TransactionEntry},
    signing_key::SigningKeyState,
};
use participation_core::{
    FIRST_PERIOD, Height, MerkleIndex, MerkleNode, Message, Nullifier, Opening, ParticipationState,
    PeerId, Period, PeriodState, Points, PublicPoints, Published, Revision, Spent, VoucherSecret,
    actors::{nullifier_actor, period_actor, period_seed},
    decode, encode,
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    predecessor,
    voucher::{nullifier, voucher_commitment},
};

const ORACLE_SEED: [u8; 32] = [1; 32];
const BLINDING: [u8; 32] = [42; 32];
static RECIPIENT: TestSigner = TestSigner::new(0x5e);
/// A short claim window, in blocks.
const WINDOW: Height = 12;
/// The clock when a test starts.
const START: Height = 100;

/// Who a claim credits: the account named, the initial key it gives for it, and who signs.
struct Recipient<'signer> {
    account_id: AccountId,
    key: SigningKeyState,
    signer: Option<&'signer TestSigner>,
}

impl Recipient<'_> {
    fn signing(signer: &TestSigner) -> Recipient<'_> {
        Recipient {
            account_id: signer.account_id(),
            key: signer.key_state(Nonce(0)),
            signer: Some(signer),
        }
    }
}

struct Claim<'claim> {
    keys: TestPrivateKeys,
    /// The participant's committed account, or `None` for a fresh one.
    account: Option<Account>,
    period: Period,
    tree: &'claim MerkleTree,
    secrets: &'claim [VoucherSecret],
    indices: &'claim [MerkleIndex],
    recipient: Recipient<'claim>,
    peer_id: PeerId,
}

impl Claim<'_> {
    fn nullifiers(&self) -> Vec<Nullifier> {
        self.indices
            .iter()
            .map(|&i| nullifier(&self.secrets[usize::try_from(i).unwrap()]))
            .collect()
    }

    fn participant_witness(&self, state: &V03State) -> PrivateWitness {
        let witness = self.account.as_ref().map_or_else(
            || init_witness(&self.keys),
            |account| {
                update_witness(
                    &self.keys,
                    account.clone(),
                    state
                        .get_proof_for_commitment(&Commitment::new(
                            &self.keys.account_id(),
                            account,
                        ))
                        .expect("the participant is committed"),
                )
            },
        );
        PrivateWitness {
            address_openings: BTreeSet::from([BLINDING]),
            signer_programs: BTreeSet::from([program_id()]),
            ..witness
        }
    }

    /// Proves the claim as a wallet would: the participant blinded and signing for the program, the
    /// period, every nullifier actor and the recipient declared, and their live states simulated.
    fn prove(
        &self,
        state: &V03State,
        declared_nullifiers: usize,
    ) -> Result<PrivacyPreservingTransaction, LeeError> {
        let participant = Actor::new(self.keys.account_id(), program_id());
        let period = period_actor(program_id(), self.period);
        let to = Actor::new(self.recipient.account_id, program_id());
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
            recipient: self.recipient.account_id,
            recipient_key: self.recipient.key,
            peer_id: self.peer_id.clone(),
        };
        let public_actors: Vec<Actor> = std::iter::once(period)
            .chain(
                self.nullifiers()
                    .iter()
                    .take(declared_nullifiers)
                    .map(|nf| nullifier_actor(program_id(), nf)),
            )
            .chain(std::iter::once(to))
            .collect();
        let signers: Vec<&TestSigner> = self.recipient.signer.into_iter().collect();
        let signer_ids: Vec<AccountId> = signers.iter().map(|key| key.account_id()).collect();
        let input = ProvingInput {
            claims: Vec::new(),
            root: TransactionEntry::Sync(RootCall {
                to: participant,
                message: borsh::to_vec(&message).unwrap(),
            }),
            public_context: PublicExecutionContext::new(
                signed_by(public_actors, signer_ids.iter().copied()),
                signer_ids.iter().copied(),
            ),
            private_witnesses: vec![self.participant_witness(state)],
            dummy_inputs: Vec::new(),
            ciphertext_padding: None,
            recoveries: Vec::new(),
            private_promotions: BTreeSet::new(),
            fee: None,
        };
        let live = |actor: Actor| {
            (
                actor,
                state
                    .get_account_by_id(actor.account_id)
                    .data
                    .actor_state(program_id())
                    .clone(),
            )
        };
        let simulation = Simulation {
            public_actor_states: HashMap::from([live(period), live(to)]),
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

    /// Proves and settles the claim, declaring every nullifier; whether it landed.
    fn submit(&self, state: &mut V03State) -> bool {
        self.submit_at(state, 1)
    }

    /// `submit`, in block `block`.
    fn submit_at(&self, state: &mut V03State, block: Height) -> bool {
        self.prove(state, self.indices.len()).is_ok_and(|tx| {
            state
                .transition_from_privacy_preserving_transaction(&tx, block, 0)
                .is_ok()
        })
    }

    /// The participant's account once this claim has landed.
    fn followed(&self) -> Account {
        let account = self.account.clone().unwrap_or_default();
        let mut record = decode::<ParticipationState>(account.data.actor_state(program_id()))
            .unwrap_or_else(|| ParticipationState {
                peer_id: self.peer_id.clone(),
                points: BTreeMap::new(),
            });
        let total = record.points.entry(self.period).or_default();
        *total = total
            .checked_add(Points::try_from(self.indices.len()).unwrap())
            .unwrap();
        Account {
            nonce: account
                .nonce
                .private_account_nonce_increment(&self.keys.nsk()),
            ..account
        }
        .with_actor_state(program_id(), ActorState::from(encode(&record)))
    }
}

fn peer() -> PeerId {
    PeerId(vec![0, 36, 8, 1, 18, 32])
}

/// A fresh participant's claim of `indices` in `period`, crediting `RECIPIENT`, which signs.
fn claim<'claim>(
    keys: TestPrivateKeys,
    period: Period,
    tree: &'claim MerkleTree,
    secrets: &'claim [VoucherSecret],
    indices: &'claim [MerkleIndex],
) -> Claim<'claim> {
    Claim {
        keys,
        account: None,
        period,
        tree,
        secrets,
        indices,
        recipient: Recipient::signing(&RECIPIENT),
        peer_id: peer(),
    }
}

const fn guest() -> Program {
    participation_methods::participation()
}

fn program_id() -> AccountId {
    AccountId::from_builtin_program(guest().id())
}

fn state() -> V03State {
    let mut state = V03State::new().with_programs([guest()]).with_programs_at([(
        programs::clock_account_id(),
        programs::clock(),
        true,
    )]);
    set_clock(&mut state, START);
    state
}

/// Sets the clock to `block`, as the sequencer's tick would.
fn set_clock(state: &mut V03State, block: Height) {
    let clock = clock_actor();
    state.force_insert_account(
        clock.account_id,
        Account::default().with_actor_state(
            clock.program_account_id,
            ClockAccountData {
                block_id: block,
                timestamp: 0,
            }
            .to_bytes()
            .into(),
        ),
    );
}

/// A publication of `root` over `leaf_count` vouchers.
const fn published(root: MerkleNode, leaf_count: MerkleIndex) -> Published {
    Published {
        root,
        leaf_count,
        last_slot: 0,
        window: WINDOW,
    }
}

fn publish_tx(
    period: Period,
    revision: Revision,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    with_evidence: bool,
) -> PublicTransaction {
    publish_tx_with(period, revision, published(root, leaf_count), with_evidence)
}

/// A transaction from anyone to `to`, declaring `to`, `others` and the clock, and carrying the PDA
/// evidence of `evidenced`.
fn period_tx(
    to: Period,
    others: &[Period],
    evidenced: impl IntoIterator<Item = Period>,
    message: &Message,
) -> PublicTransaction {
    let declared: Vec<_> = std::iter::once(to)
        .chain(others.iter().copied())
        .map(|period| period_actor(program_id(), period))
        .chain([clock_actor()])
        .collect();
    let mut tx_message = public_transaction::Message::try_new(
        period_actor(program_id(), to),
        signed_by(declared, []),
        BTreeMap::new(),
        message,
    )
    .unwrap();
    tx_message.admission_evidence = evidenced
        .into_iter()
        .map(|evidenced| PublicAccountEvidence::Pda {
            program: program_id(),
            seed: period_seed(evidenced),
        })
        .collect();
    let witness_set = public_transaction::WitnessSet::sign(&tx_message, &[0; 32], &[]);
    PublicTransaction::new(tx_message, witness_set)
}

fn publish_tx_with(
    period: Period,
    revision: Revision,
    published: Published,
    with_evidence: bool,
) -> PublicTransaction {
    let publication = Publication {
        program: program_id(),
        period,
        revision,
        published,
    };
    let signature = SigningKey::from_bytes(&ORACLE_SEED)
        .sign(&publication_message(&publication))
        .to_bytes();
    let message = Message::Publish {
        period,
        published,
        signature,
    };
    // A first publication also messages its predecessor.
    let others: Vec<Period> = if revision == 0 {
        predecessor(period).into_iter().collect()
    } else {
        Vec::new()
    };
    period_tx(
        period,
        &others,
        others
            .iter()
            .copied()
            .chain(with_evidence.then_some(period)),
        &message,
    )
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
            published: published([1; 32], 10),
            published_at: Some(START),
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
        (
            stored.revision,
            stored.published.root,
            stored.published.leaf_count
        ),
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
    assert_eq!(period_state(&state, 0).unwrap().published.root, [2; 32]);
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

/// Publishes `tree` as `period`'s `revision` at the clock's block, after publishing any earlier
/// period still missing (with a filler root), as the oracle publishes in order.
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

fn public_points(state: &V03State, recipient: AccountId) -> Option<PublicPoints> {
    decode(
        state
            .get_account_by_id(recipient)
            .data
            .actor_state(program_id()),
    )
}

fn credited(points: &[(Period, Points)]) -> PublicPoints {
    PublicPoints {
        points: points.iter().copied().collect(),
    }
}

#[test]
fn a_claim_spends_each_voucher_credits_a_fresh_recipient_and_hides_the_participant() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    assert_eq!(
        state.get_account_by_id(RECIPIENT.account_id()),
        Account::default()
    );
    let claim = claim(keys(1), 3, &tree, &secrets, &[0, 2]);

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
    // The claim to the period and the credit to the recipient, both from the blinded participant.
    assert_eq!(crossings.len(), 2);
    for from in crossings {
        assert_ne!(from.account_id, claim.keys.account_id());
        assert_eq!(from.program_account_id, program_id());
    }

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();
    for nf in claim.nullifiers() {
        assert_eq!(spent(&state, &nf), Some(Spent { period: 3 }));
    }
    assert_eq!(spent(&state, &nullifier(&secrets[1])), None);
    assert_eq!(
        public_points(&state, RECIPIENT.account_id()),
        Some(credited(&[(3, 2)]))
    );
    assert!(
        state
            .get_proof_for_commitment(&Commitment::new(
                &claim.keys.account_id(),
                &claim.followed()
            ))
            .is_some(),
        "the participant's record of the peer and its points is committed"
    );
}

#[test]
fn a_participants_next_claims_add_to_its_record_and_the_recipients_periods() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    publish(&mut state, 4, 0, &tree);
    let first = claim(keys(1), 3, &tree, &secrets, &[0]);
    assert!(first.submit(&mut state));

    let second = Claim {
        account: Some(first.followed()),
        ..claim(keys(1), 3, &tree, &secrets, &[1, 2])
    };
    assert!(second.submit(&mut state));
    let third = Claim {
        account: Some(second.followed()),
        ..claim(keys(1), 4, &tree, &secrets, &[3])
    };
    assert!(third.submit(&mut state));

    let last = third.followed();
    assert_eq!(
        decode::<ParticipationState>(last.data.actor_state(program_id())),
        Some(ParticipationState {
            peer_id: peer(),
            points: [(3, 3), (4, 1)].into(),
        })
    );
    assert!(
        state
            .get_proof_for_commitment(&Commitment::new(&keys(1).account_id(), &last))
            .is_some()
    );
    assert_eq!(
        public_points(&state, RECIPIENT.account_id()),
        Some(credited(&[(3, 3), (4, 1)]))
    );
}

#[test]
fn credits_from_different_participants_add_up_at_a_reused_recipient() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    assert!(claim(keys(1), 3, &tree, &secrets, &[0, 1]).submit(&mut state));
    assert!(claim(keys(2), 3, &tree, &secrets, &[2]).submit(&mut state));
    assert_eq!(
        public_points(&state, RECIPIENT.account_id()),
        Some(credited(&[(3, 3)]))
    );
}

#[test]
fn a_spent_voucher_reverts_the_whole_claim() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    assert!(claim(keys(1), 3, &tree, &secrets, &[0]).submit(&mut state));

    let commitments = state.commitment_root();
    let again = claim(keys(2), 3, &tree, &secrets, &[1, 0]);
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
    assert!(claim(keys(1), 3, &first, &secrets, &[0]).submit(&mut state));
    publish(&mut state, 3, 1, &fixed);

    assert!(!claim(keys(2), 3, &first, &secrets, &[1]).submit(&mut state));
    assert!(!claim(keys(3), 3, &fixed, &secrets, &[0]).submit(&mut state));
    assert!(claim(keys(4), 3, &fixed, &secrets, &[3]).submit(&mut state));
}

#[test]
fn a_voucher_in_two_periods_counts_once() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    publish(&mut state, 4, 0, &tree);

    assert!(claim(keys(1), 3, &tree, &secrets, &[0]).submit(&mut state));
    assert!(!claim(keys(2), 4, &tree, &secrets, &[0]).submit(&mut state));
}

#[test]
fn a_claim_to_an_unpublished_period_does_not_land() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);

    assert!(!claim(keys(1), 3, &tree, &secrets, &[0]).submit(&mut state));
}

#[test]
fn a_claim_must_declare_every_nullifier_actor() {
    let mut state = state();
    let secrets: Vec<_> = (1..=3).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let claim = claim(keys(1), 3, &tree, &secrets, &[0, 1]);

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

#[test]
fn a_publication_without_the_clock_fails() {
    let mut state = state();
    let message = Message::Publish {
        period: 0,
        published: published([1; 32], 10),
        signature: SigningKey::from_bytes(&ORACLE_SEED)
            .sign(&publication_message(&Publication {
                program: program_id(),
                period: 0,
                revision: 0,
                published: published([1; 32], 10),
            }))
            .to_bytes(),
    };
    let to = period_actor(program_id(), 0);
    let mut tx_message =
        public_transaction::Message::try_new(to, signed_by([to], []), BTreeMap::new(), &message)
            .unwrap();
    tx_message.admission_evidence = vec![PublicAccountEvidence::Pda {
        program: program_id(),
        seed: period_seed(0),
    }];
    let witness_set = public_transaction::WitnessSet::sign(&tx_message, &[0; 32], &[]);
    assert!(
        state
            .transition_from_public_transaction(
                &PublicTransaction::new(tx_message, witness_set),
                1,
                0
            )
            .is_err()
    );
    assert_eq!(period_state(&state, 0), None);
}

/// Claims `index` of `tree` into a fresh participant `n`, in block `block`.
fn claim_at(
    state: &mut V03State,
    block: Height,
    n: u8,
    period: Period,
    tree: &MerkleTree,
    secrets: &[VoucherSecret],
    index: &[MerkleIndex],
) -> bool {
    claim(keys(n), period, tree, secrets, index).submit_at(state, block)
}

// A period's claims and fixes land only in blocks before its deadline: the clock at publication
// and the window.
#[test]
fn claims_and_fixes_land_only_before_the_deadline() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    let deadline = START + WINDOW;
    publish(&mut state, 0, 0, &tree);
    assert_eq!(period_state(&state, 0).unwrap().closes_at(), Some(deadline));

    assert!(claim_at(
        &mut state,
        deadline - 1,
        1,
        0,
        &tree,
        &secrets,
        &[0]
    ));
    assert!(!claim_at(&mut state, deadline, 2, 0, &tree, &secrets, &[1]));
    assert_eq!(spent(&state, &nullifier(&secrets[1])), None);
    assert!(
        state
            .transition_from_public_transaction(&publish_tx(0, 1, [9; 32], 4, true), deadline, 0)
            .is_err()
    );
    assert_eq!(period_state(&state, 0).unwrap().revision, 0);
}

// A claim proved before the deadline, but included at or after it, reverts whole.
#[test]
fn a_claim_proved_before_the_deadline_but_included_after_reverts() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 0, 0, &tree);
    let claim = claim(keys(1), 0, &tree, &secrets, &[0, 1]);
    let tx = claim.prove(&state, 2).unwrap();

    let commitments = state.commitment_root();
    assert!(
        state
            .transition_from_privacy_preserving_transaction(&tx, START + WINDOW, 0)
            .is_err()
    );
    for nf in claim.nullifiers() {
        assert_eq!(spent(&state, &nf), None);
    }
    assert_eq!(public_points(&state, RECIPIENT.account_id()), None);
    assert_eq!(state.commitment_root(), commitments);
}

// Each period's window starts at its own publication, however late: a backlog published together
// stays open together.
#[test]
fn a_late_period_keeps_its_whole_window() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 0, 0, &tree);
    let late = START + 5 * WINDOW;
    set_clock(&mut state, late);
    publish(&mut state, 1, 0, &tree);
    set_clock(&mut state, late + 1);
    publish(&mut state, 2, 0, &tree);

    assert!(!claim_at(&mut state, late, 1, 0, &tree, &secrets, &[0]));
    assert!(claim_at(
        &mut state,
        late + WINDOW - 1,
        2,
        1,
        &tree,
        &secrets,
        &[0]
    ));
    assert!(!claim_at(
        &mut state,
        late + WINDOW,
        3,
        1,
        &tree,
        &secrets,
        &[1]
    ));
    assert!(claim_at(
        &mut state,
        late + WINDOW,
        4,
        2,
        &tree,
        &secrets,
        &[1]
    ));
}

// A fix lands before the deadline, and restarts the window from the clock at the fix.
#[test]
fn a_fix_restarts_the_window() {
    let mut state = state();
    let secrets: Vec<_> = (1..=4).map(secret).collect();
    let first = tree(&secrets[..3]);
    let fixed = tree(&secrets);
    publish(&mut state, 0, 0, &first);
    let fixed_at = START + WINDOW - 1;
    set_clock(&mut state, fixed_at);
    state
        .transition_from_public_transaction(
            &publish_tx(0, 1, fixed.root(), fixed.leaf_count(), true),
            fixed_at,
            0,
        )
        .unwrap();
    assert_eq!(
        period_state(&state, 0).unwrap().published_at,
        Some(fixed_at)
    );

    assert!(claim_at(
        &mut state,
        START + WINDOW,
        1,
        0,
        &fixed,
        &secrets,
        &[3]
    ));
    assert!(claim_at(
        &mut state,
        fixed_at + WINDOW - 1,
        2,
        0,
        &fixed,
        &secrets,
        &[2]
    ));
    assert!(!claim_at(
        &mut state,
        fixed_at + WINDOW,
        3,
        0,
        &fixed,
        &secrets,
        &[1]
    ));
}

#[test]
fn an_empty_period_publishes_and_the_next_follows_it() {
    let mut state = state();
    let empty = MerkleTree::build(&[]);
    publish(&mut state, 0, 0, &empty);
    assert_eq!(period_state(&state, 0).unwrap().published.leaf_count, 0);
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 1, 0, &tree);
    assert!(claim_at(&mut state, 1, 1, 1, &tree, &secrets, &[0]));
}

// ── The recipient ──

#[test]
fn a_claim_the_recipient_did_not_sign_fails() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let unsigned = Claim {
        recipient: Recipient {
            signer: None,
            ..Recipient::signing(&RECIPIENT)
        },
        ..claim(keys(1), 3, &tree, &secrets, &[0])
    };
    assert!(matches!(
        execution_error(unsigned.prove(&state, 1)),
        ExecutionError::UnheldGrant { .. }
    ));
    assert_eq!(public_points(&state, RECIPIENT.account_id()), None);
}

// A period's actor is no initial key's account, so no claim can credit it and stall publication.
#[test]
fn a_claim_crediting_a_period_actor_fails() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let to_period = Claim {
        recipient: Recipient {
            account_id: period_actor(program_id(), 5).account_id,
            key: RECIPIENT.key_state(Nonce(0)),
            signer: None,
        },
        ..claim(keys(1), 3, &tree, &secrets, &[0])
    };
    assert!(to_period.prove(&state, 1).is_err());
    assert_eq!(period_state(&state, 5), None);
}

// A private account's id is no initial key's public id: it can't be credited, even when it would
// authorize the points.
#[test]
fn a_claim_crediting_a_private_account_fails() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let private = Claim {
        recipient: Recipient {
            account_id: keys(9).account_id(),
            key: RECIPIENT.key_state(Nonce(0)),
            signer: Some(&RECIPIENT),
        },
        ..claim(keys(1), 3, &tree, &secrets, &[0])
    };
    assert!(private.prove(&state, 1).is_err());
    assert_eq!(spent(&state, &nullifier(&secrets[0])), None);
}

#[test]
fn a_claim_naming_another_accounts_key_fails() {
    let mut state = state();
    let secrets: Vec<_> = (1..=2).map(secret).collect();
    let tree = tree(&secrets);
    publish(&mut state, 3, 0, &tree);
    let mismatched = Claim {
        recipient: Recipient {
            key: TestSigner::new(0x6f).key_state(Nonce(0)),
            ..Recipient::signing(&RECIPIENT)
        },
        ..claim(keys(1), 3, &tree, &secrets, &[0])
    };
    assert!(mismatched.prove(&state, 1).is_err());
    assert_eq!(public_points(&state, RECIPIENT.account_id()), None);
}

#[test]
fn a_credit_sent_straight_to_a_recipient_fails() {
    let mut state = state();
    let to = Actor::new(RECIPIENT.account_id(), program_id());
    let tx_message = public_transaction::Message::try_new(
        to,
        signed_by([to], [RECIPIENT.account_id()]),
        signer_nonces(&[&RECIPIENT], vec![Nonce::default()]),
        &Message::Credit {
            period: 3,
            points: 1_000,
        },
    )
    .unwrap();
    let witness_set = lee::test_utils::witness_for(&tx_message, &[&RECIPIENT]);
    let tx = PublicTransaction::new(tx_message, witness_set);
    assert!(state.transition_from_public_transaction(&tx, 1, 0).is_err());
    assert_eq!(public_points(&state, RECIPIENT.account_id()), None);
}
