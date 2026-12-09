//! The period actor: a public PDA per period, holding its published root.

use lee_core::program::{ReceiveInput, Response, SyncMessage};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Nullifier, Period, PeriodState, Signature,
    actors::{nullifier_actor, nullifier_seed, period_actor, period_seed},
    closed_by, decode, encode,
    oracle::{Publication, verify_publication},
    predecessor,
};

fn assert_receiver(input: &ReceiveInput, period: Period) {
    let program = input.receiver.program_account_id;
    assert_eq!(
        input.receiver,
        period_actor(program, period),
        "not period {period}'s actor"
    );
}

/// A message to another period's actor, reached with its seed.
fn to_period(
    program: lee_core::account::AccountId,
    period: Period,
    message: &Message,
) -> SyncMessage {
    SyncMessage::new(period_actor(program, period), message).with_pda_seeds([period_seed(period)])
}

/// Stores the period's first root, or replaces it: the revision follows from the state, and the
/// oracle's signature must be for it. A first publication requires its predecessor's, so periods
/// are published in order, and closes the claims of the period `CLAIM_PERIODS` - 1 back. A closed
/// period can't be fixed.
pub fn publish(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    signature: &Signature,
) -> Response {
    assert_receiver(input, period);
    assert!(leaf_count > 0, "a period has at least one voucher");

    let revision = decode::<PeriodState>(&input.pre_state).map_or(0, |state| {
        assert!(
            !state.closed,
            "period {period} is closed: its claims are over"
        );
        state
            .revision
            .checked_add(1)
            .unwrap_or_else(|| panic!("period {period} has no revisions left"))
    });

    let publication = Publication {
        program: input.receiver.program_account_id,
        period,
        revision,
        root,
        leaf_count,
    };
    assert!(
        verify_publication(&publication, signature),
        "not signed by the oracle key for revision {revision}"
    );

    let mut response = Response::set_state(encode(&PeriodState {
        period,
        revision,
        root,
        leaf_count,
        closed: false,
    }));
    if revision == 0 {
        let program = input.receiver.program_account_id;
        if let Some(previous) = predecessor(period) {
            response = response.send(to_period(
                program,
                previous,
                &Message::ConfirmPublished { period: previous },
            ));
        }
        if let Some(closed) = closed_by(period) {
            response = response.send(to_period(
                program,
                closed,
                &Message::Close { period: closed },
            ));
        }
    }
    response
}

/// Refuses unless this period is published: its successor's first publication asks.
pub fn confirm_published(input: &ReceiveInput, period: Period) -> Response {
    assert_receiver(input, period);
    assert!(
        input.from_own_program(),
        "only a period actor asks for its predecessor"
    );
    assert!(
        decode::<PeriodState>(&input.pre_state).is_some(),
        "period {period} is not published: periods are published in order"
    );
    Response::keep_state()
}

/// Closes this period's claims: a later period's first publication sends it.
pub fn close(input: &ReceiveInput, period: Period) -> Response {
    assert_receiver(input, period);
    assert!(
        input.from_own_program(),
        "only a period actor closes a period"
    );
    let state: PeriodState =
        decode(&input.pre_state).unwrap_or_else(|| panic!("period {period} is not published"));
    Response::set_state(encode(&PeriodState {
        closed: true,
        ..state
    }))
}

/// Accepts a claim from the program's participant: checks the root is current, then spends each
/// nullifier, reaching its new PDA with its seed.
pub fn claim(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    nullifiers: Vec<Nullifier>,
) -> Response {
    assert_receiver(input, period);
    assert!(
        input.from_own_program(),
        "claims come from the program's participant actor"
    );
    let state: PeriodState =
        decode(&input.pre_state).unwrap_or_else(|| panic!("period {period} is not published"));
    assert!(!state.closed, "period {period}'s claims have closed");
    assert_eq!(
        (root, leaf_count),
        (state.root, state.leaf_count),
        "the claim names a superseded root"
    );

    let program = input.receiver.program_account_id;
    nullifiers
        .into_iter()
        .fold(Response::keep_state(), |response, nf| {
            response.send(
                SyncMessage::new(nullifier_actor(program, &nf), &Message::Spend { period })
                    .with_pda_seeds([nullifier_seed(&nf)]),
            )
        })
}

#[cfg(test)]
mod tests {
    use lee_core::account::{AccountId, Actor};
    use participation_core::Revision;

    use super::*;
    use crate::{
        handle,
        test_support::{PROGRAM, deliver, sign},
    };

    const PERIOD: Period = 3;

    fn publish(revision: Revision, root: MerkleNode, pre_state: &[u8]) -> Response {
        publish_with(revision, root, 10, pre_state)
    }

    fn publish_with(
        revision: Revision,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        pre_state: &[u8],
    ) -> Response {
        let message = Message::Publish {
            period: PERIOD,
            root,
            leaf_count,
            signature: sign(PERIOD, revision, root, leaf_count),
        };
        handle(
            &deliver(period_actor(PROGRAM, PERIOD), None, pre_state, &message),
            message,
        )
    }

    fn stored(response: &Response) -> PeriodState {
        decode(response.post_state.as_ref().expect("the period is written")).unwrap()
    }

    #[test]
    fn a_publication_then_fixes_advance_the_revision() {
        let first = publish(0, [1; 32], &[]);
        assert_eq!(
            stored(&first),
            PeriodState {
                period: PERIOD,
                revision: 0,
                root: [1; 32],
                leaf_count: 10,
                closed: false,
            }
        );
        let second = publish(1, [2; 32], &encode(&stored(&first)));
        assert_eq!(stored(&second).revision, 1);
        let third = publish(2, [3; 32], &encode(&stored(&second)));
        assert_eq!(stored(&third).revision, 2);
        assert_eq!(stored(&third).root, [3; 32]);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 0")]
    fn a_signature_for_a_later_revision_fails_on_an_empty_period() {
        let _response = publish(1, [1; 32], &[]);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 2")]
    fn the_original_publication_cannot_be_resent_after_a_fix() {
        let first = stored(&publish(0, [1; 32], &[]));
        let fixed = stored(&publish(1, [2; 32], &encode(&first)));
        let original = Message::Publish {
            period: PERIOD,
            root: [1; 32],
            leaf_count: 10,
            signature: sign(PERIOD, 0, [1; 32], 10),
        };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD),
                None,
                &encode(&fixed),
                &original,
            ),
            original,
        );
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 0")]
    fn a_wrong_signature_fails() {
        let message = Message::Publish {
            period: PERIOD,
            root: [1; 32],
            leaf_count: 10,
            signature: [0; 64],
        };
        let _response = handle(
            &deliver(period_actor(PROGRAM, PERIOD), None, &[], &message),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "has no revisions left")]
    fn the_fix_after_revision_255_fails() {
        let last = PeriodState {
            period: PERIOD,
            revision: Revision::MAX,
            root: [1; 32],
            leaf_count: 10,
            closed: false,
        };
        let _response = publish(0, [2; 32], &encode(&last));
    }

    #[test]
    #[should_panic(expected = "a period has at least one voucher")]
    fn an_empty_period_fails() {
        let _response = publish_with(0, [1; 32], 0, &[]);
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn a_publication_for_one_period_fails_at_another_periods_actor() {
        let message = Message::Publish {
            period: PERIOD,
            root: [1; 32],
            leaf_count: 10,
            signature: sign(PERIOD, 0, [1; 32], 10),
        };
        let _response = handle(
            &deliver(period_actor(PROGRAM, PERIOD + 1), None, &[], &message),
            message,
        );
    }

    fn published(root: MerkleNode) -> Vec<u8> {
        encode(&PeriodState {
            period: PERIOD,
            revision: 0,
            root,
            leaf_count: 10,
            closed: false,
        })
    }

    fn claim_from(from: Option<Actor>, root: MerkleNode, pre_state: &[u8]) -> Response {
        let message = Message::Claim {
            period: PERIOD,
            root,
            leaf_count: 10,
            nullifiers: vec![Nullifier([6; 32]), Nullifier([7; 32])],
        };
        handle(
            &deliver(period_actor(PROGRAM, PERIOD), from, pre_state, &message),
            message,
        )
    }

    const fn participant() -> Actor {
        Actor::new(AccountId::new([4; 32]), PROGRAM)
    }

    #[test]
    fn a_claim_spends_each_nullifier_with_its_seed() {
        let response = claim_from(Some(participant()), [1; 32], &published([1; 32]));
        assert!(response.post_state.is_none());
        let sent: Vec<_> = response
            .sync_messages
            .iter()
            .map(|message| (message.to, message.pda_seeds.clone()))
            .collect();
        let expected: Vec<_> = [Nullifier([6; 32]), Nullifier([7; 32])]
            .iter()
            .map(|nf| (nullifier_actor(PROGRAM, nf), [nullifier_seed(nf)].into()))
            .collect();
        assert_eq!(sent, expected);
    }

    #[test]
    #[should_panic(expected = "the claim names a superseded root")]
    fn a_claim_against_another_root_fails() {
        let _response = claim_from(Some(participant()), [1; 32], &published([2; 32]));
    }

    #[test]
    #[should_panic(expected = "period 3 is not published")]
    fn a_claim_to_an_unpublished_period_fails() {
        let _response = claim_from(Some(participant()), [1; 32], &[]);
    }

    #[test]
    #[should_panic(expected = "claims come from the program's participant actor")]
    fn a_claim_from_outside_the_program_fails() {
        let outside = Some(Actor::new(AccountId::new([4; 32]), AccountId::new([5; 32])));
        let _response = claim_from(outside, [1; 32], &published([1; 32]));
    }

    #[test]
    #[should_panic(expected = "claims come from the program's participant actor")]
    fn a_claim_as_the_root_call_fails() {
        let _response = claim_from(None, [1; 32], &published([1; 32]));
    }

    #[test]
    #[should_panic(expected = "not period 4's actor")]
    fn a_claim_for_one_period_fails_at_another_periods_actor() {
        let message = Message::Claim {
            period: PERIOD + 1,
            root: [1; 32],
            leaf_count: 10,
            nullifiers: vec![Nullifier([6; 32])],
        };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD),
                Some(participant()),
                &published([1; 32]),
                &message,
            ),
            message,
        );
    }

    /// The periods a response messages, and what.
    fn sent(response: &Response) -> Vec<(Actor, Message)> {
        response
            .sync_messages
            .iter()
            .map(|message| {
                assert_eq!(
                    message.pda_seeds.len(),
                    1,
                    "a period is reached with its seed"
                );
                (message.to, borsh::from_slice(&message.message).unwrap())
            })
            .collect()
    }

    fn publish_period(period: Period, revision: Revision, pre_state: &[u8]) -> Response {
        let message = Message::Publish {
            period,
            root: [1; 32],
            leaf_count: 10,
            signature: sign(period, revision, [1; 32], 10),
        };
        handle(
            &deliver(period_actor(PROGRAM, period), None, pre_state, &message),
            message,
        )
    }

    fn state_of(period: Period, closed: bool) -> Vec<u8> {
        encode(&PeriodState {
            period,
            revision: 0,
            root: [1; 32],
            leaf_count: 10,
            closed,
        })
    }

    fn deliver_from_period(period: Period, pre_state: &[u8], message: Message) -> Response {
        handle(
            &deliver(
                period_actor(PROGRAM, period),
                Some(period_actor(PROGRAM, period.saturating_add(1))),
                pre_state,
                &message,
            ),
            message,
        )
    }

    #[test]
    fn a_first_publication_confirms_its_predecessor_and_closes_two_back() {
        assert_eq!(
            sent(&publish_period(PERIOD, 0, &[])),
            vec![
                (
                    period_actor(PROGRAM, PERIOD - 1),
                    Message::ConfirmPublished { period: PERIOD - 1 }
                ),
                (
                    period_actor(PROGRAM, PERIOD - 2),
                    Message::Close { period: PERIOD - 2 }
                ),
            ]
        );
        assert!(sent(&publish_period(participation_core::FIRST_PERIOD, 0, &[])).is_empty());
        assert_eq!(
            sent(&publish_period(1, 0, &[])),
            vec![(
                period_actor(PROGRAM, 0),
                Message::ConfirmPublished { period: 0 }
            )]
        );
    }

    #[test]
    fn a_fix_messages_no_other_period() {
        assert!(sent(&publish_period(PERIOD, 1, &state_of(PERIOD, false))).is_empty());
    }

    #[test]
    #[should_panic(expected = "period 3 is closed: its claims are over")]
    fn a_closed_period_cannot_be_fixed() {
        let _response = publish_period(PERIOD, 1, &state_of(PERIOD, true));
    }

    #[test]
    fn close_marks_the_period_closed_and_keeps_the_rest() {
        let response = deliver_from_period(
            PERIOD,
            &state_of(PERIOD, false),
            Message::Close { period: PERIOD },
        );
        assert_eq!(
            stored(&response),
            decode::<PeriodState>(&state_of(PERIOD, true)).unwrap()
        );
    }

    #[test]
    #[should_panic(expected = "only a period actor closes a period")]
    fn close_as_the_root_call_fails() {
        let message = Message::Close { period: PERIOD };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD),
                None,
                &state_of(PERIOD, false),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "period 3 is not published: periods are published in order")]
    fn publishing_out_of_order_fails_at_the_predecessor() {
        let _response =
            deliver_from_period(PERIOD, &[], Message::ConfirmPublished { period: PERIOD });
    }

    #[test]
    fn a_published_predecessor_confirms_and_stays_as_it_was() {
        let response = deliver_from_period(
            PERIOD,
            &state_of(PERIOD, false),
            Message::ConfirmPublished { period: PERIOD },
        );
        assert!(response.post_state.is_none());
    }

    #[test]
    #[should_panic(expected = "only a period actor asks for its predecessor")]
    fn confirm_published_as_the_root_call_fails() {
        let message = Message::ConfirmPublished { period: PERIOD };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD),
                None,
                &state_of(PERIOD, false),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "period 3's claims have closed")]
    fn a_claim_to_a_closed_period_fails() {
        let _response = claim_from(Some(participant()), [1; 32], &state_of(PERIOD, true));
    }

    const fn from_another_program() -> Actor {
        Actor::new(AccountId::new([4; 32]), AccountId::new([5; 32]))
    }

    #[test]
    #[should_panic(expected = "only a period actor closes a period")]
    fn close_from_another_program_fails() {
        let message = Message::Close { period: PERIOD };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD),
                Some(from_another_program()),
                &state_of(PERIOD, false),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "only a period actor asks for its predecessor")]
    fn confirm_published_from_another_program_fails() {
        let message = Message::ConfirmPublished { period: PERIOD };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD),
                Some(from_another_program()),
                &state_of(PERIOD, false),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn close_for_one_period_fails_at_another_periods_actor() {
        let message = Message::Close { period: PERIOD };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD + 1),
                Some(period_actor(PROGRAM, PERIOD + 2)),
                &state_of(PERIOD + 1, false),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn confirm_published_for_one_period_fails_at_another_periods_actor() {
        let message = Message::ConfirmPublished { period: PERIOD };
        let _response = handle(
            &deliver(
                period_actor(PROGRAM, PERIOD + 1),
                Some(period_actor(PROGRAM, PERIOD + 2)),
                &state_of(PERIOD + 1, false),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "period 3 is not published")]
    fn closing_an_unpublished_period_fails() {
        let _response = deliver_from_period(PERIOD, &[], Message::Close { period: PERIOD });
    }
}
