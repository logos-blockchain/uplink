//! The period actor: a public PDA per period, holding its published root and claim deadline.

use lee_core::program::{ReceiveInput, Response, SyncMessage};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Nullifier, Period, PeriodState, Signature, Timestamp,
    actors::{nullifier_actor, nullifier_seed, period_actor, period_seed},
    decode, encode,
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

/// Stores the period's first root, or replaces it: the revision follows from the state, and the
/// oracle's signature must be for it. A first publication requires its predecessor's, so periods
/// are published in order. A fix may move the deadline later, never earlier, and must land before
/// the deadline it replaces.
pub fn publish(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    claims_close_at: Timestamp,
    signature: &Signature,
) -> Response {
    assert_receiver(input, period);
    assert!(leaf_count > 0, "a period has at least one voucher");

    let (revision, open_until) =
        decode::<PeriodState>(&input.pre_state).map_or((0, claims_close_at), |state| {
            assert!(
                claims_close_at >= state.claims_close_at,
                "a fix can't bring period {period}'s deadline forward"
            );
            let revision = state
                .revision
                .checked_add(1)
                .unwrap_or_else(|| panic!("period {period} has no revisions left"));
            (revision, state.claims_close_at)
        });

    let publication = Publication {
        program: input.receiver.program_account_id,
        period,
        revision,
        root,
        leaf_count,
        claims_close_at,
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
        claims_close_at,
    }))
    .timestamp_window(..open_until);
    if revision == 0
        && let Some(previous) = predecessor(period)
    {
        let program = input.receiver.program_account_id;
        response = response.send(
            SyncMessage::new(
                period_actor(program, previous),
                &Message::ConfirmPublished { period: previous },
            )
            .with_pda_seeds([period_seed(previous)]),
        );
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

/// Accepts a claim from the program's participant: checks the root is current, then spends each
/// nullifier, reaching its new PDA with its seed. The whole transaction is bounded by the period's
/// deadline, the recipient's credit included.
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
    assert_eq!(
        (root, leaf_count),
        (state.root, state.leaf_count),
        "the claim names a superseded root"
    );

    let program = input.receiver.program_account_id;
    nullifiers.into_iter().fold(
        Response::keep_state().timestamp_window(..state.claims_close_at),
        |response, nf| {
            response.send(
                SyncMessage::new(nullifier_actor(program, &nf), &Message::Spend { period })
                    .with_pda_seeds([nullifier_seed(&nf)]),
            )
        },
    )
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
    const CLOSE_AT: Timestamp = 1_000;

    fn publish(revision: Revision, root: MerkleNode, pre_state: &[u8]) -> Response {
        publish_with(revision, root, 10, CLOSE_AT, pre_state)
    }

    fn publish_with(
        revision: Revision,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        claims_close_at: Timestamp,
        pre_state: &[u8],
    ) -> Response {
        let message = Message::Publish {
            period: PERIOD,
            root,
            leaf_count,
            claims_close_at,
            signature: sign(PERIOD, revision, root, leaf_count, claims_close_at),
        };
        handle(
            &deliver(period_actor(PROGRAM, PERIOD), None, pre_state, &message),
            message,
        )
    }

    fn stored(response: &Response) -> PeriodState {
        decode(response.post_state.as_ref().expect("the period is written")).unwrap()
    }

    fn open_until(response: &Response) -> Option<Timestamp> {
        assert_eq!(response.validity.timestamps.start(), None);
        response.validity.timestamps.end()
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
                claims_close_at: CLOSE_AT,
            }
        );
        let second = publish(1, [2; 32], &encode(&stored(&first)));
        assert_eq!(stored(&second).revision, 1);
        let third = publish(2, [3; 32], &encode(&stored(&second)));
        assert_eq!(stored(&third).revision, 2);
        assert_eq!(stored(&third).root, [3; 32]);
    }

    #[test]
    fn a_publication_lands_only_before_its_deadline() {
        assert_eq!(open_until(&publish(0, [1; 32], &[])), Some(CLOSE_AT));
    }

    #[test]
    fn a_fix_may_extend_the_deadline_but_lands_only_before_the_old_one() {
        let first = encode(&stored(&publish(0, [1; 32], &[])));
        let fixed = publish_with(1, [2; 32], 10, CLOSE_AT + 500, &first);
        assert_eq!(stored(&fixed).claims_close_at, CLOSE_AT + 500);
        assert_eq!(open_until(&fixed), Some(CLOSE_AT));

        let kept = publish_with(1, [2; 32], 10, CLOSE_AT, &first);
        assert_eq!(stored(&kept).claims_close_at, CLOSE_AT);
    }

    #[test]
    #[should_panic(expected = "a fix can't bring period 3's deadline forward")]
    fn a_fix_that_brings_the_deadline_forward_fails() {
        let first = encode(&stored(&publish(0, [1; 32], &[])));
        let _response = publish_with(1, [2; 32], 10, CLOSE_AT - 1, &first);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 0")]
    fn a_deadline_the_oracle_did_not_sign_fails() {
        let message = Message::Publish {
            period: PERIOD,
            root: [1; 32],
            leaf_count: 10,
            claims_close_at: CLOSE_AT + 1,
            signature: sign(PERIOD, 0, [1; 32], 10, CLOSE_AT),
        };
        let _response = handle(
            &deliver(period_actor(PROGRAM, PERIOD), None, &[], &message),
            message,
        );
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
            claims_close_at: CLOSE_AT,
            signature: sign(PERIOD, 0, [1; 32], 10, CLOSE_AT),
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
            claims_close_at: CLOSE_AT,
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
            claims_close_at: CLOSE_AT,
        };
        let _response = publish(0, [2; 32], &encode(&last));
    }

    #[test]
    #[should_panic(expected = "a period has at least one voucher")]
    fn an_empty_period_fails() {
        let _response = publish_with(0, [1; 32], 0, CLOSE_AT, &[]);
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn a_publication_for_one_period_fails_at_another_periods_actor() {
        let message = Message::Publish {
            period: PERIOD,
            root: [1; 32],
            leaf_count: 10,
            claims_close_at: CLOSE_AT,
            signature: sign(PERIOD, 0, [1; 32], 10, CLOSE_AT),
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
            claims_close_at: CLOSE_AT,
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
    fn a_claim_spends_each_nullifier_with_its_seed_before_the_deadline() {
        let response = claim_from(Some(participant()), [1; 32], &published([1; 32]));
        assert!(response.post_state.is_none());
        assert_eq!(open_until(&response), Some(CLOSE_AT));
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
            claims_close_at: CLOSE_AT,
            signature: sign(period, revision, [1; 32], 10, CLOSE_AT),
        };
        handle(
            &deliver(period_actor(PROGRAM, period), None, pre_state, &message),
            message,
        )
    }

    fn state_of(period: Period) -> Vec<u8> {
        encode(&PeriodState {
            period,
            revision: 0,
            root: [1; 32],
            leaf_count: 10,
            claims_close_at: CLOSE_AT,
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
    fn a_first_publication_confirms_its_predecessor() {
        assert_eq!(
            sent(&publish_period(PERIOD, 0, &[])),
            vec![(
                period_actor(PROGRAM, PERIOD - 1),
                Message::ConfirmPublished { period: PERIOD - 1 }
            )]
        );
        assert!(sent(&publish_period(participation_core::FIRST_PERIOD, 0, &[])).is_empty());
    }

    #[test]
    fn a_fix_messages_no_other_period() {
        assert!(sent(&publish_period(PERIOD, 1, &state_of(PERIOD))).is_empty());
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
            &state_of(PERIOD),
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
                &state_of(PERIOD),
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
                Some(Actor::new(AccountId::new([4; 32]), AccountId::new([5; 32]))),
                &state_of(PERIOD),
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
                &state_of(PERIOD + 1),
                &message,
            ),
            message,
        );
    }
}
