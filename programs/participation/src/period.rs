//! The period actor: a public PDA per period, holding its published root.
//!
//! A publication and a close each read the LEZ clock: the actor asks it, and acts on its reply.

use clock_core::{Reply, clock_actor};
use lee_core::program::{ReceiveInput, Response, SyncMessage};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Nullifier, Period, PeriodState, Published, Signature,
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

fn published_state(input: &ReceiveInput, period: Period) -> PeriodState {
    decode(&input.pre_state).unwrap_or_else(|| panic!("period {period} is not published"))
}

fn read_clock(response: Response) -> Response {
    response.send_sync(
        clock_actor(),
        &clock_core::Message::ReadBlockId { granularity: 1 },
    )
}

/// Stores the period's first root, or replaces it: the revision follows from the state, and the
/// oracle's signature must be for it. Either way the clock's reply starts the claim window, so a
/// fix restarts it. A first publication requires its predecessor's, so periods are published in
/// order. A closed period can't be fixed.
pub fn publish(
    input: &ReceiveInput,
    period: Period,
    published: Published,
    signature: &Signature,
) -> Response {
    assert_receiver(input, period);
    assert!(
        published.window > 0,
        "claims stay open for at least a block"
    );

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
        published,
    };
    assert!(
        verify_publication(&publication, signature),
        "not signed by the oracle key for revision {revision}"
    );

    let mut response = Response::set_state(encode(&PeriodState {
        period,
        revision,
        published,
        published_at: None,
        closed: false,
    }));
    if revision == 0
        && let Some(previous) = predecessor(period)
    {
        response = response.send(
            SyncMessage::new(
                period_actor(input.receiver.program_account_id, previous),
                &Message::ConfirmPublished { period: previous },
            )
            .with_pda_seeds([period_seed(previous)]),
        );
    }
    read_clock(response)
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

/// Asks the clock whether this period's deadline has passed: anyone can send it.
pub fn close(input: &ReceiveInput, period: Period) -> Response {
    assert_receiver(input, period);
    let state = published_state(input, period);
    assert!(!state.closed, "period {period} is already closed");
    read_clock(Response::keep_state())
}

/// The clock's reply: starts the claim window of a revision just published, or else closes the
/// period if its deadline has passed.
pub fn clock_reply(input: &ReceiveInput, reply: Reply) -> Response {
    let Reply::BlockId(now) = reply else {
        panic!("a period reads only the clock's block ID");
    };
    let state: PeriodState = decode(&input.pre_state).expect("the clock answers a period actor");
    let period = state.period;
    assert_receiver(input, period);
    if state.published_at.is_none() {
        let opened = PeriodState {
            published_at: Some(now),
            ..state
        };
        assert!(opened.closes_at().is_some(), "the deadline is out of range");
        return Response::set_state(encode(&opened));
    }
    assert!(!state.closed, "period {period} is already closed");
    let closes_at = state
        .closes_at()
        .expect("a published period has a deadline");
    assert!(
        now >= closes_at,
        "period {period} closes at block {closes_at}, not {now}"
    );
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
    let state = published_state(input, period);
    assert!(!state.closed, "period {period}'s claims have closed");
    assert_eq!(
        (root, leaf_count),
        (state.published.root, state.published.leaf_count),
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
        test_support::{PROGRAM, deliver, deliver_reply, published, sign},
    };

    const PERIOD: Period = 3;
    const PUBLISHED_AT: u64 = 200;
    /// `PUBLISHED_AT` and the window of `published`.
    const CLOSES_AT: u64 = 300;

    fn publish(revision: Revision, root: MerkleNode, pre_state: &[u8]) -> Response {
        publish_as(PERIOD, revision, published(root), pre_state)
    }

    fn publish_as(
        period: Period,
        revision: Revision,
        published: Published,
        pre_state: &[u8],
    ) -> Response {
        let message = Message::Publish {
            period,
            published,
            signature: sign(period, revision, published),
        };
        handle(
            &deliver(period_actor(PROGRAM, period), None, pre_state, &message),
            message,
        )
    }

    fn stored(response: &Response) -> PeriodState {
        decode(response.post_state.as_ref().expect("the period is written")).unwrap()
    }

    /// The clock's reply of block `now` to `period`'s actor.
    fn reply(period: Period, pre_state: &[u8], now: u64) -> Response {
        clock_reply(
            &deliver_reply(
                period_actor(PROGRAM, period),
                pre_state,
                Reply::BlockId(now),
            ),
            Reply::BlockId(now),
        )
    }

    /// A publication of `root` as `revision`, answered by the clock at `now`.
    fn published_at(
        revision: Revision,
        root: MerkleNode,
        pre_state: &[u8],
        now: u64,
    ) -> PeriodState {
        let pending = stored(&publish(revision, root, pre_state));
        stored(&reply(PERIOD, &encode(&pending), now))
    }

    fn state_of(period: Period, closed: bool) -> Vec<u8> {
        encode(&PeriodState {
            period,
            revision: 0,
            published: published([1; 32]),
            published_at: Some(PUBLISHED_AT),
            closed,
        })
    }

    fn reads_the_clock(message: &SyncMessage) -> bool {
        message.to == clock_actor()
            && borsh::from_slice::<clock_core::Message>(&message.message).unwrap()
                == (clock_core::Message::ReadBlockId { granularity: 1 })
    }

    /// The periods a response messages, and what, after which it reads the clock.
    fn sent(response: &Response) -> Vec<(Actor, Message)> {
        let (last, periods) = response
            .sync_messages
            .split_last()
            .expect("the response reads the clock");
        assert!(reads_the_clock(last), "the clock is read last");
        periods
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

    fn deliver_as(
        receiver: Period,
        from: Option<Actor>,
        pre_state: &[u8],
        message: Message,
    ) -> Response {
        handle(
            &deliver(period_actor(PROGRAM, receiver), from, pre_state, &message),
            message,
        )
    }

    fn deliver_from_period(period: Period, pre_state: &[u8], message: Message) -> Response {
        deliver_as(
            period,
            Some(period_actor(PROGRAM, period.saturating_add(1))),
            pre_state,
            message,
        )
    }

    const fn from_another_program() -> Actor {
        Actor::new(AccountId::new([4; 32]), AccountId::new([5; 32]))
    }

    #[test]
    fn a_publication_waits_for_the_clock_to_start_its_window() {
        let pending = stored(&publish(0, [1; 32], &[]));
        assert_eq!(
            pending,
            PeriodState {
                period: PERIOD,
                revision: 0,
                published: published([1; 32]),
                published_at: None,
                closed: false,
            }
        );
        let opened = stored(&reply(PERIOD, &encode(&pending), PUBLISHED_AT));
        assert_eq!(
            opened,
            PeriodState {
                published_at: Some(PUBLISHED_AT),
                ..pending
            }
        );
        assert_eq!(opened.closes_at(), Some(CLOSES_AT));
    }

    #[test]
    fn fixes_advance_the_revision() {
        let first = published_at(0, [1; 32], &[], PUBLISHED_AT);
        let second = published_at(1, [2; 32], &encode(&first), PUBLISHED_AT);
        assert_eq!(second.revision, 1);
        let third = published_at(2, [3; 32], &encode(&second), PUBLISHED_AT);
        assert_eq!(third.revision, 2);
        assert_eq!(third.published.root, [3; 32]);
    }

    #[test]
    fn a_fix_restarts_the_window() {
        let first = published_at(0, [1; 32], &[], PUBLISHED_AT);
        let fix = stored(&publish(1, [2; 32], &encode(&first)));
        assert_eq!(fix.published_at, None);
        let fixed = stored(&reply(PERIOD, &encode(&fix), 1_000));
        assert_eq!(fixed.closes_at(), Some(1_100));
    }

    #[test]
    fn an_empty_period_publishes() {
        let empty = Published {
            leaf_count: 0,
            ..published([1; 32])
        };
        assert_eq!(stored(&publish_as(PERIOD, 0, empty, &[])).published, empty);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 0")]
    fn a_signature_for_a_later_revision_fails_on_an_empty_period() {
        let message = Message::Publish {
            period: PERIOD,
            published: published([1; 32]),
            signature: sign(PERIOD, 1, published([1; 32])),
        };
        let _response = deliver_as(PERIOD, None, &[], message);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 2")]
    fn the_original_publication_cannot_be_resent_after_a_fix() {
        let first = published_at(0, [1; 32], &[], PUBLISHED_AT);
        let fixed = published_at(1, [2; 32], &encode(&first), PUBLISHED_AT);
        let original = Message::Publish {
            period: PERIOD,
            published: published([1; 32]),
            signature: sign(PERIOD, 0, published([1; 32])),
        };
        let _response = deliver_as(PERIOD, None, &encode(&fixed), original);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 0")]
    fn a_wrong_signature_fails() {
        let message = Message::Publish {
            period: PERIOD,
            published: published([1; 32]),
            signature: [0; 64],
        };
        let _response = deliver_as(PERIOD, None, &[], message);
    }

    #[test]
    #[should_panic(expected = "not signed by the oracle key for revision 0")]
    fn a_signature_over_another_window_fails() {
        let message = Message::Publish {
            period: PERIOD,
            published: Published {
                window: 9_999,
                ..published([1; 32])
            },
            signature: sign(PERIOD, 0, published([1; 32])),
        };
        let _response = deliver_as(PERIOD, None, &[], message);
    }

    #[test]
    #[should_panic(expected = "has no revisions left")]
    fn the_fix_after_revision_255_fails() {
        let last = PeriodState {
            period: PERIOD,
            revision: Revision::MAX,
            published: published([1; 32]),
            published_at: Some(PUBLISHED_AT),
            closed: false,
        };
        let _response = publish(0, [2; 32], &encode(&last));
    }

    #[test]
    #[should_panic(expected = "claims stay open for at least a block")]
    fn an_empty_window_fails() {
        let at_once = Published {
            window: 0,
            ..published([1; 32])
        };
        let _response = publish_as(PERIOD, 0, at_once, &[]);
    }

    #[test]
    #[should_panic(expected = "the deadline is out of range")]
    fn a_window_past_the_last_block_fails() {
        let pending = stored(&publish(0, [1; 32], &[]));
        let _response = reply(PERIOD, &encode(&pending), u64::MAX);
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn a_publication_for_one_period_fails_at_another_periods_actor() {
        let message = Message::Publish {
            period: PERIOD,
            published: published([1; 32]),
            signature: sign(PERIOD, 0, published([1; 32])),
        };
        let _response = deliver_as(PERIOD + 1, None, &[], message);
    }

    #[test]
    fn a_first_publication_confirms_its_predecessor_and_reads_the_clock() {
        let response = publish_as(PERIOD, 0, published([1; 32]), &[]);
        assert_eq!(
            sent(&response),
            vec![(
                period_actor(PROGRAM, PERIOD - 1),
                Message::ConfirmPublished { period: PERIOD - 1 }
            )]
        );
        let first = publish_as(participation_core::FIRST_PERIOD, 0, published([1; 32]), &[]);
        assert!(sent(&first).is_empty());
    }

    #[test]
    fn a_fix_only_reads_the_clock() {
        let fix = publish_as(PERIOD, 1, published([1; 32]), &state_of(PERIOD, false));
        assert!(sent(&fix).is_empty());
    }

    #[test]
    #[should_panic(expected = "period 3 is closed: its claims are over")]
    fn a_closed_period_cannot_be_fixed() {
        let _response = publish_as(PERIOD, 1, published([1; 32]), &state_of(PERIOD, true));
    }

    #[test]
    fn anyone_can_ask_to_close_a_period() {
        for from in [None, Some(from_another_program())] {
            let response = deliver_as(
                PERIOD,
                from,
                &state_of(PERIOD, false),
                Message::Close { period: PERIOD },
            );
            assert!(response.post_state.is_none());
            assert!(sent(&response).is_empty());
        }
    }

    #[test]
    fn the_clock_closes_a_period_at_its_deadline() {
        let closed = stored(&reply(PERIOD, &state_of(PERIOD, false), CLOSES_AT));
        assert!(closed.closed);
        assert_eq!(closed.published_at, Some(PUBLISHED_AT));
        assert!(stored(&reply(PERIOD, &state_of(PERIOD, false), CLOSES_AT + 1)).closed);
    }

    #[test]
    #[should_panic(expected = "period 3 closes at block 300, not 299")]
    fn the_clock_before_the_deadline_refuses_to_close() {
        let _response = reply(PERIOD, &state_of(PERIOD, false), CLOSES_AT - 1);
    }

    #[test]
    #[should_panic(expected = "period 3 is already closed")]
    fn closing_a_closed_period_fails() {
        let _response = deliver_as(
            PERIOD,
            None,
            &state_of(PERIOD, true),
            Message::Close { period: PERIOD },
        );
    }

    #[test]
    #[should_panic(expected = "period 3 is already closed")]
    fn the_clock_cannot_close_a_closed_period() {
        let _response = reply(PERIOD, &state_of(PERIOD, true), CLOSES_AT);
    }

    #[test]
    #[should_panic(expected = "period 3 is not published")]
    fn closing_an_unpublished_period_fails() {
        let _response = deliver_as(PERIOD, None, &[], Message::Close { period: PERIOD });
    }

    #[test]
    #[should_panic(expected = "the clock answers a period actor")]
    fn a_clock_reply_to_an_unpublished_period_fails() {
        let _response = reply(PERIOD, &[], CLOSES_AT);
    }

    #[test]
    #[should_panic(expected = "a period reads only the clock's block ID")]
    fn a_timestamp_reply_fails() {
        let input = deliver_reply(
            period_actor(PROGRAM, PERIOD),
            &state_of(PERIOD, false),
            Reply::Timestamp(CLOSES_AT),
        );
        let _response = clock_reply(&input, Reply::Timestamp(CLOSES_AT));
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn a_clock_reply_fails_at_another_periods_actor() {
        let _response = reply(PERIOD + 1, &state_of(PERIOD, false), CLOSES_AT);
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn a_close_for_one_period_fails_at_another_periods_actor() {
        let _response = deliver_as(
            PERIOD + 1,
            None,
            &state_of(PERIOD + 1, false),
            Message::Close { period: PERIOD },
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
        assert!(response.sync_messages.is_empty());
    }

    #[test]
    #[should_panic(expected = "only a period actor asks for its predecessor")]
    fn confirm_published_as_the_root_call_fails() {
        let message = Message::ConfirmPublished { period: PERIOD };
        let _response = deliver_as(PERIOD, None, &state_of(PERIOD, false), message);
    }

    #[test]
    #[should_panic(expected = "only a period actor asks for its predecessor")]
    fn confirm_published_from_another_program_fails() {
        let message = Message::ConfirmPublished { period: PERIOD };
        let _response = deliver_as(
            PERIOD,
            Some(from_another_program()),
            &state_of(PERIOD, false),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "not period 3's actor")]
    fn confirm_published_for_one_period_fails_at_another_periods_actor() {
        let _response = deliver_as(
            PERIOD + 1,
            Some(period_actor(PROGRAM, PERIOD + 2)),
            &state_of(PERIOD + 1, false),
            Message::ConfirmPublished { period: PERIOD },
        );
    }

    fn claim_from(from: Option<Actor>, root: MerkleNode, pre_state: &[u8]) -> Response {
        let message = Message::Claim {
            period: PERIOD,
            root,
            leaf_count: published(root).leaf_count,
            nullifiers: vec![Nullifier([6; 32]), Nullifier([7; 32])],
        };
        deliver_as(PERIOD, from, pre_state, message)
    }

    fn published_state_with(root: MerkleNode) -> Vec<u8> {
        encode(&PeriodState {
            period: PERIOD,
            revision: 0,
            published: published(root),
            published_at: Some(PUBLISHED_AT),
            closed: false,
        })
    }

    const fn participant() -> Actor {
        Actor::new(AccountId::new([4; 32]), PROGRAM)
    }

    #[test]
    fn a_claim_spends_each_nullifier_with_its_seed() {
        let response = claim_from(Some(participant()), [1; 32], &published_state_with([1; 32]));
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
        let _response = claim_from(Some(participant()), [1; 32], &published_state_with([2; 32]));
    }

    #[test]
    #[should_panic(expected = "period 3 is not published")]
    fn a_claim_to_an_unpublished_period_fails() {
        let _response = claim_from(Some(participant()), [1; 32], &[]);
    }

    #[test]
    #[should_panic(expected = "claims come from the program's participant actor")]
    fn a_claim_from_outside_the_program_fails() {
        let _response = claim_from(
            Some(from_another_program()),
            [1; 32],
            &published_state_with([1; 32]),
        );
    }

    #[test]
    #[should_panic(expected = "claims come from the program's participant actor")]
    fn a_claim_as_the_root_call_fails() {
        let _response = claim_from(None, [1; 32], &published_state_with([1; 32]));
    }

    #[test]
    #[should_panic(expected = "period 3's claims have closed")]
    fn a_claim_to_a_closed_period_fails() {
        let _response = claim_from(Some(participant()), [1; 32], &state_of(PERIOD, true));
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
        let _response = deliver_as(
            PERIOD,
            Some(participant()),
            &published_state_with([1; 32]),
            message,
        );
    }
}
