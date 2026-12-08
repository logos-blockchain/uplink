//! The period actor: a public PDA per period, holding its published root.

use lee_core::program::{ReceiveInput, Response};
use participation_core::{
    MerkleIndex, MerkleNode, Period, PeriodState, Signature,
    actors::period_actor,
    decode, encode,
    oracle::{Publication, verify_publication},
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
/// oracle's signature must be for it.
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

    Response::set_state(encode(&PeriodState {
        period,
        revision,
        root,
        leaf_count,
    }))
}

#[cfg(test)]
mod tests {
    use participation_core::{Message, Revision};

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
}
