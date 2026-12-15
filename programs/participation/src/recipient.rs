//! The recipient: a public account's actor, holding the points redeemed to it.

use lee_core::program::{ReceiveInput, Response};
use participation_core::{PublicPoints, decode, encode};

/// Adds redeemed points to the recipient, which must have authorized them.
pub fn credit(input: &ReceiveInput, points: u64) -> Response {
    assert!(
        input.from_own_program(),
        "only a participant credits redeemed points"
    );
    assert!(
        input.is_authorized(),
        "the recipient must authorize the points it receives"
    );
    let mut state: PublicPoints = decode(&input.pre_state).unwrap_or_default();
    state.points = state
        .points
        .checked_add(points)
        .expect("public points fit in u64");
    Response::set_state(encode(&state))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee_core::account::{AccountId, Actor};
    use participation_core::Message;

    use super::*;
    use crate::{
        handle,
        test_support::{PROGRAM, deliver},
    };

    const fn recipient() -> Actor {
        Actor::new(AccountId::new([7; 32]), PROGRAM)
    }

    const fn participant() -> Actor {
        Actor::new(AccountId::new([4; 32]), PROGRAM)
    }

    fn credit_from(
        from: Option<Actor>,
        authorized: bool,
        points: u64,
        pre_state: &[u8],
    ) -> Response {
        let message = Message::Credit { points };
        let mut input = deliver(recipient(), from, pre_state, &message);
        if authorized {
            input.grants = BTreeSet::from([recipient()]);
        }
        handle(&input, message)
    }

    fn stored(response: &Response) -> Option<PublicPoints> {
        decode(
            response
                .post_state
                .as_ref()
                .expect("the recipient is written"),
        )
    }

    #[test]
    fn a_first_credit_opens_the_balance() {
        let response = credit_from(Some(participant()), true, 5, &[]);
        assert_eq!(stored(&response), Some(PublicPoints { points: 5 }));
    }

    #[test]
    fn credits_add_up() {
        let response = credit_from(
            Some(participant()),
            true,
            5,
            &encode(&PublicPoints { points: 3 }),
        );
        assert_eq!(stored(&response), Some(PublicPoints { points: 8 }));
    }

    #[test]
    #[should_panic(expected = "public points fit in u64")]
    fn a_full_balance_does_not_wrap() {
        let _response = credit_from(
            Some(participant()),
            true,
            1,
            &encode(&PublicPoints { points: u64::MAX }),
        );
    }

    #[test]
    #[should_panic(expected = "the recipient must authorize the points it receives")]
    fn an_unauthorized_credit_fails() {
        let _response = credit_from(Some(participant()), false, 5, &[]);
    }

    #[test]
    #[should_panic(expected = "actor state must decode exactly")]
    fn a_credit_to_an_actor_holding_other_state_fails() {
        let other = encode(&participation_core::Spent { period: 3 });
        let _response = credit_from(Some(participant()), true, 5, &other);
    }

    #[test]
    #[should_panic(expected = "only a participant credits redeemed points")]
    fn a_credit_as_the_root_call_fails() {
        let _response = credit_from(None, true, 5, &[]);
    }

    #[test]
    #[should_panic(expected = "only a participant credits redeemed points")]
    fn a_credit_from_another_program_fails() {
        let outside = Some(Actor::new(AccountId::new([4; 32]), AccountId::new([2; 32])));
        let _response = credit_from(outside, true, 5, &[]);
    }
}
