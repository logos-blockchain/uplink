//! The nullifier actor: a public PDA per nullifier, written once when its voucher is claimed.

use lee_core::program::{ReceiveInput, Response};
use participation_core::{Period, Spent, encode};

pub fn spend(input: &ReceiveInput, period: Period) -> Response {
    assert!(
        input.from_own_program(),
        "only a period actor spends a nullifier"
    );
    // Not `write_once`: it accepts identical data, which would let a voucher be claimed again.
    assert!(
        input.pre_state.is_empty(),
        "voucher already claimed: {}",
        input.receiver.account_id
    );
    Response::set_state(encode(&Spent { period }))
}

#[cfg(test)]
mod tests {
    use lee_core::account::{AccountId, Actor};
    use participation_core::{Message, Nullifier, actors::nullifier_actor, decode};

    use super::*;
    use crate::{
        handle,
        test_support::{PROGRAM, deliver},
    };

    fn target() -> Actor {
        nullifier_actor(PROGRAM, &Nullifier([6; 32]))
    }

    const fn from_program() -> Actor {
        Actor::new(AccountId::new([1; 32]), PROGRAM)
    }

    #[test]
    fn a_spend_records_the_period() {
        let message = Message::Spend { period: 3 };
        let response = handle(
            &deliver(target(), Some(from_program()), &[], &message),
            message,
        );
        assert_eq!(
            decode::<Spent>(response.post_state.as_ref().unwrap()),
            Some(Spent { period: 3 })
        );
    }

    #[test]
    #[should_panic(expected = "voucher already claimed")]
    fn a_second_spend_fails() {
        let message = Message::Spend { period: 4 };
        let _response = handle(
            &deliver(
                target(),
                Some(from_program()),
                &encode(&Spent { period: 3 }),
                &message,
            ),
            message,
        );
    }

    #[test]
    #[should_panic(expected = "only a period actor spends a nullifier")]
    fn a_spend_from_outside_the_program_fails() {
        let message = Message::Spend { period: 3 };
        let outside = Some(Actor::new(AccountId::new([1; 32]), AccountId::new([2; 32])));
        let _response = handle(&deliver(target(), outside, &[], &message), message);
    }

    #[test]
    #[should_panic(expected = "only a period actor spends a nullifier")]
    fn a_spend_as_the_root_call_fails() {
        let message = Message::Spend { period: 3 };
        let _response = handle(&deliver(target(), None, &[], &message), message);
    }
}
