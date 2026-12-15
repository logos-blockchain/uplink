//! The participant actor: the user's private account, opening vouchers and keeping points.
//!
//! It can't tell whether it runs privately: a wallet must only send it `ProveClaim` or `Redeem` in
//! a privacy-preserving transaction rooted at a private account.

use std::collections::BTreeSet;

use lee_core::{
    account::{AccountId, Actor},
    program::{ReceiveInput, Response, SyncMessage},
};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MerkleIndex, MerkleNode, Message, Opening, ParticipationState, Period,
    Points,
    actors::period_actor,
    decode, encode, merkle,
    voucher::{nullifier, voucher_commitment},
};

/// Opens each voucher against the period's root and adds a point per voucher, then sends the
/// period actor the nullifiers alone.
pub fn prove_claim(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    openings: &[Opening],
) -> Response {
    assert!(input.from.is_none(), "a claim is only called directly");
    assert!(
        input.is_authorized(),
        "the participant account's owner must authorize the claim"
    );
    assert!(
        (1..=MAX_CLAIM_VOUCHERS).contains(&openings.len()),
        "a claim opens 1 to {MAX_CLAIM_VOUCHERS} vouchers"
    );

    let mut nullifiers = BTreeSet::new();
    for opening in openings {
        let Some(cm) = voucher_commitment(&opening.secret) else {
            panic!("a voucher secret is not a canonical field element")
        };
        assert!(
            merkle::verify(&root, leaf_count, &cm, &opening.path),
            "voucher is not in period {period}"
        );
        assert!(
            nullifiers.insert(nullifier(&opening.secret)),
            "a voucher is opened twice"
        );
    }

    let mut state: ParticipationState = decode(&input.pre_state).unwrap_or_default();
    let earned = Points::try_from(nullifiers.len()).expect("a claim's points fit in Points");
    let total = state.points.entry(period).or_default();
    *total = total.checked_add(earned).expect("points fit in Points");

    let program = input.receiver.program_account_id;
    Response::set_state(encode(&state)).send(SyncMessage::new(
        period_actor(program, period),
        &Message::Claim {
            period,
            root,
            leaf_count,
            nullifiers: nullifiers.into_iter().collect(),
        },
    ))
}

/// Moves `points` of the participant's redeemable points to `recipient`, which must have signed.
pub fn redeem(input: &ReceiveInput, recipient: AccountId, points: u64) -> Response {
    assert!(input.from.is_none(), "a redemption is only called directly");
    assert!(
        input.is_authorized(),
        "the participant account's owner must authorize the redemption"
    );
    assert!(points > 0, "a redemption moves at least one point");

    let mut state: ParticipationState = decode(&input.pre_state).unwrap_or_default();
    let redeemable = state.redeemable();
    assert!(
        points <= redeemable,
        "only {redeemable} points are left to redeem"
    );
    state.redeemed = state
        .redeemed
        .checked_add(points)
        .expect("redeemed points fit in u64");

    let to = Actor::new(recipient, input.receiver.program_account_id);
    Response::set_state(encode(&state))
        .send(SyncMessage::new(to, &Message::Credit { points }).with_grants([to]))
}

#[cfg(test)]
mod tests {
    use participation_core::{Nullifier, VoucherSecret, merkle::MerkleTree};

    use super::*;
    use crate::{
        handle,
        test_support::{PROGRAM, deliver, deliver_authorized, openings, secret, tree},
    };

    const PERIOD: Period = 3;
    const RECIPIENT: AccountId = AccountId::new([7; 32]);

    fn participant() -> Actor {
        Actor::new(AccountId::new([4; 32]), PROGRAM)
    }

    fn secrets() -> Vec<VoucherSecret> {
        (1..=5).map(secret).collect()
    }

    fn prove(tree: &MerkleTree, openings: Vec<Opening>, pre_state: &[u8]) -> Response {
        let message = Message::ProveClaim {
            period: PERIOD,
            root: tree.root(),
            leaf_count: tree.leaf_count(),
            openings,
        };
        handle(
            &deliver_authorized(participant(), pre_state, &message),
            message,
        )
    }

    fn points(response: &Response) -> ParticipationState {
        decode(
            response
                .post_state
                .as_ref()
                .expect("the participant is written"),
        )
        .unwrap()
    }

    #[test]
    fn a_claim_adds_a_point_per_voucher_and_sends_only_nullifiers() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let response = prove(&tree, openings(&tree, &secrets, &[0, 3, 4]), &[]);

        assert_eq!(points(&response).points, [(PERIOD, 3)].into());
        let [sent] = response.sync_messages.as_slice() else {
            panic!("one message to the period actor")
        };
        assert_eq!(sent.to, period_actor(PROGRAM, PERIOD));
        let mut expected: Vec<Nullifier> =
            [0, 3, 4].iter().map(|&i| nullifier(&secrets[i])).collect();
        expected.sort();
        assert_eq!(
            borsh::from_slice::<Message>(&sent.message).unwrap(),
            Message::Claim {
                period: PERIOD,
                root: tree.root(),
                leaf_count: tree.leaf_count(),
                nullifiers: expected,
            }
        );
    }

    #[test]
    fn claims_in_different_periods_keep_separate_totals() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let before = ParticipationState {
            points: [(PERIOD - 1, 7)].into(),
            redeemed: 0,
        };
        let response = prove(&tree, openings(&tree, &secrets, &[1]), &encode(&before));
        assert_eq!(
            points(&response).points,
            [(PERIOD - 1, 7), (PERIOD, 1)].into()
        );
    }

    #[test]
    #[should_panic(expected = "a voucher is opened twice")]
    fn the_same_voucher_twice_in_one_claim_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let _response = prove(&tree, openings(&tree, &secrets, &[2, 2]), &[]);
    }

    #[test]
    #[should_panic(expected = "voucher is not in period 3")]
    fn a_voucher_outside_the_tree_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let mut forged = openings(&tree, &secrets, &[2]);
        forged[0].secret = secret(9);
        let _response = prove(&tree, forged, &[]);
    }

    #[test]
    #[should_panic(expected = "a voucher secret is not a canonical field element")]
    fn a_non_canonical_secret_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let mut forged = openings(&tree, &secrets, &[0]);
        forged[0].secret = VoucherSecret([0xff; 32]);
        let _response = prove(&tree, forged, &[]);
    }

    #[test]
    #[should_panic(expected = "a claim opens 1 to 16 vouchers")]
    fn a_claim_with_no_openings_fails() {
        let tree = tree(&secrets());
        let _response = prove(&tree, Vec::new(), &[]);
    }

    #[test]
    #[should_panic(expected = "a claim opens 1 to 16 vouchers")]
    fn a_claim_past_the_limit_fails() {
        let count = u8::try_from(MAX_CLAIM_VOUCHERS).unwrap() + 1;
        let secrets: Vec<VoucherSecret> = (0..count).map(secret).collect();
        let tree = tree(&secrets);
        let indices: Vec<MerkleIndex> = (0..MerkleIndex::from(count)).collect();
        let _response = prove(&tree, openings(&tree, &secrets, &indices), &[]);
    }

    #[test]
    #[should_panic(expected = "points fit in Points")]
    fn a_full_total_does_not_wrap() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let full = ParticipationState {
            points: [(PERIOD, Points::MAX)].into(),
            redeemed: 0,
        };
        let _response = prove(&tree, openings(&tree, &secrets, &[0]), &encode(&full));
    }

    #[test]
    #[should_panic(expected = "the participant account's owner must authorize the claim")]
    fn an_unauthorized_claim_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let message = Message::ProveClaim {
            period: PERIOD,
            root: tree.root(),
            leaf_count: tree.leaf_count(),
            openings: openings(&tree, &secrets, &[0]),
        };
        let _response = handle(&deliver(participant(), None, &[], &message), message);
    }

    #[test]
    #[should_panic(expected = "a claim is only called directly")]
    fn a_relayed_claim_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let message = Message::ProveClaim {
            period: PERIOD,
            root: tree.root(),
            leaf_count: tree.leaf_count(),
            openings: openings(&tree, &secrets, &[0]),
        };
        let mut input = deliver_authorized(participant(), &[], &message);
        input.from = Some(participant());
        let _response = handle(&input, message);
    }

    fn earned(redeemed: u64) -> Vec<u8> {
        encode(&ParticipationState {
            points: [(PERIOD - 1, 3), (PERIOD, 4)].into(),
            redeemed,
        })
    }

    fn redeem(points: u64, pre_state: &[u8]) -> Response {
        let message = Message::Redeem {
            recipient: RECIPIENT,
            points,
        };
        handle(
            &deliver_authorized(participant(), pre_state, &message),
            message,
        )
    }

    #[test]
    fn a_redemption_records_the_points_and_credits_the_recipient() {
        let response = redeem(5, &earned(1));

        assert_eq!(
            points(&response),
            ParticipationState {
                points: [(PERIOD - 1, 3), (PERIOD, 4)].into(),
                redeemed: 6,
            }
        );
        let [sent] = response.sync_messages.as_slice() else {
            panic!("one message to the recipient")
        };
        let to = Actor::new(RECIPIENT, PROGRAM);
        assert_eq!(sent.to, to);
        assert_eq!(sent.grants, [to].into());
        assert!(sent.pda_seeds.is_empty());
        assert_eq!(
            borsh::from_slice::<Message>(&sent.message).unwrap(),
            Message::Credit { points: 5 }
        );
    }

    #[test]
    fn every_point_left_can_be_redeemed() {
        let response = redeem(7, &earned(0));
        assert_eq!(points(&response).redeemable(), 0);
    }

    #[test]
    #[should_panic(expected = "only 6 points are left to redeem")]
    fn redeeming_more_than_is_left_fails() {
        let _response = redeem(7, &earned(1));
    }

    #[test]
    #[should_panic(expected = "only 0 points are left to redeem")]
    fn a_participant_without_points_cannot_redeem() {
        let _response = redeem(1, &[]);
    }

    #[test]
    #[should_panic(expected = "a redemption moves at least one point")]
    fn redeeming_nothing_fails() {
        let _response = redeem(0, &earned(0));
    }

    #[test]
    #[should_panic(expected = "the participant account's owner must authorize the redemption")]
    fn an_unauthorized_redemption_fails() {
        let message = Message::Redeem {
            recipient: RECIPIENT,
            points: 1,
        };
        let _response = handle(&deliver(participant(), None, &earned(0), &message), message);
    }

    #[test]
    #[should_panic(expected = "a redemption is only called directly")]
    fn a_relayed_redemption_fails() {
        let message = Message::Redeem {
            recipient: RECIPIENT,
            points: 1,
        };
        let mut input = deliver_authorized(participant(), &earned(0), &message);
        input.from = Some(participant());
        let _response = handle(&input, message);
    }
}
