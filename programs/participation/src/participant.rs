//! The participant actor: the user's private account, opening vouchers and crediting the points
//! to a public recipient in the same transaction.
//!
//! It can't tell whether it runs privately: a wallet must only send it `ProveClaim` in a
//! privacy-preserving transaction rooted at a private account, or the voucher secrets are public.

use std::collections::{BTreeMap, BTreeSet};

use lee_core::{
    account::{AccountId, Actor},
    program::{ReceiveInput, Response, SyncMessage},
    signing_key::SigningKeyState,
};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MAX_PEER_ID_LEN, MerkleIndex, MerkleNode, Message, Opening,
    ParticipationState, PeerId, Period, Points,
    actors::period_actor,
    decode, encode, merkle,
    voucher::{nullifier, voucher_commitment},
};

/// A `ProveClaim`'s fields.
pub struct Claim<'openings> {
    pub period: Period,
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
    pub openings: &'openings [Opening],
    pub recipient: AccountId,
    pub recipient_key: SigningKeyState,
    pub peer_id: PeerId,
}

/// Opens each voucher against the period's root and records a point per voucher, then sends the
/// period actor the nullifiers alone and credits the points to the recipient.
pub fn prove_claim(input: &ReceiveInput, claim: Claim<'_>) -> Response {
    let Claim {
        period,
        root,
        leaf_count,
        openings,
        recipient,
        recipient_key,
        peer_id,
    } = claim;
    assert!(input.from.is_none(), "a claim is only called directly");
    assert!(
        input.is_authorized(),
        "the participant account's owner must authorize the claim"
    );
    assert!(
        (1..=MAX_CLAIM_VOUCHERS).contains(&openings.len()),
        "a claim opens 1 to {MAX_CLAIM_VOUCHERS} vouchers"
    );
    assert!(
        (1..=MAX_PEER_ID_LEN).contains(&peer_id.0.len()),
        "a peer id is 1 to {MAX_PEER_ID_LEN} bytes"
    );
    assert_eq!(
        AccountId::for_initial_key(&recipient_key),
        Some(recipient),
        "the recipient must be the public account of its initial key"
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

    let mut state = match decode::<ParticipationState>(&input.pre_state) {
        Some(state) => {
            assert_eq!(
                state.peer_id, peer_id,
                "the participant claims for another peer"
            );
            state
        }
        None => ParticipationState {
            peer_id,
            points: BTreeMap::new(),
        },
    };
    let earned = Points::try_from(nullifiers.len()).expect("a claim's points fit in Points");
    let total = state.points.entry(period).or_default();
    *total = total.checked_add(earned).expect("points fit in Points");

    let program = input.receiver.program_account_id;
    let to = Actor::new(recipient, program);
    Response::set_state(encode(&state))
        .send(SyncMessage::new(
            period_actor(program, period),
            &Message::Claim {
                period,
                root,
                leaf_count,
                nullifiers: nullifiers.into_iter().collect(),
            },
        ))
        .send(
            SyncMessage::new(
                to,
                &Message::Credit {
                    period,
                    points: earned,
                },
            )
            .with_grants([to]),
        )
}

#[cfg(test)]
mod tests {
    use lee_core::signing_key::KeyType;
    use participation_core::{Nullifier, VoucherSecret, merkle::MerkleTree};

    use super::*;
    use crate::{
        handle,
        test_support::{PROGRAM, deliver, deliver_authorized, openings, secret, tree},
    };

    const PERIOD: Period = 3;
    const KEY: SigningKeyState = SigningKeyState {
        key_type: KeyType::Schnorr,
        key_commitment: [7; 32],
    };

    fn participant() -> Actor {
        Actor::new(AccountId::new([4; 32]), PROGRAM)
    }

    fn recipient() -> AccountId {
        AccountId::for_initial_key(&KEY).unwrap()
    }

    fn peer() -> PeerId {
        PeerId(vec![0, 36, 8, 1])
    }

    fn secrets() -> Vec<VoucherSecret> {
        (1..=5).map(secret).collect()
    }

    fn message(tree: &MerkleTree, openings: Vec<Opening>) -> Message {
        Message::ProveClaim {
            period: PERIOD,
            root: tree.root(),
            leaf_count: tree.leaf_count(),
            openings,
            recipient: recipient(),
            recipient_key: KEY,
            peer_id: peer(),
        }
    }

    fn prove_message(message: Message, pre_state: &[u8]) -> Response {
        handle(
            &deliver_authorized(participant(), pre_state, &message),
            message,
        )
    }

    fn prove(tree: &MerkleTree, openings: Vec<Opening>, pre_state: &[u8]) -> Response {
        prove_message(message(tree, openings), pre_state)
    }

    fn recorded(response: &Response) -> ParticipationState {
        decode(
            response
                .post_state
                .as_ref()
                .expect("the participant is written"),
        )
        .unwrap()
    }

    fn earlier(peer_id: PeerId) -> Vec<u8> {
        encode(&ParticipationState {
            peer_id,
            points: [(PERIOD - 1, 7)].into(),
        })
    }

    #[test]
    fn a_claim_records_its_points_sends_only_nullifiers_and_credits_the_recipient() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let response = prove(&tree, openings(&tree, &secrets, &[0, 3, 4]), &[]);

        assert_eq!(
            recorded(&response),
            ParticipationState {
                peer_id: peer(),
                points: [(PERIOD, 3)].into(),
            }
        );
        let [claim, credit] = response.sync_messages.as_slice() else {
            panic!("a message to the period actor, then one to the recipient")
        };
        assert_eq!(claim.to, period_actor(PROGRAM, PERIOD));
        let mut expected: Vec<Nullifier> =
            [0, 3, 4].iter().map(|&i| nullifier(&secrets[i])).collect();
        expected.sort();
        assert_eq!(
            borsh::from_slice::<Message>(&claim.message).unwrap(),
            Message::Claim {
                period: PERIOD,
                root: tree.root(),
                leaf_count: tree.leaf_count(),
                nullifiers: expected,
            }
        );
        let to = Actor::new(recipient(), PROGRAM);
        assert_eq!(credit.to, to);
        assert_eq!(credit.grants, [to].into());
        assert!(credit.pda_seeds.is_empty());
        assert_eq!(
            borsh::from_slice::<Message>(&credit.message).unwrap(),
            Message::Credit {
                period: PERIOD,
                points: 3,
            }
        );
    }

    #[test]
    fn claims_in_different_periods_keep_separate_totals() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let response = prove(&tree, openings(&tree, &secrets, &[1]), &earlier(peer()));
        assert_eq!(
            recorded(&response).points,
            [(PERIOD - 1, 7), (PERIOD, 1)].into()
        );
    }

    #[test]
    #[should_panic(expected = "the participant claims for another peer")]
    fn a_claim_for_another_peer_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let _response = prove(
            &tree,
            openings(&tree, &secrets, &[1]),
            &earlier(PeerId(vec![9])),
        );
    }

    fn with_peer(peer_id: PeerId) -> Response {
        let secrets = secrets();
        let tree = tree(&secrets);
        let Message::ProveClaim {
            period,
            root,
            leaf_count,
            openings,
            recipient,
            recipient_key,
            ..
        } = message(&tree, openings(&tree, &secrets, &[0]))
        else {
            unreachable!()
        };
        prove_message(
            Message::ProveClaim {
                period,
                root,
                leaf_count,
                openings,
                recipient,
                recipient_key,
                peer_id,
            },
            &[],
        )
    }

    #[test]
    fn a_peer_id_of_the_longest_length_is_recorded() {
        let longest = PeerId(vec![1; MAX_PEER_ID_LEN]);
        assert_eq!(recorded(&with_peer(longest.clone())).peer_id, longest);
    }

    #[test]
    #[should_panic(expected = "a peer id is 1 to 64 bytes")]
    fn an_empty_peer_id_fails() {
        let _response = with_peer(PeerId(Vec::new()));
    }

    #[test]
    #[should_panic(expected = "a peer id is 1 to 64 bytes")]
    fn an_overlong_peer_id_fails() {
        let _response = with_peer(PeerId(vec![1; MAX_PEER_ID_LEN + 1]));
    }

    #[test]
    #[should_panic(expected = "the recipient must be the public account of its initial key")]
    fn a_recipient_other_than_its_keys_account_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let Message::ProveClaim {
            period,
            root,
            leaf_count,
            openings,
            recipient_key,
            peer_id,
            ..
        } = message(&tree, openings(&tree, &secrets, &[0]))
        else {
            unreachable!()
        };
        let _response = prove_message(
            Message::ProveClaim {
                period,
                root,
                leaf_count,
                openings,
                recipient: AccountId::new([7; 32]),
                recipient_key,
                peer_id,
            },
            &[],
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
            peer_id: peer(),
            points: [(PERIOD, Points::MAX)].into(),
        };
        let _response = prove(&tree, openings(&tree, &secrets, &[0]), &encode(&full));
    }

    #[test]
    #[should_panic(expected = "the participant account's owner must authorize the claim")]
    fn an_unauthorized_claim_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let message = message(&tree, openings(&tree, &secrets, &[0]));
        let _response = handle(&deliver(participant(), None, &[], &message), message);
    }

    #[test]
    #[should_panic(expected = "a claim is only called directly")]
    fn a_relayed_claim_fails() {
        let secrets = secrets();
        let tree = tree(&secrets);
        let message = message(&tree, openings(&tree, &secrets, &[0]));
        let mut input = deliver_authorized(participant(), &[], &message);
        input.from = Some(participant());
        let _response = handle(&input, message);
    }
}
