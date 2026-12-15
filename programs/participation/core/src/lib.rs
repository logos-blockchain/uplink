//! Types, derivations and the Merkle tree shared by the participation program, the oracle and the
//! wallet.

use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::account::AccountId;

pub mod actors;
pub mod merkle;
pub mod oracle;
pub mod poseidon2;
pub mod voucher;

pub const MAX_CLAIM_VOUCHERS: usize = 16;
/// The periods a period's vouchers can be claimed in: period k's during k + 1 and k + 2.
///
/// Periods are published after they end, so k's claims open when k is published and close when
/// k + `CLAIM_PERIODS` - 1 is.
pub const CLAIM_PERIODS: Period = 3;
/// The first period: the only one published without its predecessor.
pub const FIRST_PERIOD: Period = 0;

pub type Period = u32;
pub type Points = u32;
pub type Signature = [u8; 64];
pub type MerkleIndex = u32;
pub type MerkleNode = [u8; 32];
/// 0 for a period's first publication; each fix adds one.
pub type Revision = u8;

#[derive(Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct VoucherSecret(pub [u8; 32]);

impl core::fmt::Debug for VoucherSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VoucherSecret(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct VoucherCm(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct Nullifier(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct MerklePath {
    pub index: MerkleIndex,
    pub siblings: Vec<MerkleNode>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Opening {
    pub secret: VoucherSecret,
    pub path: MerklePath,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    /// Anyone → period, signed by the oracle key.
    Publish {
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        signature: Signature,
    },
    /// Wallet → participant, as a private root call.
    ProveClaim {
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        openings: Vec<Opening>,
    },
    /// Participant → period, crossing to public.
    Claim {
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        nullifiers: Vec<Nullifier>,
    },
    /// Period → nullifier.
    Spend { period: Period },
    /// Period → its predecessor, on its first publication: refused unless the predecessor is
    /// published, so periods are published in order.
    ConfirmPublished { period: Period },
    /// Period → the period whose claims its first publication closes.
    Close { period: Period },
    /// Wallet → participant, as a private root call.
    Redeem { recipient: AccountId, points: u64 },
    /// Participant → the recipient's actor, crossing to public, carrying the recipient's grant.
    Credit { points: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PeriodState {
    pub period: Period,
    pub revision: Revision,
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
    /// Set when the period `CLAIM_PERIODS` - 1 later is first published: no more claims or fixes.
    pub closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Spent {
    pub period: Period,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ParticipationState {
    pub points: BTreeMap<Period, Points>,
    /// Points redeemed to public accounts, out of every period's.
    pub redeemed: u64,
}

impl ParticipationState {
    /// Points earned and not yet redeemed.
    #[must_use]
    pub fn redeemable(&self) -> u64 {
        self.points
            .values()
            .map(|&points| u64::from(points))
            .sum::<u64>()
            .saturating_sub(self.redeemed)
    }
}

/// The points redeemed to a public account, as its actor's state.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PublicPoints {
    pub points: u64,
}

/// Decodes an actor's state; `None` when empty. Panics on state that doesn't decode exactly.
#[must_use]
pub fn decode<T: BorshDeserialize>(state: &[u8]) -> Option<T> {
    (!state.is_empty()).then(|| borsh::from_slice(state).expect("actor state must decode exactly"))
}

#[must_use]
pub fn encode<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("borsh serialization is infallible")
}

/// The period before `period`, which must be published first; `None` for the first period.
#[must_use]
pub fn predecessor(period: Period) -> Option<Period> {
    (period > FIRST_PERIOD).then(|| period.saturating_sub(1))
}

/// The period whose claims `period`'s first publication closes, if any.
#[must_use]
pub fn closed_by(period: Period) -> Option<Period> {
    let back = CLAIM_PERIODS.saturating_sub(1);
    period
        .checked_sub(FIRST_PERIOD.saturating_add(back))
        .map(|offset| offset.saturating_add(FIRST_PERIOD))
}

#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use risc0_zkvm::sha::{Impl, Sha256 as _};

    Impl::hash_bytes(bytes)
        .as_bytes()
        .try_into()
        .expect("SHA-256 output is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(variant: u8, parts: &[&[u8]]) -> Vec<u8> {
        let mut bytes = vec![variant];
        for part in parts {
            bytes.extend_from_slice(part);
        }
        bytes
    }

    #[test]
    fn each_message_has_a_fixed_layout() {
        let path = MerklePath {
            index: 2,
            siblings: vec![[8; 32]],
        };
        let cases = [
            (
                Message::Publish {
                    period: 3,
                    root: [7; 32],
                    leaf_count: 10,
                    signature: [4; 64],
                },
                layout(
                    0,
                    &[
                        &3_u32.to_le_bytes(),
                        &[7; 32],
                        &10_u32.to_le_bytes(),
                        &[4; 64],
                    ],
                ),
            ),
            (
                Message::ProveClaim {
                    period: 3,
                    root: [7; 32],
                    leaf_count: 10,
                    openings: vec![Opening {
                        secret: VoucherSecret([5; 32]),
                        path,
                    }],
                },
                layout(
                    1,
                    &[
                        &3_u32.to_le_bytes(),
                        &[7; 32],
                        &10_u32.to_le_bytes(),
                        &1_u32.to_le_bytes(),
                        &[5; 32],
                        &2_u32.to_le_bytes(),
                        &1_u32.to_le_bytes(),
                        &[8; 32],
                    ],
                ),
            ),
            (
                Message::Claim {
                    period: 3,
                    root: [7; 32],
                    leaf_count: 10,
                    nullifiers: vec![Nullifier([6; 32])],
                },
                layout(
                    2,
                    &[
                        &3_u32.to_le_bytes(),
                        &[7; 32],
                        &10_u32.to_le_bytes(),
                        &1_u32.to_le_bytes(),
                        &[6; 32],
                    ],
                ),
            ),
            (
                Message::Spend { period: 3 },
                layout(3, &[&3_u32.to_le_bytes()]),
            ),
            (
                Message::ConfirmPublished { period: 3 },
                layout(4, &[&3_u32.to_le_bytes()]),
            ),
            (
                Message::Close { period: 3 },
                layout(5, &[&3_u32.to_le_bytes()]),
            ),
            (
                Message::Redeem {
                    recipient: AccountId::new([2; 32]),
                    points: 9,
                },
                layout(6, &[&[2; 32], &9_u64.to_le_bytes()]),
            ),
            (
                Message::Credit { points: 9 },
                layout(7, &[&9_u64.to_le_bytes()]),
            ),
        ];
        for (message, expected) in cases {
            assert_eq!(encode(&message), expected, "{message:?}");
            assert_eq!(borsh::from_slice::<Message>(&expected).unwrap(), message);
        }
    }

    #[test]
    fn a_secret_never_prints() {
        let opening = Opening {
            secret: VoucherSecret([5; 32]),
            path: MerklePath {
                index: 0,
                siblings: Vec::new(),
            },
        };
        assert_eq!(
            format!("{opening:?}"),
            "Opening { secret: VoucherSecret(..), path: MerklePath { index: 0, siblings: [] } }"
        );
    }

    #[test]
    fn state_round_trips_and_empty_state_is_absent() {
        let state = ParticipationState {
            points: BTreeMap::from([(1, 4), (3, 2)]),
            redeemed: 5,
        };
        assert_eq!(decode::<ParticipationState>(&encode(&state)), Some(state));
        assert_eq!(decode::<ParticipationState>(&[]), None);
    }

    #[test]
    fn redeemable_points_are_every_periods_less_those_redeemed() {
        let state = ParticipationState {
            points: BTreeMap::from([(1, 4), (3, Points::MAX)]),
            redeemed: 5,
        };
        assert_eq!(state.redeemable(), u64::from(Points::MAX) - 1);
        assert_eq!(ParticipationState::default().redeemable(), 0);
    }

    #[test]
    #[should_panic(expected = "actor state must decode exactly")]
    fn state_with_trailing_bytes_is_refused() {
        let mut bytes = encode(&Spent { period: 3 });
        bytes.push(0);
        let _state: Option<Spent> = decode(&bytes);
    }

    #[test]
    #[should_panic(expected = "actor state must decode exactly")]
    fn corrupted_state_is_refused() {
        let _state: Option<PeriodState> = decode(&[1, 2, 3]);
    }

    #[test]
    fn periods_follow_their_predecessor_and_close_the_one_two_back() {
        assert_eq!(predecessor(FIRST_PERIOD), None);
        assert_eq!(predecessor(1), Some(0));
        assert_eq!(predecessor(7), Some(6));
        assert_eq!(closed_by(0), None);
        assert_eq!(closed_by(1), None);
        assert_eq!(closed_by(2), Some(0));
        assert_eq!(closed_by(7), Some(5));
    }
}
