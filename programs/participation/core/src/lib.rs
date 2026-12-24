//! Types, derivations and the Merkle tree shared by the participation program, the oracle and the
//! wallet.

use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{account::AccountId, signing_key::SigningKeyState};

pub mod actors;
pub mod merkle;
pub mod oracle;
pub mod poseidon2;
pub mod voucher;

pub const MAX_CLAIM_VOUCHERS: usize = 16;
pub const MAX_PEER_ID_LEN: usize = 64;
/// The first period: the only one published without its predecessor.
pub const FIRST_PERIOD: Period = 0;
/// A period's LEZ blocks: about 2 weeks at 10 s blocks.
pub const PERIOD_BLOCKS: Height = 120_960;
/// How long claims stay open past a period's length: about 2 days of LEZ blocks.
pub const GRACE_BLOCKS: Height = 17_280;

pub type Period = u32;
/// A LEZ block ID, as the clock program reads it.
pub type Height = u64;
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

/// A Bedrock node's libp2p peer id, as its operator declares it: never checked.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct PeerId(pub Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    /// Anyone → period, signed by the oracle key.
    Publish {
        period: Period,
        published: Published,
        signature: Signature,
    },
    /// Wallet → participant, as a private root call. `recipient` must be the public account whose
    /// initial key is `recipient_key`, and must sign.
    ProveClaim {
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        openings: Vec<Opening>,
        recipient: AccountId,
        recipient_key: SigningKeyState,
        peer_id: PeerId,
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
    /// Participant → the recipient's actor, crossing to public, carrying the recipient's grant.
    Credit { period: Period, points: Points },
}

/// What a publication puts on chain for a period, all of it signed by the oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Published {
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
    /// The slot of the last Bedrock block the tree takes vouchers from: the next period's start
    /// after it.
    pub last_slot: u64,
    /// How many LEZ blocks claims stay open from the publication.
    pub window: Height,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PeriodState {
    pub period: Period,
    pub revision: Revision,
    pub published: Published,
    /// The clock when the current revision was published: `None` only until the clock answers,
    /// within the publishing transaction.
    pub published_at: Option<Height>,
}

impl PeriodState {
    /// The first block that takes no more claims or fixes.
    #[must_use]
    pub fn closes_at(&self) -> Option<Height> {
        self.published_at?.checked_add(self.published.window)
    }

    /// Whether a claim or fix can land in `block`.
    #[must_use]
    pub fn open_in(&self, block: Height) -> bool {
        self.closes_at().is_some_and(|closes_at| block < closes_at)
    }
}

/// How LEZ blocks are cut into periods from the program's launch, and how long claims stay open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Periods {
    pub period_blocks: Height,
    pub grace_blocks: Height,
}

impl Periods {
    pub const DEFAULT: Self = Self {
        period_blocks: PERIOD_BLOCKS,
        grace_blocks: GRACE_BLOCKS,
    };

    /// The blocks from the launch to `period`'s first.
    #[must_use]
    pub fn start_height(&self, period: Period) -> Option<Height> {
        u64::from(period.checked_sub(FIRST_PERIOD)?).checked_mul(self.period_blocks)
    }

    /// The blocks from the launch to the block after `period`'s last.
    #[must_use]
    pub fn end_height(&self, period: Period) -> Option<Height> {
        self.start_height(period)?.checked_add(self.period_blocks)
    }

    /// How long claims stay open from a publication: a period and the grace.
    #[must_use]
    pub const fn window(&self) -> Option<Height> {
        self.period_blocks.checked_add(self.grace_blocks)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Spent {
    pub period: Period,
}

/// The participant's private record: the node it claims for, and its points per period.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ParticipationState {
    pub peer_id: PeerId,
    pub points: BTreeMap<Period, Points>,
}

/// The points credited to a public account per period, as its actor's state.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PublicPoints {
    pub points: BTreeMap<Period, Points>,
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
    use lee_core::signing_key::KeyType;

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
        let key = SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: [3; 32],
        };
        let cases = [
            (
                Message::Publish {
                    period: 3,
                    published: Published {
                        root: [7; 32],
                        leaf_count: 10,
                        last_slot: 500,
                        window: 600,
                    },
                    signature: [4; 64],
                },
                layout(
                    0,
                    &[
                        &3_u32.to_le_bytes(),
                        &[7; 32],
                        &10_u32.to_le_bytes(),
                        &500_u64.to_le_bytes(),
                        &600_u64.to_le_bytes(),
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
                    recipient: AccountId::new([2; 32]),
                    recipient_key: key,
                    peer_id: PeerId(vec![1, 2]),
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
                        &[2; 32],
                        &[0],
                        &[3; 32],
                        &2_u32.to_le_bytes(),
                        &[1, 2],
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
                Message::Credit {
                    period: 3,
                    points: 9,
                },
                layout(5, &[&3_u32.to_le_bytes(), &9_u32.to_le_bytes()]),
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
            peer_id: PeerId(vec![1, 2, 3]),
            points: BTreeMap::from([(1, 4), (3, 2)]),
        };
        assert_eq!(decode::<ParticipationState>(&encode(&state)), Some(state));
        assert_eq!(decode::<ParticipationState>(&[]), None);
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
    fn periods_follow_their_predecessor() {
        assert_eq!(predecessor(FIRST_PERIOD), None);
        assert_eq!(predecessor(1), Some(0));
        assert_eq!(predecessor(7), Some(6));
    }

    #[test]
    fn periods_are_runs_of_blocks_and_stay_open_a_period_and_the_grace() {
        let periods = Periods {
            period_blocks: 10,
            grace_blocks: 2,
        };
        assert_eq!(periods.start_height(0), Some(0));
        assert_eq!(periods.end_height(0), Some(10));
        assert_eq!(periods.start_height(3), Some(30));
        assert_eq!(periods.end_height(3), Some(40));
        assert_eq!(periods.window(), Some(12));
        assert_eq!(
            Periods::DEFAULT.window(),
            Some(PERIOD_BLOCKS + GRACE_BLOCKS)
        );
    }

    #[test]
    fn a_period_closes_its_window_after_its_publication() {
        let mut state = PeriodState {
            period: 3,
            revision: 0,
            published: Published {
                root: [7; 32],
                leaf_count: 10,
                last_slot: 500,
                window: 12,
            },
            published_at: None,
        };
        assert_eq!(state.closes_at(), None);
        assert!(!state.open_in(0));
        state.published_at = Some(41);
        assert_eq!(state.closes_at(), Some(53));
        assert!(state.open_in(52));
        assert!(!state.open_in(53));
        state.published_at = Some(Height::MAX);
        assert_eq!(state.closes_at(), None);
    }
}
