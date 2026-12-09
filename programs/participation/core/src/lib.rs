//! Types, derivations and the Merkle tree shared by the participation program, the oracle and the
//! wallet.

use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};

pub mod actors;
pub mod merkle;
pub mod oracle;
pub mod poseidon2;
pub mod voucher;

pub const MAX_CLAIM_VOUCHERS: usize = 16;

pub type Period = u32;
pub type Points = u32;
pub type Signature = [u8; 64];
pub type MerkleIndex = u32;
pub type MerkleNode = [u8; 32];
/// 0 for a period's first publication; each fix adds one.
pub type Revision = u8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct VoucherSecret(pub [u8; 32]);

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
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PeriodState {
    pub period: Period,
    pub revision: Revision,
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Spent {
    pub period: Period,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ParticipationState {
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
        ];
        for (message, expected) in cases {
            assert_eq!(encode(&message), expected, "{message:?}");
            assert_eq!(borsh::from_slice::<Message>(&expected).unwrap(), message);
        }
    }

    #[test]
    fn state_round_trips_and_empty_state_is_absent() {
        let state = ParticipationState {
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
}
