//! A node's vouchers, found from its voucher master key.
//!
//! Bedrock derives the node's `index`-th voucher secret as `Poseidon2_digest([master_key, index])`
//! (its wallet's `UnsafeVoucherOperator`), and puts the voucher's commitment in the block it
//! proposes. The index is a counter, bumped for each proposal, failed ones included, so it isn't
//! known from the chain. But a node can't have issued more vouchers than the chain has blocks, plus
//! the ones it burnt on proposals that didn't make it: deriving every index below the chain's
//! height plus [`LOOKAHEAD`] finds them all. Indices grow with the chain, so a caller whose
//! vouchers below some index are all in closed periods can start deriving there.

use std::{collections::BTreeMap, fmt, ops::Range, str::FromStr};

use anyhow::{Context as _, Result, ensure};
use ark_bn254::Fr;
use ark_ff::{BigInteger as _, PrimeField as _};
use logos_blockchain_poseidon2::{Digest as _, Poseidon2Bn254Hasher};
use participation_core::{MerkleIndex, VoucherCm, VoucherSecret, voucher::voucher_commitment};

/// How far past the chain's height to derive: Bedrock's own wallet looks this far ahead of its
/// counter to recognise its vouchers, so the indices burnt on failed proposals stay within it.
pub const LOOKAHEAD: u64 = 1024;

/// A node's voucher master key: the `!Zk` key that `wallet.voucher_master_key_id` names in its
/// keystore. Its `Debug` doesn't print it.
#[derive(Clone)]
pub struct MasterKey(Fr);

impl MasterKey {
    /// The secret of the node's `index`-th voucher.
    #[must_use]
    pub fn secret(&self, index: u64) -> VoucherSecret {
        let secret = Poseidon2Bn254Hasher::digest(&[self.0, Fr::from(index)]);
        let mut bytes = [0; 32];
        bytes.copy_from_slice(&secret.into_bigint().to_bytes_le());
        VoucherSecret(bytes)
    }

    /// The key's first voucher commitment: names the key without giving it away.
    #[must_use]
    pub fn id(&self) -> VoucherCm {
        voucher_commitment(&self.secret(0))
            .expect("a digest is a canonical field element, so its commitment exists")
    }

    /// The commitments of the vouchers at `indices`, with their secrets.
    #[must_use]
    pub fn derive(&self, indices: Range<u64>) -> Vouchers {
        let by_cm = indices
            .map(|index| {
                let secret = self.secret(index);
                let cm = voucher_commitment(&secret)
                    .expect("a digest is a canonical field element, so its commitment exists");
                (cm, (index, secret))
            })
            .collect();
        Vouchers { by_cm }
    }

    /// Every voucher from index `from` the node can have issued on a chain `height` blocks high.
    #[must_use]
    pub fn derive_for_height(&self, from: u64, height: u64) -> Vouchers {
        self.derive(from..height.saturating_add(LOOKAHEAD))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

/// Reads the key as the keystore holds it: 32 little-endian bytes in hex, with or without the
/// `!Zk` tag and a `0x` prefix, as pasted from the keystore line.
impl FromStr for MasterKey {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        let text = text.strip_prefix("!Zk").unwrap_or(text).trim();
        let text = text.strip_prefix("0x").unwrap_or(text);
        let bytes: [u8; 32] = hex::decode(text)
            .context("the voucher master key is not hex")?
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                anyhow::anyhow!("the voucher master key is {} bytes, not 32", bytes.len())
            })?;
        let key = Fr::from_le_bytes_mod_order(&bytes);
        ensure!(
            key.into_bigint().to_bytes_le() == bytes,
            "the voucher master key is not a field element"
        );
        Ok(Self(key))
    }
}

/// Derived vouchers, looked up by commitment.
#[derive(Debug, Default)]
pub struct Vouchers {
    by_cm: BTreeMap<VoucherCm, (u64, VoucherSecret)>,
}

impl Vouchers {
    #[must_use]
    pub fn secret(&self, cm: &VoucherCm) -> Option<&VoucherSecret> {
        self.by_cm.get(cm).map(|(_, secret)| secret)
    }

    /// The index the voucher of `cm` was derived at.
    #[must_use]
    pub fn index_of(&self, cm: &VoucherCm) -> Option<u64> {
        self.by_cm.get(cm).map(|(index, _)| *index)
    }

    /// The leaves of a period's `leaves` that are these vouchers, with their secrets.
    #[must_use]
    pub fn find_in(&self, leaves: &[VoucherCm]) -> Vec<(MerkleIndex, VoucherSecret)> {
        (0..)
            .zip(leaves)
            .filter_map(|(index, cm)| self.secret(cm).map(|secret| (index, *secret)))
            .collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_cm.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_cm.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BARE: &str = "6c645cd4636d9c4c36a37a9aeabcaa3300000000000000000000000000000000";
    /// The test node's master key, as its config holds it.
    const PASTED: &str = "!Zk 6c645cd4636d9c4c36a37a9aeabcaa3300000000000000000000000000000000";

    #[test]
    fn reads_the_key_as_the_keystore_writes_it() {
        let key: MasterKey = PASTED.parse().unwrap();
        let bare: MasterKey = BARE.parse().unwrap();
        let prefixed: MasterKey = format!(" 0x{BARE} \n").parse().unwrap();
        assert_eq!(key.0, bare.0);
        assert_eq!(key.0, prefixed.0);
        assert_eq!(format!("{key:?}"), "MasterKey(..)");
    }

    #[test]
    fn refuses_what_is_not_a_key() {
        assert!("6c64".parse::<MasterKey>().is_err());
        assert!("zz".repeat(32).parse::<MasterKey>().is_err());
        // The modulus itself is 32 bytes but not a field element.
        let modulus = hex::encode(Fr::MODULUS.to_bytes_le());
        assert!(modulus.parse::<MasterKey>().is_err());
    }

    /// Bedrock's derivation, `digest([master_key, index])`, and its commitment, against ours
    /// through our byte encoding. The e2e test checks it against the node's real blocks.
    #[test]
    fn derives_what_bedrock_derives() {
        use logos_blockchain_core::mantle::ops::leader_claim::{
            VoucherCm as BedrockCm, VoucherSecret as BedrockSecret,
        };

        let key: MasterKey = PASTED.parse().unwrap();
        for index in [0, 1, 7, 1_000_000] {
            let bedrock = Poseidon2Bn254Hasher::digest(&[key.0, Fr::from(index)]);
            let cm = BedrockCm::from_secret(BedrockSecret::from(bedrock));
            let secret = key.secret(index);
            assert_eq!(
                voucher_commitment(&secret).unwrap().0,
                cm.to_bytes(),
                "index {index}"
            );
        }
    }

    #[test]
    fn finds_its_vouchers_among_a_periods_leaves() {
        let key: MasterKey = PASTED.parse().unwrap();
        let other: MasterKey = format!("{:0<64}", "02").parse().unwrap();
        let mine = [3, 9].map(|index| voucher_commitment(&key.secret(index)).unwrap());
        let theirs = voucher_commitment(&other.secret(3)).unwrap();
        let leaves = [theirs, mine[0], theirs, mine[1]];

        let found = key.derive_for_height(0, 5).find_in(&leaves);
        assert_eq!(found, [(1, key.secret(3)), (3, key.secret(9))]);
        assert_eq!(key.derive_for_height(0, 5).index_of(&mine[1]), Some(9));
        // Past the height and the lookahead, an index isn't derived.
        let far = voucher_commitment(&key.secret(5 + LOOKAHEAD)).unwrap();
        assert!(key.derive_for_height(0, 5).find_in(&[far]).is_empty());
        // Nor below where derivation starts.
        assert_eq!(
            key.derive_for_height(4, 5).find_in(&leaves),
            [(3, key.secret(9))]
        );
    }
}
