//! The voucher opening and the nullifier.

use crate::{
    Nullifier, VoucherCm, VoucherSecret,
    poseidon2::{self, Element},
    sha256,
};

/// Bedrock's domain tag for a reward voucher's commitment, read as a little-endian field element.
const REWARD_VOUCHER_TAG: &[u8] = b"REWARD_VOUCHER";
const NF_DOMAIN: &[u8] = b"LEZ/Participation/nf/v1\0";

/// Bedrock's opening: `Poseidon2(REWARD_VOUCHER, secret)` over BN254.
///
/// The same as Bedrock's `VoucherCm::from_secret`. `None` for a secret whose bytes aren't a
/// canonical field element, which must be refused: `x` and `x + p` would open the same commitment
/// under different nullifiers.
#[must_use]
pub fn voucher_commitment(secret: &VoucherSecret) -> Option<VoucherCm> {
    let secret = Element::from_le_bytes(&secret.0)?;
    let mut tag = [0; 32];
    tag[..REWARD_VOUCHER_TAG.len()].copy_from_slice(REWARD_VOUCHER_TAG);
    let tag = Element::from_le_bytes(&tag).expect("the tag is below the modulus");
    Some(VoucherCm(poseidon2::compress(tag, secret).to_le_bytes()))
}

/// SHA-256, not Poseidon2, so it doesn't depend on the opening; and a different domain from
/// Bedrock's own voucher nullifier, so a claim here can't be linked to the Bedrock reward claim.
#[must_use]
pub fn nullifier(secret: &VoucherSecret) -> Nullifier {
    Nullifier(sha256(&[NF_DOMAIN, &secret.0].concat()))
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;
    use ark_ff::{BigInt, PrimeField as _};
    use logos_blockchain_core::mantle::ops::leader_claim::{
        VoucherCm as BedrockCm, VoucherSecret as BedrockSecret,
    };

    use super::*;

    const SECRET: VoucherSecret = VoucherSecret([5; 32]);
    /// `voucher_commitment(SECRET)`, as Bedrock computes it.
    const PINNED_COMMITMENT: [u8; 32] = [
        224, 77, 20, 184, 179, 131, 153, 107, 114, 85, 109, 128, 102, 173, 136, 208, 205, 234, 142,
        31, 75, 36, 225, 93, 1, 150, 161, 39, 10, 138, 126, 5,
    ];

    /// The BN254 scalar modulus, little-endian.
    const MODULUS: [u8; 32] = [
        0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43, 0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8, 0x33,
        0x28, 0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e,
        0x64, 0x30,
    ];

    fn field_element(bytes: &[u8; 32]) -> Option<Fr> {
        let (limbs, _) = bytes.as_chunks::<8>();
        Fr::from_bigint(BigInt::new(std::array::from_fn(|i| {
            u64::from_le_bytes(limbs[i])
        })))
    }

    fn bedrock_commitment(secret: &VoucherSecret) -> [u8; 32] {
        let secret = BedrockSecret::from(field_element(&secret.0).unwrap());
        BedrockCm::from_secret(secret).to_bytes()
    }

    #[test]
    fn the_opening_matches_bedrock() {
        let secrets = [
            VoucherSecret([0; 32]),
            VoucherSecret([1; 32]),
            SECRET,
            VoucherSecret({
                let mut below = MODULUS;
                below[0] = 0;
                below
            }),
        ];
        for secret in secrets {
            assert_eq!(
                voucher_commitment(&secret).unwrap().0,
                bedrock_commitment(&secret),
                "{secret:?}"
            );
        }
    }

    #[test]
    fn the_opening_is_pinned() {
        assert_eq!(
            voucher_commitment(&SECRET).unwrap().0,
            bedrock_commitment(&SECRET)
        );
        assert_eq!(voucher_commitment(&SECRET).unwrap().0, PINNED_COMMITMENT);
    }

    #[test]
    fn a_secret_at_or_above_the_modulus_is_refused() {
        assert_eq!(voucher_commitment(&VoucherSecret(MODULUS)), None);
        assert_eq!(voucher_commitment(&VoucherSecret([0xff; 32])), None);
        let mut x_plus_p = MODULUS;
        x_plus_p[0] = 6;
        assert_eq!(voucher_commitment(&VoucherSecret(x_plus_p)), None);
    }

    #[test]
    fn the_nullifier_is_the_tagged_hash_of_the_secret() {
        assert_eq!(
            nullifier(&SECRET).0,
            [
                10, 70, 103, 33, 60, 71, 178, 67, 177, 210, 33, 109, 16, 160, 11, 17, 253, 165, 17,
                88, 33, 75, 63, 140, 171, 125, 163, 188, 208, 16, 182, 222,
            ]
        );
        assert_ne!(nullifier(&SECRET).0, voucher_commitment(&SECRET).unwrap().0);
    }
}
