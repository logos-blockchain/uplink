//! The voucher opening and the nullifier.

use crate::{Nullifier, VoucherCm, VoucherSecret, sha256};

const TOY_VOUCHER_DOMAIN: &[u8] = b"Participation/ToyVoucher/v1\0";
const NF_DOMAIN: &[u8] = b"LEZ/Participation/nf/v1\0";

/// Toy: `SHA256(tag ‖ secret)`. The real opening is `Poseidon2(REWARD_VOUCHER, secret)`, and must
/// first reject a secret that isn't a canonical BN254 field element.
#[must_use]
pub fn voucher_commitment(secret: &VoucherSecret) -> VoucherCm {
    VoucherCm(sha256(&[TOY_VOUCHER_DOMAIN, &secret.0].concat()))
}

#[must_use]
pub fn nullifier(secret: &VoucherSecret) -> Nullifier {
    Nullifier(sha256(&[NF_DOMAIN, &secret.0].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: VoucherSecret = VoucherSecret([5; 32]);

    #[test]
    fn the_commitment_is_the_tagged_hash_of_the_secret() {
        assert_eq!(
            voucher_commitment(&SECRET).0,
            [
                234, 84, 29, 114, 149, 136, 135, 145, 41, 33, 135, 103, 77, 96, 232, 7, 94, 203,
                198, 24, 63, 88, 168, 205, 112, 31, 246, 151, 243, 213, 1, 213,
            ]
        );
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
        assert_ne!(nullifier(&SECRET).0, voucher_commitment(&SECRET).0);
    }
}
