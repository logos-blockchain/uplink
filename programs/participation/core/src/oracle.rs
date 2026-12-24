//! What the oracle signs, and its verification.

use borsh::BorshSerialize;
use lee_core::account::AccountId;

use crate::{Period, Published, Revision, Signature, encode};

const PUBLICATION_DOMAIN: &[u8] = b"Participation/Publication/v1\0";

/// The oracle's Ed25519 public key: for now the key of the development seed `[1; 32]`.
pub const ORACLE_PUBLIC_KEY: [u8; 32] = [
    138, 136, 227, 221, 116, 9, 241, 149, 253, 82, 219, 45, 60, 186, 93, 114, 202, 103, 9, 191, 29,
    148, 18, 27, 243, 116, 136, 1, 180, 15, 111, 92,
];

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize)]
pub struct Publication {
    pub program: AccountId,
    pub period: Period,
    pub revision: Revision,
    pub published: Published,
}

/// `PUBLICATION_DOMAIN ‖ borsh(publication)`: what the oracle signs.
#[must_use]
pub fn publication_message(publication: &Publication) -> Vec<u8> {
    [PUBLICATION_DOMAIN, &encode(publication)].concat()
}

#[must_use]
pub fn verify_publication(publication: &Publication, signature: &Signature) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(&ORACLE_PUBLIC_KEY).is_ok_and(|key| {
        key.verify_strict(
            &publication_message(publication),
            &ed25519_dalek::Signature::from_bytes(signature),
        )
        .is_ok()
    })
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    const DEV_SEED: [u8; 32] = [1; 32];
    const PUBLISHED: Published = Published {
        root: [7; 32],
        leaf_count: 10,
        last_slot: 500,
        window: 600,
    };

    fn publication() -> Publication {
        Publication {
            program: AccountId::new([9; 32]),
            period: 3,
            revision: 1,
            published: PUBLISHED,
        }
    }

    fn sign(key: &SigningKey, publication: &Publication) -> Signature {
        key.sign(&publication_message(publication)).to_bytes()
    }

    #[test]
    fn the_oracle_key_is_the_development_seed_key() {
        assert_eq!(
            SigningKey::from_bytes(&DEV_SEED).verifying_key().to_bytes(),
            ORACLE_PUBLIC_KEY
        );
    }

    #[test]
    fn the_signed_message_is_the_tagged_encoding() {
        let expected: Vec<u8> = [
            PUBLICATION_DOMAIN,
            &[9; 32],
            &3_u32.to_le_bytes(),
            &[1],
            &[7; 32],
            &10_u32.to_le_bytes(),
            &500_u64.to_le_bytes(),
            &600_u64.to_le_bytes(),
        ]
        .concat();
        assert_eq!(publication_message(&publication()), expected);
    }

    #[test]
    fn a_signature_covers_every_field() {
        let key = SigningKey::from_bytes(&DEV_SEED);
        let signature = sign(&key, &publication());
        assert!(verify_publication(&publication(), &signature));

        let changed = [
            Publication {
                program: AccountId::new([1; 32]),
                ..publication()
            },
            Publication {
                period: 4,
                ..publication()
            },
            Publication {
                revision: 2,
                ..publication()
            },
            Publication {
                published: Published {
                    root: [8; 32],
                    ..PUBLISHED
                },
                ..publication()
            },
            Publication {
                published: Published {
                    leaf_count: 11,
                    ..PUBLISHED
                },
                ..publication()
            },
            Publication {
                published: Published {
                    last_slot: 501,
                    ..PUBLISHED
                },
                ..publication()
            },
            Publication {
                published: Published {
                    window: 601,
                    ..PUBLISHED
                },
                ..publication()
            },
        ];
        for other in changed {
            assert!(!verify_publication(&other, &signature), "{other:?}");
        }
    }

    #[test]
    fn another_key_or_a_malformed_signature_fails() {
        let other = SigningKey::from_bytes(&[2; 32]);
        assert!(!verify_publication(
            &publication(),
            &sign(&other, &publication())
        ));
        assert!(!verify_publication(&publication(), &[0; 64]));
        assert!(!verify_publication(&publication(), &[0xff; 64]));
    }
}
