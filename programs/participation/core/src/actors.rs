//! The program's PDA seeds and actor addresses.

use lee_core::{
    account::{AccountId, Actor},
    program::PdaSeed,
};

use crate::{Nullifier, Period, sha256};

const PERIOD_DOMAIN: &[u8] = b"Participation/Period/v1\0";
const NULLIFIER_SEED_DOMAIN: &[u8] = b"Participation/Nullifier/v1\0";

#[must_use]
pub fn period_seed(period: Period) -> PdaSeed {
    PdaSeed::new(sha256(&[PERIOD_DOMAIN, &period.to_le_bytes()].concat()))
}

#[must_use]
pub fn period_actor(program: AccountId, period: Period) -> Actor {
    Actor::new(
        AccountId::for_public_pda(&program, &period_seed(period)),
        program,
    )
}

#[must_use]
pub fn nullifier_seed(nf: &Nullifier) -> PdaSeed {
    PdaSeed::new(sha256(&[NULLIFIER_SEED_DOMAIN, &nf.0].concat()))
}

#[must_use]
pub fn nullifier_actor(program: AccountId, nf: &Nullifier) -> Actor {
    Actor::new(
        AccountId::for_public_pda(&program, &nullifier_seed(nf)),
        program,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: AccountId = AccountId::new([9; 32]);
    const NF: Nullifier = Nullifier([6; 32]);

    #[test]
    fn the_period_actor_is_the_program_pda_of_the_tagged_period() {
        assert_eq!(
            period_seed(3).as_bytes(),
            &[
                140, 229, 10, 143, 82, 145, 140, 221, 137, 24, 74, 175, 171, 169, 190, 19, 31, 170,
                86, 91, 25, 187, 66, 194, 180, 42, 235, 111, 40, 211, 81, 40,
            ]
        );
        assert_eq!(
            period_actor(PROGRAM, 3).account_id.value(),
            &[
                254, 81, 196, 100, 1, 102, 118, 13, 152, 58, 182, 190, 179, 62, 92, 221, 236, 218,
                168, 122, 73, 43, 137, 203, 112, 108, 118, 221, 241, 252, 216, 154,
            ]
        );
        assert_eq!(period_actor(PROGRAM, 3).program_account_id, PROGRAM);
        assert_ne!(period_actor(PROGRAM, 4), period_actor(PROGRAM, 3));
        assert_ne!(
            period_actor(AccountId::new([1; 32]), 3).account_id,
            period_actor(PROGRAM, 3).account_id
        );
    }

    #[test]
    fn the_nullifier_actor_is_the_program_pda_of_the_tagged_nullifier() {
        assert_eq!(
            nullifier_seed(&NF).as_bytes(),
            &[
                123, 104, 84, 52, 16, 222, 33, 224, 178, 5, 204, 33, 166, 29, 188, 219, 2, 232, 42,
                15, 10, 167, 0, 147, 237, 91, 173, 138, 51, 231, 51, 71,
            ]
        );
        assert_eq!(
            nullifier_actor(PROGRAM, &NF).account_id.value(),
            &[
                153, 9, 90, 82, 137, 218, 215, 186, 220, 48, 46, 19, 19, 34, 49, 102, 128, 192,
                143, 85, 6, 217, 45, 200, 218, 169, 90, 19, 190, 114, 164, 32,
            ]
        );
        assert_ne!(
            nullifier_actor(PROGRAM, &Nullifier([7; 32])),
            nullifier_actor(PROGRAM, &NF)
        );
    }
}
