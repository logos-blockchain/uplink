//! The oracle: builds a period's tree from its voucher commitments, signs its root and claim window
//! for the period's next revision, and publishes it.

use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use borsh::{BorshDeserialize, BorshSerialize};
use clock_core::{ClockAccountData, clock_actor};
use common::HashType;
use ed25519_dalek::{Signer as _, SigningKey};
use lee::{AccountId, program::Program};
use participation_core::{
    Height, MerkleIndex, MerkleNode, MerklePath, Message, Period, PeriodState, Published, Revision,
    VoucherCm,
    actors::{period_actor, period_seed},
    decode,
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    predecessor,
};
use wallet::{AccountIdentity, WalletCore};

pub mod bedrock;
pub mod service;

/// Whether a publication must be a period's first or a fix of an existing root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publishing {
    First,
    Fix,
}

/// Every voucher's path under one published root. Test tooling, so end-to-end tests have paths to
/// hand a wallet: not a format wallets depend on.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PathsFile {
    pub period: Period,
    pub revision: Revision,
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
    pub paths: Vec<(VoucherCm, MerklePath)>,
}

impl PathsFile {
    #[must_use]
    pub fn new(period: Period, revision: Revision, tree: &MerkleTree, cms: &[VoucherCm]) -> Self {
        Self {
            period,
            revision,
            root: tree.root(),
            leaf_count: tree.leaf_count(),
            paths: (0..tree.leaf_count())
                .zip(cms)
                .map(|(index, cm)| (*cm, tree.path(index)))
                .collect(),
        }
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        std::fs::write(path, borsh::to_vec(self)?)
            .with_context(|| format!("failed to write {}", path.display()))
    }
}

/// Reads a file of 32-byte voucher commitments, in slot order.
pub fn read_commitments(bytes: &[u8]) -> Result<Vec<VoucherCm>> {
    let (chunks, rest) = bytes.as_chunks::<32>();
    ensure!(
        rest.is_empty(),
        "the commitments file is not a whole number of 32-byte commitments"
    );
    Ok(chunks.iter().copied().map(VoucherCm).collect())
}

/// What publishing `tree` puts on chain: its vouchers end at `last_slot`, and its claims stay open
/// `window` blocks from the publication.
#[must_use]
pub fn published(tree: &MerkleTree, last_slot: u64, window: Height) -> Published {
    Published {
        root: tree.root(),
        leaf_count: tree.leaf_count(),
        last_slot,
        window,
    }
}

/// The signed `Publish` of `published` as `period`'s `revision`.
#[must_use]
pub fn publication(
    key: &SigningKey,
    program: AccountId,
    period: Period,
    revision: Revision,
    published: Published,
) -> Message {
    let publication = Publication {
        program,
        period,
        revision,
        published,
    };
    Message::Publish {
        period,
        published,
        signature: key.sign(&publication_message(&publication)).to_bytes(),
    }
}

/// The revision a publication of `period` must be signed for, given its current state.
pub fn next_revision(state: Option<&PeriodState>, publishing: Publishing) -> Result<Revision> {
    match (state, publishing) {
        (None, Publishing::First) => Ok(0),
        (None, Publishing::Fix) => bail!("the period has no root to fix"),
        (Some(_), Publishing::First) => bail!("the period already has a root; fix it instead"),
        (Some(state), Publishing::Fix) if state.closed => {
            bail!("the period is closed: its claims are over")
        }
        (Some(state), Publishing::Fix) => state
            .revision
            .checked_add(1)
            .context("the period has no revisions left"),
    }
}

/// `period`'s published state, if any.
pub async fn period_state(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    period: Period,
) -> Result<Option<PeriodState>> {
    let account = wallet
        .get_account_view(period_actor(program, period))
        .await?;
    Ok(account.and_then(|account| decode(account.data.actor_state(program))))
}

/// The LEZ clock: the block the program reads now.
pub async fn lez_block(wallet: &WalletCore<impl wallet::WalletSequencerClient>) -> Result<Height> {
    let clock = clock_actor();
    let account = wallet
        .get_account_view(clock)
        .await?
        .context("the clock account is missing")?;
    let data: ClockAccountData =
        borsh::from_slice(account.data.actor_state(clock.program_account_id))
            .context("the clock account does not decode")?;
    Ok(data.block_id)
}

/// The clock as a transaction that reads it mentions it.
fn clock_mention() -> wallet::AccountMention {
    let clock = clock_actor();
    AccountIdentity::PublicNoSign(clock.account_id)
        .select_program_actor_state(clock.program_account_id)
        .without_authorization()
}

/// A period's actor as a transaction mentions it: always carrying its PDA evidence, which the
/// runtime uses only when the period is new.
fn period_mention(program: AccountId, period: Period) -> wallet::AccountMention {
    AccountIdentity::PublicPda {
        program,
        seed: period_seed(period),
    }
    .select_program_actor_state(program)
    .without_authorization()
}

/// Publishes `published` as `period`'s first root or a fix, paid by `payer`.
///
/// Returns the transaction hash and the revision it was signed for.
pub async fn publish(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    key: &SigningKey,
    period: Period,
    published: Published,
    publishing: Publishing,
    payer: AccountId,
) -> Result<(HashType, Revision)> {
    let state = period_state(wallet, program, period).await?;
    let revision = next_revision(state.as_ref(), publishing)?;
    // Periods are published in order: the program refuses otherwise, so say why first.
    let mut touched = vec![period];
    if revision == 0
        && let Some(previous) = predecessor(period)
    {
        ensure!(
            period_state(wallet, program, previous).await?.is_some(),
            "period {previous} must be published before period {period}"
        );
        touched.push(previous);
    }
    let message = publication(key, program, period, revision, published);
    // The period's actor, on a first publication its predecessor's, which it messages, and the
    // clock it reads.
    let mentions = touched
        .into_iter()
        .map(|touched_period| period_mention(program, touched_period))
        .chain([clock_mention()])
        .collect();
    let hash = wallet
        .send_pub_tx_paid_by(
            mentions,
            0,
            Program::serialize_message(message)?,
            Some(payer),
        )
        .await
        .map_err(|error| anyhow::anyhow!("the publication was not sent: {error}"))?;
    Ok((hash, revision))
}

/// Closes `period`, past its deadline; paid by `payer`.
pub async fn close(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    period: Period,
    payer: AccountId,
) -> Result<HashType> {
    let message = Message::Close { period };
    wallet
        .send_pub_tx_paid_by(
            vec![period_mention(program, period), clock_mention()],
            0,
            Program::serialize_message(message)?,
            Some(payer),
        )
        .await
        .map_err(|error| anyhow::anyhow!("the close was not sent: {error}"))
}

#[cfg(test)]
mod tests {
    use participation_core::{merkle, oracle::verify_publication};

    use super::*;

    fn cms(count: u8) -> Vec<VoucherCm> {
        (1..=count).map(|i| VoucherCm([i; 32])).collect()
    }

    #[test]
    fn commitments_are_whole_32_byte_chunks() {
        let bytes: Vec<u8> = cms(3).iter().flat_map(|cm| cm.0).collect();
        assert_eq!(read_commitments(&bytes).unwrap(), cms(3));
        assert!(read_commitments(&bytes[..95]).is_err());
        assert_eq!(read_commitments(&[]).unwrap(), []);
    }

    #[test]
    fn the_publication_is_signed_for_its_revision() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let tree = MerkleTree::build(&cms(5));
        let program = AccountId::new([9; 32]);
        let published = published(&tree, 500, 600);
        let Message::Publish { signature, .. } = publication(&key, program, 3, 2, published) else {
            panic!("a publication is a Publish")
        };
        let signed = Publication {
            program,
            period: 3,
            revision: 2,
            published,
        };
        assert!(verify_publication(&signed, &signature));
        assert!(!verify_publication(
            &Publication {
                revision: 1,
                ..signed
            },
            &signature
        ));
    }

    #[test]
    fn the_revision_follows_the_period_state() {
        let state = PeriodState {
            period: 3,
            revision: 4,
            published: published(&MerkleTree::build(&cms(2)), 1, 2),
            published_at: Some(3),
            closed: false,
        };
        assert_eq!(next_revision(None, Publishing::First).unwrap(), 0);
        assert_eq!(next_revision(Some(&state), Publishing::Fix).unwrap(), 5);
        assert!(next_revision(None, Publishing::Fix).is_err());
        assert!(next_revision(Some(&state), Publishing::First).is_err());
        let last = PeriodState {
            revision: Revision::MAX,
            ..state
        };
        assert!(next_revision(Some(&last), Publishing::Fix).is_err());
        let closed = PeriodState {
            closed: true,
            ..state
        };
        assert!(next_revision(Some(&closed), Publishing::Fix).is_err());
    }

    #[test]
    fn every_written_path_verifies_and_round_trips() {
        let cms = cms(7);
        let tree = MerkleTree::build(&cms);
        let file = PathsFile::new(3, 0, &tree, &cms);
        for (cm, path) in &file.paths {
            assert!(merkle::verify(&file.root, file.leaf_count, cm, path));
        }
        let decoded: PathsFile = borsh::from_slice(&borsh::to_vec(&file).unwrap()).unwrap();
        assert_eq!(decoded, file);
    }
}
