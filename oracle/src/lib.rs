//! The oracle: builds a period's tree from its voucher commitments, signs its root for the period's
//! next revision, and publishes it.

use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use ed25519_dalek::{Signer as _, SigningKey};
use lee::{AccountId, program::Program};
use participation_core::{
    MerkleIndex, MerkleNode, MerklePath, Message, Period, PeriodState, Revision, VoucherCm,
    actors::{period_actor, period_seed},
    closed_by, decode,
    merkle::MerkleTree,
    oracle::{Publication, publication_message},
    predecessor,
};
use wallet::{AccountIdentity, WalletCore};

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

    pub fn read(path: &Path) -> Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        borsh::from_slice(&bytes).with_context(|| format!("{} is not a paths file", path.display()))
    }
}

/// Reads a file of 32-byte voucher commitments, in slot order.
pub fn read_commitments(bytes: &[u8]) -> Result<Vec<VoucherCm>> {
    ensure!(!bytes.is_empty(), "a period has at least one voucher");
    let (chunks, rest) = bytes.as_chunks::<32>();
    ensure!(
        rest.is_empty(),
        "the commitments file is not a whole number of 32-byte commitments"
    );
    Ok(chunks.iter().copied().map(VoucherCm).collect())
}

/// The signed `Publish` of `tree` as `period`'s `revision`.
#[must_use]
pub fn publication(
    key: &SigningKey,
    program: AccountId,
    period: Period,
    revision: Revision,
    tree: &MerkleTree,
) -> Message {
    let publication = Publication {
        program,
        period,
        revision,
        root: tree.root(),
        leaf_count: tree.leaf_count(),
    };
    Message::Publish {
        period,
        root: tree.root(),
        leaf_count: tree.leaf_count(),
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

/// Publishes `tree` as `period`'s first root or a fix, paid by `payer`.
///
/// Returns the transaction hash and the revision it was signed for. The transaction always carries
/// the period's PDA evidence, which the runtime uses only when the period is new.
pub async fn publish(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    key: &SigningKey,
    period: Period,
    tree: &MerkleTree,
    publishing: Publishing,
    payer: AccountId,
) -> Result<(HashType, Revision)> {
    let state = period_state(wallet, program, period).await?;
    let revision = next_revision(state.as_ref(), publishing)?;
    // Periods are published in order: the program refuses otherwise, so say why first.
    let mut touched = vec![period];
    if revision == 0 {
        if let Some(previous) = predecessor(period) {
            ensure!(
                period_state(wallet, program, previous).await?.is_some(),
                "period {previous} must be published before period {period}"
            );
            touched.push(previous);
        }
        touched.extend(closed_by(period));
    }
    let message = publication(key, program, period, revision, tree);
    // The period's actor, and on a first publication its predecessor's and the closed period's,
    // which it messages: each always carrying its PDA evidence.
    let mentions = touched
        .into_iter()
        .map(|touched_period| {
            AccountIdentity::PublicPda {
                program,
                seed: period_seed(touched_period),
            }
            .select_program_actor_state(program)
            .without_authorization()
        })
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
        assert!(read_commitments(&[]).is_err());
    }

    #[test]
    fn the_publication_is_signed_for_its_revision() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let tree = MerkleTree::build(&cms(5));
        let program = AccountId::new([9; 32]);
        let Message::Publish {
            signature,
            root,
            leaf_count,
            ..
        } = publication(&key, program, 3, 2, &tree)
        else {
            panic!("a publication is a Publish")
        };
        let signed = Publication {
            program,
            period: 3,
            revision: 2,
            root,
            leaf_count,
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
            root: [1; 32],
            leaf_count: 2,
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
