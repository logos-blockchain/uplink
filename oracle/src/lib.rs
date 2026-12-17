//! The oracle: builds a period's tree from its voucher commitments, signs its root for the period's
//! next revision, and publishes it.

use core::time::Duration;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use borsh::{BorshDeserialize, BorshSerialize};
use common::HashType;
use ed25519_dalek::{Signer as _, SigningKey};
use lee::{AccountId, program::Program};
use participation_core::{
    MerkleIndex, MerkleNode, MerklePath, Message, Period, PeriodState, Revision, Timestamp,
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

/// How long a period's claims stay open: until `grace` after the period ends, and at least
/// `min_open` after its publication, so a late publication still leaves time to claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimWindow {
    pub grace: Duration,
    pub min_open: Duration,
}

impl ClaimWindow {
    pub const DEFAULT: Self = Self {
        grace: Duration::from_hours(48),
        min_open: Duration::from_hours(24),
    };

    /// The deadline of a period ending at `period_end`, published at `now`.
    pub fn closes_at(&self, period_end: Timestamp, now: Timestamp) -> Result<Timestamp> {
        let after = |at: Timestamp, span: Duration| {
            u64::try_from(span.as_millis())
                .ok()
                .and_then(|span| at.checked_add(span))
                .context("the claim deadline is out of range")
        };
        Ok(after(period_end, self.grace)?.max(after(now, self.min_open)?))
    }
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

/// What a publication sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Published {
    pub hash: HashType,
    pub revision: Revision,
    pub claims_close_at: Timestamp,
}

/// The time now, as block timestamps count it.
pub fn now() -> Result<Timestamp> {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("the clock is before the Unix epoch")?;
    u64::try_from(since_epoch.as_millis()).context("the clock is out of range")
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

/// The signed `Publish` of `tree` as `period`'s `revision`, closing claims at `claims_close_at`.
#[must_use]
pub fn publication(
    key: &SigningKey,
    program: AccountId,
    period: Period,
    revision: Revision,
    tree: &MerkleTree,
    claims_close_at: Timestamp,
) -> Message {
    let publication = Publication {
        program,
        period,
        revision,
        root: tree.root(),
        leaf_count: tree.leaf_count(),
        claims_close_at,
    };
    Message::Publish {
        period,
        root: tree.root(),
        leaf_count: tree.leaf_count(),
        claims_close_at,
        signature: key.sign(&publication_message(&publication)).to_bytes(),
    }
}

/// The revision and deadline a publication must be signed for, given the period's state.
///
/// A fix keeps the current deadline unless `claims_close_at` is later, and is refused once the
/// current one has passed at `now`.
pub fn next_revision(
    state: Option<&PeriodState>,
    publishing: Publishing,
    claims_close_at: Timestamp,
    now: Timestamp,
) -> Result<(Revision, Timestamp)> {
    match (state, publishing) {
        (None, Publishing::First) => Ok((0, claims_close_at)),
        (None, Publishing::Fix) => bail!("the period has no root to fix"),
        (Some(_), Publishing::First) => bail!("the period already has a root; fix it instead"),
        (Some(state), Publishing::Fix) if now >= state.claims_close_at => {
            bail!("the period's claims closed at {}", state.claims_close_at)
        }
        (Some(state), Publishing::Fix) => Ok((
            state
                .revision
                .checked_add(1)
                .context("the period has no revisions left")?,
            claims_close_at.max(state.claims_close_at),
        )),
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

/// Publishes `tree` as `period`'s first root or a fix, paid by `payer`, closing its claims at
/// `claims_close_at` (a fix keeps a later current deadline).
///
/// The transaction always carries the period's PDA evidence, which the runtime uses only when the
/// period is new.
#[expect(
    clippy::too_many_arguments,
    reason = "each is a separate input of the publication"
)]
pub async fn publish(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    key: &SigningKey,
    period: Period,
    tree: &MerkleTree,
    publishing: Publishing,
    claims_close_at: Timestamp,
    payer: AccountId,
) -> Result<Published> {
    let state = period_state(wallet, program, period).await?;
    let (revision, claims_close_at) =
        next_revision(state.as_ref(), publishing, claims_close_at, now()?)?;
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
    let message = publication(key, program, period, revision, tree, claims_close_at);
    // The period's actor, and on a first publication its predecessor's, which it messages: each
    // always carrying its PDA evidence.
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
    Ok(Published {
        hash,
        revision,
        claims_close_at,
    })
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
        } = publication(&key, program, 3, 2, &tree, 11)
        else {
            panic!("a publication is a Publish")
        };
        let signed = Publication {
            program,
            period: 3,
            revision: 2,
            root,
            leaf_count,
            claims_close_at: 11,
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
    fn the_revision_and_deadline_follow_the_period_state() {
        let state = PeriodState {
            period: 3,
            revision: 4,
            root: [1; 32],
            leaf_count: 2,
            claims_close_at: 100,
        };
        assert_eq!(
            next_revision(None, Publishing::First, 50, 0).unwrap(),
            (0, 50)
        );
        assert_eq!(
            next_revision(Some(&state), Publishing::Fix, 150, 99).unwrap(),
            (5, 150)
        );
        // A fix keeps a later current deadline.
        assert_eq!(
            next_revision(Some(&state), Publishing::Fix, 60, 0).unwrap(),
            (5, 100)
        );
        assert!(next_revision(None, Publishing::Fix, 50, 0).is_err());
        assert!(next_revision(Some(&state), Publishing::First, 50, 0).is_err());
        let last = PeriodState {
            revision: Revision::MAX,
            ..state
        };
        assert!(next_revision(Some(&last), Publishing::Fix, 150, 0).is_err());
        assert!(next_revision(Some(&state), Publishing::Fix, 150, 100).is_err());
    }

    #[test]
    fn claims_close_after_the_grace_and_never_too_soon_after_publication() {
        let window = ClaimWindow {
            grace: Duration::from_secs(2),
            min_open: Duration::from_secs(1),
        };
        // Published on time: the grace after the period ends.
        assert_eq!(window.closes_at(10_000, 10_500).unwrap(), 12_000);
        // Published late: a full `min_open` after publication.
        assert_eq!(window.closes_at(10_000, 11_500).unwrap(), 12_500);
        assert!(window.closes_at(u64::MAX, 0).is_err());
        assert_eq!(
            ClaimWindow::DEFAULT.closes_at(0, 0).unwrap(),
            2 * 24 * 60 * 60 * 1_000
        );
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
