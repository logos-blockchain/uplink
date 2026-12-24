//! Claims and points through the LEZ wallet.
//!
//! The wallet is given each voucher's secret and Merkle path, and the root and leaf count they were
//! built for; how it gets them is outside this crate. It checks every opening before proving any,
//! so a batch should fail only on a voucher already claimed, or the period changing under it. When
//! a batch fails, or lands without a receipt, the wallet reads the batch's nullifier accounts,
//! which say for certain which vouchers are spent: it records those and resubmits the rest, and
//! stops with an error when none is spent, as the failure then has another cause. The read tells
//! the sequencer nothing new: the claim declares those accounts, and the wallet fetched them to
//! build it.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use participation_core::{
    Height, MAX_CLAIM_VOUCHERS, MerkleIndex, MerkleNode, Nullifier, Opening, Period, PeriodState,
    merkle,
    voucher::{nullifier, voucher_commitment},
};

pub mod cursor;
pub mod lez;
pub mod vouchers;

/// A claim's period reached its deadline: its claims are over, and what it had not claimed is lost.
/// A claim returns it for a period found past its deadline before or between its batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodClosed(pub Period);

impl core::fmt::Display for PeriodClosed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "period {}'s claims have closed", self.0)
    }
}

impl core::error::Error for PeriodClosed {}

/// The nullifiers this wallet knows are spent: claimed by it, or found claimed elsewhere. Kept in a
/// file next to the wallet's storage, so a claim never resubmits them.
#[derive(Debug)]
pub struct ClaimedRecord {
    path: PathBuf,
    nullifiers: BTreeSet<Nullifier>,
}

impl ClaimedRecord {
    /// Opens the record at `path`, empty if it doesn't exist yet.
    pub fn open(path: &Path) -> Result<Self> {
        let nullifiers = match std::fs::read(path) {
            Ok(bytes) => borsh::from_slice(&bytes)
                .with_context(|| format!("{} is not a claimed-nullifier record", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            nullifiers,
        })
    }

    #[must_use]
    pub fn contains(&self, nf: &Nullifier) -> bool {
        self.nullifiers.contains(nf)
    }

    /// Adds `nullifiers` and writes the record, replacing the file whole.
    pub fn add(&mut self, nullifiers: impl IntoIterator<Item = Nullifier>) -> Result<()> {
        self.nullifiers.extend(nullifiers);
        let staged = self.path.with_extension("tmp");
        std::fs::write(&staged, borsh::to_vec(&self.nullifiers)?)
            .with_context(|| format!("failed to write {}", staged.display()))?;
        std::fs::rename(&staged, &self.path)
            .with_context(|| format!("failed to replace {}", self.path.display()))
    }
}

/// What a claim sends against: the period's root, and where to submit batches.
#[expect(
    async_fn_in_trait,
    reason = "implemented by this crate and its tests, which need no Send bound"
)]
pub trait ClaimBackend {
    /// The period's current published state.
    async fn period_state(&mut self, period: Period) -> Result<Option<PeriodState>>;

    /// Proves and submits one batch, waiting for it to land.
    async fn submit(
        &mut self,
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        openings: &[Opening],
    ) -> Result<Submitted>;

    /// Which of `nullifiers` are spent: their actor holds state.
    async fn spent(&mut self, nullifiers: &[Nullifier]) -> Result<Vec<bool>>;
    /// The first block a transaction sent now can land in: the one after the clock's.
    async fn next_block(&mut self) -> Result<Height>;
}

/// What became of a submitted batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    Landed,
    /// The program refused it, locally or as a charged revert.
    Failed {
        reason: String,
    },
    /// It was sent, and no receipt says whether it landed.
    Unknown,
}

/// What a claim did with the vouchers it was given.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimReport {
    /// Vouchers this claim added points for.
    pub claimed: usize,
    /// Vouchers skipped from the record, claimed earlier by this wallet.
    pub already_recorded: usize,
    /// Vouchers found claimed elsewhere (a restored or second wallet).
    pub claimed_elsewhere: usize,
    /// Batches submitted, failed ones included.
    pub batches: usize,
}

/// Claims `openings` of `period` under `root`, in batches of `MAX_CLAIM_VOUCHERS`.
///
/// Refuses them all if any doesn't open a voucher under `root`; drops repeats and those in the
/// record, and submits the rest one batch at a time.
pub async fn claim(
    backend: &mut impl ClaimBackend,
    record: &mut ClaimedRecord,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    openings: Vec<Opening>,
) -> Result<ClaimReport> {
    ensure_current(backend, period, root, leaf_count).await?;
    let openings = checked(openings, period, root, leaf_count)?;
    let mut report = ClaimReport::default();
    let (recorded, fresh): (Vec<Opening>, Vec<Opening>) = openings
        .into_iter()
        .partition(|opening| record.contains(&nullifier(&opening.secret)));
    report.already_recorded = recorded.len();

    let mut pending: Vec<Vec<Opening>> = fresh
        .chunks(MAX_CLAIM_VOUCHERS)
        .rev()
        .map(<[Opening]>::to_vec)
        .collect();
    while let Some(batch) = pending.pop() {
        report.batches = report.batches.saturating_add(1);
        let nullifiers: Vec<Nullifier> = batch
            .iter()
            .map(|opening| nullifier(&opening.secret))
            .collect();
        let reason = match backend.submit(period, root, leaf_count, &batch).await? {
            Submitted::Landed => {
                report.claimed = report.claimed.saturating_add(batch.len());
                record.add(nullifiers)?;
                continue;
            }
            Submitted::Failed { reason } => Some(reason),
            Submitted::Unknown => None,
        };
        // The nullifier accounts say which vouchers are spent: by this batch, if it landed without
        // a receipt, or else elsewhere (a restored or second wallet).
        let spent = backend.spent(&nullifiers).await?;
        let mut rest = Vec::new();
        let mut found = Vec::new();
        for ((opening, nf), is_spent) in batch.into_iter().zip(nullifiers).zip(spent) {
            if is_spent {
                found.push(nf);
            } else {
                rest.push(opening);
            }
        }
        if reason.is_some() {
            report.claimed_elsewhere = report.claimed_elsewhere.saturating_add(found.len());
        } else {
            report.claimed = report.claimed.saturating_add(found.len());
        }
        let any_spent = !found.is_empty();
        record.add(found)?;
        if rest.is_empty() {
            continue;
        }
        // A fix replacing the root, or the period closing, makes every claim fail.
        ensure_current(backend, period, root, leaf_count).await?;
        ensure!(
            any_spent,
            "a claim of {} vouchers of period {period} {}, and none of them is spent",
            rest.len(),
            reason.map_or_else(
                || "was sent with no receipt".to_owned(),
                |reason| format!("failed ({reason})")
            )
        );
        pending.push(rest);
    }
    Ok(report)
}

/// `openings` without repeats, each checked to open a voucher of `period` under `root`.
fn checked(
    openings: Vec<Opening>,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
) -> Result<Vec<Opening>> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(openings.len());
    for opening in openings {
        let index = opening.path.index;
        let cm = voucher_commitment(&opening.secret).with_context(|| {
            format!("the secret for leaf {index} is not a canonical field element")
        })?;
        ensure!(
            merkle::verify(&root, leaf_count, &cm, &opening.path),
            "the voucher at leaf {index} is not in period {period}'s tree"
        );
        if seen.insert(nullifier(&opening.secret)) {
            unique.push(opening);
        }
    }
    Ok(unique)
}

async fn ensure_current(
    backend: &mut impl ClaimBackend,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
) -> Result<()> {
    let Some(state) = backend.period_state(period).await? else {
        bail!("period {period} is not published");
    };
    if !state.open_in(backend.next_block().await?) {
        return Err(PeriodClosed(period).into());
    }
    ensure!(
        (state.published.root, state.published.leaf_count) == (root, leaf_count),
        "period {period}'s root was replaced (revision {}): get paths under the current root",
        state.revision
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use participation_core::{VoucherSecret, merkle::MerkleTree, voucher::voucher_commitment};

    use super::*;

    /// How the fake chain treats a batch that would land.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Normal,
        /// The program refuses every batch, for a reason other than a spent voucher.
        AlwaysFails,
        /// Batches land, but no receipt says so.
        NoReceipt,
        /// Nothing lands, and no receipt says so.
        LostInTransit,
    }

    /// A chain stand-in: the vouchers already spent, the period's state, and every batch it saw.
    struct Fake {
        spent: BTreeSet<Nullifier>,
        state: Option<PeriodState>,
        submitted: Vec<usize>,
        /// The block the next batch would land in.
        next_block: Height,
        /// Moves the clock to the period's deadline once this many batches have landed.
        deadline_after: Option<usize>,
        landed: usize,
        mode: Mode,
    }

    impl ClaimBackend for Fake {
        async fn period_state(&mut self, _period: Period) -> Result<Option<PeriodState>> {
            Ok(self.state.clone())
        }

        async fn submit(
            &mut self,
            _period: Period,
            root: MerkleNode,
            _leaf_count: MerkleIndex,
            openings: &[Opening],
        ) -> Result<Submitted> {
            self.submitted.push(openings.len());
            let nullifiers: Vec<Nullifier> = openings
                .iter()
                .map(|opening| nullifier(&opening.secret))
                .collect();
            let current = self.state.as_ref().is_some_and(|state| {
                state.published.root == root && state.open_in(self.next_block)
            });
            let refused = || Submitted::Failed {
                reason: "refused".to_owned(),
            };
            match self.mode {
                Mode::AlwaysFails => return Ok(refused()),
                Mode::LostInTransit => return Ok(Submitted::Unknown),
                Mode::Normal | Mode::NoReceipt => {}
            }
            if !current || nullifiers.iter().any(|nf| self.spent.contains(nf)) {
                return Ok(refused());
            }
            self.spent.extend(nullifiers);
            self.landed = self.landed.saturating_add(1);
            if self.deadline_after == Some(self.landed)
                && let Some(closes_at) = self.state.as_ref().and_then(PeriodState::closes_at)
            {
                self.next_block = closes_at;
            }
            Ok(if self.mode == Mode::NoReceipt {
                Submitted::Unknown
            } else {
                Submitted::Landed
            })
        }

        async fn spent(&mut self, nullifiers: &[Nullifier]) -> Result<Vec<bool>> {
            Ok(nullifiers
                .iter()
                .map(|nf| self.spent.contains(nf))
                .collect())
        }

        async fn next_block(&mut self) -> Result<Height> {
            Ok(self.next_block)
        }
    }

    struct Setup {
        tree: MerkleTree,
        openings: Vec<Opening>,
        record: ClaimedRecord,
        _dir: TempDir,
    }

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    /// Reports the stale root once, as if a fix landed right after the claim's first check.
    struct Wrapped<'fake> {
        inner: &'fake mut Fake,
        first: &'fake mut bool,
        stale: MerkleNode,
    }

    impl ClaimBackend for Wrapped<'_> {
        async fn period_state(&mut self, period: Period) -> Result<Option<PeriodState>> {
            if std::mem::take(self.first) {
                return Ok(self.inner.state.clone().map(|state| PeriodState {
                    published: participation_core::Published {
                        root: self.stale,
                        ..state.published
                    },
                    ..state
                }));
            }
            self.inner.period_state(period).await
        }

        async fn submit(
            &mut self,
            period: Period,
            root: MerkleNode,
            leaf_count: MerkleIndex,
            openings: &[Opening],
        ) -> Result<Submitted> {
            self.inner.submit(period, root, leaf_count, openings).await
        }

        async fn spent(&mut self, nullifiers: &[Nullifier]) -> Result<Vec<bool>> {
            self.inner.spent(nullifiers).await
        }

        async fn next_block(&mut self) -> Result<Height> {
            self.inner.next_block().await
        }
    }

    fn setup(count: u32, name: &str) -> Setup {
        let secrets: Vec<VoucherSecret> = (0..count)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[..4].copy_from_slice(&i.to_le_bytes());
                VoucherSecret(bytes)
            })
            .collect();
        let tree = MerkleTree::build(
            &secrets
                .iter()
                .map(|secret| voucher_commitment(secret).unwrap())
                .collect::<Vec<_>>(),
        );
        let openings = (0..count)
            .zip(&secrets)
            .map(|(index, secret)| Opening {
                secret: *secret,
                path: tree.path(index),
            })
            .collect();
        let dir = std::env::temp_dir().join(format!(
            "participation-wallet-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let record = ClaimedRecord::open(&dir.join("claimed")).unwrap();
        Setup {
            tree,
            openings,
            record,
            _dir: TempDir(dir),
        }
    }

    fn fake(tree: &MerkleTree) -> Fake {
        Fake {
            spent: BTreeSet::new(),
            state: Some(PeriodState {
                period: 3,
                revision: 0,
                published: participation_core::Published {
                    root: tree.root(),
                    leaf_count: tree.leaf_count(),
                    last_slot: 100,
                    window: 100,
                },
                published_at: Some(200),
            }),
            submitted: Vec::new(),
            next_block: 201,
            deadline_after: None,
            landed: 0,
            mode: Mode::Normal,
        }
    }

    async fn run(fake: &mut Fake, setup: &mut Setup) -> Result<ClaimReport> {
        claim(
            fake,
            &mut setup.record,
            3,
            setup.tree.root(),
            setup.tree.leaf_count(),
            setup.openings.clone(),
        )
        .await
    }

    #[tokio::test]
    async fn batches_split_at_the_limit() {
        let mut setup = setup(150, "limit");
        let mut fake = fake(&setup.tree);
        let report = run(&mut fake, &mut setup).await.unwrap();
        let expected: Vec<usize> = setup
            .openings
            .chunks(MAX_CLAIM_VOUCHERS)
            .map(<[Opening]>::len)
            .collect();
        assert_eq!(fake.submitted, expected);
        assert_eq!(report.claimed, 150);
    }

    #[tokio::test]
    async fn recorded_vouchers_are_skipped_even_after_reopening() {
        let mut setup = setup(10, "recorded");
        let mut fake = fake(&setup.tree);
        run(&mut fake, &mut setup).await.unwrap();

        setup.record = ClaimedRecord::open(&setup.record.path.clone()).unwrap();
        fake.submitted.clear();
        let report = run(&mut fake, &mut setup).await.unwrap();
        assert!(fake.submitted.is_empty());
        assert_eq!(report.already_recorded, 10);
    }

    #[tokio::test]
    async fn a_voucher_claimed_elsewhere_is_read_as_spent_and_the_rest_resubmitted() {
        let mut setup = setup(8, "elsewhere");
        let mut fake = fake(&setup.tree);
        let elsewhere = nullifier(&setup.openings[5].secret);
        fake.spent.insert(elsewhere);

        let report = run(&mut fake, &mut setup).await.unwrap();
        assert_eq!(report.claimed, 7);
        assert_eq!(report.claimed_elsewhere, 1);
        // All 8 fail; voucher 5 reads as spent; the other 7 land.
        assert_eq!(fake.submitted, vec![8, 7]);
        assert!(setup.record.contains(&elsewhere));
        assert_eq!(fake.spent.len(), 8);
    }

    #[tokio::test]
    async fn vouchers_claimed_elsewhere_across_a_full_batch_cost_one_resubmission() {
        let count = u32::try_from(MAX_CLAIM_VOUCHERS).unwrap();
        let mut setup = setup(count, "elsewhere-three");
        let mut fake = fake(&setup.tree);
        for index in [2, 7, 11] {
            fake.spent.insert(nullifier(&setup.openings[index].secret));
        }
        let report = run(&mut fake, &mut setup).await.unwrap();
        assert_eq!(
            fake.submitted,
            vec![MAX_CLAIM_VOUCHERS, MAX_CLAIM_VOUCHERS - 3]
        );
        assert_eq!((report.claimed, report.claimed_elsewhere), (13, 3));
    }

    #[tokio::test]
    async fn a_failure_with_nothing_spent_stops_the_claim_and_records_nothing() {
        let mut setup = setup(20, "systematic");
        let mut fake = fake(&setup.tree);
        fake.mode = Mode::AlwaysFails;
        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed (refused), and none of them is spent"),
            "{error}"
        );
        assert_eq!(fake.submitted, vec![MAX_CLAIM_VOUCHERS]);
        assert!(
            setup
                .openings
                .iter()
                .all(|opening| !setup.record.contains(&nullifier(&opening.secret)))
        );
    }

    #[tokio::test]
    async fn a_batch_landed_without_a_receipt_is_read_as_claimed() {
        let mut setup = setup(4, "noreceipt");
        let mut fake = fake(&setup.tree);
        fake.mode = Mode::NoReceipt;
        let report = run(&mut fake, &mut setup).await.unwrap();
        assert_eq!((report.claimed, report.claimed_elsewhere), (4, 0));
        assert_eq!(fake.submitted, vec![4]);
        assert!(
            setup
                .openings
                .iter()
                .all(|opening| setup.record.contains(&nullifier(&opening.secret)))
        );
    }

    #[tokio::test]
    async fn a_batch_lost_without_a_receipt_stops_the_claim() {
        let mut setup = setup(4, "lost");
        let mut fake = fake(&setup.tree);
        fake.mode = Mode::LostInTransit;
        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert!(
            error.to_string().contains("was sent with no receipt"),
            "{error}"
        );
        assert!(!setup.record.contains(&nullifier(&setup.openings[0].secret)));
    }

    #[tokio::test]
    async fn a_voucher_outside_the_tree_stops_the_claim_before_proving() {
        let mut setup = setup(4, "outside");
        let mut fake = fake(&setup.tree);
        setup.openings[2].path = setup.tree.path(1);
        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert!(
            error.to_string().contains("not in period 3's tree"),
            "{error}"
        );
        assert!(fake.submitted.is_empty());
        assert!(!setup.record.contains(&nullifier(&setup.openings[2].secret)));
    }

    #[tokio::test]
    async fn a_non_canonical_secret_stops_the_claim_before_proving() {
        let mut setup = setup(4, "noncanonical");
        let mut fake = fake(&setup.tree);
        setup.openings[0].secret = VoucherSecret([0xff; 32]);
        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert!(
            error.to_string().contains("not a canonical field element"),
            "{error}"
        );
        assert!(fake.submitted.is_empty());
    }

    #[tokio::test]
    async fn a_repeated_voucher_is_claimed_once() {
        let mut setup = setup(4, "repeated");
        let mut fake = fake(&setup.tree);
        setup.openings.push(setup.openings[1].clone());
        let report = run(&mut fake, &mut setup).await.unwrap();
        assert_eq!(fake.submitted, vec![4]);
        assert_eq!(
            report,
            ClaimReport {
                claimed: 4,
                batches: 1,
                ..ClaimReport::default()
            }
        );
    }

    #[tokio::test]
    async fn a_period_past_its_deadline_stops_the_claim_and_records_nothing() {
        let mut setup = setup(4, "closed");
        let mut fake = fake(&setup.tree);
        fake.next_block = 300;
        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&PeriodClosed(3)), "{error}");
        assert!(fake.submitted.is_empty());
        assert!(!setup.record.contains(&nullifier(&setup.openings[0].secret)));
    }

    #[tokio::test]
    async fn a_deadline_passing_mid_claim_stops_it_and_keeps_what_landed() {
        let count = u32::try_from(MAX_CLAIM_VOUCHERS).unwrap() + 4;
        let mut setup = setup(count, "midclose");
        let mut fake = fake(&setup.tree);
        fake.deadline_after = Some(1);

        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&PeriodClosed(3)), "{error}");
        // The first batch landed and is recorded; the second failed past the deadline and was
        // not taken for vouchers claimed elsewhere.
        assert_eq!(fake.submitted, vec![MAX_CLAIM_VOUCHERS, 4]);
        let (landed, refused) = setup.openings.split_at(MAX_CLAIM_VOUCHERS);
        assert!(
            landed
                .iter()
                .all(|opening| setup.record.contains(&nullifier(&opening.secret)))
        );
        assert!(
            refused
                .iter()
                .all(|opening| !setup.record.contains(&nullifier(&opening.secret)))
        );
    }

    #[tokio::test]
    async fn a_replaced_root_stops_the_claim_before_proving() {
        let mut setup = setup(4, "replaced");
        let mut fake = fake(&setup.tree);
        let state = fake.state.clone().unwrap();
        fake.state = Some(PeriodState {
            revision: 1,
            published: participation_core::Published {
                root: [9; 32],
                ..state.published
            },
            ..state
        });
        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert!(error.to_string().contains("root was replaced"), "{error}");
        assert!(fake.submitted.is_empty());
    }

    #[tokio::test]
    async fn a_root_replaced_mid_claim_is_not_mistaken_for_spent_vouchers() {
        let mut setup = setup(4, "midclaim");
        let mut fake = fake(&setup.tree);
        let stale = setup.tree.root();
        let state = fake.state.clone().unwrap();
        fake.state = Some(PeriodState {
            published: participation_core::Published {
                root: [9; 32],
                ..state.published
            },
            ..state
        });
        // The first check passes against the old state; the submit then fails on the new root.
        let mut first = true;
        let mut wrapped = Wrapped {
            inner: &mut fake,
            first: &mut first,
            stale,
        };
        let error = claim(
            &mut wrapped,
            &mut setup.record,
            3,
            setup.tree.root(),
            setup.tree.leaf_count(),
            setup.openings.clone(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("root was replaced"), "{error}");
        assert!(!setup.record.contains(&nullifier(&setup.openings[0].secret)));
    }
}
