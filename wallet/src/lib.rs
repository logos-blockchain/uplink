//! Claims and points through the LEZ wallet.
//!
//! The wallet is given each voucher's secret and Merkle path, and the root and leaf count they were
//! built for; how it gets them is outside this crate. It checks every opening before proving any,
//! so a batch fails on a voucher already claimed, the period changing under it, or a prover that
//! can't run the program. It doesn't look up a nullifier before claiming: a voucher already claimed
//! elsewhere makes its batch fail, and the wallet narrows the batch down by halves to find it. That
//! failure is usually local (proving runs the public part against the state the wallet reads to
//! build the transaction), and a charged revert only when the voucher is claimed between that read
//! and inclusion. Neither says why the batch failed, so a voucher failing alone is recorded as
//! claimed elsewhere only once its nullifier is found spent on chain; any other failure stops the
//! claim.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MerkleIndex, MerkleNode, Nullifier, Opening, Period, PeriodState, merkle,
    voucher::{nullifier, voucher_commitment},
};

pub mod lez;
pub mod vouchers;

/// A claim's period closed: its claims are over, and what it had not claimed is lost. A claim
/// returns it for a period found closed before or between its batches.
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

/// How a submitted batch ended.
#[derive(Debug)]
pub enum Submitted {
    /// It landed: its vouchers are claimed.
    Landed,
    /// The program failed it, locally or as a charged revert. A voucher already claimed fails its
    /// batch this way, and so does a prover that can't run the program.
    Failed(anyhow::Error),
}

/// What a claim sends against: the period's root, and where to submit batches.
#[expect(
    async_fn_in_trait,
    reason = "implemented by this crate and its tests, which need no Send bound"
)]
pub trait ClaimBackend {
    /// The period's current published state.
    async fn period_state(&mut self, period: Period) -> Result<Option<PeriodState>>;

    /// Proves and submits one batch, waiting for it to land. A failure that can't come from a
    /// voucher already claimed (the wallet's, the network's) is an error.
    async fn submit(
        &mut self,
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        openings: &[Opening],
    ) -> Result<Submitted>;

    /// Whether `nf` is spent on chain.
    async fn is_spent(&mut self, nf: &Nullifier) -> Result<bool>;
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
        let nullifiers = batch.iter().map(|opening| nullifier(&opening.secret));
        let failure = match backend.submit(period, root, leaf_count, &batch).await? {
            Submitted::Landed => {
                report.claimed = report.claimed.saturating_add(batch.len());
                record.add(nullifiers)?;
                continue;
            }
            Submitted::Failed(failure) => failure,
        };
        // A fix replacing the root makes every claim fail: that isn't a spent voucher.
        ensure_current(backend, period, root, leaf_count).await?;
        if let [opening] = batch.as_slice() {
            // Only the chain says the voucher is spent: a prover that can't run the program fails
            // every voucher alone too, and recording them would skip them for good.
            let nf = nullifier(&opening.secret);
            if !backend.is_spent(&nf).await? {
                return Err(failure.context(format!(
                    "the voucher at leaf {} failed alone and is not claimed on chain",
                    opening.path.index
                )));
            }
            report.claimed_elsewhere = report.claimed_elsewhere.saturating_add(1);
            record.add([nf])?;
            continue;
        }
        let (first, second) = batch.split_at(batch.len().div_ceil(2));
        pending.push(second.to_vec());
        pending.push(first.to_vec());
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
    if state.closed {
        return Err(PeriodClosed(period).into());
    }
    ensure!(
        (state.root, state.leaf_count) == (root, leaf_count),
        "period {period}'s root was replaced (revision {}): get paths under the current root",
        state.revision
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;
    use participation_core::{VoucherSecret, merkle::MerkleTree, voucher::voucher_commitment};

    use super::*;

    /// A chain stand-in: the vouchers already spent, the period's state, and every batch it saw.
    struct Fake {
        spent: BTreeSet<Nullifier>,
        state: Option<PeriodState>,
        submitted: Vec<usize>,
        /// Closes the period once this many batches have landed, as the next-but-one period's
        /// publication would.
        close_after: Option<usize>,
        landed: usize,
        /// A prover that fails every batch, as one that can't run the program does.
        broken_prover: bool,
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
            if self.broken_prover {
                return Ok(Submitted::Failed(anyhow!(
                    "incompatible server version: 3.0.6"
                )));
            }
            let nullifiers: Vec<Nullifier> = openings
                .iter()
                .map(|opening| nullifier(&opening.secret))
                .collect();
            let current = self
                .state
                .as_ref()
                .is_some_and(|state| state.root == root && !state.closed);
            if !current || nullifiers.iter().any(|nf| self.spent.contains(nf)) {
                return Ok(Submitted::Failed(anyhow!("voucher already claimed")));
            }
            self.spent.extend(nullifiers);
            self.landed = self.landed.saturating_add(1);
            if self.close_after == Some(self.landed)
                && let Some(state) = self.state.as_mut()
            {
                state.closed = true;
            }
            Ok(Submitted::Landed)
        }

        async fn is_spent(&mut self, nf: &Nullifier) -> Result<bool> {
            Ok(self.spent.contains(nf))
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
                    root: self.stale,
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

        async fn is_spent(&mut self, nf: &Nullifier) -> Result<bool> {
            self.inner.is_spent(nf).await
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
                root: tree.root(),
                leaf_count: tree.leaf_count(),
                closed: false,
            }),
            submitted: Vec::new(),
            close_after: None,
            landed: 0,
            broken_prover: false,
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
    async fn a_voucher_claimed_elsewhere_is_found_by_halving_and_recorded() {
        let mut setup = setup(8, "elsewhere");
        let mut fake = fake(&setup.tree);
        let elsewhere = nullifier(&setup.openings[5].secret);
        fake.spent.insert(elsewhere);

        let report = run(&mut fake, &mut setup).await.unwrap();
        assert_eq!(report.claimed, 7);
        assert_eq!(report.claimed_elsewhere, 1);
        // All 8 fail; [0..4] lands; [4..8] fails; [4, 5] fails; [4] lands; [5] fails alone and is
        // recorded; [6, 7] lands.
        assert_eq!(fake.submitted, vec![8, 4, 4, 2, 1, 1, 2]);
        assert!(setup.record.contains(&elsewhere));
        assert_eq!(fake.spent.len(), 8);
    }

    #[tokio::test]
    async fn a_broken_prover_stops_the_claim_and_records_nothing() {
        let mut setup = setup(4, "prover");
        let mut fake = fake(&setup.tree);
        fake.broken_prover = true;

        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("incompatible server version"),
            "{error:#}"
        );
        // The halving still narrows down to one voucher, which is then found unspent.
        assert_eq!(fake.submitted, vec![4, 2, 1]);
        // No voucher is spent, so none may be taken for claimed elsewhere: a later claim, with a
        // working prover, must still try them all.
        assert!(
            setup
                .openings
                .iter()
                .all(|opening| !setup.record.contains(&nullifier(&opening.secret))),
            "{error:#}"
        );
        assert!(
            ClaimedRecord::open(&setup.record.path.clone())
                .unwrap()
                .nullifiers
                .is_empty()
        );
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
    async fn a_closed_period_stops_the_claim_and_records_nothing() {
        let mut setup = setup(4, "closed");
        let mut fake = fake(&setup.tree);
        fake.state = Some(PeriodState {
            closed: true,
            ..fake.state.clone().unwrap()
        });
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
        fake.close_after = Some(1);

        let error = run(&mut fake, &mut setup).await.unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&PeriodClosed(3)), "{error}");
        // The first batch landed and is recorded; the second failed on the closed period and was
        // not halved, nor taken for vouchers claimed elsewhere.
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
        fake.state = Some(PeriodState {
            root: [9; 32],
            revision: 1,
            ..fake.state.clone().unwrap()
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
        fake.state = Some(PeriodState {
            root: [9; 32],
            ..fake.state.clone().unwrap()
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
