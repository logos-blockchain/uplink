//! The oracle as a service: publishes each period, and closes the periods whose deadline has
//! passed.
//!
//! A period is published once its LEZ blocks are past, from the vouchers a Bedrock node has
//! finalized since the previous period's.
//!
//! The service keeps no state of its own. It finds the first period not yet published on chain
//! (periods are published in order, so the published ones are always `FIRST_PERIOD..next`), waits
//! for the LEZ clock to pass the period's last block, and publishes it. While it waits, it closes
//! any open period whose deadline the clock has reached. Anything sent that does not show up on
//! chain is sent again after [`RESEND_AFTER`]; a second first publication or close of a period is
//! refused on chain, so resending never does either twice. Restarted, it picks up where the chain
//! is.

use core::{future::Future, time::Duration};
use std::time::Instant;

use anyhow::{Context as _, Result};
use common::HashType;
use ed25519_dalek::SigningKey;
use lee::AccountId;
use participation_core::{
    FIRST_PERIOD, Height, Period, PeriodState, merkle::MerkleTree, predecessor,
};
use wallet::{WalletCore, WalletSequencerClient};

use crate::{
    Publishing,
    bedrock::{BedrockNode, Schedule},
    close, lez_block, period_state, publish, published,
};

/// How long something sent may stay off chain before the service sends it again.
pub const RESEND_AFTER: Duration = Duration::from_mins(1);

/// What one step of the service did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Sent `period`'s first publication.
    Sent {
        period: Period,
        first_slot: u64,
        last_slot: u64,
        vouchers: u32,
        hash: HashType,
    },
    /// Sent a close of `period`, whose deadline the clock has reached.
    Closing { period: Period, hash: HashType },
    /// What was sent for `period` is not on chain yet.
    Unconfirmed { period: Period },
    /// The clock is at `now`, before `period`'s end.
    Running {
        period: Period,
        now: Height,
        end: Height,
    },
    /// The node has finalized nothing from `first_slot` yet.
    Unfinalized { period: Period, first_slot: u64 },
}

impl core::fmt::Display for Step {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Sent {
                period,
                first_slot,
                last_slot,
                vouchers,
                hash,
            } => write!(
                f,
                "period {period}: sent {vouchers} vouchers from slots {first_slot}..={last_slot} \
                 in {hash}"
            ),
            Self::Closing { period, hash } => {
                write!(f, "period {period}: past its deadline, closing in {hash}")
            }
            Self::Unconfirmed { period } => {
                write!(f, "period {period}: waiting for what was sent to land")
            }
            Self::Running { period, now, end } => {
                write!(
                    f,
                    "period {period}: runs to block {end}, the clock is at {now}"
                )
            }
            Self::Unfinalized { period, first_slot } => write!(
                f,
                "period {period}: the node has finalized nothing from slot {first_slot}"
            ),
        }
    }
}

/// Publishes the program's periods from a Bedrock node.
pub struct Service<'wallet, C: WalletSequencerClient> {
    pub wallet: &'wallet WalletCore<C>,
    pub program: AccountId,
    pub key: SigningKey,
    pub payer: AccountId,
    pub node: BedrockNode,
    pub schedule: Schedule,
}

/// What the service last sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Publication(Period),
    Close(Period),
}

/// Where the service is: the first period it has not seen published, the first that may still be
/// open, and its last send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    next: Option<Period>,
    open_from: Option<Period>,
    sent: Option<(Sent, Instant)>,
}

impl Cursor {
    fn sent_recently(&self, sent: Sent) -> bool {
        self.sent
            .is_some_and(|(last, at)| last == sent && at.elapsed() < RESEND_AFTER)
    }
}

impl<C: WalletSequencerClient> Service<'_, C> {
    /// Runs forever, one step every `interval`, logging each step and each error to `log`.
    pub async fn run(&self, interval: Duration, mut log: impl FnMut(Result<Step>)) -> ! {
        let mut cursor = Cursor::default();
        loop {
            log(self.step(&mut cursor).await);
            tokio::time::sleep(interval).await;
        }
    }

    /// Publishes the next unpublished period if its blocks are past, or else closes an overdue one.
    pub async fn step(&self, cursor: &mut Cursor) -> Result<Step> {
        let period = self.next_period(cursor).await?;
        if cursor.sent_recently(Sent::Publication(period)) {
            return Ok(Step::Unconfirmed { period });
        }
        let now = lez_block(self.wallet).await?;
        let end = self
            .schedule
            .end_block(period)
            .context("the period ends out of range")?;
        if now < end {
            return Ok(self
                .close_overdue(cursor, period, now)
                .await?
                .unwrap_or(Step::Running { period, now, end }));
        }
        let previous = match predecessor(period) {
            Some(previous) => period_state(self.wallet, self.program, previous).await?,
            None => None,
        };
        let first_slot = self.schedule.first_slot(period, previous.as_ref())?;
        let Some(found) = self.node.finalized_vouchers(first_slot).await? else {
            return Ok(self
                .close_overdue(cursor, period, now)
                .await?
                .unwrap_or(Step::Unfinalized { period, first_slot }));
        };
        let window = self
            .schedule
            .periods
            .window()
            .context("the claim window is out of range")?;
        let tree = MerkleTree::build(&found.vouchers);
        let (hash, _revision) = publish(
            self.wallet,
            self.program,
            &self.key,
            period,
            published(&tree, found.last_slot, window),
            Publishing::First,
            self.payer,
        )
        .await?;
        cursor.sent = Some((Sent::Publication(period), Instant::now()));
        Ok(Step::Sent {
            period,
            first_slot,
            last_slot: found.last_slot,
            vouchers: tree.leaf_count(),
            hash,
        })
    }

    /// Sends a close of the oldest open period before `next` whose deadline the clock, at `now`,
    /// has reached.
    async fn close_overdue(
        &self,
        cursor: &mut Cursor,
        next: Period,
        now: Height,
    ) -> Result<Option<Step>> {
        let mut period = cursor.open_from.unwrap_or(FIRST_PERIOD);
        let mut all_closed = true;
        while period < next {
            let state = self.published_state(period).await?;
            if !state.closed {
                if all_closed {
                    cursor.open_from = Some(period);
                    all_closed = false;
                }
                if state.closes_at().is_some_and(|closes_at| now >= closes_at) {
                    if cursor.sent_recently(Sent::Close(period)) {
                        return Ok(Some(Step::Unconfirmed { period }));
                    }
                    let hash = close(self.wallet, self.program, period, self.payer).await?;
                    cursor.sent = Some((Sent::Close(period), Instant::now()));
                    return Ok(Some(Step::Closing { period, hash }));
                }
            }
            period = period.checked_add(1).context("period overflow")?;
        }
        if all_closed {
            cursor.open_from = Some(next);
        }
        Ok(None)
    }

    /// The first period not published on chain, found by search the first time and followed from
    /// there.
    async fn next_period(&self, cursor: &mut Cursor) -> Result<Period> {
        let mut next = match cursor.next {
            Some(next) => next,
            None => first_unpublished(|period| self.published(period)).await?,
        };
        while self.published(next).await? {
            next = next.checked_add(1).context("every period is published")?;
        }
        cursor.next = Some(next);
        Ok(next)
    }

    async fn published(&self, period: Period) -> Result<bool> {
        Ok(period_state(self.wallet, self.program, period)
            .await?
            .is_some())
    }

    async fn published_state(&self, period: Period) -> Result<PeriodState> {
        period_state(self.wallet, self.program, period)
            .await?
            .with_context(|| format!("period {period} is not published"))
    }
}

/// The first period `published` says is not, given the published periods are `FIRST_PERIOD..n`
/// for some `n`. Reads a number of periods logarithmic in `n`.
pub async fn first_unpublished<F, Fut>(mut published: F) -> Result<Period>
where
    F: FnMut(Period) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    if !published(FIRST_PERIOD).await? {
        return Ok(FIRST_PERIOD);
    }
    // Published below `low`, a known published period; not published at `high`, once found.
    let mut low = FIRST_PERIOD;
    let mut step: Period = 1;
    let mut high = loop {
        let probe = low.checked_add(step).context("every period is published")?;
        if !published(probe).await? {
            break probe;
        }
        low = probe;
        step = step.saturating_mul(2);
    };
    while high.saturating_sub(low) > 1 {
        let middle = low.saturating_add(high.saturating_sub(low) >> 1_u32);
        if published(middle).await? {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok(high)
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    async fn search(published_below: Period) -> (Period, u32) {
        let reads = Cell::new(0_u32);
        let found = first_unpublished(|period| {
            reads.set(reads.get().saturating_add(1));
            async move { Ok(period < published_below) }
        })
        .await
        .unwrap();
        (found, reads.get())
    }

    #[tokio::test]
    async fn the_search_finds_the_first_unpublished_period() {
        for published_below in [0, 1, 2, 3, 4, 5, 7, 8, 9, 100, 1_000, 4_097] {
            assert_eq!(search(published_below).await.0, published_below);
        }
    }

    #[tokio::test]
    async fn the_search_reads_few_periods() {
        // Twenty years of two-week periods.
        let (found, reads) = search(520).await;
        assert_eq!(found, 520);
        assert!(reads <= 20, "{reads} reads");
    }

    #[tokio::test]
    async fn the_search_stops_when_every_period_is_published() {
        assert!(first_unpublished(|_| async { Ok(true) }).await.is_err());
    }
}
