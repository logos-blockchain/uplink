//! The oracle as a service: publishes each period from a Bedrock node's blocks once it is final.
//!
//! The service keeps no state of its own. It finds the first period not yet published on chain
//! (periods are published in order, so the published ones are always `FIRST_PERIOD..next`), waits
//! for that period's slots to be final, and publishes it. A publication that does not show up on
//! chain is sent again after [`RESEND_AFTER`]; a second first publication of a period is refused on
//! chain, so resending never publishes twice. Restarted, it picks up where the chain is.

use core::{future::Future, ops::Range, time::Duration};
use std::time::Instant;

use anyhow::{Context as _, Result};
use common::HashType;
use ed25519_dalek::SigningKey;
use lee::AccountId;
use participation_core::{FIRST_PERIOD, Period, Timestamp, merkle::MerkleTree};
use wallet::{WalletCore, WalletSequencerClient};

use crate::{
    ClaimWindow, Publishing,
    bedrock::{BedrockNode, PeriodVouchers, Schedule},
    now, period_state, publish,
};

/// How long a sent publication may stay off chain before the service sends it again.
pub const RESEND_AFTER: Duration = Duration::from_mins(1);

/// What one step of the service did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Sent `period`'s first publication.
    Sent {
        period: Period,
        slots: Range<u64>,
        vouchers: u32,
        claims_close_at: Timestamp,
        hash: HashType,
    },
    /// `period`'s publication was sent and is not on chain yet.
    Unconfirmed { period: Period },
    /// `period`'s last slot is not final yet.
    Pending {
        period: Period,
        last_slot: u64,
        lib_slot: u64,
    },
    /// `period` has no blocks, and the program takes no empty period, so publishing stops here.
    Empty { period: Period, slots: Range<u64> },
}

impl core::fmt::Display for Step {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Sent {
                period,
                slots,
                vouchers,
                claims_close_at,
                hash,
            } => write!(
                f,
                "period {period}: sent {vouchers} vouchers from slots {slots:?}, claims closing at \
                 {claims_close_at}, in {hash}"
            ),
            Self::Unconfirmed { period } => {
                write!(f, "period {period}: waiting for the publication to land")
            }
            Self::Pending {
                period,
                last_slot,
                lib_slot,
            } => write!(
                f,
                "period {period}: waiting for slot {last_slot} to be final (last irreversible: \
                 {lib_slot})"
            ),
            Self::Empty { period, slots } => write!(
                f,
                "period {period}: no blocks in slots {slots:?}, and the program takes no empty \
                 period: publishing is stuck here"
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
    pub window: ClaimWindow,
}

/// Where the service is: the first period it has not seen published, and its last send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    next: Option<Period>,
    sent: Option<(Period, Instant)>,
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

    /// Moves the next unpublished period along as far as it can go now.
    pub async fn step(&self, cursor: &mut Cursor) -> Result<Step> {
        let period = self.next_period(cursor).await?;
        if let Some((sent, at)) = cursor.sent
            && sent == period
            && at.elapsed() < RESEND_AFTER
        {
            return Ok(Step::Unconfirmed { period });
        }
        let (slots, vouchers, ends_at) =
            match self.node.period_vouchers(&self.schedule, period).await? {
                PeriodVouchers::Pending { slots, lib_slot } => {
                    return Ok(Step::Pending {
                        period,
                        last_slot: slots.end.saturating_sub(1),
                        lib_slot,
                    });
                }
                PeriodVouchers::Final {
                    slots, vouchers, ..
                } if vouchers.is_empty() => {
                    return Ok(Step::Empty { period, slots });
                }
                PeriodVouchers::Final {
                    slots,
                    vouchers,
                    ends_at,
                } => (slots, vouchers, ends_at),
            };
        let tree = MerkleTree::build(&vouchers);
        let published = publish(
            self.wallet,
            self.program,
            &self.key,
            period,
            &tree,
            Publishing::First,
            self.window.closes_at(ends_at, now()?)?,
            self.payer,
        )
        .await?;
        cursor.sent = Some((period, Instant::now()));
        Ok(Step::Sent {
            period,
            slots,
            vouchers: tree.leaf_count(),
            claims_close_at: published.claims_close_at,
            hash: published.hash,
        })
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
        // A day of three-minute periods.
        let (found, reads) = search(480).await;
        assert_eq!(found, 480);
        assert!(reads <= 20, "{reads} reads");
    }

    #[tokio::test]
    async fn the_search_stops_when_every_period_is_published() {
        assert!(first_unpublished(|_| async { Ok(true) }).await.is_err());
    }
}
