//! A period's voucher commitments, read from the finalized blocks of a Bedrock node.
//!
//! Every Bedrock block header carries its leader's reward voucher commitment
//! (`proof_of_leadership.voucher_cm`), and the ledger adds exactly that one to its voucher set for
//! each block it applies. A period's commitments are those of the canonical blocks in the period's
//! slots, in slot order.
//!
//! Periods start at the program's launch, a slot fixed when it is deployed: period `n` covers the
//! time `[n * length, (n + 1) * length)` from that slot's start, so anyone with the chain's time
//! info can work out its slots: the slots that start inside it. Its vouchers are read once the
//! node's last irreversible block is at or past its last slot, after which no reorg can change
//! them.

use core::{ops::Range, time::Duration};

use anyhow::{Context as _, Result, ensure};
use futures::StreamExt as _;
use logos_blockchain_common_http_client::{CommonHttpClient, ProcessedBlockEvent, TimeInfo};
use logos_blockchain_core::{header::HeaderId, proofs::leader_proof::LeaderProof as _};
use logos_blockchain_http_api_common::queries::{BlockFilter, BlockSortOrder, BlocksStreamQuery};
use participation_core::{Period, Timestamp, VoucherCm};
use url::Url;

/// How long a period lasts: a few minutes, while the program is under test.
pub const DEFAULT_PERIOD_LENGTH: Duration = Duration::from_mins(3);

/// The chain's slots against time since genesis, across its eras.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clock {
    /// When genesis starts, in milliseconds since the Unix epoch.
    genesis_ms: Timestamp,
    eras: Vec<Era>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Era {
    /// The era's first slot.
    start_slot: u64,
    /// When the era starts, in milliseconds since genesis.
    start_ms: u64,
    slot_ms: u64,
}

impl Clock {
    pub fn new(time: &TimeInfo) -> Result<Self> {
        let genesis_ms = u64::try_from(
            time.genesis_time
                .unix_timestamp_nanos()
                .div_euclid(1_000_000),
        )
        .context("the node's genesis is before the Unix epoch")?;
        Ok(Self {
            genesis_ms,
            ..Self::from_eras(time.era_timings.iter().map(|(epoch, timing)| {
                (*epoch, timing.slot_duration, timing.slots_per_epoch.get())
            }))?
        })
    }

    /// From each era's first epoch, slot duration and slots per epoch, in order.
    fn from_eras(eras: impl IntoIterator<Item = (u32, Duration, u64)>) -> Result<Self> {
        let mut built: Vec<Era> = Vec::new();
        // The last era, with its first epoch and its slots per epoch.
        let mut previous: Option<(Era, u32, u64)> = None;
        for (epoch, slot_duration, slots_per_epoch) in eras {
            let slot_ms = u64::try_from(slot_duration.as_millis())
                .context("the node reports an overlong slot")?;
            ensure!(slot_ms > 0, "the node reports slots of no time");
            let era = match previous {
                None => {
                    ensure!(
                        epoch == 0,
                        "the chain's first era does not start at genesis"
                    );
                    Era {
                        start_slot: 0,
                        start_ms: 0,
                        slot_ms,
                    }
                }
                Some((last, last_epoch, last_slots_per_epoch)) => {
                    let slots = u64::from(
                        epoch
                            .checked_sub(last_epoch)
                            .filter(|epochs| *epochs > 0)
                            .context("the node's eras are out of order")?,
                    )
                    .checked_mul(last_slots_per_epoch)
                    .context("an era is too long")?;
                    Era {
                        start_slot: last
                            .start_slot
                            .checked_add(slots)
                            .context("an era is too long")?,
                        start_ms: slots
                            .checked_mul(last.slot_ms)
                            .and_then(|ms| last.start_ms.checked_add(ms))
                            .context("an era is too long")?,
                        slot_ms,
                    }
                }
            };
            built.push(era);
            previous = Some((era, epoch, slots_per_epoch));
        }
        ensure!(!built.is_empty(), "the node reports no eras");
        Ok(Self {
            genesis_ms: 0,
            eras: built,
        })
    }

    /// When `slot` starts, in milliseconds since genesis.
    fn slot_start(&self, slot: u64) -> Result<u64> {
        let era = self
            .eras
            .iter()
            .rev()
            .find(|era| era.start_slot <= slot)
            .expect("the first era starts at genesis");
        slot.checked_sub(era.start_slot)
            .expect("the era starts before")
            .checked_mul(era.slot_ms)
            .and_then(|ms| ms.checked_add(era.start_ms))
            .context("the slot is out of range")
    }

    /// The first slot that starts at or after `at_ms` since genesis.
    fn first_slot_from(&self, at_ms: u64) -> Result<u64> {
        let era = self
            .eras
            .iter()
            .rev()
            .find(|era| era.start_ms <= at_ms)
            .expect("the first era starts at genesis");
        at_ms
            .checked_sub(era.start_ms)
            .expect("the era starts before")
            .div_ceil(era.slot_ms)
            .checked_add(era.start_slot)
            .context("the slot is out of range")
    }
}

/// How the chain's time is cut into periods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// The slot the first period starts at.
    pub start_slot: u64,
    pub length: Duration,
}

impl Schedule {
    /// Periods of the default length from `start_slot`.
    #[must_use]
    pub const fn from(start_slot: u64) -> Self {
        Self {
            start_slot,
            length: DEFAULT_PERIOD_LENGTH,
        }
    }

    /// When `period` starts and ends, in milliseconds since genesis.
    fn bounds(&self, clock: &Clock, period: Period) -> Result<(u64, u64)> {
        let length_ms = u64::try_from(self.length.as_millis()).context("the period is too long")?;
        let start_ms = length_ms
            .checked_mul(u64::from(period))
            .and_then(|ms| ms.checked_add(clock.slot_start(self.start_slot).ok()?))
            .context("the period is out of range")?;
        let end_ms = start_ms
            .checked_add(length_ms)
            .context("the period is out of range")?;
        Ok((start_ms, end_ms))
    }

    /// When `period` ends, in milliseconds since the Unix epoch.
    pub fn ends_at(&self, clock: &Clock, period: Period) -> Result<Timestamp> {
        let (_, end_ms) = self.bounds(clock, period)?;
        clock
            .genesis_ms
            .checked_add(end_ms)
            .context("the period is out of range")
    }

    /// The slots that start inside `period`.
    pub fn slots(&self, clock: &Clock, period: Period) -> Result<Range<u64>> {
        let (start_ms, end_ms) = self.bounds(clock, period)?;
        let slots = clock.first_slot_from(start_ms)?..clock.first_slot_from(end_ms)?;
        ensure!(
            !slots.is_empty(),
            "period {period} is shorter than a slot: it has no slots"
        );
        Ok(slots)
    }
}

/// A period's vouchers, or why they cannot be read yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeriodVouchers {
    /// The period's last slot is not final yet.
    Pending { slots: Range<u64>, lib_slot: u64 },
    /// Every voucher in the period's canonical blocks, in slot order, and when the period ended.
    Final {
        slots: Range<u64>,
        vouchers: Vec<VoucherCm>,
        ends_at: Timestamp,
    },
}

/// A Bedrock node, read over its HTTP API.
pub struct BedrockNode {
    client: CommonHttpClient,
    url: Url,
}

impl BedrockNode {
    #[must_use]
    pub fn new(url: Url) -> Self {
        Self {
            client: CommonHttpClient::new(None),
            url,
        }
    }

    /// The slot the node is at now.
    pub async fn current_slot(&self) -> Result<u64> {
        Ok(self
            .client
            .time_info(self.url.clone())
            .await
            .context("failed to read the node's time info")?
            .current_slot)
    }

    /// The height of the node's tip: no node can have issued more vouchers than this, plus the ones
    /// it burnt on proposals that didn't land.
    pub async fn height(&self) -> Result<u64> {
        Ok(self
            .client
            .consensus_info(self.url.clone())
            .await
            .context("failed to read the node's consensus info")?
            .cryptarchia_info
            .height)
    }

    /// `period`'s vouchers under `schedule`, once the node has finalized all its slots.
    pub async fn period_vouchers(
        &self,
        schedule: &Schedule,
        period: Period,
    ) -> Result<PeriodVouchers> {
        let time = self
            .client
            .time_info(self.url.clone())
            .await
            .context("failed to read the node's time info")?;
        let clock = Clock::new(&time)?;
        let slots = schedule.slots(&clock, period)?;
        let ends_at = schedule.ends_at(&clock, period)?;
        let last_slot = slots.end.checked_sub(1).expect("the period has slots");

        let info = self
            .client
            .consensus_info(self.url.clone())
            .await
            .context("failed to read the node's consensus info")?
            .cryptarchia_info;
        let lib_slot = u64::from(info.lib_slot);
        if lib_slot < last_slot {
            return Ok(PeriodVouchers::Pending { slots, lib_slot });
        }

        let blocks = self
            .immutable_blocks(slots.start, last_slot, BlockSortOrder::Ascending, None)
            .await?;
        // The stream skips what it cannot decode, so check the blocks are the whole period: a
        // chain from the block before it (or genesis, which the node does not serve) to the block
        // after it, or to the last irreversible block.
        let before = match slots.start.checked_sub(1) {
            Some(slot_to) => {
                self.one_block(0, slot_to, BlockSortOrder::Descending)
                    .await?
            }
            None => None,
        }
        .map(|block| block.id);
        let next = if lib_slot >= slots.end {
            let after = self
                .one_block(slots.end, lib_slot, BlockSortOrder::Ascending)
                .await?
                .context("the node has no block from its last irreversible one")?;
            Next::Parent(after.parent)
        } else {
            Next::Is(info.lib)
        };
        let vouchers = period_vouchers(&blocks, &slots, before, next)?;
        Ok(PeriodVouchers::Final {
            slots,
            vouchers,
            ends_at,
        })
    }

    async fn immutable_blocks(
        &self,
        slot_from: u64,
        slot_to: u64,
        order: BlockSortOrder,
        limit: Option<usize>,
    ) -> Result<Vec<Block>> {
        let stream = self
            .client
            .get_blocks_range_stream(
                self.url.clone(),
                BlocksStreamQuery {
                    slot_from: Some(slot_from),
                    slot_to: Some(slot_to),
                    order: Some(order),
                    blocks_limit: limit.and_then(core::num::NonZero::new),
                    server_batch_size: None,
                    block_filter: Some(BlockFilter::ImmutableOnly),
                },
            )
            .await
            .with_context(|| format!("failed to read slots {slot_from}..={slot_to}"))?;
        Ok(stream.map(Block::from).collect().await)
    }

    /// The first immutable block in `slot_from..=slot_to` in `order`, if any.
    async fn one_block(
        &self,
        slot_from: u64,
        slot_to: u64,
        order: BlockSortOrder,
    ) -> Result<Option<Block>> {
        Ok(self
            .immutable_blocks(slot_from, slot_to, order, Some(1))
            .await?
            .into_iter()
            .next())
    }
}

/// What a period's vouchers are read from: one block of the canonical chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Block {
    id: HeaderId,
    parent: HeaderId,
    slot: u64,
    voucher: [u8; 32],
}

impl From<ProcessedBlockEvent> for Block {
    fn from(event: ProcessedBlockEvent) -> Self {
        let header = event.block.header;
        Self {
            id: header.id,
            parent: header.parent_block,
            slot: u64::from(header.slot),
            voucher: header.proof_of_leadership.voucher_cm().to_bytes(),
        }
    }
}

/// What follows a period's blocks on the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The first block after the period, by its parent.
    Parent(HeaderId),
    /// The period's last block is the last irreversible one.
    Is(HeaderId),
}

/// The vouchers of `blocks`, checked to be the whole of `slots`: in it, in order, each the parent
/// of the next, the first's parent `before` (`None` when only genesis precedes the period) and the
/// last followed by `next`. The genesis block's empty voucher is left out.
fn period_vouchers(
    blocks: &[Block],
    slots: &Range<u64>,
    before: Option<HeaderId>,
    next: Next,
) -> Result<Vec<VoucherCm>> {
    for block in blocks {
        ensure!(
            slots.contains(&block.slot),
            "the node sent slot {} for slots {slots:?}",
            block.slot
        );
    }
    // Each link of the chain: the block before the period, the period's blocks, then what follows.
    let mut parent = before;
    for block in blocks {
        if let Some(parent) = parent {
            ensure!(
                block.parent == parent,
                "a block of the period is missing before slot {}",
                block.slot
            );
        }
        parent = Some(block.id);
    }
    match (next, parent) {
        (Next::Parent(id), Some(parent)) => {
            ensure!(id == parent, "a block of the period is missing at its end");
        }
        // Only genesis, which the node does not serve, comes before the period's end.
        (Next::Parent(_), None) => {}
        // The last irreversible block is in the period, so it must be the last read.
        (Next::Is(id), _) => ensure!(
            blocks.last().is_some_and(|last| last.id == id),
            "a block of the period is missing at its end"
        ),
    }
    Ok(blocks
        .iter()
        .filter(|block| block.voucher != [0; 32])
        .map(|block| VoucherCm(block.voucher))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn id(n: u8) -> HeaderId {
        HeaderId::from([n; 32])
    }

    /// Blocks `ids[i]` at `slots[i]`, chained from `id(0)`, each with voucher `[id; 32]`.
    fn chain(slots: &[(u8, u64)]) -> Vec<Block> {
        let mut parent = id(0);
        slots
            .iter()
            .map(|&(n, slot)| {
                let block = Block {
                    id: id(n),
                    parent,
                    slot,
                    voucher: [n; 32],
                };
                parent = block.id;
                block
            })
            .collect()
    }

    fn every(length: Duration) -> Schedule {
        Schedule {
            start_slot: 0,
            length,
        }
    }

    #[test]
    fn periods_cut_one_era_into_slots_by_time() {
        let clock = Clock::from_eras([(0, 4 * SECOND, 100)]).unwrap();
        // Three minutes of four-second slots: 45 each.
        assert_eq!(Schedule::from(0).slots(&clock, 0).unwrap(), 0..45);
        assert_eq!(Schedule::from(0).slots(&clock, 1).unwrap(), 45..90);
        // A slot that starts mid-period belongs to it, so slots that straddle are not counted
        // twice.
        let odd = every(10 * SECOND);
        assert_eq!(odd.slots(&clock, 0).unwrap(), 0..3);
        assert_eq!(odd.slots(&clock, 1).unwrap(), 3..5);
        assert!(every(Duration::from_millis(1)).slots(&clock, 1).is_err());
    }

    #[test]
    fn periods_start_at_the_launch_slot() {
        let clock = Clock::from_eras([(0, 4 * SECOND, 100)]).unwrap();
        assert_eq!(
            Schedule::from(1_000).slots(&clock, 0).unwrap(),
            1_000..1_045
        );
        assert_eq!(
            Schedule::from(1_000).slots(&clock, 2).unwrap(),
            1_090..1_135
        );
    }

    #[test]
    fn periods_follow_the_slot_duration_of_each_era() {
        // Era 0: epochs 0..2 of 10 two-second slots (slots 0..20, 40 s); era 1: one-second slots.
        let clock = Clock::from_eras([(0, 2 * SECOND, 10), (2, SECOND, 10)]).unwrap();
        let schedule = every(30 * SECOND);
        assert_eq!(schedule.slots(&clock, 0).unwrap(), 0..15);
        // 30 s..60 s: slots 15..20 of era 0, then 20 s of era 1's.
        assert_eq!(schedule.slots(&clock, 1).unwrap(), 15..40);
        assert_eq!(schedule.slots(&clock, 2).unwrap(), 40..70);
        // From slot 25, in era 1: 45 s.
        let late = Schedule {
            start_slot: 25,
            length: 30 * SECOND,
        };
        assert_eq!(late.slots(&clock, 0).unwrap(), 25..55);
    }

    #[test]
    fn a_period_ends_on_the_wall_clock_from_genesis() {
        let clock = Clock {
            genesis_ms: 1_000_000,
            ..Clock::from_eras([(0, 4 * SECOND, 100)]).unwrap()
        };
        // From slot 10 (40 s in), three-minute periods.
        let schedule = Schedule::from(10);
        assert_eq!(schedule.ends_at(&clock, 0).unwrap(), 1_000_000 + 220_000);
        assert_eq!(schedule.ends_at(&clock, 2).unwrap(), 1_000_000 + 580_000);
    }

    #[test]
    fn eras_must_start_at_genesis_in_order() {
        assert!(Clock::from_eras([]).is_err());
        assert!(Clock::from_eras([(1, SECOND, 10)]).is_err());
        assert!(Clock::from_eras([(0, SECOND, 10), (0, SECOND, 10)]).is_err());
        assert!(Clock::from_eras([(0, Duration::ZERO, 10)]).is_err());
    }

    #[test]
    fn a_whole_period_gives_its_vouchers_in_slot_order() {
        let blocks = chain(&[(1, 10), (2, 12), (3, 19)]);
        let vouchers =
            period_vouchers(&blocks, &(10..20), Some(id(0)), Next::Parent(id(3))).unwrap();
        assert_eq!(
            vouchers,
            [VoucherCm([1; 32]), VoucherCm([2; 32]), VoucherCm([3; 32])]
        );
        // The period's last block may be the last irreversible one.
        assert!(period_vouchers(&blocks, &(10..20), Some(id(0)), Next::Is(id(3))).is_ok());
        // Only genesis may precede it.
        assert!(period_vouchers(&blocks, &(10..20), None, Next::Parent(id(3))).is_ok());
    }

    #[test]
    fn a_missing_block_is_refused() {
        let blocks = chain(&[(1, 10), (2, 12), (3, 19)]);
        let slots = 10..20;
        // The first: what was read does not follow the block before the period.
        assert!(period_vouchers(&blocks[1..], &slots, Some(id(0)), Next::Parent(id(3))).is_err());
        // One in the middle.
        let gap = [blocks[0], blocks[2]];
        assert!(period_vouchers(&gap, &slots, Some(id(0)), Next::Parent(id(3))).is_err());
        // The last: the next block's parent is not the last read.
        assert!(period_vouchers(&blocks[..2], &slots, Some(id(0)), Next::Parent(id(3))).is_err());
        assert!(period_vouchers(&blocks[..2], &slots, Some(id(0)), Next::Is(id(3))).is_err());
    }

    #[test]
    fn blocks_outside_the_period_are_refused() {
        let blocks = chain(&[(1, 10), (2, 20)]);
        assert!(period_vouchers(&blocks, &(10..20), Some(id(0)), Next::Parent(id(2))).is_err());
    }

    #[test]
    fn an_empty_period_has_no_vouchers() {
        assert_eq!(
            period_vouchers(&[], &(10..20), Some(id(9)), Next::Parent(id(9))).unwrap(),
            []
        );
        // Unless a block between the one before and the one after was missed.
        assert!(period_vouchers(&[], &(10..20), Some(id(8)), Next::Parent(id(9))).is_err());
        assert!(period_vouchers(&[], &(10..20), Some(id(8)), Next::Is(id(9))).is_err());
    }

    #[test]
    fn the_genesis_voucher_is_left_out() {
        let mut blocks = chain(&[(1, 0), (2, 3)]);
        blocks[0].voucher = [0; 32];
        assert_eq!(
            period_vouchers(&blocks, &(0..5), None, Next::Parent(id(2))).unwrap(),
            [VoucherCm([2; 32])]
        );
    }
}
