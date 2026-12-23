//! A period's voucher commitments, read from the finalized blocks of a Bedrock node.
//!
//! Every Bedrock block header carries its leader's reward voucher commitment
//! (`proof_of_leadership.voucher_cm`), and the ledger adds exactly that one to its voucher set for
//! each block it applies.
//!
//! Periods are runs of LEZ blocks, where claims are made, and Bedrock's clock plays no part in
//! them. Once a period's last LEZ block is past, the oracle takes every voucher Bedrock has
//! finalized since the previous period's: period 0 from the program's launch slot, and each later
//! period from the slot after its predecessor's `last_slot`, which its publication records. A
//! period's own `last_slot` is the node's last irreversible block when the oracle reads it.

use anyhow::{Context as _, Result, ensure};
use futures::StreamExt as _;
use logos_blockchain_common_http_client::{CommonHttpClient, ProcessedBlockEvent};
use logos_blockchain_core::{header::HeaderId, proofs::leader_proof::LeaderProof as _};
use logos_blockchain_http_api_common::queries::{BlockFilter, BlockSortOrder, BlocksStreamQuery};
use participation_core::{FIRST_PERIOD, Height, Period, PeriodState, Periods, VoucherCm};
use url::Url;

/// Where the program's periods start, and how LEZ blocks are cut into them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// The Bedrock slot the first period's vouchers start at: the program's launch.
    pub launch_slot: u64,
    /// The LEZ block the first period starts at.
    pub launch_block: Height,
    pub periods: Periods,
}

impl Schedule {
    /// The Bedrock slot `period`'s vouchers start at, given its predecessor's state.
    pub fn first_slot(&self, period: Period, previous: Option<&PeriodState>) -> Result<u64> {
        first_slot(self.launch_slot, period, previous)
    }

    /// The LEZ block after `period`'s last: from it, the period may be published.
    #[must_use]
    pub fn end_block(&self, period: Period) -> Option<Height> {
        self.launch_block
            .checked_add(self.periods.end_height(period)?)
    }
}

/// The vouchers Bedrock has finalized from one slot on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finalized {
    pub first_slot: u64,
    /// The slot of the last irreversible block.
    pub last_slot: u64,
    /// Every voucher in the blocks, in order.
    pub vouchers: Vec<VoucherCm>,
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

    /// The height of the node's tip, from genesis: no node can have issued more vouchers than this,
    /// plus the ones it burnt on proposals that didn't land.
    pub async fn height(&self) -> Result<u64> {
        Ok(self.consensus().await?.height)
    }

    /// The vouchers finalized from `first_slot` to the last irreversible block; `None` while that
    /// block is before `first_slot`.
    pub async fn finalized_vouchers(&self, first_slot: u64) -> Result<Option<Finalized>> {
        let lib = self.consensus().await?;
        let last_slot = u64::from(lib.lib_slot);
        if last_slot < first_slot {
            return Ok(None);
        }
        let blocks = self.chained_blocks(first_slot, last_slot, lib.lib).await?;
        Ok(Some(Finalized {
            first_slot,
            last_slot,
            vouchers: vouchers(&blocks),
        }))
    }

    /// The vouchers of a published period: its blocks from `first_slot` to `last_slot`, the slot of
    /// a block.
    pub async fn published_vouchers(
        &self,
        first_slot: u64,
        last_slot: u64,
    ) -> Result<Vec<VoucherCm>> {
        let lib = self.consensus().await?;
        ensure!(
            u64::from(lib.lib_slot) >= last_slot,
            "the node has not finalized slot {last_slot} yet"
        );
        let blocks = self.chained_blocks(first_slot, last_slot, lib.lib).await?;
        ensure!(
            blocks.last().is_some_and(|last| last.slot == last_slot),
            "slots {first_slot}..={last_slot} do not end with a block at slot {last_slot}"
        );
        Ok(vouchers(&blocks))
    }

    async fn consensus(&self) -> Result<logos_blockchain_common_http_client::CryptarchiaInfo> {
        Ok(self
            .client
            .consensus_info(self.url.clone())
            .await
            .context("failed to read the node's consensus info")?
            .cryptarchia_info)
    }

    /// The irreversible blocks from `slot_from` to `slot_to`, checked to be the whole canonical
    /// chain there: from the block before `slot_from` (or genesis, which the node does not
    /// serve) to the block after the last read, or to `lib`.
    async fn chained_blocks(
        &self,
        slot_from: u64,
        slot_to: u64,
        lib: HeaderId,
    ) -> Result<Vec<Block>> {
        let blocks = self
            .immutable_blocks(slot_from, slot_to, BlockSortOrder::Ascending, None)
            .await?;
        let before = match slot_from.checked_sub(1) {
            Some(slot) => self.one_block(0, slot, BlockSortOrder::Descending).await?,
            None => None,
        }
        .map(|block| block.id);
        let last = blocks.last().map(|block| (block.id, block.slot));
        let next = match last {
            Some((id, _)) if id == lib => Next::Is(lib),
            Some((_, slot)) => {
                let next_slot = slot.checked_add(1).context("the slot is out of range")?;
                let after = self
                    .one_block(next_slot, u64::MAX, BlockSortOrder::Ascending)
                    .await?
                    .context("the node has no block after the last one read")?;
                Next::Parent(after.parent)
            }
            None => {
                let after = self
                    .one_block(slot_from, u64::MAX, BlockSortOrder::Ascending)
                    .await?
                    .context("the node has no block from there")?;
                Next::Parent(after.parent)
            }
        };
        check_chain(&blocks, slot_from..=slot_to, before, next)?;
        Ok(blocks)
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
                    slot_to: (slot_to != u64::MAX).then_some(slot_to),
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

/// The Bedrock slot `period`'s vouchers start at: `launch_slot` for the first period, else the
/// slot after its predecessor's last.
pub fn first_slot(launch_slot: u64, period: Period, previous: Option<&PeriodState>) -> Result<u64> {
    if period == FIRST_PERIOD {
        return Ok(launch_slot);
    }
    previous
        .with_context(|| format!("period {period}'s predecessor is not published"))?
        .published
        .last_slot
        .checked_add(1)
        .context("the slot is out of range")
}

/// Checks `blocks` are the whole chain in `slots` up to the last of them: in it, in order, each the
/// parent of the next, the first's parent `before` (`None` when only genesis precedes them) and the
/// last followed by `next`.
fn check_chain(
    blocks: &[Block],
    slots: core::ops::RangeInclusive<u64>,
    before: Option<HeaderId>,
    next: Next,
) -> Result<()> {
    for block in blocks {
        ensure!(
            slots.contains(&block.slot),
            "the node sent slot {} for slots {slots:?}",
            block.slot
        );
    }
    // Each link of the chain: the block before, the blocks read, then what follows.
    let mut parent = before;
    for block in blocks {
        if let Some(parent) = parent {
            ensure!(
                block.parent == parent,
                "a block is missing before slot {}",
                block.slot
            );
        }
        parent = Some(block.id);
    }
    match (next, parent) {
        (Next::Parent(id), Some(parent)) => {
            ensure!(id == parent, "a block is missing after the last read");
        }
        // Only genesis, which the node does not serve, comes before what follows.
        (Next::Parent(_), None) => {}
        // The last irreversible block was read, so it must be the last.
        (Next::Is(id), _) => ensure!(
            blocks.last().is_some_and(|last| last.id == id),
            "a block is missing after the last read"
        ),
    }
    Ok(())
}

/// The vouchers of `blocks`, in order. The genesis block's empty voucher is left out.
fn vouchers(blocks: &[Block]) -> Vec<VoucherCm> {
    blocks
        .iter()
        .filter(|block| block.voucher != [0; 32])
        .map(|block| VoucherCm(block.voucher))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn a_whole_chain_passes_and_gives_its_vouchers_in_order() {
        let blocks = chain(&[(1, 10), (2, 12), (3, 19)]);
        assert!(check_chain(&blocks, 10..=19, Some(id(0)), Next::Parent(id(3))).is_ok());
        assert_eq!(
            vouchers(&blocks),
            [VoucherCm([1; 32]), VoucherCm([2; 32]), VoucherCm([3; 32])]
        );
        // The last block read may be the last irreversible one.
        assert!(check_chain(&blocks, 10..=19, Some(id(0)), Next::Is(id(3))).is_ok());
        // Only genesis may precede it.
        assert!(check_chain(&blocks, 10..=19, None, Next::Parent(id(3))).is_ok());
    }

    #[test]
    fn a_missing_block_is_refused() {
        let blocks = chain(&[(1, 10), (2, 12), (3, 19)]);
        // The first: what was read does not follow the block before.
        assert!(check_chain(&blocks[1..], 10..=19, Some(id(0)), Next::Parent(id(3))).is_err());
        // One in the middle.
        let gap = [blocks[0], blocks[2]];
        assert!(check_chain(&gap, 10..=19, Some(id(0)), Next::Parent(id(3))).is_err());
        // The last: the next block's parent is not the last read.
        assert!(check_chain(&blocks[..2], 10..=19, Some(id(0)), Next::Parent(id(3))).is_err());
        assert!(check_chain(&blocks[..2], 10..=19, Some(id(0)), Next::Is(id(3))).is_err());
    }

    #[test]
    fn blocks_outside_the_slots_are_refused() {
        let blocks = chain(&[(1, 10), (2, 20)]);
        assert!(check_chain(&blocks, 10..=19, Some(id(0)), Next::Parent(id(2))).is_err());
    }

    #[test]
    fn nothing_read_passes_only_if_nothing_was_missed() {
        assert!(check_chain(&[], 10..=19, Some(id(9)), Next::Parent(id(9))).is_ok());
        assert!(check_chain(&[], 10..=19, Some(id(8)), Next::Parent(id(9))).is_err());
        assert!(check_chain(&[], 10..=19, Some(id(8)), Next::Is(id(9))).is_err());
    }

    #[test]
    fn the_genesis_voucher_is_left_out() {
        let mut blocks = chain(&[(1, 0), (2, 3)]);
        blocks[0].voucher = [0; 32];
        assert_eq!(vouchers(&blocks), [VoucherCm([2; 32])]);
    }

    fn state(last_slot: u64) -> PeriodState {
        PeriodState {
            period: 4,
            revision: 0,
            published: participation_core::Published {
                root: [1; 32],
                leaf_count: 10,
                last_slot,
                window: 1,
            },
            published_at: Some(0),
            closed: false,
        }
    }

    fn schedule() -> Schedule {
        Schedule {
            launch_slot: 1_000,
            launch_block: 50,
            periods: Periods {
                period_blocks: 10,
                grace_blocks: 2,
            },
        }
    }

    #[test]
    fn a_period_starts_at_launch_or_after_its_predecessors_last_block() {
        let schedule = schedule();
        assert_eq!(schedule.first_slot(FIRST_PERIOD, None).unwrap(), 1_000);
        assert_eq!(schedule.first_slot(5, Some(&state(4_321))).unwrap(), 4_322);
        assert!(schedule.first_slot(5, None).is_err());
    }

    #[test]
    fn a_period_ends_a_run_of_lez_blocks_after_launch() {
        let schedule = schedule();
        assert_eq!(schedule.end_block(FIRST_PERIOD), Some(60));
        assert_eq!(schedule.end_block(3), Some(90));
    }
}
