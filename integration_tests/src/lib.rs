//! End-to-end harness: a LEZ sequencer and a Bedrock node in Docker (LEZ's `TestContext`), the
//! participation program deployed immutable, and the development oracle key.

use anyhow::{Context as _, Result};
use ed25519_dalek::SigningKey;
use lee::AccountId;
pub use lez_integration_tests::{TestContext, new_account, wait_for_inclusion};
use participation_core::{
    Height, MerkleIndex, Opening, PeerId, Period, VoucherCm, VoucherSecret, merkle::MerkleTree,
    voucher::voucher_commitment,
};
use participation_oracle::{Publishing, lez_block, period_state, publish, published};
use participation_wallet::{
    ClaimReport, ClaimedRecord, claim,
    lez::{FeePayer, LezBackend},
};
use wallet::{FeeParams, program_facades::program_loader::ProgramLoader};

/// The development oracle key's seed, matching `ORACLE_PUBLIC_KEY`.
pub const ORACLE_SEED: [u8; 32] = [1; 32];
/// A claim window, in LEZ blocks, that outlasts any test.
pub const TEST_WINDOW: Height = 100_000;
/// A claim window, in LEZ blocks, that a test can wait out.
pub const SHORT_WINDOW: Height = 2;

/// A private participant account, the public account its claims credit, its peer and who pays.
#[derive(Clone, Debug)]
pub struct Participant {
    pub account: AccountId,
    pub recipient: AccountId,
    pub peer_id: PeerId,
    pub fee_payer: Option<FeePayer>,
}

impl Participant {
    #[must_use]
    pub fn new(account: AccountId, recipient: AccountId, fee_payer: Option<FeePayer>) -> Self {
        Self {
            account,
            recipient,
            peer_id: peer_id(),
            fee_payer,
        }
    }
}

/// The peer every test participant declares.
#[must_use]
pub fn peer_id() -> PeerId {
    PeerId(vec![0x5a; 38])
}

/// Deploys the participation guest immutable; returns its program id.
pub async fn deploy(ctx: &mut TestContext) -> Result<AccountId> {
    let program = participation_methods::participation();
    let payer = ctx.existing_public_accounts()[0];
    let header = new_account(ctx, false, None).await?;
    let mut segments = Vec::new();
    for _ in program
        .user_elf()?
        .chunks(program_loader_core::MAX_SEGMENT_DATA_LEN)
    {
        segments.push(new_account(ctx, false, None).await?);
    }
    ProgramLoader(ctx.wallet())
        .deploy(header, &segments, program.elf().to_vec(), true, Some(payer))
        .await
}

/// Voucher secrets `first..first + count`, distinct across calls with disjoint ranges.
#[must_use]
pub fn secrets(first: u32, count: u32) -> Vec<VoucherSecret> {
    (first..first.saturating_add(count))
        .map(|i| {
            let mut bytes = [0xab; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            bytes[31] = 0;
            VoucherSecret(bytes)
        })
        .collect()
}

#[must_use]
pub fn tree(secrets: &[VoucherSecret]) -> MerkleTree {
    MerkleTree::build(&commitments(secrets))
}

#[must_use]
pub fn commitments(secrets: &[VoucherSecret]) -> Vec<VoucherCm> {
    secrets
        .iter()
        .map(|secret| voucher_commitment(secret).unwrap())
        .collect()
}

/// The openings of `secrets[indices]` under `tree`.
#[must_use]
pub fn openings(
    tree: &MerkleTree,
    secrets: &[VoucherSecret],
    indices: impl IntoIterator<Item = MerkleIndex>,
) -> Vec<Opening> {
    indices
        .into_iter()
        .map(|index| Opening {
            secret: secrets[usize::try_from(index).expect("an index fits in usize")],
            path: tree.path(index),
        })
        .collect()
}

/// Publishes `tree` as `period`'s first root or a fix, open [`TEST_WINDOW`] blocks.
pub async fn publish_period(
    ctx: &TestContext,
    program: AccountId,
    period: Period,
    tree: &MerkleTree,
    publishing: Publishing,
) -> Result<()> {
    publish_period_for(ctx, program, period, tree, publishing, TEST_WINDOW).await
}

/// Publishes `tree` as `period`'s first root or a fix, open `window` blocks, paid by the first
/// funded public account, and waits for it.
pub async fn publish_period_for(
    ctx: &TestContext,
    program: AccountId,
    period: Period,
    tree: &MerkleTree,
    publishing: Publishing,
    window: Height,
) -> Result<()> {
    let payer = ctx.existing_public_accounts()[0];
    let (hash, _) = publish(
        ctx.wallet(),
        program,
        &SigningKey::from_bytes(&ORACLE_SEED),
        period,
        published(tree, 0, window),
        publishing,
        payer,
    )
    .await?;
    wait_for_inclusion(ctx, hash).await
}

/// Waits until `period`'s claims are over: the clock is at its deadline less one, so the next
/// block is past it.
pub async fn wait_for_deadline(
    ctx: &TestContext,
    program: AccountId,
    period: Period,
) -> Result<()> {
    let state = period_state(ctx.wallet(), program, period)
        .await?
        .context("the period should be published")?;
    while state.open_in(lez_block(ctx.wallet()).await?.saturating_add(1)) {
        tokio::time::sleep(core::time::Duration::from_secs(1)).await;
    }
    Ok(())
}

/// Claims `openings` into `participant`, crediting its recipient, with the given record.
pub async fn claim_into(
    ctx: &mut TestContext,
    program: AccountId,
    participant: &Participant,
    record: &mut ClaimedRecord,
    period: Period,
    tree: &MerkleTree,
    openings: Vec<Opening>,
) -> Result<ClaimReport> {
    let mut backend = LezBackend {
        wallet: ctx.wallet_mut(),
        program,
        participant: participant.account,
        recipient: participant.recipient,
        peer_id: participant.peer_id.clone(),
        fee_payer: participant.fee_payer,
        fee_params: FeeParams::default(),
    };
    claim(
        &mut backend,
        record,
        period,
        tree.root(),
        tree.leaf_count(),
        openings,
    )
    .await
    .context("the claim should run")
}
