#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

//! The oracle service publishes periods from the vouchers in the Bedrock node's own finalized
//! blocks, and the node's operator claims them with nothing but its voucher master key.

use core::time::Duration;

use anyhow::{Context as _, Result, bail};
use ed25519_dalek::SigningKey;
use participation_core::{FIRST_PERIOD, Opening, Period, Periods, merkle, predecessor};
use participation_integration_tests::{
    ORACLE_SEED, Participant, TestContext, claim_into, deploy, new_account,
};
use participation_oracle::{
    bedrock::{BedrockNode, Schedule},
    lez_block, period_state,
    service::{Cursor, Service, Step},
};
use participation_wallet::{
    ClaimedRecord,
    lez::{FeePayer, points, public_points},
    vouchers::MasterKey,
};
use url::Url;

/// A few LEZ blocks a period, so the test waits minutes rather than weeks, and a grace long enough
/// that no period closes during it.
const PERIODS: Periods = Periods {
    period_blocks: 2,
    grace_blocks: 40,
};
/// Two periods plus the node's time to finalize them, with room to spare.
const WAIT_AT_MOST: Duration = Duration::from_mins(6);
/// The test node's voucher master key, pasted as its keystore holds it (LEZ's
/// `bedrock/node-config.yaml`, the key `wallet.voucher_master_key_id` names). It is the only
/// leader, so every voucher on the chain is its.
const NODE_VOUCHER_MASTER_KEY: &str =
    "!Zk 6c645cd4636d9c4c36a37a9aeabcaa3300000000000000000000000000000000";

#[tokio::test]
async fn the_service_publishes_each_period_from_bedrock_blocks() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx).await?;
    let url = Url::parse(&format!("http://{}/", ctx.bedrock_addr()))?;
    let node = BedrockNode::new(url.clone());
    // The program launches now: its first period starts at the current LEZ block, and its vouchers
    // at the node's current slot.
    let schedule = Schedule {
        launch_slot: node.current_slot().await?,
        launch_block: lez_block(ctx.wallet()).await?,
        periods: PERIODS,
    };
    let service = Service {
        wallet: ctx.wallet(),
        program,
        key: SigningKey::from_bytes(&ORACLE_SEED),
        payer: ctx.existing_public_accounts()[0],
        node: BedrockNode::new(url),
        schedule,
    };

    let started = std::time::Instant::now();
    let mut cursor = Cursor::default();
    let mut sent = Vec::new();
    while period_state(ctx.wallet(), program, FIRST_PERIOD + 1)
        .await?
        .is_none()
    {
        if started.elapsed() > WAIT_AT_MOST {
            bail!("periods 0 and 1 are not published after {WAIT_AT_MOST:?}; sent {sent:?}");
        }
        match service.step(&mut cursor).await? {
            Step::Sent { period, .. } => sent.push(period),
            Step::Unconfirmed { .. } | Step::Running { .. } | Step::Unfinalized { .. } => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // Each period was sent once, in order: none needed resending.
    assert_eq!(sent, [FIRST_PERIOD, FIRST_PERIOD + 1]);

    for period in [FIRST_PERIOD, FIRST_PERIOD + 1] {
        assert_published_from_node(&ctx, &node, &schedule, program, period).await?;
    }
    // A restarted service finds where the chain is, and waits on the next period.
    let mut restarted = Cursor::default();
    match service.step(&mut restarted).await? {
        Step::Running { period, .. }
        | Step::Unfinalized { period, .. }
        | Step::Sent { period, .. } => {
            assert_eq!(period, FIRST_PERIOD + 2);
        }
        other @ Step::Unconfirmed { .. } => {
            bail!("a restarted service should move on to period 2, not {other:?}")
        }
    }

    claim_with_the_master_key(&mut ctx, &node, &schedule, program).await?;
    Ok(())
}

/// `period`'s vouchers, read from the node as a wallet reads them: from its predecessor's last
/// block to its own, as published.
async fn published_vouchers(
    ctx: &TestContext,
    node: &BedrockNode,
    schedule: &Schedule,
    program: lee::AccountId,
    period: Period,
) -> Result<Vec<participation_core::VoucherCm>> {
    let state = period_state(ctx.wallet(), program, period)
        .await?
        .context("the period should be published")?;
    let previous = match predecessor(period) {
        Some(previous) => period_state(ctx.wallet(), program, previous).await?,
        None => None,
    };
    let first_slot = schedule.first_slot(period, previous.as_ref())?;
    node.published_vouchers(first_slot, state.published.last_slot)
        .await
}

/// `period`'s published root is the tree of the node's vouchers for it, every path verifies, and
/// it was published once its LEZ blocks were past, open a period and the grace.
async fn assert_published_from_node(
    ctx: &TestContext,
    node: &BedrockNode,
    schedule: &Schedule,
    program: lee::AccountId,
    period: Period,
) -> Result<()> {
    let vouchers = published_vouchers(ctx, node, schedule, program, period).await?;
    let tree = merkle::MerkleTree::build(&vouchers);
    let state = period_state(ctx.wallet(), program, period)
        .await?
        .context("the period should be published")?;
    assert_eq!(
        (
            state.published.root,
            state.published.leaf_count,
            state.revision
        ),
        (tree.root(), tree.leaf_count(), 0),
        "period {period}"
    );
    assert!(
        state.published_at >= schedule.end_block(period),
        "period {period} is published once its LEZ blocks are past"
    );
    assert_eq!(Some(state.published.window), PERIODS.window());
    for (index, voucher) in (0..tree.leaf_count()).zip(&vouchers) {
        assert!(merkle::verify(
            &state.published.root,
            state.published.leaf_count,
            voucher,
            &tree.path(index)
        ));
    }
    Ok(())
}

/// The operator pastes the node's voucher master key: it opens every voucher of periods 0 and 1,
/// and period 0's claim into a fresh participant, crediting a fresh recipient, for one point each.
async fn claim_with_the_master_key(
    ctx: &mut TestContext,
    node: &BedrockNode,
    schedule: &Schedule,
    program: lee::AccountId,
) -> Result<()> {
    let key: MasterKey = NODE_VOUCHER_MASTER_KEY.parse()?;
    let mine = key.derive_for_height(0, node.height().await?);
    let mut first = None;
    for period in [FIRST_PERIOD, FIRST_PERIOD + 1] {
        let vouchers = published_vouchers(ctx, node, schedule, program, period).await?;
        let found = mine.find_in(&vouchers);
        assert_eq!(
            found.len(),
            vouchers.len(),
            "the node's master key should open every voucher of period {period}"
        );
        first.get_or_insert((vouchers, found));
    }
    let (vouchers, found) = first.expect("period 0 was read");

    let tree = merkle::MerkleTree::build(&vouchers);
    let openings: Vec<Opening> = found
        .iter()
        .map(|(index, secret)| Opening {
            secret: *secret,
            path: tree.path(*index),
        })
        .collect();
    let participant = new_account(ctx, true, None).await?;
    let recipient = new_account(ctx, false, None).await?;
    let payer = ctx.existing_public_accounts()[1];
    let record_path = std::env::temp_dir().join(format!(
        "participation-e2e-master-key-{}",
        std::process::id()
    ));
    drop(std::fs::remove_file(&record_path));
    let report = claim_into(
        ctx,
        program,
        &Participant::new(participant, recipient, Some(FeePayer::Public(payer))),
        &mut ClaimedRecord::open(&record_path)?,
        FIRST_PERIOD,
        &tree,
        openings,
    )
    .await;
    drop(std::fs::remove_file(&record_path));
    assert_eq!(report?.claimed, found.len());
    let expected = u32::try_from(found.len())?;
    assert_eq!(
        points(ctx.wallet(), program, participant).await?,
        [(FIRST_PERIOD, expected)].into()
    );
    assert_eq!(
        public_points(ctx.wallet(), program, recipient).await?,
        [(FIRST_PERIOD, expected)].into()
    );
    Ok(())
}
