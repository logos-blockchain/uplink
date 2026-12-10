#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

//! The oracle service publishes periods from the vouchers in the Bedrock node's own finalized
//! blocks.

use core::time::Duration;

use anyhow::{Context as _, Result, bail};
use ed25519_dalek::SigningKey;
use participation_core::{FIRST_PERIOD, Period, merkle};
use participation_integration_tests::{ORACLE_SEED, TestContext, deploy};
use participation_oracle::{
    bedrock::{BedrockNode, PeriodVouchers, Schedule},
    period_state,
    service::{Cursor, Service, Step},
};
use url::Url;

/// Shorter than the oracle's default, so the test waits a minute rather than six.
const PERIOD_LENGTH: Duration = Duration::from_secs(30);
/// Two periods plus the node's time to finalize them, with room to spare.
const WAIT_AT_MOST: Duration = Duration::from_mins(6);

#[tokio::test]
async fn the_service_publishes_each_period_from_bedrock_blocks() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx).await?;
    let url = Url::parse(&format!("http://{}/", ctx.bedrock_addr()))?;
    let node = BedrockNode::new(url.clone());
    // The program launches now: its first period starts at the node's current slot.
    let schedule = Schedule {
        start_slot: node.current_slot().await?,
        length: PERIOD_LENGTH,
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
            Step::Empty { period, slots } => bail!("period {period} has no blocks in {slots:?}"),
            Step::Unconfirmed { .. } | Step::Pending { .. } => {}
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
        Step::Pending { period, .. } | Step::Sent { period, .. } => {
            assert_eq!(period, FIRST_PERIOD + 2);
        }
        other @ (Step::Unconfirmed { .. } | Step::Empty { .. }) => {
            bail!("a restarted service should move on to period 2, not {other:?}")
        }
    }
    Ok(())
}

/// `period`'s published root is the tree of the node's vouchers for it, and every path verifies.
async fn assert_published_from_node(
    ctx: &TestContext,
    node: &BedrockNode,
    schedule: &Schedule,
    program: lee::AccountId,
    period: Period,
) -> Result<()> {
    let PeriodVouchers::Final { vouchers, .. } = node.period_vouchers(schedule, period).await?
    else {
        bail!("period {period} was published, so it is final");
    };
    let tree = merkle::MerkleTree::build(&vouchers);
    let state = period_state(ctx.wallet(), program, period)
        .await?
        .context("the period should be published")?;
    assert_eq!(
        (state.root, state.leaf_count, state.revision),
        (tree.root(), tree.leaf_count(), 0),
        "period {period}"
    );
    for (index, voucher) in (0..tree.leaf_count()).zip(&vouchers) {
        assert!(merkle::verify(
            &state.root,
            state.leaf_count,
            voucher,
            &tree.path(index)
        ));
    }
    Ok(())
}
