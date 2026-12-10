#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

//! The oracle publishes a period from the vouchers in the Bedrock node's own finalized blocks.

use core::time::Duration;

use anyhow::{Context as _, Result, bail};
use participation_core::{FIRST_PERIOD, merkle};
use participation_integration_tests::{TestContext, deploy, publish_period};
use participation_oracle::{
    Publishing,
    bedrock::{BedrockNode, PeriodVouchers, Schedule},
    period_state,
};
use url::Url;

/// Shorter than the oracle's default, so the test waits a minute rather than three.
const PERIOD_LENGTH: Duration = Duration::from_mins(1);
/// The period plus the node's time to finalize it, with room to spare.
const WAIT_AT_MOST: Duration = Duration::from_mins(5);

#[tokio::test]
async fn the_oracle_publishes_a_period_from_bedrock_blocks() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx).await?;
    let node = BedrockNode::new(Url::parse(&format!("http://{}/", ctx.bedrock_addr()))?);
    // The program launches now: its first period starts at the node's current slot.
    let schedule = Schedule {
        start_slot: node.current_slot().await?,
        length: PERIOD_LENGTH,
    };

    let started = std::time::Instant::now();
    let (slots, vouchers) = loop {
        match node.period_vouchers(&schedule, FIRST_PERIOD).await? {
            PeriodVouchers::Final { slots, vouchers } => break (slots, vouchers),
            PeriodVouchers::Pending { slots, lib_slot } => {
                if started.elapsed() > WAIT_AT_MOST {
                    bail!("slots {slots:?} are not final after {WAIT_AT_MOST:?}: at {lib_slot}");
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    assert!(
        !vouchers.is_empty(),
        "the node produced no blocks in slots {slots:?}"
    );
    // Reading a final period again gives the same vouchers.
    assert_eq!(
        node.period_vouchers(&schedule, FIRST_PERIOD).await?,
        PeriodVouchers::Final {
            slots,
            vouchers: vouchers.clone()
        }
    );

    let tree = merkle::MerkleTree::build(&vouchers);
    publish_period(&ctx, program, FIRST_PERIOD, &tree, Publishing::First).await?;
    let state = period_state(ctx.wallet(), program, FIRST_PERIOD)
        .await?
        .context("the period should be published")?;
    assert_eq!(
        (state.root, state.leaf_count, state.revision),
        (tree.root(), tree.leaf_count(), 0)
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
