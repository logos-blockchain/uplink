#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

//! Claims crediting public recipients, against a LEZ sequencer and a Bedrock node, in dev mode.

use anyhow::{Context as _, Result};
use lee::AccountId;
use participation_core::{Period, voucher::voucher_commitment};
use participation_integration_tests::{
    Participant, TestContext, claim_into, deploy, new_account, openings, peer_id, publish_period,
    secrets, tree,
};
use participation_oracle::Publishing;
use participation_wallet::{
    ClaimedRecord,
    lez::{FeePayer, participation, public_points},
};
use sequencer_service_rpc::RpcClient as _;
use tokio::test;

const PERIOD: Period = participation_core::FIRST_PERIOD;

struct TempRecord(std::path::PathBuf);

impl TempRecord {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "participation-e2e-recipients-{name}-{}",
            std::process::id()
        )))
    }
}

impl Drop for TempRecord {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

async fn deployed() -> Result<(TestContext, AccountId)> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx)
        .await
        .context("the program should deploy")?;
    Ok((ctx, program))
}

// Alice claims period 0 into a fresh recipient, which has never been on chain, paying privately,
// twice; then period 1 into a funded account she reuses, which pays its own fee. Each recipient
// holds its points per period, and Alice's private account records her peer and all of them.
#[test]
async fn claims_credit_fresh_and_reused_recipients_per_period() -> Result<()> {
    let (mut ctx, program) = deployed().await?;
    let voucher_secrets = secrets(0, 5);
    let tree = tree(&voucher_secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;
    publish_period(&ctx, program, PERIOD + 1, &tree, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let private_payer = lez_integration_tests::funded_private_account(&mut ctx, 30_000_000).await?;
    let fresh = new_account(&mut ctx, false, None).await?;
    let reused = ctx.existing_public_accounts()[1];
    let record = TempRecord::new("per-period");
    let mut record = ClaimedRecord::open(&record.0)?;
    let into_fresh = Participant::new(alice, fresh, Some(FeePayer::Private(private_payer)));

    for indices in [[0, 1], [2, 3]] {
        claim_into(
            &mut ctx,
            program,
            &into_fresh,
            &mut record,
            PERIOD,
            &tree,
            openings(&tree, &voucher_secrets, indices),
        )
        .await?;
    }
    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, reused, Some(FeePayer::Public(reused))),
        &mut record,
        PERIOD + 1,
        &tree,
        openings(&tree, &voucher_secrets, [4]),
    )
    .await?;

    assert_eq!(
        public_points(ctx.wallet(), program, fresh).await?,
        [(PERIOD, 4)].into()
    );
    assert_eq!(
        public_points(ctx.wallet(), program, reused).await?,
        [(PERIOD + 1, 1)].into()
    );
    let state = participation(ctx.wallet(), program, alice)
        .await?
        .context("alice has claimed")?;
    assert_eq!(
        (state.peer_id, state.points),
        (peer_id(), [(PERIOD, 4), (PERIOD + 1, 1)].into())
    );
    Ok(())
}

// Every byte the chain stores, after a claim paid from a private account, holds none of the
// participant's or the payer's account id, nor anything of the vouchers; the recipient, which is
// public, does reach it.
#[test]
async fn a_claim_reveals_the_recipient_but_not_the_participant() -> Result<()> {
    let (mut ctx, program) = deployed().await?;
    let voucher_secrets = secrets(0, 3);
    let tree = tree(&voucher_secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let private_payer = lez_integration_tests::funded_private_account(&mut ctx, 30_000_000).await?;
    let recipient = new_account(&mut ctx, false, None).await?;
    let record = TempRecord::new("leak");
    let first_block = ctx.sequencer_client().get_last_block_id().await?;

    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Private(private_payer))),
        &mut ClaimedRecord::open(&record.0)?,
        PERIOD,
        &tree,
        openings(&tree, &voucher_secrets, 0..3),
    )
    .await?;

    let last_block = ctx.sequencer_client().get_last_block_id().await?;
    let mut chain = Vec::new();
    for block_id in first_block..=last_block {
        if let Some(block) = ctx.sequencer_client().get_block(block_id).await? {
            chain.extend(borsh::to_vec(&block)?);
        }
    }
    let contains = |needle: &[u8]| chain.windows(needle.len()).any(|window| window == needle);
    assert!(contains(recipient.value()), "the recipient is public");
    let mut needles: Vec<(&str, Vec<u8>)> = vec![
        ("participant", alice.value().to_vec()),
        ("payer", private_payer.value().to_vec()),
        ("peer id", peer_id().0),
    ];
    for secret in &voucher_secrets {
        needles.push(("secret", secret.0.to_vec()));
        needles.push(("commitment", voucher_commitment(secret).unwrap().0.to_vec()));
    }
    for (what, needle) in needles {
        assert!(!contains(&needle), "a {what} reached the chain");
    }
    Ok(())
}
