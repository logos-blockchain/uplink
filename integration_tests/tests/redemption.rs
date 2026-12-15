#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

//! Redemptions against a LEZ sequencer and a Bedrock node, in dev mode.

use anyhow::{Context as _, Result};
use lee::AccountId;
use participation_core::{Period, voucher::voucher_commitment};
use participation_integration_tests::{
    Participant, TestContext, claim_into, deploy, new_account, openings, publish_period,
    redeem_from, secrets, tree,
};
use participation_oracle::Publishing;
use participation_wallet::{
    ClaimedRecord,
    lez::{FeePayer, participation, public_points},
};
use sequencer_service_rpc::RpcClient as _;
use tokio::test;

const PERIOD: Period = participation_core::FIRST_PERIOD;

struct Claimed {
    ctx: TestContext,
    program: AccountId,
    alice: AccountId,
    private_payer: AccountId,
    voucher_secrets: Vec<participation_core::VoucherSecret>,
    _record: TempRecord,
}

struct TempRecord(std::path::PathBuf);

impl Drop for TempRecord {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

/// The program deployed, one period published, and `count` of its vouchers claimed by Alice, paid
/// from a private account.
async fn claimed(name: &str, count: u32) -> Result<Claimed> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx)
        .await
        .context("the program should deploy")?;
    let voucher_secrets = secrets(0, count);
    let tree = tree(&voucher_secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let private_payer = lez_integration_tests::funded_private_account(&mut ctx, 30_000_000).await?;
    let record = TempRecord(std::env::temp_dir().join(format!(
        "participation-e2e-redeem-{name}-{}",
        std::process::id()
    )));
    let report = claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, Some(FeePayer::Private(private_payer))),
        &mut ClaimedRecord::open(&record.0)?,
        PERIOD,
        &tree,
        openings(&tree, &voucher_secrets, 0..count),
    )
    .await?;
    assert_eq!(report.claimed, usize::try_from(count)?);
    Ok(Claimed {
        ctx,
        program,
        alice,
        private_payer,
        voucher_secrets,
        _record: record,
    })
}

// Alice redeems part of her points to a fresh account, which has never been on chain, paying
// privately; then the rest to a funded account she reuses, which pays its own fee.
#[test]
async fn redemptions_reach_fresh_and_reused_recipients() -> Result<()> {
    let Claimed {
        mut ctx,
        program,
        alice,
        private_payer,
        ..
    } = claimed("recipients", 5).await?;
    let fresh = ctx.wallet_mut().create_new_account_public(None).0;
    let reused = ctx.existing_public_accounts()[1];

    redeem_from(
        &mut ctx,
        program,
        &Participant::new(alice, Some(FeePayer::Private(private_payer))),
        fresh,
        2,
    )
    .await?;
    redeem_from(
        &mut ctx,
        program,
        &Participant::new(alice, Some(FeePayer::Public(reused))),
        reused,
        3,
    )
    .await?;

    assert_eq!(public_points(ctx.wallet(), program, fresh).await?, 2);
    assert_eq!(public_points(ctx.wallet(), program, reused).await?, 3);
    let state = participation(ctx.wallet(), program, alice).await?;
    assert_eq!((state.redeemed, state.redeemable()), (5, 0));

    let over = redeem_from(
        &mut ctx,
        program,
        &Participant::new(alice, Some(FeePayer::Private(private_payer))),
        fresh,
        1,
    )
    .await;
    assert!(
        format!("{:#}", over.unwrap_err()).contains("refused the redemption"),
        "a redemption past the points left is refused"
    );
    assert_eq!(public_points(ctx.wallet(), program, fresh).await?, 2);
    Ok(())
}

// Every byte the chain stores, after a redemption paid from a private account, holds none of the
// participant's or the payer's account id, nor anything of the vouchers behind the points; the
// recipient, which is public, does reach it.
#[test]
async fn a_redemption_reveals_only_the_recipient_and_amount() -> Result<()> {
    let Claimed {
        mut ctx,
        program,
        alice,
        private_payer,
        voucher_secrets,
        ..
    } = claimed("leak", 3).await?;
    let recipient = ctx.wallet_mut().create_new_account_public(None).0;
    let first_block = ctx.sequencer_client().get_last_block_id().await?;

    redeem_from(
        &mut ctx,
        program,
        &Participant::new(alice, Some(FeePayer::Private(private_payer))),
        recipient,
        3,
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
