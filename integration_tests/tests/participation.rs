#![expect(
    clippy::tests_outside_test_module,
    reason = "integration tests live outside a test module"
)]

//! The whole flow against a LEZ sequencer and a Bedrock node, in dev mode.

use anyhow::{Context as _, Result};
use lee::AccountId;
use participation_core::{Period, voucher::voucher_commitment};
use participation_integration_tests::{
    Participant, TestContext, claim_into, deploy, new_account, openings, peer_id,
    publish_closing_at, publish_period, secrets, tree,
};
use participation_oracle::{Publishing, now};
use participation_wallet::{
    ClaimedRecord,
    lez::{FeePayer, points, public_points},
};
use sequencer_service_rpc::RpcClient as _;
use tokio::test;

// Periods are published in order from the first.
const PERIOD: Period = participation_core::FIRST_PERIOD;

struct Record(std::path::PathBuf);

impl Record {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("participation-e2e-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn open(&self, wallet: &str) -> ClaimedRecord {
        ClaimedRecord::open(&self.0.join(wallet)).unwrap()
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

struct Setup {
    ctx: TestContext,
    program: AccountId,
    payer: AccountId,
    recipient: AccountId,
}

async fn setup() -> Result<Setup> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx)
        .await
        .context("the program should deploy")?;
    let payer = ctx.existing_public_accounts()[1];
    let recipient = new_account(&mut ctx, false, None).await?;
    Ok(Setup {
        ctx,
        program,
        payer,
        recipient,
    })
}

#[test]
async fn two_participants_claim_and_keep_private_points() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        payer,
        recipient,
    } = setup().await?;
    let records = Record::new("two");
    let secrets = secrets(0, 6);
    let tree = tree(&secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;

    let alice = new_account(&mut ctx, true, None).await?;
    let bob = new_account(&mut ctx, true, None).await?;
    let bob_recipient = new_account(&mut ctx, false, None).await?;
    let alice_payer = lez_funded_private(&mut ctx).await?;
    // Alice pays privately, Bob publicly.
    let alice_report = claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Private(alice_payer))),
        &mut records.open("alice"),
        PERIOD,
        &tree,
        openings(&tree, &secrets, [0, 1, 2, 3]),
    )
    .await?;
    let bob_report = claim_into(
        &mut ctx,
        program,
        &Participant::new(bob, bob_recipient, Some(FeePayer::Public(payer))),
        &mut records.open("bob"),
        PERIOD,
        &tree,
        openings(&tree, &secrets, [4, 5]),
    )
    .await?;

    assert_eq!((alice_report.claimed, bob_report.claimed), (4, 2));
    assert_eq!(
        points(ctx.wallet(), program, alice).await?,
        [(PERIOD, 4)].into()
    );
    assert_eq!(
        points(ctx.wallet(), program, bob).await?,
        [(PERIOD, 2)].into()
    );
    assert_eq!(
        public_points(ctx.wallet(), program, recipient).await?,
        [(PERIOD, 4)].into()
    );
    assert_eq!(
        public_points(ctx.wallet(), program, bob_recipient).await?,
        [(PERIOD, 2)].into()
    );
    Ok(())
}

#[test]
async fn claims_span_periods_and_batches() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        payer,
        recipient,
    } = setup().await?;
    let records = Record::new("batches");
    let first = secrets(0, 70);
    let second = secrets(1_000, 3);
    let (first_tree, second_tree) = (tree(&first), tree(&second));
    publish_period(&ctx, program, PERIOD, &first_tree, Publishing::First).await?;
    publish_period(&ctx, program, PERIOD + 1, &second_tree, Publishing::First).await?;

    let alice = new_account(&mut ctx, true, None).await?;
    let mut record = records.open("alice");
    let report = claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &first_tree,
        openings(&first_tree, &first, 0..70),
    )
    .await?;
    assert_eq!(
        (report.claimed, report.batches),
        (
            70,
            70_usize.div_ceil(participation_core::MAX_CLAIM_VOUCHERS)
        )
    );
    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD + 1,
        &second_tree,
        openings(&second_tree, &second, 0..3),
    )
    .await?;

    assert_eq!(
        points(ctx.wallet(), program, alice).await?,
        [(PERIOD, 70), (PERIOD + 1, 3)].into()
    );
    Ok(())
}

#[test]
async fn claimed_vouchers_are_skipped_or_found_by_another_wallet() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        payer,
        recipient,
    } = setup().await?;
    let records = Record::new("again");
    let secrets = secrets(0, 4);
    let tree = tree(&secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let mut record = records.open("alice");
    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &tree,
        openings(&tree, &secrets, [0, 1]),
    )
    .await?;

    // The same wallet skips them from its record.
    let again = claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &tree,
        openings(&tree, &secrets, 0..4),
    )
    .await?;
    assert_eq!(
        (
            again.already_recorded,
            again.claimed,
            again.claimed_elsewhere
        ),
        (2, 2, 0)
    );

    // A wallet without the record (restored from seed) finds them by halving and claims nothing
    // twice.
    let restored = new_account(&mut ctx, true, None).await?;
    let found = claim_into(
        &mut ctx,
        program,
        &Participant::new(restored, recipient, Some(FeePayer::Public(payer))),
        &mut records.open("restored"),
        PERIOD,
        &tree,
        openings(&tree, &secrets, 0..4),
    )
    .await?;
    assert_eq!((found.claimed, found.claimed_elsewhere), (0, 4));
    assert_eq!(
        points(ctx.wallet(), program, alice).await?,
        [(PERIOD, 4)].into()
    );
    Ok(())
}

#[test]
async fn a_fix_adds_a_missed_voucher_and_stales_the_old_root() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        payer,
        recipient,
    } = setup().await?;
    let records = Record::new("fix");
    let secrets = secrets(0, 4);
    let (first, fixed) = (tree(&secrets[..3]), tree(&secrets));
    publish_period(&ctx, program, PERIOD, &first, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let mut record = records.open("alice");
    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &first,
        openings(&first, &secrets, [0]),
    )
    .await?;
    publish_period(&ctx, program, PERIOD, &fixed, Publishing::Fix).await?;

    let stale = claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &first,
        openings(&first, &secrets, [1]),
    )
    .await;
    assert!(format!("{:#}", stale.unwrap_err()).contains("root was replaced"));
    let report = claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &fixed,
        openings(&fixed, &secrets, 0..4),
    )
    .await?;
    assert_eq!((report.already_recorded, report.claimed), (1, 3));
    assert_eq!(
        points(ctx.wallet(), program, alice).await?,
        [(PERIOD, 4)].into()
    );
    Ok(())
}

#[test]
async fn a_voucher_in_two_periods_counts_once() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        payer,
        recipient,
    } = setup().await?;
    let records = Record::new("twice");
    let secrets = secrets(0, 2);
    let tree = tree(&secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;
    publish_period(&ctx, program, PERIOD + 1, &tree, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let mut record = records.open("alice");

    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Public(payer))),
        &mut record,
        PERIOD,
        &tree,
        openings(&tree, &secrets, [0]),
    )
    .await?;
    let restored = new_account(&mut ctx, true, None).await?;
    let report = claim_into(
        &mut ctx,
        program,
        &Participant::new(restored, recipient, Some(FeePayer::Public(payer))),
        &mut records.open("restored"),
        PERIOD + 1,
        &tree,
        openings(&tree, &secrets, [0]),
    )
    .await?;
    assert_eq!((report.claimed, report.claimed_elsewhere), (0, 1));
    Ok(())
}

// Every byte the chain stores, after a claim paid from a private account, holds none of the voucher
// secrets, commitments or path nodes, nor the participant's or the payer's account id, nor the peer
// id.
#[test]
async fn nothing_private_reaches_the_chain() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        recipient,
        ..
    } = setup().await?;
    let records = Record::new("leak");
    let secrets = secrets(0, 3);
    let tree = tree(&secrets);
    publish_period(&ctx, program, PERIOD, &tree, Publishing::First).await?;
    let alice = new_account(&mut ctx, true, None).await?;
    let private_payer = lez_funded_private(&mut ctx).await?;
    let first_block = ctx.sequencer_client().get_last_block_id().await?;

    let claimed = openings(&tree, &secrets, [0, 1, 2]);
    claim_into(
        &mut ctx,
        program,
        &Participant::new(alice, recipient, Some(FeePayer::Private(private_payer))),
        &mut records.open("alice"),
        PERIOD,
        &tree,
        claimed.clone(),
    )
    .await?;

    let last_block = ctx.sequencer_client().get_last_block_id().await?;
    let mut chain = Vec::new();
    for block_id in first_block..=last_block {
        if let Some(block) = ctx.sequencer_client().get_block(block_id).await? {
            chain.extend(borsh::to_vec(&block)?);
        }
    }
    let mut needles: Vec<(String, Vec<u8>)> = vec![
        ("participant".into(), alice.value().to_vec()),
        ("payer".into(), private_payer.value().to_vec()),
        ("peer id".into(), peer_id().0),
    ];
    for opening in &claimed {
        needles.push(("secret".into(), opening.secret.0.to_vec()));
        needles.push((
            "commitment".into(),
            voucher_commitment(&opening.secret).unwrap().0.to_vec(),
        ));
        for sibling in &opening.path.siblings {
            needles.push(("path node".into(), sibling.to_vec()));
        }
    }
    for (what, needle) in needles {
        assert!(
            !chain
                .windows(needle.len())
                .any(|window| window == needle.as_slice()),
            "a {what} reached the chain"
        );
    }
    Ok(())
}

async fn lez_funded_private(ctx: &mut TestContext) -> Result<AccountId> {
    lez_integration_tests::funded_private_account(ctx, 10_000_000).await
}

// A period's claims close at its published deadline: the wallet stops before proving, and a later
// period still claims.
#[test]
async fn claims_close_at_the_published_deadline() -> Result<()> {
    let Setup {
        mut ctx,
        program,
        payer,
        recipient,
    } = setup().await?;
    let records = Record::new("deadline");
    let secrets = secrets(0, 3);
    let tree = tree(&secrets);
    let closes_at = now()? + 60_000;
    publish_closing_at(&ctx, program, PERIOD, &tree, Publishing::First, closes_at).await?;
    publish_period(&ctx, program, PERIOD + 1, &tree, Publishing::First).await?;
    let skipped = publish_period(&ctx, program, PERIOD + 3, &tree, Publishing::First).await;
    assert!(
        format!("{:#}", skipped.unwrap_err()).contains("must be published before"),
        "publishing must not skip a period"
    );
    let alice = new_account(&mut ctx, true, None).await?;
    let participant = Participant::new(alice, recipient, Some(FeePayer::Public(payer)));
    let mut record = records.open("alice");

    let open = claim_into(
        &mut ctx,
        program,
        &participant,
        &mut record,
        PERIOD,
        &tree,
        openings(&tree, &secrets, [0]),
    )
    .await?;
    assert_eq!(open.claimed, 1);

    let wait = closes_at.saturating_sub(now()?);
    tokio::time::sleep(std::time::Duration::from_millis(wait + 1_000)).await;
    let late = claim_into(
        &mut ctx,
        program,
        &participant,
        &mut record,
        PERIOD,
        &tree,
        openings(&tree, &secrets, [1]),
    )
    .await;
    assert!(format!("{:#}", late.unwrap_err()).contains("claims have closed"));
    let next = claim_into(
        &mut ctx,
        program,
        &participant,
        &mut record,
        PERIOD + 1,
        &tree,
        openings(&tree, &secrets, [2]),
    )
    .await?;
    assert_eq!(next.claimed, 1);
    assert_eq!(
        public_points(ctx.wallet(), program, recipient).await?,
        [(PERIOD, 1), (PERIOD + 1, 1)].into()
    );
    Ok(())
}
