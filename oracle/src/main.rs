#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "This is a CLI application, printing to stdout is expected and convenient"
)]

//! `participation-oracle`: publishes and fixes period roots, over a LEZ wallet.
//!
//! The wallet is loaded the way the LEZ `wallet` binary loads it (`LEE_WALLET_HOME_DIR`), and pays
//! each publication from `--payer`. A period's commitments come from a Bedrock node's finalized
//! blocks (`--node`) or from a file (`--commitments`). `run` publishes every period from the node
//! as it becomes final, as a long-running service. A period's claims close `--grace-secs` after it
//! ends, and no sooner than `--min-open-secs` after its publication.

use core::time::Duration;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use lee::AccountId;
use participation_core::{Period, Timestamp, VoucherCm, merkle::MerkleTree};
use participation_oracle::{
    ClaimWindow, PathsFile, Publishing,
    bedrock::{BedrockNode, PeriodVouchers, Schedule},
    now, period_state, publish, read_commitments,
    service::Service,
};
use url::Url;
use wallet::WalletCore;

#[derive(Parser)]
#[command(about = "Publishes the participation program's period roots")]
struct Args {
    /// Account the participation program is deployed at.
    #[arg(long, env = "PARTICIPATION_PROGRAM")]
    program: AccountId,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Publish a period's first root.
    Publish(PublishArgs),
    /// Replace a period's root (unexpected: only to fix a wrong publication).
    Correct(PublishArgs),
    /// Publish every period from a Bedrock node as it becomes final, until stopped.
    Run(RunArgs),
    /// Print a period's published state.
    Show {
        #[arg(long)]
        period: Period,
    },
}

#[derive(clap::Args)]
struct PublishArgs {
    #[arg(long)]
    period: Period,
    #[command(flatten)]
    source: Source,
    /// File holding the oracle's 32-byte Ed25519 secret key, as hex.
    #[arg(long)]
    key_file: PathBuf,
    /// Public account in the wallet that pays the fee.
    #[arg(long)]
    payer: AccountId,
    /// Where to write every voucher's path (test tooling).
    #[arg(long)]
    out: Option<PathBuf>,
    #[command(flatten)]
    schedule: ScheduleArgs,
    #[command(flatten)]
    window: WindowArgs,
    /// The claim deadline, in milliseconds since the Unix epoch, instead of the one the window
    /// gives. Required with `--commitments`, which carry no period end.
    #[arg(long)]
    claims_close_at: Option<Timestamp>,
    /// With `--node`, wait for the period to be final instead of failing.
    #[arg(long)]
    wait: bool,
}

#[derive(clap::Args)]
struct RunArgs {
    /// Bedrock node whose finalized blocks hold the periods' vouchers.
    #[arg(long, env = "BEDROCK_NODE")]
    node: Url,
    #[command(flatten)]
    schedule: ScheduleArgs,
    #[command(flatten)]
    window: WindowArgs,
    /// File holding the oracle's 32-byte Ed25519 secret key, as hex.
    #[arg(long)]
    key_file: PathBuf,
    /// Public account in the wallet that pays the fees.
    #[arg(long)]
    payer: AccountId,
    /// Seconds between checks of the node and the chain.
    #[arg(long, default_value_t = 5)]
    interval_secs: u64,
}

/// Where a period's voucher commitments come from.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Source {
    /// Bedrock node whose finalized blocks hold the period's vouchers.
    #[arg(long, env = "BEDROCK_NODE")]
    node: Option<Url>,
    /// File of 32-byte voucher commitments, in slot order.
    #[arg(long)]
    commitments: Option<PathBuf>,
}

/// How the chain's time is cut into periods.
#[derive(clap::Args)]
struct ScheduleArgs {
    /// With a node, the slot the first period starts at: the program's launch.
    #[arg(long, env = "PARTICIPATION_START_SLOT")]
    start_slot: Option<u64>,
    /// How long a period lasts, in seconds.
    #[arg(long, default_value_t = participation_oracle::bedrock::DEFAULT_PERIOD_LENGTH.as_secs())]
    period_secs: u64,
}

/// How long each period's claims stay open.
#[derive(clap::Args)]
struct WindowArgs {
    /// Seconds after a period ends that its claims close.
    #[arg(long, default_value_t = ClaimWindow::DEFAULT.grace.as_secs())]
    grace_secs: u64,
    /// The fewest seconds a period's claims stay open after its publication.
    #[arg(long, default_value_t = ClaimWindow::DEFAULT.min_open.as_secs())]
    min_open_secs: u64,
}

impl WindowArgs {
    const fn window(&self) -> ClaimWindow {
        ClaimWindow {
            grace: Duration::from_secs(self.grace_secs),
            min_open: Duration::from_secs(self.min_open_secs),
        }
    }
}

impl ScheduleArgs {
    fn schedule(&self) -> Result<Schedule> {
        Ok(Schedule {
            start_slot: self.start_slot.context(
                "reading a node needs --start-slot, the slot the first period starts at",
            )?,
            length: Duration::from_secs(self.period_secs),
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let wallet = WalletCore::from_env().context("failed to load the wallet")?;
    match args.command {
        Command::Publish(publish_args) => {
            run_publish(&wallet, args.program, publish_args, Publishing::First).await
        }
        Command::Correct(publish_args) => {
            run_publish(&wallet, args.program, publish_args, Publishing::Fix).await
        }
        Command::Run(run_args) => {
            let service = Service {
                wallet: &wallet,
                program: args.program,
                key: read_key(&run_args.key_file)?,
                payer: run_args.payer,
                node: BedrockNode::new(run_args.node),
                schedule: run_args.schedule.schedule()?,
                window: run_args.window.window(),
            };
            service
                .run(
                    Duration::from_secs(run_args.interval_secs),
                    |step| match step {
                        Ok(step) => println!("{step}"),
                        Err(error) => eprintln!("oracle: {error:#}"),
                    },
                )
                .await
        }
        Command::Show { period } => {
            match period_state(&wallet, args.program, period).await? {
                Some(state) => println!(
                    "period {period}: revision {}, root {}, {} vouchers, claims close at {}",
                    state.revision,
                    hex::encode(state.root),
                    state.leaf_count,
                    state.claims_close_at
                ),
                None => println!("period {period} is not published"),
            }
            Ok(())
        }
    }
}

async fn run_publish(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    args: PublishArgs,
    publishing: Publishing,
) -> Result<()> {
    let (cms, claims_close_at) = if let Some(node) = &args.source.node {
        let (cms, ends_at) = node_commitments(node, args.period, &args.schedule, args.wait).await?;
        let closes_at = match args.claims_close_at {
            Some(at) => at,
            None => args.window.window().closes_at(ends_at, now()?)?,
        };
        (cms, closes_at)
    } else {
        let path = args
            .source
            .commitments
            .as_ref()
            .context("pass --node or --commitments")?;
        let cms = read_commitments(
            &std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?,
        )?;
        (
            cms,
            args.claims_close_at
                .context("--commitments needs --claims-close-at: a file has no period end")?,
        )
    };
    let key = read_key(&args.key_file)?;
    let tree = MerkleTree::build(&cms);
    let published = publish(
        wallet,
        program,
        &key,
        args.period,
        &tree,
        publishing,
        claims_close_at,
        args.payer,
    )
    .await?;
    println!(
        "period {}: revision {}, root {}, {} vouchers, claims close at {}, transaction {}",
        args.period,
        published.revision,
        hex::encode(tree.root()),
        tree.leaf_count(),
        published.claims_close_at,
        published.hash
    );
    if let Some(out) = args.out {
        PathsFile::new(args.period, published.revision, &tree, &cms).write(&out)?;
    }
    Ok(())
}

/// The period's commitments from the node's finalized blocks, and when it ended, waiting for them
/// with `--wait`.
async fn node_commitments(
    node: &Url,
    period: Period,
    schedule: &ScheduleArgs,
    wait: bool,
) -> Result<(Vec<VoucherCm>, Timestamp)> {
    let node = BedrockNode::new(node.clone());
    let schedule = schedule.schedule()?;
    loop {
        match node.period_vouchers(&schedule, period).await? {
            PeriodVouchers::Final {
                slots,
                vouchers,
                ends_at,
            } => {
                anyhow::ensure!(
                    !vouchers.is_empty(),
                    "period {period} (slots {slots:?}) has no blocks: there is nothing to publish"
                );
                println!(
                    "period {period}: slots {slots:?}, {} vouchers from the node",
                    vouchers.len()
                );
                return Ok((vouchers, ends_at));
            }
            PeriodVouchers::Pending { slots, lib_slot } if wait => {
                println!(
                    "period {period}: waiting for slot {} to be final (last irreversible: {lib_slot})",
                    slots.end.saturating_sub(1)
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            PeriodVouchers::Pending { slots, lib_slot } => anyhow::bail!(
                "period {period} (slots {slots:?}) is not final: the last irreversible slot is \
                 {lib_slot}; pass --wait to wait for it"
            ),
        }
    }
}

fn read_key(path: &std::path::Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let bytes: [u8; 32] = hex::decode(text.trim())
        .context("the key file is not hex")?
        .try_into()
        .map_err(|_bytes| anyhow::anyhow!("the key is not 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}
