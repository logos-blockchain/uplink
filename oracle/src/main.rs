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
//! as it becomes final, as a long-running service.

use core::time::Duration;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use lee::AccountId;
use participation_core::{Period, merkle::MerkleTree};
use participation_oracle::{
    PathsFile, Publishing,
    bedrock::{BedrockNode, PeriodVouchers, Schedule},
    period_state, publish, read_commitments,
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
                    "period {period}: revision {}, root {}, {} vouchers",
                    state.revision,
                    hex::encode(state.root),
                    state.leaf_count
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
    let cms = if let Some(node) = &args.source.node {
        node_commitments(node, args.period, &args.schedule, args.wait).await?
    } else {
        let path = args
            .source
            .commitments
            .as_ref()
            .context("pass --node or --commitments")?;
        read_commitments(
            &std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?,
        )?
    };
    let key = read_key(&args.key_file)?;
    let tree = MerkleTree::build(&cms);
    let (hash, revision) = publish(
        wallet,
        program,
        &key,
        args.period,
        &tree,
        publishing,
        args.payer,
    )
    .await?;
    println!(
        "period {}: revision {revision}, root {}, {} vouchers, transaction {hash}",
        args.period,
        hex::encode(tree.root()),
        tree.leaf_count()
    );
    if let Some(out) = args.out {
        PathsFile::new(args.period, revision, &tree, &cms).write(&out)?;
    }
    Ok(())
}

/// The period's commitments from the node's finalized blocks, waiting for them with `--wait`.
async fn node_commitments(
    node: &Url,
    period: Period,
    schedule: &ScheduleArgs,
    wait: bool,
) -> Result<Vec<participation_core::VoucherCm>> {
    let node = BedrockNode::new(node.clone());
    let schedule = schedule.schedule()?;
    loop {
        match node.period_vouchers(&schedule, period).await? {
            PeriodVouchers::Final { slots, vouchers } => {
                anyhow::ensure!(
                    !vouchers.is_empty(),
                    "period {period} (slots {slots:?}) has no blocks: there is nothing to publish"
                );
                println!(
                    "period {period}: slots {slots:?}, {} vouchers from the node",
                    vouchers.len()
                );
                return Ok(vouchers);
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
