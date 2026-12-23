#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "This is a CLI application, printing to stdout is expected and convenient"
)]

//! `participation-oracle`: publishes, fixes and closes periods, over a LEZ wallet.
//!
//! The wallet is loaded the way the LEZ `wallet` binary loads it (`LEE_WALLET_HOME_DIR`), and pays
//! each transaction from `--payer`. A period's commitments come from a Bedrock node's finalized
//! blocks (`--node`) or from a file (`--commitments`). `run` publishes every period from the node
//! once its LEZ blocks are past, and closes periods past their deadline, as a long-running service.

use core::time::Duration;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use lee::AccountId;
use participation_core::{
    GRACE_BLOCKS, Height, PERIOD_BLOCKS, Period, Periods, VoucherCm, merkle::MerkleTree,
    predecessor,
};
use participation_oracle::{
    PathsFile, Publishing,
    bedrock::{BedrockNode, Schedule, first_slot},
    close, period_state, publish, published, read_commitments,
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
    /// Replace a period's root (unexpected: only to fix a wrong publication). Restarts its claim
    /// window.
    Correct(PublishArgs),
    /// Close a period past its deadline.
    Close {
        #[arg(long)]
        period: Period,
        /// Public account in the wallet that pays the fee.
        #[arg(long)]
        payer: AccountId,
    },
    /// Publish every period from a Bedrock node once its LEZ blocks are past, and close periods
    /// past their deadline, until stopped.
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
    /// With `--node`, wait for a block from the period's first slot to be final instead of
    /// failing.
    #[arg(long)]
    wait: bool,
    /// With `--commitments`, the slot of the last block they are taken from.
    #[arg(long, requires = "commitments")]
    last_slot: Option<u64>,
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
    /// File of 32-byte voucher commitments, in block order.
    #[arg(long)]
    commitments: Option<PathBuf>,
}

/// Where the program's periods start, and how LEZ blocks are cut into them.
#[derive(clap::Args)]
struct ScheduleArgs {
    /// With a node, the Bedrock slot the first period's vouchers start at: the program's launch.
    #[arg(long, env = "PARTICIPATION_START_SLOT")]
    start_slot: Option<u64>,
    /// For `run`, the LEZ block the first period starts at.
    #[arg(long, env = "PARTICIPATION_START_BLOCK")]
    start_block: Option<Height>,
    /// A period's LEZ blocks.
    #[arg(long, env = "PARTICIPATION_PERIOD_BLOCKS", default_value_t = PERIOD_BLOCKS)]
    period_blocks: Height,
    /// How long claims stay open past a period's length, in LEZ blocks.
    #[arg(long, env = "PARTICIPATION_GRACE_BLOCKS", default_value_t = GRACE_BLOCKS)]
    grace_blocks: Height,
}

impl ScheduleArgs {
    const fn periods(&self) -> Periods {
        Periods {
            period_blocks: self.period_blocks,
            grace_blocks: self.grace_blocks,
        }
    }

    fn window(&self) -> Result<Height> {
        self.periods()
            .window()
            .context("the claim window is out of range")
    }

    fn launch_slot(&self) -> Result<u64> {
        self.start_slot
            .context("reading a node needs --start-slot, the slot the first period starts at")
    }

    fn schedule(&self) -> Result<Schedule> {
        Ok(Schedule {
            launch_slot: self.launch_slot()?,
            launch_block: self.start_block.context(
                "the service needs --start-block, the LEZ block the first period starts at",
            )?,
            periods: self.periods(),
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
        Command::Close { period, payer } => {
            let hash = close(&wallet, args.program, period, payer).await?;
            println!("period {period}: closing, transaction {hash}");
            Ok(())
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
                    "period {period}: revision {}, root {}, {} vouchers up to slot {}, published at \
                     block {}, closes at block {}{}",
                    state.revision,
                    hex::encode(state.published.root),
                    state.published.leaf_count,
                    state.published.last_slot,
                    display(state.published_at),
                    display(state.closes_at()),
                    if state.closed { ", closed" } else { "" }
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
    let (cms, last_slot) = if let Some(node) = &args.source.node {
        node_commitments(
            wallet,
            program,
            node,
            args.period,
            &args.schedule,
            args.wait,
        )
        .await?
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
            args.last_slot
                .context("with --commitments, pass --last-slot")?,
        )
    };
    let key = read_key(&args.key_file)?;
    let tree = MerkleTree::build(&cms);
    let published = published(&tree, last_slot, args.schedule.window()?);
    let (hash, revision) = publish(
        wallet,
        program,
        &key,
        args.period,
        published,
        publishing,
        args.payer,
    )
    .await?;
    println!(
        "period {}: revision {revision}, root {}, {} vouchers, open {} blocks, transaction {hash}",
        args.period,
        hex::encode(tree.root()),
        tree.leaf_count(),
        published.window
    );
    if let Some(out) = args.out {
        PathsFile::new(args.period, revision, &tree, &cms).write(&out)?;
    }
    Ok(())
}

/// The commitments the node has finalized from the period's first slot, and the slot of the last
/// block they are taken from, waiting for one with `--wait`.
async fn node_commitments(
    wallet: &WalletCore<impl wallet::WalletSequencerClient>,
    program: AccountId,
    node: &Url,
    period: Period,
    schedule: &ScheduleArgs,
    wait: bool,
) -> Result<(Vec<VoucherCm>, u64)> {
    let node = BedrockNode::new(node.clone());
    let previous = match predecessor(period) {
        Some(previous) => period_state(wallet, program, previous).await?,
        None => None,
    };
    let launch_slot = if period == participation_core::FIRST_PERIOD {
        schedule.launch_slot()?
    } else {
        0
    };
    let first_slot = first_slot(launch_slot, period, previous.as_ref())?;
    loop {
        match node.finalized_vouchers(first_slot).await? {
            Some(found) => {
                println!(
                    "period {period}: slots {}..={}, {} vouchers from the node",
                    found.first_slot,
                    found.last_slot,
                    found.vouchers.len(),
                );
                return Ok((found.vouchers, found.last_slot));
            }
            None if wait => {
                println!("period {period}: waiting for a block from slot {first_slot} to be final");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            None => anyhow::bail!(
                "the node has finalized nothing from slot {first_slot}; pass --wait to wait for it"
            ),
        }
    }
}

fn display(block: Option<Height>) -> String {
    block.map_or_else(|| "?".to_owned(), |block| block.to_string())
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
