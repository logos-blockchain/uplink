#![expect(
    clippy::print_stdout,
    reason = "This is a CLI application, printing to stdout is expected and convenient"
)]

//! `participation-oracle`: publishes and fixes period roots, over a LEZ wallet.
//!
//! The wallet is loaded the way the LEZ `wallet` binary loads it (`LEE_WALLET_HOME_DIR`), and pays
//! each publication from `--payer`.

use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use lee::AccountId;
use participation_core::{Period, merkle::MerkleTree};
use participation_oracle::{PathsFile, Publishing, period_state, publish, read_commitments};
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
    /// File of 32-byte voucher commitments, in slot order.
    #[arg(long)]
    commitments: PathBuf,
    /// File holding the oracle's 32-byte Ed25519 secret key, as hex.
    #[arg(long)]
    key_file: PathBuf,
    /// Public account in the wallet that pays the fee.
    #[arg(long)]
    payer: AccountId,
    /// Where to write every voucher's path (test tooling).
    #[arg(long)]
    out: Option<PathBuf>,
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
    let cms = read_commitments(
        &std::fs::read(&args.commitments)
            .with_context(|| format!("failed to read {}", args.commitments.display()))?,
    )?;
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

fn read_key(path: &std::path::Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let bytes: [u8; 32] = hex::decode(text.trim())
        .context("the key file is not hex")?
        .try_into()
        .map_err(|_bytes| anyhow::anyhow!("the key is not 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}
