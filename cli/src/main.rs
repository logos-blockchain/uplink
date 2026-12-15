#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "This is a CLI application, printing to stdout and stderr is expected and convenient"
)]

//! `participation`: a node operator's side of the participation program, over a LEZ wallet.
//!
//! The wallet is loaded the way the LEZ `wallet` binary loads it (`LEE_WALLET_HOME_DIR`). The
//! operator's vouchers are found from their node's voucher master key: each published period's
//! vouchers are read from a Bedrock node's finalized blocks, checked against the root the oracle
//! published, and matched against the vouchers the key derives.

use core::time::Duration;
use std::path::PathBuf;

use anyhow::{Context as _, Result, ensure};
use clap::{Parser, Subcommand};
use lee::AccountId;
use participation_core::{FIRST_PERIOD, Opening, Period, PeriodState, merkle::MerkleTree};
use participation_oracle::{
    bedrock::{BedrockNode, PeriodVouchers, Schedule},
    period_state,
};
use participation_wallet::{
    ClaimedRecord, PeriodClosed, claim,
    lez::{FeePayer, LezBackend, participation, public_points},
    vouchers::MasterKey,
};
use url::Url;
use wallet::{FeeParams, WalletCore, WalletSequencerClient};

#[derive(Parser)]
#[command(about = "Claims a node's participation points")]
struct Args {
    /// Account the participation program is deployed at.
    #[arg(long, env = "PARTICIPATION_PROGRAM")]
    program: AccountId,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a private participant account in the wallet, and print its id.
    NewParticipant,
    /// Each published period: whether it is open, and how many of its vouchers are the node's.
    Vouchers(Source),
    /// Claim every voucher of the node's in the periods still open.
    Claim {
        #[command(flatten)]
        source: Source,
        /// The private account the points go to.
        #[arg(long)]
        participant: AccountId,
        /// A public account in the wallet paying the fees. Without it, the wallet pays from the
        /// claim's private accounts.
        #[arg(long)]
        payer: Option<AccountId>,
        /// The record of claimed vouchers. Defaults to `participation-claimed` in the wallet's
        /// home.
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// The participant's points, per period, and those redeemed and left.
    Points {
        #[arg(long)]
        participant: AccountId,
    },
    /// Create a public account in the wallet to redeem points to, and print its id.
    NewRecipient,
    /// Redeem the participant's points to a public account of the wallet, which signs to receive
    /// them.
    Redeem {
        #[arg(long)]
        participant: AccountId,
        /// The public account the points go to.
        #[arg(long)]
        to: AccountId,
        /// How many points. Defaults to every point left.
        #[arg(long)]
        points: Option<u64>,
        /// A public account in the wallet paying the fee. Without it, the wallet pays from the
        /// redemption's private accounts.
        #[arg(long)]
        payer: Option<AccountId>,
    },
    /// The points redeemed to a public account.
    PublicPoints {
        #[arg(long)]
        account: AccountId,
    },
}

/// Where the node's vouchers come from.
#[derive(clap::Args)]
struct Source {
    /// File holding the node's voucher master key, as its keystore holds it (`!Zk <hex>` or hex).
    #[arg(long)]
    voucher_key_file: PathBuf,
    /// Bedrock node whose finalized blocks hold the periods' vouchers.
    #[arg(long, env = "BEDROCK_NODE")]
    node: Url,
    /// The slot the first period starts at: the program's launch.
    #[arg(long, env = "PARTICIPATION_START_SLOT")]
    start_slot: u64,
    /// How long a period lasts, in seconds.
    #[arg(long, env = "PARTICIPATION_PERIOD_SECS", default_value_t = participation_oracle::bedrock::DEFAULT_PERIOD_LENGTH.as_secs())]
    period_secs: u64,
}

/// A published period, its vouchers from the node, and those of them that are the node's.
struct Found {
    state: PeriodState,
    tree: MerkleTree,
    leaves: usize,
    openings: Vec<Opening>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let mut wallet = WalletCore::from_env().context("failed to load the wallet")?;
    match args.command {
        Command::NewParticipant => {
            let (account, _) = wallet.create_new_account_private(None);
            wallet.store_persistent_data()?;
            println!("{account}");
        }
        Command::Vouchers(source) => {
            for found in find(&wallet, args.program, &source).await? {
                println!(
                    "period {}: {}, {} of {} vouchers are this node's",
                    found.state.period,
                    if found.state.closed { "closed" } else { "open" },
                    found.openings.len(),
                    found.leaves
                );
            }
        }
        Command::Claim {
            source,
            participant,
            payer,
            record,
        } => {
            let record = match record {
                Some(path) => path,
                None => wallet_home()?.join("participation-claimed"),
            };
            let mut record = ClaimedRecord::open(&record)?;
            let periods = find(&wallet, args.program, &source).await?;
            let mut backend = LezBackend {
                wallet: &mut wallet,
                program: args.program,
                participant,
                fee_payer: payer.map(FeePayer::Public),
                fee_params: FeeParams::default(),
            };
            // Oldest first, as the oldest closes first. A period that fails doesn't stop the
            // later ones: claims close two periods on, so a period can close between reading its
            // state and claiming it, and the next period is still worth claiming.
            let mut failed = Vec::new();
            for found in periods {
                let period = found.state.period;
                if found.state.closed || found.openings.is_empty() {
                    continue;
                }
                let claimed = claim(
                    &mut backend,
                    &mut record,
                    period,
                    found.tree.root(),
                    found.tree.leaf_count(),
                    found.openings,
                )
                .await;
                match claimed {
                    Ok(report) => println!(
                        "period {period}: claimed {}, already claimed by this wallet {}, claimed \
                         elsewhere {}",
                        report.claimed, report.already_recorded, report.claimed_elsewhere
                    ),
                    Err(error) if error.downcast_ref::<PeriodClosed>().is_some() => println!(
                        "period {period}: closed before its claim landed; what it had not claimed \
                         is lost"
                    ),
                    Err(error) => {
                        eprintln!("period {period}: the claim failed: {error:#}");
                        failed.push(period);
                    }
                }
            }
            backend.wallet.store_persistent_data()?;
            ensure!(
                failed.is_empty(),
                "the claims of periods {failed:?} failed; run `claim` again to retry them"
            );
        }
        Command::Points { participant } => {
            let state = participation(&wallet, args.program, participant).await?;
            let total: u64 = state.points.values().map(|&p| u64::from(p)).sum();
            for (period, earned) in &state.points {
                println!("period {period}: {earned}");
            }
            println!("total: {total}");
            println!("redeemed: {}", state.redeemed);
            println!("left: {}", state.redeemable());
        }
        Command::NewRecipient => {
            let (account, _) = wallet.create_new_account_public(None);
            wallet.store_persistent_data()?;
            println!("{account}");
        }
        Command::Redeem {
            participant,
            to,
            points,
            payer,
        } => {
            let left = participation(&wallet, args.program, participant)
                .await?
                .redeemable();
            let points = points.unwrap_or(left);
            ensure!(points > 0, "the participant has no points left to redeem");
            ensure!(
                points <= left,
                "the participant has only {left} points left to redeem"
            );
            let mut backend = LezBackend {
                wallet: &mut wallet,
                program: args.program,
                participant,
                fee_payer: payer.map(FeePayer::Public),
                fee_params: FeeParams::default(),
            };
            backend.redeem(to, points).await?;
            backend.wallet.store_persistent_data()?;
            println!("redeemed {points} points to {to}");
        }
        Command::PublicPoints { account } => {
            println!("{}", public_points(&wallet, args.program, account).await?);
        }
    }
    Ok(())
}

/// Every published period, with the node's vouchers in it.
async fn find(
    wallet: &WalletCore<impl WalletSequencerClient>,
    program: AccountId,
    source: &Source,
) -> Result<Vec<Found>> {
    let text = std::fs::read_to_string(&source.voucher_key_file)
        .with_context(|| format!("failed to read {}", source.voucher_key_file.display()))?;
    let key: MasterKey = text.parse()?;
    let node = BedrockNode::new(source.node.clone());
    let schedule = Schedule {
        start_slot: source.start_slot,
        length: Duration::from_secs(source.period_secs),
    };
    let mine = key.derive_for_height(node.height().await?);

    let mut found = Vec::new();
    let mut period: Period = FIRST_PERIOD;
    while let Some(state) = period_state(wallet, program, period).await? {
        let PeriodVouchers::Final { vouchers, .. } =
            node.period_vouchers(&schedule, period).await?
        else {
            anyhow::bail!("period {period} is published but the node has not finalized it yet");
        };
        let tree = MerkleTree::build(&vouchers);
        // The node's blocks must give the root the oracle published, or the paths won't verify.
        ensure!(
            (tree.root(), tree.leaf_count()) == (state.root, state.leaf_count),
            "period {period}'s published root is not the one the node's blocks give: check \
             --start-slot and --period-secs"
        );
        let openings = mine
            .find_in(&vouchers)
            .into_iter()
            .map(|(index, secret)| Opening {
                secret,
                path: tree.path(index),
            })
            .collect();
        found.push(Found {
            state,
            tree,
            leaves: vouchers.len(),
            openings,
        });
        period = period.checked_add(1).context("period overflow")?;
    }
    Ok(found)
}

fn wallet_home() -> Result<PathBuf> {
    std::env::var_os("LEE_WALLET_HOME_DIR")
        .map(PathBuf::from)
        .context("set LEE_WALLET_HOME_DIR, or pass --record")
}
