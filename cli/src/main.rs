#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "This is a CLI application, printing to stdout and stderr is expected and convenient"
)]

//! `participation`: a node operator's side of the participation program, over a LEZ wallet.
//!
//! The wallet is loaded the way the LEZ `wallet` binary loads it (`LEE_WALLET_HOME_DIR`). The
//! operator's vouchers are found from their node's voucher master key: each open period's vouchers
//! are read from a Bedrock node's finalized blocks, checked against the root the oracle published,
//! and matched against the vouchers the key derives. A cursor in the wallet's home remembers the
//! first period that may still be open and the first voucher index that may still be in one, so
//! closed periods are never read again.
//!
//! A claim runs privately through a private participant account, which records the node's peer id
//! and its points, and credits the points per period to a public recipient account, which signs.

use std::path::PathBuf;

use anyhow::{Context as _, Result, ensure};
use clap::{Parser, Subcommand};
use lee::AccountId;
use participation_core::{
    MAX_PEER_ID_LEN, Opening, PeerId, Period, PeriodState, Points, merkle::MerkleTree, predecessor,
};
use participation_oracle::{
    bedrock::{BedrockNode, first_slot},
    lez_block, period_state,
    service::first_unpublished,
};
use participation_wallet::{
    ClaimedRecord, PeriodClosed, claim,
    cursor::{Cursor, CursorFile},
    lez::{FeePayer, LezBackend, participation, public_points},
    vouchers::{MasterKey, Vouchers},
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
    /// Create a public account in the wallet to credit points to, and print its id.
    NewRecipient,
    /// Each open period: its deadline, and how many of its vouchers are the node's.
    Vouchers(Source),
    /// Claim every voucher of the node's in the periods still open.
    Claim {
        #[command(flatten)]
        source: Source,
        /// The private account the claims run through, recording the peer id and points.
        #[arg(long)]
        participant: AccountId,
        /// The public account of the wallet credited with the points; it signs each claim.
        #[arg(long)]
        recipient: AccountId,
        /// The node's libp2p peer id (`12D3Koo…`), recorded as given: it is not checked.
        #[arg(long, value_parser = parse_peer_id)]
        peer_id: PeerId,
        /// A public account in the wallet paying the fees. Without it, the wallet pays from the
        /// claim's private accounts.
        #[arg(long)]
        payer: Option<AccountId>,
        /// The record of claimed vouchers. Defaults to `participation-claimed` in the wallet's
        /// home.
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// The participant's peer id and points, per period.
    Points {
        #[arg(long)]
        participant: AccountId,
    },
    /// The points credited to a public account, per period.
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
    /// The Bedrock slot the first period's vouchers start at: the program's launch.
    #[arg(long, env = "PARTICIPATION_START_SLOT")]
    start_slot: u64,
    /// Where claims resume. Defaults to `participation-cursor` in the wallet's home.
    #[arg(long)]
    cursor: Option<PathBuf>,
}

/// An open period, and its vouchers from the node that are the node's, or why they couldn't be
/// read.
struct Found {
    state: PeriodState,
    opened: Result<Opened>,
}

struct Opened {
    tree: MerkleTree,
    leaves: usize,
    openings: Vec<Opening>,
    /// The lowest index the key derived any of them at.
    lowest_index: Option<u64>,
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
        Command::NewRecipient => {
            let (account, _) = wallet.create_new_account_public(None);
            wallet.store_persistent_data()?;
            println!("{account}");
        }
        Command::Vouchers(source) => {
            for found in find(&wallet, args.program, &source).await? {
                let state = &found.state;
                match &found.opened {
                    Ok(opened) => println!(
                        "period {}: open, closes at block {}, {} of {} vouchers are this node's",
                        state.period,
                        state
                            .closes_at()
                            .map_or_else(|| "?".to_owned(), |block| block.to_string()),
                        opened.openings.len(),
                        opened.leaves
                    ),
                    Err(error) => println!("period {}: {error:#}", state.period),
                }
            }
        }
        Command::Claim {
            source,
            participant,
            recipient,
            peer_id,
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
                recipient,
                peer_id,
                fee_payer: payer.map(FeePayer::Public),
                fee_params: FeeParams::default(),
            };
            // Oldest first, as the oldest closes first. A period that fails doesn't stop the
            // later ones.
            let mut failed = Vec::new();
            for found in periods {
                let period = found.state.period;
                let opened = match found.opened {
                    Ok(opened) => opened,
                    Err(error) => {
                        eprintln!("period {period}: {error:#}");
                        failed.push(period);
                        continue;
                    }
                };
                if opened.openings.is_empty() {
                    continue;
                }
                let claimed = claim(
                    &mut backend,
                    &mut record,
                    period,
                    opened.tree.root(),
                    opened.tree.leaf_count(),
                    opened.openings,
                )
                .await;
                match claimed {
                    Ok(report) => println!(
                        "period {period}: claimed {}, already claimed by this wallet {}, claimed \
                         elsewhere {}",
                        report.claimed, report.already_recorded, report.claimed_elsewhere
                    ),
                    Err(error) if error.downcast_ref::<PeriodClosed>().is_some() => println!(
                        "period {period}: its deadline passed before its claim landed; what it had not claimed \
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
            match participation(&wallet, args.program, participant).await? {
                Some(state) => {
                    println!("peer id: {}", bs58::encode(&state.peer_id.0).into_string());
                    print_points(&state.points);
                }
                None => println!("no claims yet"),
            }
        }
        Command::PublicPoints { account } => {
            print_points(&public_points(&wallet, args.program, account).await?);
        }
    }
    Ok(())
}

/// Every open period, oldest first, with the node's vouchers in it; and the cursor moved past the
/// periods found closed.
async fn find(
    wallet: &WalletCore<impl WalletSequencerClient>,
    program: AccountId,
    source: &Source,
) -> Result<Vec<Found>> {
    let text = std::fs::read_to_string(&source.voucher_key_file)
        .with_context(|| format!("failed to read {}", source.voucher_key_file.display()))?;
    let key: MasterKey = text.parse()?;
    let cursor_path = match &source.cursor {
        Some(path) => path.clone(),
        None => wallet_home()?.join("participation-cursor"),
    };
    let mut cursor_file = CursorFile::open(&cursor_path, program, key.id())?;
    let cursor = cursor_file.cursor();
    let node = BedrockNode::new(source.node.clone());
    let mine = key.derive_for_height(cursor.voucher_from, node.height().await?);

    let next = first_unpublished(|period| async move {
        Ok(period_state(wallet, program, period).await?.is_some())
    })
    .await?;
    // The clock is the last block's: a claim lands in a later one.
    let next_block = lez_block(wallet).await?.saturating_add(1);
    let mut found = Vec::new();
    let mut open_from = None;
    let mut period = cursor.open_from;
    while period < next {
        let state = period_state(wallet, program, period)
            .await?
            .with_context(|| format!("period {period} is not published"))?;
        if state.open_in(next_block) {
            open_from.get_or_insert(period);
            let opened = open(wallet, program, &node, source.start_slot, &mine, &state).await;
            found.push(Found { state, opened });
        }
        period = period.checked_add(1).context("period overflow")?;
    }
    let voucher_from = found
        .iter()
        .filter_map(|found| found.opened.as_ref().ok()?.lowest_index)
        .min()
        .unwrap_or(cursor.voucher_from);
    cursor_file.save(Cursor {
        open_from: open_from.unwrap_or(next),
        voucher_from,
    })?;
    Ok(found)
}

/// `state`'s period read from the node: its blocks from its predecessor's last to its own, which
/// must give the root the oracle published; and those of its vouchers `mine` opens.
async fn open(
    wallet: &WalletCore<impl WalletSequencerClient>,
    program: AccountId,
    node: &BedrockNode,
    launch_slot: u64,
    mine: &Vouchers,
    state: &PeriodState,
) -> Result<Opened> {
    let period = state.period;
    let previous = match predecessor(period) {
        Some(previous) => period_state(wallet, program, previous).await?,
        None => None,
    };
    let first_slot = first_slot(launch_slot, period, previous.as_ref())?;
    let vouchers = node
        .published_vouchers(first_slot, state.published.last_slot)
        .await?;
    let tree = MerkleTree::build(&vouchers);
    // The node's blocks must give the root the oracle published, or the paths won't verify.
    ensure!(
        (tree.root(), tree.leaf_count()) == (state.published.root, state.published.leaf_count),
        "the published root is not the one the node's blocks give: check --start-slot"
    );
    let found = mine.find_in(&vouchers);
    let lowest_index = found
        .iter()
        .filter_map(|(leaf, _)| mine.index_of(vouchers.get(usize::try_from(*leaf).ok()?)?))
        .min();
    let openings = found
        .into_iter()
        .map(|(index, secret)| Opening {
            secret,
            path: tree.path(index),
        })
        .collect();
    Ok(Opened {
        tree,
        leaves: vouchers.len(),
        openings,
        lowest_index,
    })
}

fn print_points(points: &std::collections::BTreeMap<Period, Points>) {
    for (period, earned) in points {
        println!("period {period}: {earned}");
    }
    let total: u64 = points.values().map(|&earned| u64::from(earned)).sum();
    println!("total: {total}");
}

/// A peer id in its usual base58 form, kept as the bytes it encodes.
fn parse_peer_id(text: &str) -> Result<PeerId> {
    let bytes = bs58::decode(text)
        .into_vec()
        .context("a peer id is base58, as `12D3KooW...`")?;
    ensure!(
        (1..=MAX_PEER_ID_LEN).contains(&bytes.len()),
        "a peer id is 1 to {MAX_PEER_ID_LEN} bytes"
    );
    Ok(PeerId(bytes))
}

fn wallet_home() -> Result<PathBuf> {
    std::env::var_os("LEE_WALLET_HOME_DIR")
        .map(PathBuf::from)
        .context("set LEE_WALLET_HOME_DIR, or pass --record and --cursor")
}
