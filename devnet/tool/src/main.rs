#![expect(
    clippy::print_stdout,
    reason = "This is a CLI application, printing to stdout is expected and convenient"
)]

//! `participation-devnet`: sets up the devnet's LEZ side.
//!
//! Each actor of the devnet (the deployer, the oracle and each node's operator) has its own LEZ
//! wallet under `<state>/wallets/<actor>`, holding one public account the sequencer's genesis
//! funds. `init` writes the sequencer's home and those wallets before the sequencer first starts;
//! `deploy` deploys the participation program and records the slot its first period starts at.

use core::time::Duration;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use lee::{
    AccountId,
    signature::{PublicAccountSecret, public_account_id},
};
use participation_oracle::{bedrock::BedrockNode, lez_block};
use program_loader_core::MAX_SEGMENT_DATA_LEN;
use sequencer_service_rpc::SequencerClient;
use test_fixtures::{
    config::{CHANNEL_SIGNING_KEY, SequencerPartialConfig, genesis_from_accounts},
    setup::SequencerSetup,
};
use url::Url;
use wallet::{
    WalletCore,
    cli::execute_subcommand,
    config::{SequencerConnectionData, WalletConfig},
    program_facades::program_loader::ProgramLoader,
};

/// The development oracle key's seed, matching the program's `ORACLE_PUBLIC_KEY`.
const ORACLE_SEED: [u8; 32] = [1; 32];
/// What genesis gives each actor's public account.
const ACTOR_BALANCE: u128 = 10_000_000_000_000;
/// Node 0 as the sequencer's container reaches it; `SEQUENCER_BEDROCK_NODE_URL` names it too.
const NODE_0: &str = "172.28.0.10:18080";
/// The sequencer's home inside its container.
const SEQUENCER_HOME: &str = "/var/lib/sequencer_service";
const SEQUENCER_ATTEMPTS: u32 = 300;
/// The sequencer's fee reserve over the current price, in percent.
const PRIORITY_FEE_PERCENT: u64 = 300;

#[derive(Parser)]
#[command(about = "Sets up the participation devnet's LEZ side")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write the sequencer's home (config, genesis funding every actor, keys) and each actor's
    /// wallet. Run once, before the sequencer first starts.
    Init {
        /// The devnet's state directory.
        #[arg(long)]
        state: PathBuf,
        /// Number of node operators to make wallets for.
        #[arg(long, default_value_t = 4)]
        nodes: usize,
        /// The sequencer, as the host reaches it.
        #[arg(long, default_value = "http://127.0.0.1:3040")]
        sequencer: Url,
        /// The sequencer, as the oracle's container reaches it.
        #[arg(long, default_value = "http://sequencer:3040")]
        oracle_sequencer: Url,
    },
    /// Deploy the participation program and record the slot its first period starts at. Skips
    /// whatever is already done, so it can be run again.
    Deploy {
        /// The devnet's state directory.
        #[arg(long)]
        state: PathBuf,
        /// Node 0's HTTP API, as the host reaches it.
        #[arg(long, default_value = "http://127.0.0.1:18080")]
        node: Url,
    },
    /// Run a LEZ wallet command against the wallet in `LEE_WALLET_HOME_DIR`.
    Wallet {
        #[command(subcommand)]
        command: wallet::cli::Command,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Init {
            state,
            nodes,
            sequencer,
            oracle_sequencer,
        } => init(&state, nodes, &sequencer, &oracle_sequencer),
        Command::Deploy { state, node } => deploy(&state, node).await,
        Command::Wallet { command } => {
            let mut wallet = WalletCore::from_env().context("failed to load the wallet")?;
            let output = execute_subcommand(&mut wallet, command).await?;
            wallet.store_persistent_data()?;
            println!("{output:?}");
            Ok(())
        }
    }
}

/// The devnet's actors: the deployer, the oracle and each node's operator.
fn actors(nodes: usize) -> Vec<String> {
    ["deployer".to_owned(), "oracle".to_owned()]
        .into_iter()
        .chain((0..nodes).map(|node| format!("node-{node}")))
        .collect()
}

/// The secret of `actor`'s public account: its name, padded. The same on every run.
fn actor_secret(actor: &str) -> PublicAccountSecret {
    let mut bytes = [b'.'; 32];
    let name = actor.as_bytes();
    bytes[..name.len()].copy_from_slice(name);
    PublicAccountSecret::new(bytes)
}

fn init(state: &Path, nodes: usize, sequencer: &Url, oracle_sequencer: &Url) -> Result<()> {
    let actors = actors(nodes);
    let accounts: Vec<(PublicAccountSecret, u128)> = actors
        .iter()
        .map(|actor| (actor_secret(actor), ACTOR_BALANCE))
        .collect();

    // The sequencer's home, as LEZ's own test harness writes it, with the devnet's genesis and
    // funding key, and its paths as the container sees them.
    let home = state.join("sequencer");
    fs::create_dir_all(&home)?;
    let node: SocketAddr = NODE_0.parse()?;
    // Storage gas is re-priced at every epoch boundary, and from the genesis price of 1 a rise
    // rounds up to a doubling: a reserve of LEZ's default 12% leaves the inscription in flight
    // unable to pay, stalling every LEZ block after it.
    let partial = SequencerPartialConfig {
        priority_fee_percent: PRIORITY_FEE_PERCENT,
        ..SequencerPartialConfig::default()
    };
    let mut config = SequencerSetup::new(partial, node)
        .with_genesis(genesis_from_accounts(&accounts, 0))
        .prepare_sequencers_config(home.clone())?;
    config.home = PathBuf::from(SEQUENCER_HOME);
    fs::write(
        home.join("sequencer_config.json"),
        serde_json::to_vec_pretty(&config)?,
    )?;
    fs::write(home.join("channel_signing_key"), CHANNEL_SIGNING_KEY)?;
    let funding = fs::read_to_string(state.join("config/sequencer_funding_key"))
        .context("run the genesis generator first")?;
    fs::write(home.join("bedrock_funding_public_key"), funding.trim())?;

    for (actor, (secret, _)) in actors.iter().zip(accounts) {
        let url = if actor == "oracle" {
            oracle_sequencer
        } else {
            sequencer
        };
        let wallet_home = state.join("wallets").join(actor);
        let mut wallet = create_wallet(&wallet_home, url)?;
        wallet
            .storage_mut()
            .key_chain_mut()
            .add_imported_public_account(secret.clone());
        wallet.store_persistent_data()?;
        fs::write(
            wallet_home.join("account"),
            public_account_id(&secret).to_string(),
        )?;
    }
    fs::write(state.join("oracle.key"), hex::encode(ORACLE_SEED))?;
    fs::copy(
        state.join("wallets/oracle/account"),
        state.join("oracle_payer"),
    )?;
    println!(
        "Wrote the sequencer's home and the wallets of {}",
        actors.join(", ")
    );
    Ok(())
}

async fn deploy(state: &Path, node: Url) -> Result<()> {
    let home = state.join("wallets/deployer");
    let mut deployer = open_wallet(&home)?;
    wait_for_sequencer(&deployer).await?;

    let program_file = state.join("program");
    let program: AccountId = if program_file.exists() {
        fs::read_to_string(&program_file)?.trim().parse()?
    } else {
        let payer: AccountId = fs::read_to_string(home.join("account"))?.trim().parse()?;
        let program = deploy_program(&mut deployer, payer).await?;
        fs::write(&program_file, program.to_string())?;
        program
    };
    println!("The participation program is {program}");

    // The program launches now: its first period starts at the current LEZ block, and its vouchers
    // at node 0's current slot.
    let start_file = state.join("start_slot");
    let start_block_file = state.join("start_block");
    if !start_file.exists() || !start_block_file.exists() {
        let slot = BedrockNode::new(node).current_slot().await?;
        let block = lez_block(&deployer).await?;
        fs::write(&start_file, slot.to_string())?;
        fs::write(&start_block_file, block.to_string())?;
    }
    println!(
        "Its first period starts at LEZ block {}, its vouchers at slot {}",
        fs::read_to_string(&start_block_file)?.trim(),
        fs::read_to_string(&start_file)?.trim()
    );
    Ok(())
}

/// Deploys the participation guest immutable, paid by `payer`, and returns its program id.
async fn deploy_program(
    wallet: &mut WalletCore<SequencerClient>,
    payer: AccountId,
) -> Result<AccountId> {
    let program = participation_methods::participation();
    let byte_len = program
        .user_elf()
        .context("the participation program does not decode")?
        .len();
    let segments: Vec<AccountId> =
        core::iter::repeat_with(|| wallet.create_new_account_public(None).0)
            .take(byte_len.div_ceil(MAX_SEGMENT_DATA_LEN))
            .collect();
    let (header, _) = wallet.create_new_account_public(None);
    wallet.store_persistent_data()?;
    ProgramLoader(&*wallet)
        .deploy(header, &segments, program.elf().to_vec(), true, Some(payer))
        .await
}

/// A new, unencrypted wallet at `home` talking to `sequencer`.
fn create_wallet(home: &Path, sequencer: &Url) -> Result<WalletCore<SequencerClient>> {
    fs::create_dir_all(home)?;
    let config_path = home.join("wallet_config.json");
    let config = WalletConfig {
        sequencer: SequencerConnectionData {
            sequencer_addr: sequencer.clone(),
            basic_auth: None,
        },
        ..WalletConfig::default()
    };
    fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    let (wallet, _mnemonic) =
        WalletCore::new_init_storage(config_path, home.join("storage.json"), None, "")?;
    Ok(wallet)
}

fn open_wallet(home: &Path) -> Result<WalletCore<SequencerClient>> {
    WalletCore::new_update_chain(
        home.join("wallet_config.json"),
        home.join("storage.json"),
        None,
        "",
    )
    .with_context(|| format!("failed to open the wallet at {}", home.display()))
}

async fn wait_for_sequencer(wallet: &WalletCore<SequencerClient>) -> Result<()> {
    println!("Waiting for the sequencer to create its channel and start producing blocks");
    for _ in 0..SEQUENCER_ATTEMPTS {
        if wallet.get_last_block_id().await.is_ok_and(|id| id > 0) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("the sequencer never answered")
}
