# Participation devnet

A local network to try the participation flow on: four Logos blockchain nodes, a LEZ sequencer on
node-0, and the participation oracle, all in Docker. Each node's operator acts through
`just devnet` recipes from the host.

| Service | What it is | Host port |
|---|---|---|
| `node-0` … `node-3` | Logos blockchain nodes: the published node image (`ghcr.io/logos-blockchain/logos-blockchain-node:0.4.2`, logosctl running the catalog's `blockchain_module` 0.4.2) | 18080 … 18083 (HTTP API) |
| `sequencer` | LEZ v0.4.1 sequencer, built from source; creates the LEZ channel on node-0 | 3040 |
| `oracle` | `participation-oracle run`, publishing each period from node-0's finalized vouchers once its LEZ blocks are past | |

## Chain parameters

- Security parameter `k = 2`, with a slot activation coefficient of 1/2 and 1 s slots, so a block
  is final two blocks deep, a few seconds after it lands.
- **The four nodes stake equally** (`devnet_config --leader-stake-percent`, default 90% of the
  supply, split evenly), so each node leads about a quarter of the blocks and earns a voucher in
  each. The rest is every node's wallet notes.
- No blend nodes: `devnet/genesis/devnet_config.rs` builds the genesis with the node's own config
  generator (the one its multi-node tests use) and no providers.
- Every key is derived from the node's index, so the identities are the same on every run; only
  the genesis time changes.

## Running it

You need Docker and `just`. The nodes run the published node image; the genesis generator, the
sequencer and the oracle are built from source, so the first build takes a while, and later builds
reuse the cargo caches.

```sh
just devnet build   # pull the node image; build the generator, sequencer and oracle images
just devnet up      # write a genesis, start everything, deploy the program, start the oracle
just devnet logs    # follow the oracle as it publishes each period
```

`up` writes everything it generates under `devnet/state/`:

- `config/`: the genesis and node configs, and each node's **voucher master key**,
  `config/node-N/voucher_master_key`, the key its node derives its vouchers from.
- `sequencer/`: the sequencer's home, with a genesis funding each actor's public account.
- `wallets/`: a LEZ wallet per actor (`deployer`, `oracle`, `node-0` … `node-3`), each holding its
  funded public account (`wallets/<actor>/account`).
- `program`, `start_slot`: the deployed program, and the slot its first period starts at (the slot
  `up` deployed it at).

`just devnet down` stops the network and keeps it; `just devnet reset` deletes it, and the next `up`
starts a new chain.

A period is 30 blocks, about a minute at the devnet's block rate, and its claims stay open a period
and 10 blocks after it is published. To change those, set `PERIOD_BLOCKS` and `GRACE_BLOCKS` for
`up` and for every recipe after it: the oracle and the claims must agree on them, or the roots they
compute differ.

## The flow

Node N's operator acts through its own wallet, `devnet/state/wallets/node-N`, and finds its
vouchers with its node's voucher master key, as the Basecamp app will from the key the operator
pastes into it.

```sh
just devnet nodes        # heights and the last irreversible slot
just devnet periods      # the periods the oracle has published
just devnet vouchers 0   # each open period, and how many of its vouchers are node 0's
just devnet claim 0      # claim them for node 0's peer id, crediting its operator's public account
just devnet points 0     # node 0's peer id and points, per period, from its private participant
just devnet public-points 0  # the points credited to node 0's operator's public account
```

A period's vouchers can be claimed once the oracle publishes it, as soon as its blocks are final,
and until a period and the grace after that: 40 blocks, about a minute and twenty seconds, so claim
promptly (or raise `PERIOD_BLOCKS`). The first `vouchers` or `claim` compiles the CLI, which can
outlast that window. `claim` records what it claimed in the wallet's home, so running it again only
claims what is new.

A claim credits the operator's funded public account, which also pays its fee; the CLI's
`new-recipient` makes a fresh one instead.

Other recipes: `just devnet logs <service>`, `just devnet ps`, `just devnet participant <n>`,
`just devnet peer-id <n>`, and
`just devnet wallet <actor> <command>` for any LEZ wallet command (for instance
`just devnet wallet deployer account list`).

## Known quirks

- **Restarting the nodes can fork one off for good.** With k = 2 a block is final a few seconds
  after it lands, so a node that leads blocks before it reconnects after a restart finalizes its own
  fork and never syncs back ("Start block not found" in its log), and its vouchers stop counting.
  `just devnet nodes` shows it behind the others; `just devnet reset` and `up` start over.
- **The genesis generator is built from source.** It is the devnet's own code, compiled in the
  node's workspace (`docker/genesis.Dockerfile`), so the catalog has no build of it. `init` runs it
  once; `docker/node-entrypoint.sh` then starts each node's `blockchain_module` on its output.

- **The sequencer is built from source.** LEZ publishes a logosctl image
  (`lez/sequencer/service/logosctl/Dockerfile`, `sequencer_service-logosctl`), but it installs
  `lez_core` from the module catalog, whose newest release, 0.7.1, is LEZ v0.4.0-rc6. Once a
  `lez_core` pinning v0.4.1 (0.8.x) is published, `compose.yml` notes the switch.
- **Services reach node-0 by address.** A node's API refuses host names missing from its
  `api.backend.allowed_hosts`, so the sequencer and the oracle use `172.28.0.10`, not `node-0`.
- **The oracle executes guests in-process** (`participation_oracle`'s `prove` feature), so its
  image needs no `r0vm`. The host CLI uses the `r0vm` on your `PATH`.

- **The sequencer's fee reserve is 300%.** The blockchain re-prices storage gas at every epoch
  boundary, and at the genesis price of 1 a rise rounds up to a doubling. With LEZ's default 12%
  reserve, the inscription in flight at the first boundary could no longer pay its fee, the
  sequencer did not re-fund it, and every LEZ block after it stalled.
- `Failed to reconstruct block from proposal` in a node's log is a sibling block: when two leaders
  win the same slot, the later proposal's transactions may already be out of the mempool, and the
  node falls back to chain sync. With equal stake this happens often, and is harmless: only the
  canonical chain's vouchers count.
- The gossip mesh is sized for four nodes (`mesh_n: 3`); the node's default of six assumes a
  larger network.
- `SEQUENCER_LOG=info,logos_blockchain::zone_sdk=debug just devnet up` turns up the sequencer's
  logging.
