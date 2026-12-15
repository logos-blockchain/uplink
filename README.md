# Uplink

The participation program for the Logos Execution Zone (LEZ).

A node operator earns one point for each block it produced in a period. Every block carries a
voucher commitment; an oracle publishes a Merkle root of each period's commitments, and the operator
claims privately by opening its vouchers against that root. Points accumulate per period in the
operator's own private account, and are redeemed privately to public accounts of the operator's
choosing.

## How a claim works

| Actor | Account | Visibility | Holds |
|---|---|---|---|
| Period | PDA of the period | public | the period's root, leaf count and revision |
| Nullifier | PDA of a voucher's nullifier | public | that the voucher was claimed |
| Participant | the operator's private account | private | points per period |

1. **The oracle publishes a period.** It builds a SHA-256 Merkle tree of the period's voucher
   commitments and signs its root; anyone submits it. The program holds the oracle's Ed25519 public
   key. A fix replaces the root under the next revision, which the signature covers, so an earlier
   publication can't be resent to undo it.
2. **The operator claims.** In one privacy-preserving transaction, the participant opens each voucher
   (`Poseidon2(REWARD_VOUCHER, secret)` over BN254, as Bedrock computes it), checks it against the
   period's root, adds a point per voucher to its own state, and sends the period actor only the
   vouchers' nullifiers. The participant is presented blinded, so the public side never sees who
   claimed.
3. **Each voucher is spent once.** The period actor checks the root is current and spends each
   nullifier, a new PDA that refuses a second spend. The nullifier is domain-separated from
   Bedrock's own, so a claim here can't be linked to the Bedrock reward claim.
4. **Claims have a deadline.** Period k's vouchers can be claimed during periods k + 1 and k + 2
   (`CLAIM_PERIODS` = 3). Periods are published in order, after they end, so publishing period
   k + 2 closes period k: no more claims, and no more fixes.

## How a redemption works

| Actor | Account | Visibility | Holds |
|---|---|---|---|
| Participant | the operator's private account | private | points per period, and those redeemed |
| Recipient | any public account the operator chooses | public | the points redeemed to it |

In one privacy-preserving transaction, the participant moves some of its points, at most those
earned and not yet redeemed, to a public account, which signs the transaction to receive them. The
participant adds them to its redeemed count and sends `Credit` to the recipient's actor, carrying
the recipient's grant; the recipient adds them to its balance only if it holds that grant. The
participant is presented blinded, so the chain shows the recipient and the amount, not who redeemed.

The recipient can be a fresh account for each redemption, or one reused across them; it need not
exist on chain beforehand, since its signature creates it. Redemptions to one account add up, and
can be linked to each other through it. Because the recipient must sign, points can't be sent to an
account that didn't ask for them, and no redemption can write into one of the program's own PDAs.

## The oracle

`participation-oracle publish --node <URL> --start-slot <SLOT> --period <N>` reads period N's voucher
commitments from a Bedrock node and publishes their root. Every Bedrock block header carries its
leader's voucher commitment, and the ledger adds exactly that one to its vouchers for each block, so
a period's commitments are those of the canonical blocks in its slots, in slot order.

Periods start at the program's launch, `--start-slot`, and last `--period-secs` each (3 minutes by
default, while under test): period N covers the slots that start in `[N * length, (N + 1) * length)`
after the start slot, converted with the chain's slot durations, era by era. The oracle reads a
period only once the node's last irreversible block is at or past its last slot (`--wait` polls until
then), and checks the blocks it read chain together from the block before the period to the one
after, so a block the node's stream dropped fails the publication rather than leaving a voucher out.
`--commitments <FILE>` still publishes from a file of 32-byte commitments instead.

`participation-oracle run --node <URL> --start-slot <SLOT> --key-file <FILE> --payer <ACCOUNT>` runs
the oracle as a service: every `--interval-secs` (5) it finds the first period not yet published on
chain, publishes it once it is final, and sends it again if it has not landed after a minute (a second
first publication of a period is refused on chain, so a resend never publishes twice). It keeps no
state of its own, so a restart picks up where the chain is. A period with no blocks stops it, since
the program takes no empty period: it logs that on every check rather than skipping ahead.

[`docs/actors_and_workflow.md`](docs/actors_and_workflow.md) gives each actor's code and every
workflow; [`docs/implementation_plan.md`](docs/implementation_plan.md) the plan it was built to.

## Layout

| Path | Crate | What it holds |
|---|---|---|
| `programs/participation/core` | `participation_core` | Types, derivations, the voucher opening and accelerated Poseidon2, the Merkle tree, the oracle signature |
| `programs/participation` | `participation_program` | The actors' handlers, with unit, runtime and cycle tests |
| `programs/participation/methods` | `participation_methods` | The guest entry point, and the built binary packed as a `Program` |
| `artifacts/programs/participation` | | The reproducibly built guest binary |
| `oracle` | `participation_oracle` | Publishing and fixing period roots, and its CLI |
| `wallet` | `participation_wallet` | Claiming through the LEZ wallet, in batches, redeeming, and reading points |
| `integration_tests` | `participation_integration_tests` | End-to-end tests against a sequencer and a Bedrock node |
| `tools/prove_bench` | `prove_bench` | Proves a claim of 1 to 16 vouchers for real and reports its cost |

LEZ crates are pinned to one release (`v0.4.1`). Every LEZ crate must come from the same tag.

## Building

The guest binary is committed, so a normal build does not need Docker. After changing the program or
its dependencies, rebuild it, and check it reproduces:

```sh
just build-artifacts
just check-artifacts
```

## Testing

```sh
just test-unit             # core, program (handlers, runtime, cycles), oracle and wallet
just resolve-bedrock-node  # once per LEZ version: the end-to-end tests run a Bedrock node in Docker
just test                  # everything, including the end-to-end tests
```

Tests always run with `RISC0_DEV_MODE=1`, so they execute the guest without proving.

## Cost

A one-voucher claim proves in about 6 minutes on a laptop CPU (an i7-1270P, 9.3 GiB peak), and an
8-voucher claim in about 10: LEZ's privacy circuit, one 2^20 segment, is most of a small claim's
cost, and each further voucher adds about 130k guest cycles. `MAX_CLAIM_VOUCHERS` is 16.
[`docs/cycles.md`](docs/cycles.md) has the measurements. To prove a claim of N vouchers on another
machine (several GB of memory, minutes of CPU):

```sh
cargo build --release -p prove_bench -j 4
target/release/prove_bench N
```

## Not yet here

- **Payout** of the points redeemed to public accounts.
- **The launch slot** is passed to the oracle, not fixed anywhere on chain, and the 3-minute period is
  for testing.
- **A devnet and an operator CLI**, in place of the referral program's.
- **The oracle key** is a development key.
