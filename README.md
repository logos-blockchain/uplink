# Uplink

The participation program for the Logos Execution Zone (LEZ).

A node operator earns one point for each block it produced in a period. Every block carries a
voucher commitment; an oracle publishes a Merkle root of each period's commitments, and the operator
claims privately by opening its vouchers against that root. A claim credits its points, per period,
to a public account of the operator's choosing, and records them with the operator's declared peer
id in the operator's own private account.

## How a claim works

| Actor | Account | Visibility | Holds |
|---|---|---|---|
| Period | PDA of the period | public | the period's root, leaf count, revision, last slot, claim window and publication block |
| Nullifier | PDA of a voucher's nullifier | public | that the voucher was claimed |
| Participant | the operator's private account | private | its declared peer id, and points per period |
| Recipient | a public account the operator chooses | public | points credited to it, per period |

1. **The oracle publishes a period.** It builds a SHA-256 Merkle tree of the period's voucher
   commitments and signs its root, the slot of the last Bedrock block it took vouchers from, and the
   claim window; anyone submits it. The program holds the oracle's Ed25519 public key, and reads the
   LEZ clock program for the block the publication lands in. A fix replaces the root under the next
   revision, which the signature covers, so an earlier publication can't be resent to undo it.
2. **The operator claims.** In one transaction, the participant opens each voucher
   (`Poseidon2(REWARD_VOUCHER, secret)` over BN254, as Bedrock computes it), checks it against the
   period's root, records the points and its peer id in its own state, sends the period actor only
   the vouchers' nullifiers, and sends `Credit` to the recipient's actor.
3. **Each voucher is spent once.** The period actor checks the root is current and spends each
   nullifier, a new PDA that refuses a second spend. The nullifier is domain-separated from
   Bedrock's own, so a claim here can't be linked to the Bedrock reward claim.
4. **The recipient is credited.** The recipient adds the points to its total for the period. It
   must be the public account of its own initial key, and must sign the claim, so points can't be
   sent to an account that didn't ask for them, nor into one of the program's own PDAs. It can be a
   fresh account for each claim, or one reused across claims and periods; it need not exist on chain
   beforehand, since its signature creates it.
5. **Claims have a deadline.** A period's vouchers can be claimed from its publication until a
   period and the grace later, in LEZ blocks: the clock at publication plus
   `PERIOD_BLOCKS + GRACE_BLOCKS` (120,960 + 17,280, about 16 days at 10 s blocks). A fix restarts
   the window from the clock at the fix, so every voucher of the fixed tree gets all of it. A claim,
   and a fix, return a block validity window ending at the deadline, so the sequencer includes
   them only in blocks before it; one that lands later reverts whole, its credit with it. Claims
   don't read the clock, so a claim's proof stays valid right up to the deadline.

### What a claim reveals

A claim is meant to run as a privacy-preserving transaction, with its fee paid from a private
account. The participant is then presented blinded, so the chain shows the nullifiers spent, the
recipient and the points credited to it, and not who claimed or which vouchers. Nothing on chain
enforces this: a claim sent as a public transaction, or paid from a public account, reveals the
participant and its vouchers, and while it waits to be included anyone who sees it can copy its
openings into a claim of their own.

The recipient's points per period are public, for a leaderboard. An operator who wants no public
total across periods credits a fresh recipient each claim.

The peer id is the operator's word, not checked against the vouchers. It is recorded only in the
participant's private state, where whoever holds that account's viewing key, such as the program's
operator, can read it alongside the points claimed.

## The oracle

Periods are runs of LEZ blocks, where claims are made: period 0 is the first `PERIOD_BLOCKS` from the
program's launch block, `--start-block`, and each later period the next `PERIOD_BLOCKS`. Once a
period's blocks are past, the oracle takes every voucher Bedrock has finalized since the previous
period's: period 0 from the launch slot, `--start-slot`, and each later period from the slot after
its predecessor's last slot, which the predecessor's publication records. The period's own last slot
is the node's last irreversible block when the oracle reads it. Bedrock's clock plays no part in
which period a voucher falls in: the oracle is trusted to select them. A voucher in two periods'
trees is still claimed once, since its nullifier doesn't depend on the period.

Every Bedrock block header carries its leader's voucher commitment, and the ledger adds exactly that
one to its vouchers for each block. The oracle checks the blocks it read chain together from the
block before them to the one after, so a block the node's stream dropped fails the publication
rather than leaving a voucher out.

`participation-oracle publish --node <URL> --start-slot <SLOT> --period <N>` reads period N's
vouchers from a Bedrock node and publishes their root (`--wait` polls until the node has finalized a
block from the period's first slot). `--commitments <FILE>` publishes from a file of 32-byte
commitments instead, with `--last-slot`. `--period-blocks` and `--grace-blocks` set the claim
window, and the period length for `run`; shorter values are for testing.

`participation-oracle run --node <URL> --start-slot <SLOT> --start-block <BLOCK> --key-file <FILE>
--payer <ACCOUNT>` runs the oracle as a service: every `--interval-secs` (5) it finds the first
period not yet published on chain, publishes it once the LEZ clock is past its last block, and sends
it again if it has not landed after a minute (a second first publication of a period is refused on
chain, so a resend never publishes twice). It keeps no state of its own, so a restart picks up where
the chain is.

## The operator CLI

`participation claim` claims the node's vouchers in every open period. It reads only open periods: a
cursor in the wallet's home (`participation-cursor`) holds the first period that may still be open
and the first voucher index that may still be in one, so periods past their deadline are not read again. A period
is read from the operator's own Bedrock node over the slots its publication covers, and one whose
blocks don't give its published root fails alone, and the others are still claimed. When a
batch fails, the wallet reads its nullifier accounts: it records the spent ones and resubmits the
rest, and stops with an error when none is spent.

An operator with a share s of the stake has about s × 40,320 vouchers a period (two weeks of
Bedrock blocks at 1 s slots and a slot activation coefficient of 1/30), so about s × 2,520 claims of
16 to prove within the claim window. At the proving cost below, one laptop keeps up for s up to about
0.75 if it claims through the window, not only near its end.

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
| `wallet` | `participation_wallet` | Claiming through the LEZ wallet, in batches, and reading points |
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

- **Payout** of the points credited to public accounts.
- **The launch slot and the period lengths** are passed to the oracle and every operator, not fixed
  anywhere on chain.
- **A devnet and an operator CLI**, in place of the referral program's.
- **The oracle key** is a development key.
