# Participation program: implementation plan

> **The plan the program was first built to.** It describes a toy voucher opening, a claim limit of 64 and no claim deadline. The program has since moved on: it opens real Bedrock vouchers with Poseidon2, limits a claim to 16 vouchers, and closes a period's claims a period and a grace, in LEZ blocks read from the clock program, after it is published. The [README](../README.md), [`actors_and_workflow.md`](actors_and_workflow.md) and [`cycles.md`](cycles.md) describe it as it is.

This document provides an outline for implementing the participation program: a LEZ program that gives a node operator one point for each block it produced in a period. An oracle publishes a SHA-256 Merkle root of each period's voucher commitments. A user opens their vouchers in a private execution, proves each one is in the period's tree, and earns one point per voucher in their own private participant actor, recorded per period. A public nullifier per voucher stops it being claimed twice. Points are redeemed at the end of the testnet by opening the participant's private account (see *Deferred*).

The program replaces Uplink's referral program but shares no code with it. It borrows two patterns from Uplink: a hardcoded oracle key, and one public PDA per period. Uplink hardcoded the oracle's account and required it to sign; here the program holds the oracle's public key and checks its signature on each publication, so the oracle needs no account or actor.

This plan uses a **toy voucher opening**: a voucher commitment is `SHA256(tag || secret)`, not Bedrock's `Poseidon2(REWARD_VOUCHER, secret)`. The Merkle tree, the nullifiers, the points and the oracle are implemented in full. The opening sits behind one function, so the real one replaces it without changing any account, message or tree format (see *Toy voucher opening*).

The work lives in the Uplink repository, in place of the referral program, not in LEZ. It pins one LEZ release, `v0.4.1` (the actor model), and every LEZ crate comes from that tag.

| # | Commit | What it does | Depends on | Rough diff |
| --- | --- | --- | --- | ---: |
| 0 | Workspace scaffold | Cargo workspace pinned to LEZ `v0.4.1`; the crates below, empty; a guest that builds; `justfile` with `RISC0_DEV_MODE=1` | – | +250 |
| 1 | Runtime spike | A throwaway guest and integration test that confirm the three runtime behaviours the design relies on | 0 | +250 |
| 2 | Core types and derivations | `Period`, `Points`, state and message types, PDA seeds, the toy voucher opening and the nullifier, with known-answer tests | 0 | +350 |
| 3 | Merkle tree | SHA-256 tree: builder (oracle), path generation, path verification (guest) | 2 | +300 |
| 4 | Period actor | `Publish` (first publication, then fixes, which are unexpected), signed by the oracle key and checked by the period's PDA actor | 2, 3 | +200 |
| 5 | Claim | Private participant actor (openings and points), period `Claim`, nullifier actors | 1, 4 | +400 |
| 6 | Guest and cycle budget | The guest entry point, the reproducible artifact, and cycle counts for claims of 1–N vouchers | 5 | +200 |
| 7 | Oracle CLI | Builds a period's tree from a commitment list, publishes or fixes its root; writes paths for tests | 3, 6 | +300 |
| 8 | Wallet | Builds and submits claims through the LEZ wallet; reads points | 6 | +450 |
| 9 | End-to-end tests | The full flow against a local sequencer | 7, 8 | +400 |

Commits land in order. The *Depends on* column shows which earlier commits each one actually needs. Diff sizes are rough estimates, not from drafted code.

## Design summary

**Actors.** Every piece of state is one actor, `(account, program)`, of the participation program:

| Actor | Account | Visibility | State | Accepts |
| --- | --- | --- | --- | --- |
| Period | PDA, seed `H("Participation/Period/v1\0" ‖ period)` | public | `PeriodState` | `Publish` signed by `ORACLE_PUBLIC_KEY`, from anyone; `Claim` from the program's own actors |
| Nullifier | PDA, seed `H("Participation/Nullifier/v1\0" ‖ nf)` | public | `Spent { period }` | `Spend` from a period actor, only while empty |
| Participant | the user's private account | private | `ParticipationState { points: BTreeMap<Period, Points> }` | `ProveClaim` as the root call, when authorized |

**Claim flow.** One privacy-preserving transaction:

```
ProveClaim { period, root, leaf_count, openings: [(secret, path)…] }     // private root call
  participant (private):
    assert is_authorized
    for each (secret, path):
      cm = voucher_commitment(secret)                     // toy: SHA256 tag; later Poseidon2
      assert merkle::verify(root, leaf_count, cm, path)
      nf = nullifier(secret)                              // SHA256("LEZ/Participation/nf/v1\0" ‖ secret)
    assert the nfs are distinct
    set state: points[period] += nfs.len()
    send_sync(period_actor(period), Claim { period, root, leaf_count, nfs })   // crosses to public

  period (public):
    assert from_own_program
    assert (root, leaf_count) == (state.root, state.leaf_count)   // only the current root
    for nf in nfs: send_sync(nullifier_actor(nf), Spend { period })

  nullifier (public):   assert pre_state is empty; set Spent { period }
```

The secrets, commitments, paths and points stay inside the proof. The `Claim` message crosses the private-to-public boundary, so `period`, `root` and the nullifiers are public, and so is how many vouchers one claim opens. Who claimed them is not. The transaction is atomic, so if any nullifier is already spent the points revert with it.

**Soundness rests on two invariants:**
- **Only the participant handler sends `Claim`, and only after verifying every opening and adding exactly as many points as it sends nullifiers.** The period actor trusts any `Claim` from the program's own actors, so no other handler may forward one.
- **Only the period handler sends `Spend`.** The nullifier actor trusts any `Spend` from the program's own actors.

Both are checked by unit tests that send each message from every other handler's position.

**Participant accounts.** A user may claim into one participant account or several; each voucher's point lands in exactly one, because its nullifier is spent once. Each claim replaces the private account's commitment, so a wallet sends one claim per participant account at a time.

**Why each nullifier is its own actor.** Creating the actor fails if it already has state, so a double claim fails without anything else to check. No account grows without bound, and two claims in the same period never write the same account. The nullifier doesn't include the period, so a voucher that appears in two periods' trees, through an oracle bug or overlapping period edges, is still claimed once. This was left open for review; this plan takes the per-actor option (see *Open questions*).

**The oracle can fix a period's root.** `PeriodState { period, revision, root, leaf_count }`. One message, `Publish`, does both: on an empty period it stores revision 0; otherwise it stores the next revision. Fixes are unexpected but not limited, up to the `u8` range. The oracle signs the revision with the root, so a signed publication applies only at its revision, and nobody can roll a fix back by resending an earlier one. A claim must name the current root. A fix can add vouchers the oracle missed: those already claimed keep their nullifiers, so they don't count twice. Vouchers included by mistake and already claimed can't be removed, not even at payout, because a nullifier can't be matched to its commitment.

**Reaching public PDAs.** `v0.4.1` delivers a message to a public account only once it is *admitted*: it already exists in state, the sending program attaches a seed that derives it (`with_pda_seeds`), or the transaction carries `PublicAccountEvidence::Pda { program, seed }` for it. So:
- **`Publish` declares the period actor and always carries its PDA evidence** (`program`, `period_seed(period)`). A first publication needs it, because the period's account doesn't exist yet and a root call has no sending program to attach a seed; on a fix the account exists and the evidence goes unused.
- **`Spend` always attaches the nullifier's seed.** Every nullifier PDA is new, so this is the only way the period actor reaches it. The claim transaction still declares each nullifier actor: the executor only knows public accounts the transaction lists, and admission is required on top of that.
- **`Claim` to a period never published fails to be admitted**, which is the outcome wanted.

**Deployment.** The program is deployed immutable (`ProgramHeader.immutable`), so nobody can replace it with code that sends `Claim` without verifying openings. A bug fix means a new deployment at a new program id, with its own periods and nullifiers. The testnet sequencer must not accept dev-mode proofs (`RISC0_DEV_MODE`): with them, anyone can fake a participant's output.

**Known risk, accepted for testnet.** The wallet holds the voucher secrets to build the proof, and whoever holds a voucher secret can also take that block's Bedrock reward: `LeaderClaimOp` pays a `pk` the claimant chooses.

## Toy voucher opening

Bedrock's real opening is `voucher_cm = Poseidon2(REWARD_VOUCHER, voucher_secret)` over BN254. The toy opening is:

```rust
// participation_core::voucher
pub fn voucher_commitment(secret: &VoucherSecret) -> VoucherCm {
    VoucherCm(sha256(&[TOY_VOUCHER_DOMAIN, secret.as_bytes()].concat()))   // b"Participation/ToyVoucher/v1\0"
}
```

What stays the same when the real opening replaces it:
- `VoucherSecret` and `VoucherCm` are 32 bytes. Bedrock's are BN254 field elements serialized to 32 bytes (`VoucherCm::to_bytes`).
- Tree leaves are commitment bytes, so the tree and the oracle don't change.
- The nullifier hashes the secret's bytes with SHA-256, not Poseidon2, so it doesn't change.

**Canonical secrets.** With the real opening, the participant must reject a secret whose 32 bytes, read little-endian, are not below the BN254 modulus (as Bedrock's `fr_from_bytes` does, not `fr_from_bytes_unchecked`). Otherwise `x` and `x + p` open the same commitment but give different SHA-256 nullifiers, and one voucher could be claimed up to five times. Tests: a secret at or above the modulus fails; `x` and `x + p` can't both be claimed.

What changes then: `voucher_commitment` itself, the canonical-secret check, a Poseidon2-BN254 dependency in the guest, and the per-voucher cycle cost, which sets `MAX_CLAIM_VOUCHERS` again (commit 6).

## Phase 0: scaffold

### Commit 0: workspace scaffold

**Goal:** a workspace that builds a guest against LEZ `v0.4.1`, with the crate layout below.

| Path | Crate | What it holds |
| --- | --- | --- |
| `programs/participation/core` | `participation_core` | Types, derivations, voucher opening, nullifier, Merkle tree; shared by program, oracle and wallet |
| `programs/participation` | `participation_program` | Actor handlers and their unit tests |
| `programs/participation/methods` | `participation_methods` | Guest entry point; the built binary packed as a `Program` |
| `artifacts/programs/participation` | | The reproducibly built guest binary |
| `oracle` | `participation_oracle` | Oracle CLI |
| `wallet` | `participation_wallet` | Claim building and submission through the LEZ wallet |
| `integration_tests` | `participation_integration_tests` | End-to-end tests |

| File | Change |
| --- | --- |
| `Cargo.toml` | Workspace; `lee`, `lee_core`, `common`, `wallet` from `logos-execution-zone` at tag `v0.4.1`; lints copied from LEZ |
| `rust-toolchain.toml` | Same toolchain as LEZ `v0.4.1` |
| `justfile` | `build-artifacts`, `check-artifacts` (rebuilds in Docker and compares with the committed binary; its own CI step, not a test), `test-unit`, `test`, `clippy`; every test recipe sets `RISC0_DEV_MODE=1`, every clippy recipe `RISC0_SKIP_BUILD=1`, builds use `-j 4` |

- **Done when:** `just build-artifacts` builds an empty guest and `just clippy` passes.
- **Diff:** +250.
- **Depends on:** nothing.

### Commit 1: runtime spike

**Goal:** confirm the runtime behaviours the claim relies on, before building on them. A throwaway guest and one test, deleted once commits 4 and 5's tests cover the same behaviour. The test runs transactions through LEE's state machine in-process, in dev mode, the way LEZ's own state tests do: no sequencer and no Bedrock node, which only commit 9 sets up.

The test checks that:
1. **A private root actor can set its own state and send a sync message to a public actor of its own program in the same turn**, and the public actor sees `from_own_program() == true`, with the participant presented blinded. This includes a fresh private account with no state under the program yet. (Reading `v0.4.1`'s `execution_state.rs`: a private sender's program id is always the program that ran, and only its account id can be blinded; `is_authorized()` comes from the owner's witness listing the program. The spike confirms both by running them.)
2. **A program can create state on its own public PDAs with no signer for the PDA account**: from a root call carrying `PublicAccountEvidence::Pda` (the period actor's first `Publish`), and from a sync message with `with_pda_seeds` (the nullifier actor's `Spend`). Without the evidence, or without the seed, delivery fails as `UnadmittedPublicActor`. Evidence for an account that already exists (a fix) is accepted and unused; if the runtime rejects it, the oracle CLI attaches it to first publications only.
3. **A public handler can reject a message whose target actor already has state**, and the whole transaction reverts, including the private actor's new state and the other nullifier actors created in it.

- **Done when:** the three checks pass, or the plan is updated for the one that doesn't.
- **Diff:** +250, removed in commit 5.
- **Depends on:** 0.

## Phase 1: core

### Commit 2: core types and derivations

**Goal:** every type, constant and derivation the program, oracle and wallet share, with known-answer vectors.

```rust
pub type Period = u32;
pub type Points = u32;
pub type Signature = [u8; 64];
pub type MerkleIndex = u32;
pub type MerkleNode = [u8; 32];

pub struct VoucherSecret([u8; 32]);
pub struct VoucherCm([u8; 32]);
pub struct Nullifier([u8; 32]);

pub type Revision = u8;                       // 0: first publication; each fix adds one

pub struct PeriodState { pub period: Period, pub revision: Revision, pub root: MerkleNode, pub leaf_count: MerkleIndex }
pub struct Spent { pub period: Period }
pub struct ParticipationState { pub points: BTreeMap<Period, Points> }

pub enum Message {
    Publish { period: Period, root: MerkleNode, leaf_count: MerkleIndex, signature: Signature },
    ProveClaim { period: Period, root: MerkleNode, leaf_count: MerkleIndex, openings: Vec<Opening> },
    Claim { period: Period, root: MerkleNode, leaf_count: MerkleIndex, nullifiers: Vec<Nullifier> },
    Spend { period: Period },
}

pub struct MerklePath { pub index: MerkleIndex, pub siblings: Vec<MerkleNode> }
pub struct Opening { pub secret: VoucherSecret, pub path: MerklePath }

pub const ORACLE_PUBLIC_KEY: [u8; 32] = /* fixed Ed25519 key */;
pub const MAX_CLAIM_VOUCHERS: usize = 64;                 // set from commit 6's measurements

pub fn voucher_commitment(secret: &VoucherSecret) -> VoucherCm;      // toy
pub fn nullifier(secret: &VoucherSecret) -> Nullifier;               // SHA256("LEZ/Participation/nf/v1\0" ‖ secret)
pub fn period_actor(program: AccountId, period: Period) -> Actor;
pub fn nullifier_actor(program: AccountId, nf: &Nullifier) -> Actor;

// PUBLICATION_DOMAIN ‖ borsh(Publication { program, period, revision, root, leaf_count })
pub fn publication_message(publication: &Publication) -> Vec<u8>;
pub fn verify_publication(publication: &Publication, signature: &Signature) -> bool;   // ed25519 verify_strict
```

Every domain tag ends in a zero byte. Every number is encoded little-endian. State and messages use borsh, and decoding rejects empty input and trailing bytes.

| File | Change |
| --- | --- |
| `programs/participation/core/src/lib.rs` | Types (including `MerklePath`, which `ProveClaim` carries), constants, message enum, state encoding |
| `programs/participation/core/src/voucher.rs` | `voucher_commitment` (toy), `nullifier` |
| `programs/participation/core/src/actors.rs` | Seeds and actor derivations |
| `programs/participation/core/src/oracle.rs` | `Publication`, `publication_message`, `verify_publication`; `ed25519-dalek` (no default features), as Uplink |

- **Tests:** known-answer vectors for `voucher_commitment`, `nullifier`, `publication_message`, each seed and each actor id; a signature fails for another program, period, revision, root or leaf count; the nullifier differs from the commitment for the same secret; a known-answer encoding for each `Message` variant; decoding rejects empty input and trailing bytes, and a corrupted state slot panics rather than being misread.
- **Done when:** the vectors are pinned.
- **Diff:** +350.
- **Depends on:** 0.

### Commit 3: Merkle tree

**Goal:** the period tree, shared by the oracle (build, paths) and the guest (verify).

```text
leaf(cm)      = SHA256(0x00 ‖ cm)
node(l, r)    = SHA256(0x01 ‖ l ‖ r)
depth         = ceil(log2(leaf_count)), at least 1
padding leaf  = SHA256(0x00 ‖ [0; 32])          // up to 2^depth leaves
```

```rust
// MerklePath { index, siblings } is defined in commit 2.

pub struct MerkleTree { /* levels */ }
impl MerkleTree {
    pub fn build(cms: &[VoucherCm]) -> Self;     // leaves in the order given (the oracle sorts by slot)
    pub fn root(&self) -> MerkleNode;
    pub fn path(&self, index: MerkleIndex) -> MerklePath;
}

pub fn verify(root: &MerkleNode, leaf_count: MerkleIndex, cm: &VoucherCm, path: &MerklePath) -> bool;
//  index < leaf_count, siblings.len() == depth(leaf_count), fold == root
```

The leaf and node prefixes keep a node from being presented as a leaf. Checking `index < leaf_count` keeps padding leaves out of claims.

| File | Change |
| --- | --- |
| `programs/participation/core/src/merkle.rs` | New: tree, path generation, verify |

- **Tests:** round trip for every index at leaf counts 1, 2, 3, 5, 8 and 1,000; a wrong commitment, sibling, index or depth fails; an index at or past `leaf_count` fails; a node presented as a leaf fails; known-answer root for a fixed leaf list; randomized (property tests over random trees and indices): every path verifies, and flipping any bit of the commitment, a sibling, the index or the root fails.
- **Done when:** the oracle and the guest can share it.
- **Diff:** +300.
- **Depends on:** 2.

## Phase 2: program

### Commit 4: period actor

**Goal:** the oracle publishes a period's root, and may fix it (unexpected).

```text
period actor  (root call from anyone, carrying the oracle's signature):
  assert receiver == period_actor(period)
  revision = 0 if pre_state empty; else state.revision + 1 (checked: fails past u8::MAX)
  assert verify_publication({ program, period, revision, root, leaf_count }, signature)
  set PeriodState { period, revision, root, leaf_count }
```

| File | Change |
| --- | --- |
| `programs/participation/src/lib.rs` | `handle(input, message) -> Response`, dispatching on receiver and message |
| `programs/participation/src/period.rs` | Period actor's `Publish` |

- **Tests:** a publication then several fixes succeed; a missing or wrong signature fails, as does a signature for any revision but the next; `verify_strict` rejects malformed signatures and weak keys (RFC 8032 vectors); resending an earlier signed publication after a fix fails; the fix after revision 255 fails; `leaf_count == 0` fails.
- **Diff:** +200.
- **Runtime tests** (in-process state machine, dev mode): a first `Publish` with the PDA evidence succeeds and without it fails as unadmitted; a fix carrying the evidence succeeds; a `Publish` within the public cycle budget, with its Ed25519 verification measured and recorded in `docs/cycles.md`.
- **Done when:** a period's revision only ever goes up by one, from 0, and only with the oracle's signature for it.
- **Depends on:** 2, 3.

### Commit 5: claim

**Goal:** the claim flow from *Design summary*.

| File | Change |
| --- | --- |
| `programs/participation/src/claim.rs` | Participant actor (`ProveClaim`, points); period actor's `Claim`; nullifier actor's `Spend` |
| `programs/participation/src/lib.rs` | Dispatch for the new messages; reject each message at every actor that doesn't accept it |

Checks, in the order they run:
- **Participant:** the root call (`from == None`) and `is_authorized()`; `1 ≤ openings.len() ≤ MAX_CLAIM_VOUCHERS`; every opening verifies against `(root, leaf_count)`; nullifiers distinct; checked addition to `points[period]`.
- **Period:** `from_own_program()`; state present; `root == state.root` and `leaf_count == state.leaf_count`.
- **Nullifier:** `from_own_program()`; `pre_state` empty (not `write_once`, which accepts identical data and so would allow a second claim). The failure names the nullifier actor's address (`"voucher already claimed: {address}"`), which the wallet maps back to its voucher, so a wallet can drop that voucher and resubmit the rest; the nullifier is already public in the same transaction's `Claim`.

- **Tests:**
  - A claim of 1 and of several vouchers adds the right points to the right period of the participant's state.
  - Claiming the same voucher again, in a later transaction or twice in one claim, fails.
  - A voucher in two periods' trees is claimed once.
  - A claim against a superseded root fails after a fix; after a fix, an already-claimed voucher still fails and a newly added one succeeds.
  - A `Claim` or `Spend` sent from outside the program, or as the root call, fails; a `ProveClaim` that isn't the root call, or isn't authorized, fails.
  - Each message sent to the wrong receiver fails: `Claim` or `Publish` for period P to period Q's actor, `Spend` to a period actor, `ProveClaim` to a period PDA.
  - A claim to period P naming period Q's real root fails.
  - After a claim of k vouchers, `points[period]` rose by exactly k and k nullifier actors exist.
  - One failing nullifier reverts the whole claim, including the participant's points.
  - Two claims by the same participant in different periods keep separate entries.
  - Claims into two participant accounts are independent; a voucher counts in only one.
  - `ProveClaim` with no openings, or with `MAX_CLAIM_VOUCHERS + 1`, fails.
  - Adding to a period total at `u32::MAX` fails instead of wrapping.
- **How:** pure checks (openings, points, receivers, decoding) call `handle` directly. Everything that depends on the runtime runs through LEE's state machine in-process, in dev mode: atomicity (a spent nullifier reverts the participant's points and the other nullifiers), sender checks with real `from` values (root call, another program, a blinded private sender), and admission (a `Spend` without its seed fails; a `Claim` to an unpublished period fails).
- **Not here:** the guest binary.
- **Done when:** the tests pass and the commit 1 spike is removed.
- **Diff:** +400 / −250.
- **Depends on:** 1, 4.

### Commit 6: guest and cycle budget

**Goal:** the deployable guest, and the claim size it can afford.

| File | Change |
| --- | --- |
| `programs/participation/methods/src/main.rs` | `actor_entrypoint!(participation_program::handle)` |
| `programs/participation/methods/build.rs`, `src/lib.rs` | Build and pack the guest, as Uplink's `methods` crate does |
| `artifacts/programs/participation/` | The built binary |
| `docs/cycles.md` | Cycles for `ProveClaim` at 1, 8, 32 and 64 vouchers, with a 2^20-leaf tree |

- **Tests:** the guest runs one claim end to end in the LEE test harness (dev mode); a claim of `MAX_CLAIM_VOUCHERS` vouchers stays under the private cycle budget, and its public part (the period actor and `MAX_CLAIM_VOUCHERS` `Spend`s) under the public one, so the test fails if the code grows more expensive. The reproducible build is checked by `just check-artifacts`, not by a test.
- **Done when:** `MAX_CLAIM_VOUCHERS` is set so a full claim stays, with margin, under both budgets: the privacy circuit's cycle cap for the participant (plus the transaction's own private-execution cost) and the public budget for the period and nullifier actors. The figure is recorded as toy-opening cost, to be measured again with Poseidon2.
- **Diff:** +200.
- **Depends on:** 5.

## Phase 3: off-chain

### Commit 7: oracle CLI

**Goal:** publish a period from a list of commitments.

```sh
participation-oracle publish --period 3 --commitments period3.cms --out period3.paths
participation-oracle correct --period 3 --commitments period3-fixed.cms --out period3.paths
```

The input is a file of 32-byte commitments in slot order. Reading them from Bedrock block headers comes with the real voucher. `--out` writes each commitment's index and path, as test tooling: it gives the end-to-end tests paths to hand the wallet, and is not a format wallets depend on (see *Deferred*). Before sending, the CLI reads the period actor and signs for its next revision; `publish` refuses a period that already has a root, so a fix is always a deliberate `correct`. Both send the same `Publish` and always attach `PublicAccountEvidence::Pda { program, seed: period_seed(period) }`, used only when the period is new.

| File | Change |
| --- | --- |
| `oracle/src/main.rs` | CLI: `publish`, `correct`, `show` |
| `oracle/src/publish.rs` | Build the tree, sign the `Publication` with the oracle key, send it to the period actor with the period's PDA evidence, from any funded account |

- **Tests:** the root the CLI publishes equals `MerkleTree::build` on the same file; every path written verifies against the published root.
- **Done when:** a local sequencer accepts a publish and two fixes.
- **Diff:** +300.
- **Depends on:** 3, 6.

### Commit 8: wallet

**Goal:** claim a period's vouchers and read points.

```rust
pub async fn claim(wallet: &WalletCore<_>, participant: AccountId /* private */, period: Period,
                   root: MerkleNode, leaf_count: MerkleIndex,
                   openings: &[(VoucherSecret, MerklePath)]) -> Result<Vec<TxHash>>;
pub fn points(wallet: &WalletCore<_>, participant: AccountId) -> Result<BTreeMap<Period, Points>>;
```

The wallet is given each voucher's Merkle path and the root and leaf count they were built for; how it gets them is out of scope (see *Deferred*). `claim` reads the period actor and checks that its root and leaf count match the ones given, drops vouchers its local record shows as claimed, splits the rest into batches of `MAX_CLAIM_VOUCHERS`, and sends one privacy-preserving transaction per batch with the participant's private actor as the root, waiting for each to land before the next (each replaces the account's commitment). If the root changed (a fix), it fails before proving, asking for paths under the new root.

**What each claim transaction declares.** In a privacy-preserving transaction the private part only reaches public actors the transaction lists, and a private actor is authorized only if its witness names the program:
- the participant, as a private signer for the participation program (`signer_programs` includes it; otherwise `UnmarkedPrivateSigner`), presented blinded;
- the period actor, as a public, non-signing account;
- each nullifier actor of the batch, `nullifier_actor(program, nf)`, as a public, non-signing account;
- the fee payer (see below).

Declaring and admitting are separate requirements: the executor only knows public accounts the transaction lists (`UndeclaredActor` otherwise), and a new one must also be admitted, which the period actor's seeds do for the nullifiers. Everything declared is already public in the claim, so declaring it leaks nothing.

**The wallet never asks the network whether a nullifier is spent.** Looking up `nullifier_actor(nf)` before claiming would show the node which nullifiers this client holds, and the claim that follows would link them to it. Instead it keeps a local record of the nullifiers it has claimed, and otherwise just submits: a voucher already claimed (after a restore from seed, or from another device) reverts that batch, with the fee charged, and the revert names the nullifier so the wallet drops it, records it and resubmits the rest.

**Blinded participant.** The participant's account is presented as `Blinded`, with a fresh factor for each claim. `v0.4.1` lets the prover show a private sender's account id as is (`Canonical`) or blinded, and the program id is always the one that ran; presented canonically, the participant's account id would appear in the public `Claim` delivery and link all its claims.

**Private claims only.** The program can't tell whether it runs privately, and LEZ stays agnostic about privacy, so the wallet guards it: it refuses, or warns and asks for confirmation, before sending `ProveClaim` in anything but a privacy-preserving transaction rooted at a private account, since a public one would publish the voucher secrets.

**Fee payer.** The wallet lets the user choose who pays a claim's fee. A public account links itself to the claim on chain; a private account, as in LEZ's `private_pda` integration test, keeps the claim unlinked. Users who don't mind the link may pay publicly.

`points` reads the participant's synced private state; it needs no network call.

| File | Change |
| --- | --- |
| `wallet/src/lib.rs` | `claim`, `points` |
| `wallet/src/secrets.rs` | Voucher secrets read from a file (toy) |
| `wallet/src/claimed.rs` | Local record of claimed nullifiers, kept next to the wallet's storage |

- **Tests:** batching splits at the limit; vouchers in the local record are skipped; a batch reverted on a spent nullifier is resubmitted without it, and that nullifier is recorded; the wallet makes no request for any nullifier actor; paths under a superseded root are rejected before proving; a claim paid from a private account names no public account; the transaction declares the participant as a private signer for the program, the period actor and every nullifier actor of the batch as public, and a claim missing any of them fails; the participant's account id never appears in a claim (blinded, with a different alias per claim); `ProveClaim` aimed at a public account is refused or needs confirmation.
- **Done when:** a claim succeeds against a local sequencer.
- **Diff:** +450.
- **Depends on:** 6.

## Phase 4: end-to-end tests

### Commit 9: end-to-end tests

**Goal:** the whole flow, through real wallets and a local sequencer, in dev mode.

- Publish a period; two users claim their vouchers; each participant's private points match the number of vouchers per period, and no participant appears in public state.
- A user claims across two periods, in several batches.
- A second claim of the same vouchers fails; the same wallet skips them from its local record; a wallet restored from seed submits them, the batch reverts and is charged, and the retry claims the rest.
- A fix adds a missed voucher, which is then claimable; a claim built on the old root fails.
- A voucher in two periods' trees counts once.
- Nothing private leaks: after a claim, none of the voucher secrets, commitments, path nodes or the participant's account id appear in any byte the chain stores for that transaction.

| File | Change |
| --- | --- |
| `integration_tests/tests/participation.rs` | The scenarios above |
| `integration_tests/src/lib.rs` | Test context: a LEZ sequencer and a Bedrock node in Docker, set up as Uplink's harness does (`just resolve-bedrock-node` once per LEZ version), the oracle key and voucher fixtures |

- **Done when:** the scenarios pass with `RISC0_DEV_MODE=1`.
- **Diff:** +400.
- **Depends on:** 7, 8.

## Deferred

- **Real voucher opening:** Poseidon2-BN254 in the guest, and a cycle-cost measurement that resets `MAX_CLAIM_VOUCHERS`.
- **Commitments from Bedrock:** the oracle reads a period's voucher commitments from finalized block headers, in slot order, and publishes once the period's last epoch is final. A period is a whole number of epochs; the program doesn't depend on its length.
- **Bedrock's Merkle mountain range root:** using it instead of an oracle-built tree, once Bedrock's changes settle.
- **Redemption:** at the end of the testnet a user opens their participant account to get paid. It must show the account's current state, not an earlier commitment with fewer points (or one opened alongside the current one). Either a final private transaction that reveals the points and marks the account redeemed, or an off-chain opening with a proof that the account's nullifier is unspent. To design with the payout process.
- **Payout:** off-chain, from the redeemed points.
- **Delivering paths and roots to wallets:** outside this program, probably through Bedrock's node. The wallet takes them as input. A wallet that fetches paths for only its own commitments tells the source which vouchers it holds; serving whole periods avoids that.

## Open questions

- **Nullifier storage.** This plan uses one actor per nullifier. The alternative, a nullifier list on the period actor, grows without bound, puts every claim in a period on one account, and would let a voucher in two periods' trees be claimed twice. To confirm before commit 5.
- **Oracle key.** A fixed `ORACLE_PUBLIC_KEY` compiled in, or a configuration actor set at deployment. With an immutable program, a compiled-in key changes only with a new deployment.
