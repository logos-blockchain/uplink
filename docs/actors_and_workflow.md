# Participation program: actors and workflow

This document describes each actor of the participation program, the code it runs, and how the workflows use them. It accompanies [implementation_plan.md](implementation_plan.md). Code is a sketch against LEZ `v0.4.1` (`lee_core::program`): signatures and checks are meant to be exact, bodies are abbreviated.

## Actors at a glance

An actor is `(account, program)`, and its state is the program's slot in that account, `actor_states[participation_program]`. Every actor below runs the same guest. The guest tells them apart by the receiving account and the message.

| Actor | Account | Visibility | State | Receives | Sends |
| --- | --- | --- | --- | --- | --- |
| Period | PDA of `period` | public | `PeriodState` | `Publish` (root call, signed by the oracle key); `Claim` (from participant) | `Spend` → nullifier |
| Nullifier | PDA of `nf` | public | `Spent` | `Spend` (from period) | nothing |
| Participant | user's private account | private | `ParticipationState` | `ProveClaim`, `Redeem` (root calls) | `Claim` → period; `Credit` → recipient |
| Recipient | any public account the user chooses | public | `PublicPoints` | `Credit` (from participant, with the recipient's grant) | nothing |

```
 Publish                                  Claim                            Spend
 (root call, oracle-signed) ──▶ period ◀────────── participant     period ─────────▶ nullifier
                               (PDA)     (root call, private)                (one per nf, PDA)

 Redeem                                   Credit
 (root call, private) ──▶ participant ──────────────────▶ recipient
                                       (recipient signed)  (public account)
```

There is no oracle actor. The oracle is a hardcoded public key, `ORACLE_PUBLIC_KEY`, and the period actor checks its signature on each publication.

## Workflow in brief

1. **Blocks are produced.** Each block a node produces carries a voucher commitment. The node's wallet keeps the voucher's secret.
2. **The oracle publishes the period.** Once the period is over, the oracle builds a Merkle tree of the period's commitments, signs its root, and anyone submits `Publish` to the period actor. The oracle shares each commitment's Merkle path with wallets.
3. **(Unexpected) The oracle fixes the period.** Another signed `Publish` replaces the root, for example to add missed vouchers. Fixes shouldn't happen in normal operation, but aren't limited.
4. **The user claims.** The wallet sends `ProveClaim` (secrets and paths) to the user's private participant actor. Inside the proof, the participant checks each voucher is in the tree, adds one point per voucher to its own state, and sends `Claim` (nullifiers only) to the period actor.
5. **The vouchers are spent.** The period actor checks the root is current and sends `Spend` to one nullifier actor per voucher. A voucher already claimed fails here, and the whole claim reverts.
6. **Points accumulate privately**, per period, in the participant's state. Only the nullifiers and the period are public.
7. **The user redeems.** The wallet sends `Redeem` (a recipient and an amount) to the participant, and the recipient, a public account of the user's choosing, signs the transaction. The participant checks the amount against its points left, adds it to its redeemed count, and sends `Credit` to the recipient's actor, which adds it to the recipient's public balance. Only the recipient and the amount are public.

Section *Workflows* below gives each step in detail.

## Shared code (`participation_core`)

### Types

```rust
pub type Period = u32;
pub type Points = u32;
pub type Signature = [u8; 64];
pub type MerkleIndex = u32;
pub type MerkleNode = [u8; 32];

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, PartialEq, Eq)]
pub struct VoucherSecret(pub [u8; 32]);
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, PartialEq, Eq)]
pub struct VoucherCm(pub [u8; 32]);
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nullifier(pub [u8; 32]);

pub struct MerklePath { pub index: MerkleIndex, pub siblings: Vec<MerkleNode> }
pub struct Opening { pub secret: VoucherSecret, pub path: MerklePath }

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Message {
    // anyone → period, signed by the oracle key
    Publish { period: Period, root: MerkleNode, leaf_count: MerkleIndex, signature: Signature },
    // wallet → participant (private)
    ProveClaim { period: Period, root: MerkleNode, leaf_count: MerkleIndex, openings: Vec<Opening> },
    // participant → period (crosses to public)
    Claim { period: Period, root: MerkleNode, leaf_count: MerkleIndex, nullifiers: Vec<Nullifier> },
    // period → nullifier
    Spend { period: Period },
    // period → its predecessor, on a first publication: refused unless the predecessor is published
    ConfirmPublished { period: Period },
    // period → the period its first publication closes
    Close { period: Period },
    // wallet → participant (private)
    Redeem { recipient: AccountId, points: u64 },
    // participant → recipient (crosses to public), carrying the recipient's grant
    Credit { points: u64 },
}
```

### Derivations

```rust
pub const ORACLE_PUBLIC_KEY: [u8; 32] = [/* fixed Ed25519 key */];
pub const MAX_CLAIM_VOUCHERS: usize = 16;
/// Period k's vouchers can be claimed during k + 1 and k + 2: until k + 2 is published.
pub const CLAIM_PERIODS: Period = 3;
/// The only period published without its predecessor.
pub const FIRST_PERIOD: Period = 0;

const PUBLICATION_DOMAIN: &[u8] = b"Participation/Publication/v1\0";

const PERIOD_DOMAIN: &[u8] = b"Participation/Period/v1\0";
const NULLIFIER_SEED_DOMAIN: &[u8] = b"Participation/Nullifier/v1\0";
const NF_DOMAIN: &[u8] = b"LEZ/Participation/nf/v1\0";
const REWARD_VOUCHER_TAG: &[u8] = b"REWARD_VOUCHER";

pub fn period_seed(period: Period) -> PdaSeed {
    PdaSeed::new(sha256(&[PERIOD_DOMAIN, &period.to_le_bytes()].concat()))
}
pub fn period_actor(program: AccountId, period: Period) -> Actor {
    Actor::new(AccountId::for_public_pda(&program, &period_seed(period)), program)
}

pub fn nullifier_seed(nf: &Nullifier) -> PdaSeed {
    PdaSeed::new(sha256(&[NULLIFIER_SEED_DOMAIN, &nf.0].concat()))
}
pub fn nullifier_actor(program: AccountId, nf: &Nullifier) -> Actor {
    Actor::new(AccountId::for_public_pda(&program, &nullifier_seed(nf)), program)
}

/// Bedrock's opening, `Poseidon2(REWARD_VOUCHER, secret)` over BN254 (`VoucherCm::from_secret`).
/// `None` for a secret that isn't a canonical field element: `x` and `x + p` would open the same
/// commitment under different nullifiers.
pub fn voucher_commitment(secret: &VoucherSecret) -> Option<VoucherCm> {
    let secret = Element::from_le_bytes(&secret.0)?;
    let tag = Element::from_le_bytes(/* REWARD_VOUCHER_TAG, zero-padded */).expect("below the modulus");
    Some(VoucherCm(poseidon2::compress(tag, secret).to_le_bytes()))
}

/// SHA-256 of the secret, domain-separated from Bedrock's own voucher nullifier.
pub fn nullifier(secret: &VoucherSecret) -> Nullifier {
    Nullifier(sha256(&[NF_DOMAIN, &secret.0].concat()))
}

/// The period before `period`; `None` for `FIRST_PERIOD`.
pub fn predecessor(period: Period) -> Option<Period>;
/// The period `period`'s first publication closes: `period - (CLAIM_PERIODS - 1)`, if any.
pub fn closed_by(period: Period) -> Option<Period>;
```

### Poseidon2

`poseidon2::compress(a, b)` is Bedrock's `Poseidon2Bn254Hasher::compress`: the state `[a, b, 0]` through `jf-poseidon2`'s permutation for state size 3 (8 full rounds, 56 partial, the same constants and mixing), its first element. Field elements are 8 little-endian `u32` words in ordinary form (`Element`). Constants are generated from `jf-poseidon2` at compile time. In the guest, multiplication is RISC Zero's `modmul_256`; addition is in software. On the host, multiplication goes through `ark-ff`. Tests compare the constants with `jf-poseidon2`'s and `compress` with Bedrock's.

### Oracle signature

```rust
/// 0 for a period's first publication; each fix adds one.
pub type Revision = u8;

#[derive(BorshSerialize)]
pub struct Publication { pub program: AccountId, pub period: Period, pub revision: Revision,
                         pub root: MerkleNode, pub leaf_count: MerkleIndex }

/// PUBLICATION_DOMAIN ‖ borsh(publication); what the oracle signs.
pub fn publication_message(publication: &Publication) -> Vec<u8>;

pub fn verify_publication(publication: &Publication, signature: &Signature) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(&ORACLE_PUBLIC_KEY).is_ok_and(|key| {
        key.verify_strict(&publication_message(publication), &ed25519_dalek::Signature::from_bytes(signature))
            .is_ok()
    })
}
```

The signature covers the program (so it works on one deployment only) and the revision (taken by the period actor from its state, so an old `Publish` can't be resent to roll back a fix). Ed25519 `verify_strict`, as in Uplink.

### Merkle tree

```rust
// leaf(cm) = SHA256(0x00 ‖ cm); node(l, r) = SHA256(0x01 ‖ l ‖ r)
// depth = max(1, ceil(log2(leaf_count))); padded with leaf([0; 32]) to 2^depth leaves

pub fn depth(leaf_count: MerkleIndex) -> usize;

pub fn verify(root: &MerkleNode, leaf_count: MerkleIndex, cm: &VoucherCm, path: &MerklePath) -> bool {
    if path.index >= leaf_count || path.siblings.len() != depth(leaf_count) {
        return false;
    }
    let mut node = leaf_hash(cm);
    let mut index = path.index;
    for sibling in &path.siblings {
        node = if index & 1 == 0 { node_hash(&node, sibling) } else { node_hash(sibling, &node) };
        index >>= 1;
    }
    node == *root
}

pub struct MerkleTree { leaf_count: MerkleIndex, levels: Vec<Vec<MerkleNode>> }      // oracle and wallet only
impl MerkleTree {
    pub fn build(cms: &[VoucherCm]) -> Self;
    pub fn root(&self) -> MerkleNode;
    pub fn path(&self, index: MerkleIndex) -> MerklePath;
}
```

### State

```rust
#[derive(BorshSerialize, BorshDeserialize)]
pub struct PeriodState { pub period: Period, pub revision: Revision, pub root: MerkleNode, pub leaf_count: MerkleIndex, pub closed: bool }

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Spent { pub period: Period }

#[derive(BorshSerialize, BorshDeserialize, Default)]
pub struct ParticipationState { pub points: BTreeMap<Period, Points>, pub redeemed: u64 }

impl ParticipationState {
    /// Points earned and not yet redeemed.
    pub fn redeemable(&self) -> u64;
}

#[derive(BorshSerialize, BorshDeserialize, Default)]
pub struct PublicPoints { pub points: u64 }

/// Decodes a state slot; `None` when empty. Panics on trailing bytes.
pub fn decode<T: BorshDeserialize>(state: &[u8]) -> Option<T>;
pub fn encode<T: BorshSerialize>(value: &T) -> Vec<u8>;
```

## Dispatch (`participation_program`)

One entry point; each message has exactly one kind of receiver.

```rust
lee_core::actor_entrypoint!(handle);

pub fn handle(input: &ReceiveInput, message: Message) -> Response {
    match message {
        Message::Publish { period, root, leaf_count, signature } => period::publish(input, period, root, leaf_count, &signature),
        Message::Claim { period, root, leaf_count, nullifiers } => period::claim(input, period, root, leaf_count, nullifiers),
        Message::Spend { period } => nullifier::spend(input, period),
        Message::ConfirmPublished { period } => period::confirm_published(input, period),
        Message::Close { period } => period::close(input, period),
        Message::ProveClaim { period, root, leaf_count, openings } => participant::prove_claim(input, period, root, leaf_count, &openings),
        Message::Redeem { recipient, points } => participant::redeem(input, recipient, points),
        Message::Credit { points } => recipient::credit(input, points),
    }
}
```

## Period actor

**Identity:** `period_actor(program, period)`, a public PDA of the program.

**State:** `PeriodState { period, revision, root, leaf_count, closed }`; empty until published.

**Lifecycle:** empty → revision 0 (published) → revision 1, 2, … (fixes, unexpected) → closed. Every publication is the same `Publish` message; the state decides the revision. The 256th fix fails (`u8` overflow) rather than wrapping to 0, which would make the first signature valid again.

**Order and deadline.** Periods are published in order, after they end, starting at `FIRST_PERIOD` (0). Period n's first publication sends two messages, each reached with the PDA's seed and each declared in the oracle's transaction:
- `ConfirmPublished` to period n − 1, which refuses unless it is published: so periods can't be published out of order.
- `Close` to period n − (`CLAIM_PERIODS` − 1) = n − 2, which sets `closed`.

A closed period refuses `Claim` and fixes. So period k's vouchers can be claimed during k + 1 and k + 2: from k's publication until k + 2's. Fixes message no other period.

```rust
// period.rs
use lee_core::program::{ReceiveInput, Response, SyncMessage};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Nullifier, Period, PeriodState, Signature,
    actors::{nullifier_actor, nullifier_seed, period_actor, period_seed},
    closed_by, decode, encode,
    oracle::{Publication, verify_publication},
    predecessor,
};

fn assert_receiver(input: &ReceiveInput, period: Period) {
    let program = input.receiver.program_account_id;
    assert_eq!(
        input.receiver,
        period_actor(program, period),
        "not period {period}'s actor"
    );
}

/// A message to another period's actor, reached with its seed.
fn to_period(
    program: lee_core::account::AccountId,
    period: Period,
    message: &Message,
) -> SyncMessage {
    SyncMessage::new(period_actor(program, period), message).with_pda_seeds([period_seed(period)])
}

/// Stores the period's first root, or replaces it: the revision follows from the state, and the
/// oracle's signature must be for it. A first publication requires its predecessor's, so periods
/// are published in order, and closes the claims of the period `CLAIM_PERIODS` - 1 back. A closed
/// period can't be fixed.
pub fn publish(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    signature: &Signature,
) -> Response {
    assert_receiver(input, period);
    assert!(leaf_count > 0, "a period has at least one voucher");

    let revision = decode::<PeriodState>(&input.pre_state).map_or(0, |state| {
        assert!(
            !state.closed,
            "period {period} is closed: its claims are over"
        );
        state
            .revision
            .checked_add(1)
            .unwrap_or_else(|| panic!("period {period} has no revisions left"))
    });

    let publication = Publication {
        program: input.receiver.program_account_id,
        period,
        revision,
        root,
        leaf_count,
    };
    assert!(
        verify_publication(&publication, signature),
        "not signed by the oracle key for revision {revision}"
    );

    let mut response = Response::set_state(encode(&PeriodState {
        period,
        revision,
        root,
        leaf_count,
        closed: false,
    }));
    if revision == 0 {
        let program = input.receiver.program_account_id;
        if let Some(previous) = predecessor(period) {
            response = response.send(to_period(
                program,
                previous,
                &Message::ConfirmPublished { period: previous },
            ));
        }
        if let Some(closed) = closed_by(period) {
            response = response.send(to_period(
                program,
                closed,
                &Message::Close { period: closed },
            ));
        }
    }
    response
}

/// Refuses unless this period is published: its successor's first publication asks.
pub fn confirm_published(input: &ReceiveInput, period: Period) -> Response {
    assert_receiver(input, period);
    assert!(
        input.from_own_program(),
        "only a period actor asks for its predecessor"
    );
    assert!(
        decode::<PeriodState>(&input.pre_state).is_some(),
        "period {period} is not published: periods are published in order"
    );
    Response::keep_state()
}

/// Closes this period's claims: a later period's first publication sends it.
pub fn close(input: &ReceiveInput, period: Period) -> Response {
    assert_receiver(input, period);
    assert!(
        input.from_own_program(),
        "only a period actor closes a period"
    );
    let state: PeriodState =
        decode(&input.pre_state).unwrap_or_else(|| panic!("period {period} is not published"));
    Response::set_state(encode(&PeriodState {
        closed: true,
        ..state
    }))
}

/// Accepts a claim from the program's participant: checks the root is current, then spends each
/// nullifier, reaching its new PDA with its seed.
pub fn claim(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    nullifiers: Vec<Nullifier>,
) -> Response {
    assert_receiver(input, period);
    assert!(
        input.from_own_program(),
        "claims come from the program's participant actor"
    );
    let state: PeriodState =
        decode(&input.pre_state).unwrap_or_else(|| panic!("period {period} is not published"));
    assert!(!state.closed, "period {period}'s claims have closed");
    assert_eq!(
        (root, leaf_count),
        (state.root, state.leaf_count),
        "the claim names a superseded root"
    );

    let program = input.receiver.program_account_id;
    nullifiers
        .into_iter()
        .fold(Response::keep_state(), |response, nf| {
            response.send(
                SyncMessage::new(nullifier_actor(program, &nf), &Message::Spend { period })
                    .with_pda_seeds([nullifier_seed(&nf)]),
            )
        })
}
```

`claim` doesn't count or check the nullifiers: the participant has done that inside the proof. It checks only what the participant can't see for certain, which is the current root.

## Nullifier actor

**Identity:** `nullifier_actor(program, nf)`, a public PDA of the program. Its address reveals the nullifier, never the voucher.

**State:** `Spent { period }`, the period it was claimed in; empty until spent.

```rust
// nullifier.rs
use lee_core::program::{ReceiveInput, Response};
use participation_core::{Period, Spent, encode};

pub fn spend(input: &ReceiveInput, period: Period) -> Response {
    assert!(
        input.from_own_program(),
        "only a period actor spends a nullifier"
    );
    // Not `write_once`: it accepts identical data, which would let a voucher be claimed again.
    assert!(input.pre_state.is_empty(), "voucher already claimed");
    Response::set_state(encode(&Spent { period }))
}
```

It doesn't use `write_once`: that accepts a second write of identical data, which would let the same voucher be claimed again in the same period.

`spend` doesn't check that its receiver matches a nullifier, because it isn't told which one. Only `period::claim` sends `Spend`, and it addresses `nullifier_actor(program, nf)`, so the receiver is always right.

## Participant actor

**Identity:** `(private account, program)`, the user's private account under this program. Any private account the user owns; a user may use one or several.

**State:** `ParticipationState { points: BTreeMap<Period, Points>, redeemed: u64 }`; empty until the first claim.

**Why it's private:** it receives the voucher secrets and Merkle paths. Run privately, they stay in the proof, and only the `Claim` it sends crosses to the public side. A redemption likewise shows only the `Credit` it sends.

```rust
// participant.rs
use std::collections::BTreeSet;

use lee_core::program::{ReceiveInput, Response, SyncMessage};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MerkleIndex, MerkleNode, Message, Opening, ParticipationState, Period,
    Points,
    actors::period_actor,
    decode, encode, merkle,
    voucher::{nullifier, voucher_commitment},
};

/// Opens each voucher against the period's root and adds a point per voucher, then sends the
/// period actor the nullifiers alone.
pub fn prove_claim(
    input: &ReceiveInput,
    period: Period,
    root: MerkleNode,
    leaf_count: MerkleIndex,
    openings: &[Opening],
) -> Response {
    assert!(input.from.is_none(), "a claim is only called directly");
    assert!(
        input.is_authorized(),
        "the participant account's owner must authorize the claim"
    );
    assert!(
        (1..=MAX_CLAIM_VOUCHERS).contains(&openings.len()),
        "a claim opens 1 to {MAX_CLAIM_VOUCHERS} vouchers"
    );

    let mut nullifiers = BTreeSet::new();
    for opening in openings {
        let Some(cm) = voucher_commitment(&opening.secret) else {
            panic!("a voucher secret is not a canonical field element")
        };
        assert!(
            merkle::verify(&root, leaf_count, &cm, &opening.path),
            "voucher is not in period {period}"
        );
        assert!(
            nullifiers.insert(nullifier(&opening.secret)),
            "a voucher is opened twice"
        );
    }

    let mut state: ParticipationState = decode(&input.pre_state).unwrap_or_default();
    let earned = Points::try_from(nullifiers.len()).expect("a claim's points fit in Points");
    let total = state.points.entry(period).or_default();
    *total = total.checked_add(earned).expect("points fit in Points");

    let program = input.receiver.program_account_id;
    Response::set_state(encode(&state)).send(SyncMessage::new(
        period_actor(program, period),
        &Message::Claim {
            period,
            root,
            leaf_count,
            nullifiers: nullifiers.into_iter().collect(),
        },
    ))
}
```

```rust
/// Moves `points` of the participant's redeemable points to `recipient`, which must have signed.
pub fn redeem(input: &ReceiveInput, recipient: AccountId, points: u64) -> Response {
    assert!(input.from.is_none(), "a redemption is only called directly");
    assert!(
        input.is_authorized(),
        "the participant account's owner must authorize the redemption"
    );
    assert!(points > 0, "a redemption moves at least one point");

    let mut state: ParticipationState = decode(&input.pre_state).unwrap_or_default();
    let redeemable = state.redeemable();
    assert!(
        points <= redeemable,
        "only {redeemable} points are left to redeem"
    );
    state.redeemed = state
        .redeemed
        .checked_add(points)
        .expect("redeemed points fit in u64");

    let to = Actor::new(recipient, input.receiver.program_account_id);
    Response::set_state(encode(&state))
        .send(SyncMessage::new(to, &Message::Credit { points }).with_grants([to]))
}
```

The participant can attach the grant over `Actor(recipient, program)` only if it holds it, and it holds it only if the recipient signed the transaction: a private root receives the grants of the transaction's public signers. Otherwise the runtime refuses the message (`UnheldGrant`) and the redemption fails.

The handlers can't tell whether they are running privately. If a wallet sent `ProveClaim` to a public account's actor, the secrets would be published; a public `Redeem` would show which participant redeemed. The wallet must only ever send them as privacy-preserving transactions rooted at a private account.

## Recipient actor

**Identity:** `(public account, program)`, any public account the user names as a redemption's recipient: a fresh one per redemption, or one reused across them. It need not exist on chain beforehand: its signature admits it, and creates it.

**State:** `PublicPoints { points: u64 }`; empty until the first credit.

```rust
// recipient.rs
/// Adds redeemed points to the recipient, which must have authorized them.
pub fn credit(input: &ReceiveInput, points: u64) -> Response {
    assert!(
        input.from_own_program(),
        "only a participant credits redeemed points"
    );
    assert!(
        input.is_authorized(),
        "the recipient must authorize the points it receives"
    );
    let mut state: PublicPoints = decode(&input.pre_state).unwrap_or_default();
    state.points = state
        .points
        .checked_add(points)
        .expect("public points fit in u64");
    Response::set_state(encode(&state))
}
```

The grant check keeps credits off every account that can't sign. The program's period and nullifier PDAs have no key, so no transaction can carry their grant, and no redemption can write into one and break it. An account whose actor holds other state, such as a public participant's, fails to decode as `PublicPoints`, and the credit fails.

## Trust between actors

| Receiver | Accepts a message only if | Relies on |
| --- | --- | --- |
| Period (`Publish`) | signed by `ORACLE_PUBLIC_KEY` for the next revision | the oracle key |
| Period (`Claim`) | from any actor of this program | only `participant::prove_claim` sends `Claim`, after verifying every opening |
| Period (`ConfirmPublished`, `Close`) | from any actor of this program | only `period::publish` sends them, on a first publication |
| Nullifier | from any actor of this program; empty state | only `period::claim` sends `Spend`, after checking the root |
| Participant | root call, authorized | the private account's owner |
| Recipient (`Credit`) | from any actor of this program, carrying a grant over the recipient | only `participant::redeem` sends `Credit`, after debiting its points; the grant, only if the recipient signed |

The "only X sends Y" rules are properties of the program's code, not of the runtime. Any change that makes another handler send `Claim`, `Spend` or `Credit` breaks soundness.

## Workflows

### 1. Deploy

1. Build the guest; deploy it. Its program account id is `program`.
2. Nothing else is created: every actor exists, empty, until written. The oracle needs no account, only its signing key.

### 2. Publish a period (oracle)

Off-chain:
1. Collect the period's voucher commitments in slot order: each canonical Bedrock block's `proof_of_leadership.voucher_cm`, over the slots that start in the period (counted from the program's launch slot), once the node's last irreversible block is past them. A file of commitments also works.
2. `tree = MerkleTree::build(&cms)`; `root = tree.root()`; `leaf_count = cms.len()`.
3. Make each commitment's path, `tree.path(index)`, available to wallets. How is outside this program (probably Bedrock's node); the oracle CLI writes them to a file for tests.
4. Read `period_actor(program, period)`; stop if it already has state.

Off-chain, the oracle signs `Publication { program, period, revision: 0, root, leaf_count }`.

On-chain, one public transaction, submitted and paid for by anyone. It always carries `PublicAccountEvidence::Pda { program, seed: period_seed(period) }`: the period's account doesn't exist before its first publication, and a root call has no sending program to attach a seed. On a fix the account exists and the evidence goes unused.

```
submitter ── Publish {period, root, leaf_count, signature} ──▶ period actor
                                                                 publish(): empty → revision 0, oracle signature over revision 0
```

Public: the period, root and leaf count.

### 3. Fix a period (oracle, unexpected)

The same `Publish` message, with a signature over the next revision (the current one plus one), after rebuilding the tree and its paths. The period actor reads the current revision from its state, expects the next, and stores it. From then on, claims must name the new root. Claims already proved against the old root fail and must be proved again.

### 4. Claim (user)

Off-chain, in the wallet:
The wallet is given, for each voucher, its Merkle path, plus the root and leaf count they were built for.

1. Read the period actor: `PeriodState { root, leaf_count, .. }`. Check that it matches the root and leaf count given; if not, stop and ask for paths under the current root.
2. For each voucher secret the user holds for this period: compute `cm` and `nf`, and check `cm`'s path against the root; if any fails, stop before proving anything. Drop repeated vouchers, and skip those the wallet's local record shows claimed. The wallet never asks the network about a nullifier: that would show the node which nullifiers this client holds just before claiming them.
3. Split the remaining openings into batches of at most `MAX_CLAIM_VOUCHERS`.
4. For each batch, one privacy-preserving transaction rooted at the participant actor, presented blinded with a fresh factor (presented canonically, its account id would appear in the public `Claim`), each waiting for the previous one (every claim replaces the participant's private commitment). The transaction declares the participant as a private signer for the participation program; the period actor and each of the batch's nullifier actors as public non-signing accounts; and the fee payer. Declaring is required for every public actor the transaction touches; the nullifier actors, being new, must also be admitted, which the period actor's seeds do.

On-chain, per batch:

```
                       ┌──────────────── private (inside the proof) ────────────────┐
wallet ─ ProveClaim ─▶ │ participant: verify k openings, k distinct nfs,             │
  {period, root,       │              points[period] += k                            │
   leaf_count,         └───────────────────────────┬─────────────────────────────────┘
   openings}                                       │ Claim {period, root, leaf_count, nfs}
                                                   ▼
                                     period: from own program, root is current
                                                   │ Spend {period} × k
                                                   ▼
                                     nullifier(nf_i): from own program, empty → Spent{period}
```

Any failure reverts the whole transaction, the participant's points included. If a voucher was already claimed (after a restore from seed, or from another device), the batch fails: usually while the wallet builds it, since proving runs the public part against the state it read, and as a charged revert only if the voucher was claimed between that read and inclusion. The wallet then splits the batch in halves and resubmits them, down to the single voucher that fails, which it records as claimed.

Public: the period, the root, the k nullifiers (and so k). Private: the participant's account, its points, the secrets, commitments and paths.

### 5. Attempts that fail

| Attempt | Fails at | Because |
| --- | --- | --- |
| Claim a voucher already claimed | nullifier | state not empty |
| Open the same voucher twice in one claim | participant | duplicate nullifier |
| Claim a voucher that is in two periods' trees, a second time | nullifier | the nullifier doesn't depend on the period |
| Claim against a root a fix replaced | period | root isn't current |
| Claim a voucher not in the tree, or a padding leaf | participant | path doesn't verify; index ≥ `leaf_count` |
| Send `Claim` or `Spend` directly | period / nullifier | not from the program's own actor |
| Publish or correct without the oracle key | period | signature doesn't verify |
| Resend an earlier signed publication, or use one on another deployment | period | the signature covers the revision and the program |
| A 256th fix | period | the revision would overflow |
| Claim period k once period k + 2 is published | period | the period is closed |
| Fix a closed period | period | the period is closed |
| Publish period n before period n − 1 | period n − 1 | `ConfirmPublished`: not published |
| Redeem more points than earned and not yet redeemed | participant | `redeemable()` is too small |
| Redeem to an account that didn't sign, or to one of the program's PDAs | runtime | the participant doesn't hold the recipient's grant |
| Send `Credit` directly | recipient | not from the program's own actor |

### 6. Read points (user)

The wallet syncs the participant's private account and decodes `ParticipationState`: points per period, those redeemed, and so those left. No network call is needed beyond the sync. A recipient's balance is its public actor state.

### 7. Redeem (user)

Off-chain, in the wallet:
1. Pick the recipient, a public account whose key the wallet holds: a new one (`create_new_account_public`) or one used before.
2. Check the amount against the participant's points left.

On-chain, one privacy-preserving transaction rooted at the participant actor, presented blinded with a fresh factor. It declares the participant as a private signer for the participation program, the recipient's actor `(recipient, program)` as a public signer, and the fee payer. The recipient signs it.

```
                       ┌──────────── private (inside the proof) ────────────┐
wallet ── Redeem ────▶ │ participant: points ≤ redeemable(),                 │
  {recipient, points}  │              redeemed += points                     │
                       └─────────────────────┬───────────────────────────────┘
                                             │ Credit {points}, with the recipient's grant
                                             ▼
                               recipient: from own program, authorized,
                                          balance += points
```

Any failure reverts the whole transaction. Each redemption spends the participant's current private commitment and creates the next, so replaying one fails like any double spend of a private account.

Public: the recipient, the amount, and the recipient's balance. Private: the participant's account, its points, what it redeemed before. Paying the fee from a private account keeps it so; a public payer is linked to the redemption, and the recipient paying its own fee shows nothing new. Redemptions to the same recipient can be linked to each other through it, and an amount can be matched against the claims' public nullifier counts: choosing fresh recipients, amounts and timing is the user's.

## Points to check in review

- **Admission of public PDAs.** `v0.4.1` delivers to a public account only if it exists, the sending program attaches a seed deriving it, or the transaction carries `PublicAccountEvidence::Pda` for it. So `Publish` always carries the period's PDA evidence (used only on a first publication), and `Spend`'s `with_pda_seeds` is required, since every nullifier PDA is new. Separately, every public actor a transaction touches must be declared in it: the period actor in `Publish`, and the period and nullifier actors in a claim. Commit 1's check 2 confirms both.
- **`from_own_program()` for a message from a private actor.** Settled by reading `v0.4.1`: the executor sets a private sender's program id to the program that ran, and the prover can only blind its account id. Commit 1's spike confirms it by running it.
- **The participant's points use the same period numbering as the oracle.** Nothing stops a user claiming into the same participant from many periods; that's intended.
