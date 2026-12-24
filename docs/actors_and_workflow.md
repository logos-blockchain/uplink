# Participation program: actors and workflow

This document describes each actor of the participation program, the code it runs, and how the workflows use them. It accompanies [implementation_plan.md](implementation_plan.md). Code is a sketch against LEZ `v0.4.1` (`lee_core::program`): signatures and checks are meant to be exact, bodies are abbreviated.

## Actors at a glance

An actor is `(account, program)`, and its state is the program's slot in that account, `actor_states[participation_program]`. Every actor below runs the same guest. The guest tells them apart by the receiving account and the message.

| Actor | Account | Visibility | State | Receives | Sends |
| --- | --- | --- | --- | --- | --- |
| Period | PDA of `period` | public | `PeriodState` | `Publish` (root call, signed by the oracle key); `Claim` (from participant); `ConfirmPublished` (from a period); the clock's `Reply` | `Spend` → nullifier; `ConfirmPublished` → its predecessor; `ReadBlockId` → the clock |
| Nullifier | PDA of `nf` | public | `Spent` | `Spend` (from period) | nothing |
| Participant | user's private account | private | `ParticipationState` | `ProveClaim` (root call) | `Claim` → period; `Credit` → recipient |
| Recipient | a public account the user chooses | public | `PublicPoints` | `Credit` (from participant, with the recipient's grant) | nothing |

```
 Publish                                  Claim                            Spend
 (root call, oracle-signed) ──▶ period ◀────────── participant     period ─────────▶ nullifier
                               (PDA)     (root call, private)                (one per nf, PDA)
                                                     │ Credit
                                                     ▼
                                                 recipient (public, signs)
```

There is no oracle actor. The oracle is a hardcoded public key, `ORACLE_PUBLIC_KEY`, and the period actor checks its signature on each publication. The period actor reads LEZ's clock program (`clock_core`) for the block a publication lands in: it sends `ReadBlockId { granularity: 1 }`, and the clock replies to it in the same transaction.

## Workflow in brief

1. **Blocks are produced.** Each block a node produces carries a voucher commitment. The node's wallet keeps the voucher's secret.
2. **The oracle publishes the period.** Once the period's LEZ blocks are past, the oracle builds a Merkle tree of the voucher commitments Bedrock has finalized since the previous period's, signs its root with the slot of the last block it took and the claim window, and anyone submits `Publish` to the period actor. The period actor reads the clock: the window runs from that block. The oracle shares each commitment's Merkle path with wallets.
3. **(Unexpected) The oracle fixes the period.** Another signed `Publish` replaces the root, for example to add missed vouchers, and restarts the window from the clock at the fix. Fixes shouldn't happen in normal operation, but aren't limited.
4. **The user claims.** The wallet sends `ProveClaim` (secrets and paths, a public recipient and its initial key, and the node's peer id) to the user's private participant actor. Inside the proof, the participant checks each voucher is in the tree, records one point per voucher and the peer id in its own state, sends `Claim` (nullifiers only) to the period actor, and sends `Credit` to the recipient's actor, which must sign.
5. **The vouchers are spent.** The period actor checks the root is current and sends `Spend` to one nullifier actor per voucher. A voucher already claimed fails here, and the whole claim reverts.
6. **Points accumulate** privately, per period, in the participant's state, with its peer id; and publicly, per period, in the recipient's. The nullifiers, the period, the recipient and the points credited to it are public; the participant and its vouchers are not.
7. **The period's claims end** a period and the grace after its publication: claims and fixes carry a block validity window ending at that block, so the sequencer includes none at or after it.
8. **The points are paid out** from the recipients' public totals (deferred).

Section *Workflows* below gives each step in detail.

## Shared code (`participation_core`)

### Types

```rust
pub type Period = u32;
/// A LEZ block ID, as the clock program reads it.
pub type Height = u64;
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
    Publish { period: Period, published: Published, signature: Signature },
    // wallet → participant (private); `recipient` is the public account of `recipient_key`, and signs
    ProveClaim {
        period: Period, root: MerkleNode, leaf_count: MerkleIndex, openings: Vec<Opening>,
        recipient: AccountId, recipient_key: SigningKeyState, peer_id: PeerId,
    },
    // participant → period (crosses to public)
    Claim { period: Period, root: MerkleNode, leaf_count: MerkleIndex, nullifiers: Vec<Nullifier> },
    // period → nullifier
    Spend { period: Period },
    // period → its predecessor, on a first publication: refused unless the predecessor is published
    ConfirmPublished { period: Period },
    // participant → the recipient's actor (crosses to public), carrying the recipient's grant
    Credit { period: Period, points: Points },
}

/// A Bedrock node's libp2p peer id, as its operator declares it: 1 to `MAX_PEER_ID_LEN` (64) bytes,
/// never checked.
pub struct PeerId(pub Vec<u8>);

/// What a publication puts on chain for a period, all of it signed by the oracle.
pub struct Published {
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
    /// The slot of the last Bedrock block the tree takes vouchers from: the next period's start
    /// after it.
    pub last_slot: u64,
    /// How many LEZ blocks claims stay open from the publication.
    pub window: Height,
}
```

### Derivations

```rust
pub const ORACLE_PUBLIC_KEY: [u8; 32] = [/* fixed Ed25519 key */];
pub const MAX_CLAIM_VOUCHERS: usize = 16;
/// The only period published without its predecessor.
pub const FIRST_PERIOD: Period = 0;
/// A period's LEZ blocks: about 2 weeks at 10 s blocks.
pub const PERIOD_BLOCKS: Height = 120_960;
/// How long claims stay open past a period's length: about 2 days of LEZ blocks.
pub const GRACE_BLOCKS: Height = 17_280;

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

/// How LEZ blocks are cut into periods from the program's launch, and how long claims stay open
/// (`Periods::DEFAULT` is `PERIOD_BLOCKS` and `GRACE_BLOCKS`). The oracle uses it; the program
/// doesn't.
pub struct Periods { pub period_blocks: Height, pub grace_blocks: Height }
impl Periods {
    /// Period n holds the blocks `n * period_blocks..(n + 1) * period_blocks` from the launch.
    pub fn start_height(&self, period: Period) -> Option<Height>;
    pub fn end_height(&self, period: Period) -> Option<Height>;
    /// `period_blocks + grace_blocks`: the window the oracle signs.
    pub fn window(&self) -> Option<Height>;
}
```

### Poseidon2

`poseidon2::compress(a, b)` is Bedrock's `Poseidon2Bn254Hasher::compress`: the state `[a, b, 0]` through `jf-poseidon2`'s permutation for state size 3 (8 full rounds, 56 partial, the same constants and mixing), its first element. Field elements are 8 little-endian `u32` words in ordinary form (`Element`). Constants are generated from `jf-poseidon2` at compile time. In the guest, multiplication is RISC Zero's `modmul_256`; addition is in software. On the host, multiplication goes through `ark-ff`. Tests compare the constants with `jf-poseidon2`'s and `compress` with Bedrock's.

### Oracle signature

```rust
/// 0 for a period's first publication; each fix adds one.
pub type Revision = u8;

#[derive(BorshSerialize)]
pub struct Publication { pub program: AccountId, pub period: Period, pub revision: Revision,
                         pub published: Published }

/// PUBLICATION_DOMAIN ‖ borsh(publication); what the oracle signs.
pub fn publication_message(publication: &Publication) -> Vec<u8>;

pub fn verify_publication(publication: &Publication, signature: &Signature) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(&ORACLE_PUBLIC_KEY).is_ok_and(|key| {
        key.verify_strict(&publication_message(publication), &ed25519_dalek::Signature::from_bytes(signature))
            .is_ok()
    })
}
```

The signature covers the program (so it works on one deployment only), the revision (taken by the period actor from its state, so an old `Publish` can't be resent to roll back a fix), and the period's last slot and claim window. The publication block isn't signed: the period actor reads it from the clock when the publication lands, so it can't depend on when the oracle signed. Ed25519 `verify_strict`, as in Uplink.

### Merkle tree

```rust
// leaf(cm) = SHA256(0x00 ‖ cm); node(l, r) = SHA256(0x01 ‖ l ‖ r)
// depth = max(1, ceil(log2(leaf_count))); padded with leaf([0; 32]) to 2^depth leaves
// a tree of no vouchers has a root and no paths: an empty period publishes, and takes no claims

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
pub struct PeriodState {
    pub period: Period,
    pub revision: Revision,
    pub published: Published,
    /// The clock when the current revision was published: `None` only until the clock answers,
    /// within the publishing transaction.
    pub published_at: Option<Height>,
}
impl PeriodState {
    /// `published_at + published.window`: the first block that takes no more claims or fixes.
    pub fn closes_at(&self) -> Option<Height>;
    /// Whether a claim or fix can land in `block`.
    pub fn open_in(&self, block: Height) -> bool;
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Spent { pub period: Period }

#[derive(BorshSerialize, BorshDeserialize)]
pub struct ParticipationState { pub peer_id: PeerId, pub points: BTreeMap<Period, Points> }

#[derive(BorshSerialize, BorshDeserialize, Default)]
pub struct PublicPoints { pub points: BTreeMap<Period, Points> }

/// Decodes a state slot; `None` when empty. Panics on trailing bytes.
pub fn decode<T: BorshDeserialize>(state: &[u8]) -> Option<T>;
pub fn encode<T: BorshSerialize>(value: &T) -> Vec<u8>;
```

## Dispatch (`participation_program`)

One entry point, raw so that it can tell the clock's reply from the program's own messages; each message has exactly one kind of receiver.

```rust
lee_core::actor_entrypoint!(raw receive);

pub fn receive(input: &ReceiveInput) -> Response {
    if input.from == Some(clock_actor()) {
        return period::clock_reply(input, Reply::from_message(&input.message));
    }
    let message = borsh::from_slice(&input.message).expect("message must decode from borsh");
    handle(input, message)
}

pub fn handle(input: &ReceiveInput, message: Message) -> Response {
    match message {
        Message::Publish { period, published, signature } => period::publish(input, period, published, &signature),
        Message::Claim { period, root, leaf_count, nullifiers } => period::claim(input, period, root, leaf_count, nullifiers),
        Message::Spend { period } => nullifier::spend(input, period),
        Message::ConfirmPublished { period } => period::confirm_published(input, period),
        Message::ProveClaim { period, root, leaf_count, openings, recipient, recipient_key, peer_id } => participant::prove_claim(
            input,
            participant::Claim { period, root, leaf_count, openings: &openings, recipient, recipient_key, peer_id },
        ),
        Message::Credit { period, points } => recipient::credit(input, period, points),
    }
}
```

## Period actor

**Identity:** `period_actor(program, period)`, a public PDA of the program.

**State:** `PeriodState { period, revision, published, published_at }`; empty until published.

**Lifecycle:** empty → revision 0 (published) → revision 1, 2, … (fixes, unexpected), each before the deadline. Every publication is the same `Publish` message; the state decides the revision. The 256th fix fails (`u8` overflow) rather than wrapping to 0, which would make the first signature valid again.

**Order and deadline.** Periods are published in order, after they end, starting at `FIRST_PERIOD` (0). A first publication sends `ConfirmPublished` to period n − 1, reached with its seed and declared in the oracle's transaction, which refuses unless it is published: so periods can't be published out of order.

Every publication, first or fix, stores the state with `published_at: None` and reads the clock; the clock's reply sets `published_at`, so the period's deadline is `published_at + window`, and a fix restarts it. The reply finds `published_at` empty only within the publishing transaction, and refuses otherwise. Every transaction that publishes declares the clock's actor.

`claim` and a fix return `block_window(..closes_at)`: the sequencer includes the transaction only in a block before the deadline, and otherwise it reverts whole. Nothing closes a period: past its deadline, no claim or fix can land. Claims don't read the clock, so a claim's proof stays valid right up to the deadline. (A private transaction that read the clock would stay valid only while the value it read is unchanged, which at a granularity of one block is shorter than a proof takes.)

```rust
// period.rs
use clock_core::{Reply, clock_actor};
use lee_core::program::{ReceiveInput, Response, SyncMessage};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Nullifier, Period, PeriodState, Published, Signature,
    actors::{nullifier_actor, nullifier_seed, period_actor, period_seed},
    decode, encode,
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

fn published_state(input: &ReceiveInput, period: Period) -> PeriodState {
    decode(&input.pre_state).unwrap_or_else(|| panic!("period {period} is not published"))
}

/// The first block that takes no more claims or fixes of a published period.
fn deadline(state: &PeriodState) -> u64 {
    state
        .closes_at()
        .unwrap_or_else(|| panic!("period {} has no deadline", state.period))
}

fn read_clock(response: Response) -> Response {
    response.send_sync(
        clock_actor(),
        &clock_core::Message::ReadBlockId { granularity: 1 },
    )
}

/// Stores the period's first root, or replaces it: the revision follows from the state, and the
/// oracle's signature must be for it. Either way the clock's reply starts the claim window, so a
/// fix restarts it. A first publication requires its predecessor's, so periods are published in
/// order. A fix lands only before the current deadline.
pub fn publish(
    input: &ReceiveInput,
    period: Period,
    published: Published,
    signature: &Signature,
) -> Response {
    assert_receiver(input, period);
    assert!(
        published.window > 0,
        "claims stay open for at least a block"
    );

    let current = decode::<PeriodState>(&input.pre_state);
    let revision = current.as_ref().map_or(0, |state| {
        state
            .revision
            .checked_add(1)
            .unwrap_or_else(|| panic!("period {period} has no revisions left"))
    });

    let publication = Publication {
        program: input.receiver.program_account_id,
        period,
        revision,
        published,
    };
    assert!(
        verify_publication(&publication, signature),
        "not signed by the oracle key for revision {revision}"
    );

    let mut response = Response::set_state(encode(&PeriodState {
        period,
        revision,
        published,
        published_at: None,
    }));
    response = match (&current, predecessor(period)) {
        // A fix lands only before the current deadline.
        (Some(state), _) => response.block_window(..deadline(state)),
        (None, Some(previous)) => response.send(
            SyncMessage::new(
                period_actor(input.receiver.program_account_id, previous),
                &Message::ConfirmPublished { period: previous },
            )
            .with_pda_seeds([period_seed(previous)]),
        ),
        (None, None) => response,
    };
    read_clock(response)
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

/// The clock's reply to a publication: starts the claim window of the revision just published.
pub fn clock_reply(input: &ReceiveInput, reply: Reply) -> Response {
    let Reply::BlockId(now) = reply else {
        panic!("a period reads only the clock's block ID");
    };
    let state: PeriodState = decode(&input.pre_state).expect("the clock answers a period actor");
    assert_receiver(input, state.period);
    assert!(
        state.published_at.is_none(),
        "the clock answers only a publication"
    );
    let opened = PeriodState {
        published_at: Some(now),
        ..state
    };
    assert!(opened.closes_at().is_some(), "the deadline is out of range");
    Response::set_state(encode(&opened))
}

/// Accepts a claim from the program's participant: checks the root is current, then spends each
/// nullifier, reaching its new PDA with its seed. The claim lands only before the deadline.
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
    let state = published_state(input, period);
    assert_eq!(
        (root, leaf_count),
        (state.published.root, state.published.leaf_count),
        "the claim names a superseded root"
    );

    let program = input.receiver.program_account_id;
    nullifiers.into_iter().fold(
        Response::keep_state().block_window(..deadline(&state)),
        |response, nf| {
            response.send(
                SyncMessage::new(nullifier_actor(program, &nf), &Message::Spend { period })
                    .with_pda_seeds([nullifier_seed(&nf)]),
            )
        },
    )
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

**State:** `ParticipationState { peer_id, points: BTreeMap<Period, Points> }`; empty until the first claim, which fixes the peer id: a later claim for another peer fails.

**Why it's private:** it receives the voucher secrets and Merkle paths. Run privately, they stay in the proof, and only the `Claim` it sends crosses to the public side.

```rust
// participant.rs
//! The participant actor: the user's private account, opening vouchers and crediting the points
//! to a public recipient in the same transaction.
//!
//! It can't tell whether it runs privately: a wallet must only send it `ProveClaim` in a
//! privacy-preserving transaction rooted at a private account, or the voucher secrets are public.

use std::collections::{BTreeMap, BTreeSet};

use lee_core::{
    account::{AccountId, Actor},
    program::{ReceiveInput, Response, SyncMessage},
    signing_key::SigningKeyState,
};
use participation_core::{
    MAX_CLAIM_VOUCHERS, MAX_PEER_ID_LEN, MerkleIndex, MerkleNode, Message, Opening,
    ParticipationState, PeerId, Period, Points,
    actors::period_actor,
    decode, encode, merkle,
    voucher::{nullifier, voucher_commitment},
};

/// A `ProveClaim`'s fields.
pub struct Claim<'openings> {
    pub period: Period,
    pub root: MerkleNode,
    pub leaf_count: MerkleIndex,
    pub openings: &'openings [Opening],
    pub recipient: AccountId,
    pub recipient_key: SigningKeyState,
    pub peer_id: PeerId,
}

/// Opens each voucher against the period's root and records a point per voucher, then sends the
/// period actor the nullifiers alone and credits the points to the recipient.
pub fn prove_claim(input: &ReceiveInput, claim: Claim<'_>) -> Response {
    let Claim {
        period,
        root,
        leaf_count,
        openings,
        recipient,
        recipient_key,
        peer_id,
    } = claim;
    assert!(input.from.is_none(), "a claim is only called directly");
    assert!(
        input.is_authorized(),
        "the participant account's owner must authorize the claim"
    );
    assert!(
        (1..=MAX_CLAIM_VOUCHERS).contains(&openings.len()),
        "a claim opens 1 to {MAX_CLAIM_VOUCHERS} vouchers"
    );
    assert!(
        (1..=MAX_PEER_ID_LEN).contains(&peer_id.0.len()),
        "a peer id is 1 to {MAX_PEER_ID_LEN} bytes"
    );
    assert_eq!(
        AccountId::for_initial_key(&recipient_key),
        Some(recipient),
        "the recipient must be the public account of its initial key"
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

    let mut state = match decode::<ParticipationState>(&input.pre_state) {
        Some(state) => {
            assert_eq!(
                state.peer_id, peer_id,
                "the participant claims for another peer"
            );
            state
        }
        None => ParticipationState {
            peer_id,
            points: BTreeMap::new(),
        },
    };
    let earned = Points::try_from(nullifiers.len()).expect("a claim's points fit in Points");
    let total = state.points.entry(period).or_default();
    *total = total.checked_add(earned).expect("points fit in Points");

    let program = input.receiver.program_account_id;
    let to = Actor::new(recipient, program);
    Response::set_state(encode(&state))
        .send(SyncMessage::new(
            period_actor(program, period),
            &Message::Claim {
                period,
                root,
                leaf_count,
                nullifiers: nullifiers.into_iter().collect(),
            },
        ))
        .send(
            SyncMessage::new(
                to,
                &Message::Credit {
                    period,
                    points: earned,
                },
            )
            .with_grants([to]),
        )
}
```

The handler can't tell whether it is running privately. If a wallet sent `ProveClaim` to a public account's actor, the secrets would be published. The wallet must only ever send it as a privacy-preserving transaction rooted at a private account.

The recipient check, `AccountId::for_initial_key(&recipient_key) == Some(recipient)`, means the recipient is a public account with its own initial key: never a PDA, such as a period actor, nor a private account. The `Credit` carries the recipient's grant, which the recipient holds only by signing the transaction, so no claim can credit an account that didn't ask for it.

## Recipient actor

**Identity:** `(public account, program)`, any public account the user chooses, which signs the claim. It may be fresh for each claim, or reused across claims, participants and periods; it need not exist on chain beforehand.

**State:** `PublicPoints { points: BTreeMap<Period, Points> }`; empty until first credited. Public, for a leaderboard.

```rust
// recipient.rs
//! The recipient: a public account's actor, holding the points credited to it per period.
//!
//! `Credit` must only ever be sent by `prove_claim`, in the transaction whose period `Claim` bounds
//! it by the period's deadline.

use lee_core::program::{ReceiveInput, Response};
use participation_core::{Period, Points, PublicPoints, decode, encode};

/// Adds a claim's points to the recipient's for `period`; the recipient must have authorized them.
pub fn credit(input: &ReceiveInput, period: Period, points: Points) -> Response {
    assert!(
        input.from_own_program(),
        "only a participant credits claimed points"
    );
    assert!(
        input.is_authorized(),
        "the recipient must authorize the points it receives"
    );
    let mut state: PublicPoints = decode(&input.pre_state).unwrap_or_default();
    let total = state.points.entry(period).or_default();
    *total = total
        .checked_add(points)
        .expect("public points fit in Points");
    Response::set_state(encode(&state))
}
```

The credit lands in the claim's transaction, so the claim's block validity window bounds it too: a claim past its period's deadline reverts whole, its credit with it.

## Trust between actors

| Receiver | Accepts a message only if | Relies on |
| --- | --- | --- |
| Period (`Publish`) | signed by `ORACLE_PUBLIC_KEY` for the next revision | the oracle key |
| Period (`Claim`) | from any actor of this program | only `participant::prove_claim` sends `Claim`, after verifying every opening |
| Period (`ConfirmPublished`) | from any actor of this program | only `period::publish` sends it, on a first publication |
| Period (the clock's `Reply`) | from `clock_actor()` | the clock replies only to its sender, and only a period actor of this program sends it `ReadBlockId` |
| Nullifier | from any actor of this program; empty state | only `period::claim` sends `Spend`, after checking the root |
| Participant | root call, authorized | the private account's owner |
| Recipient | from any actor of this program; authorized | only `participant::prove_claim` sends `Credit`, after verifying every opening, with the recipient's grant |

The "only X sends Y" rules are properties of the program's code, not of the runtime. Any change that makes another handler send `Claim`, `Spend` or `Credit` breaks soundness.

## Workflows

### 1. Deploy

1. Build the guest; deploy it. Its program account id is `program`.
2. Nothing else is created: every actor exists, empty, until written. The oracle needs no account, only its signing key.

### 2. Publish a period (oracle)

Off-chain:
1. Once the LEZ clock is past the period's last block (`launch_block + (n + 1) * PERIOD_BLOCKS`), collect the voucher commitments in block order: each canonical Bedrock block's `proof_of_leadership.voucher_cm`, from the slot after the previous period's last slot (or from the program's launch slot, for period 0) to the node's last irreversible block, whose slot is the period's `last_slot`. Which vouchers fall in a period is the oracle's choice, from LEZ's point of view: Bedrock's clock plays no part. A file of commitments also works.
2. `tree = MerkleTree::build(&cms)`; `root = tree.root()`; `leaf_count = cms.len()`.
3. Make each commitment's path, `tree.path(index)`, available to wallets. How is outside this program (probably Bedrock's node); the oracle CLI writes them to a file for tests.
4. Read `period_actor(program, period)`; stop if it already has state.

Off-chain, the oracle signs `Publication { program, period, revision: 0, published }`, where `published` holds the root, leaf count, the period's last slot and the window, `PERIOD_BLOCKS + GRACE_BLOCKS`.

On-chain, one public transaction, submitted and paid for by anyone, declaring the period, its predecessor and the clock. It always carries `PublicAccountEvidence::Pda { program, seed: period_seed(period) }`: the period's account doesn't exist before its first publication, and a root call has no sending program to attach a seed. On a fix the account exists and the evidence goes unused.

```
submitter ── Publish {period, published, signature} ──▶ period actor
                                                          publish(): empty → revision 0, oracle signature over revision 0
                                                          ├─ ConfirmPublished ──▶ period n − 1
                                                          └─ ReadBlockId ───────▶ clock
                                                                                   │ BlockId(now)
                                                          clock_reply(): published_at = now ◀─┘
```

Public: the period, root, leaf count, last slot, window and publication block.

### 3. Fix a period (oracle, unexpected)

The same `Publish` message, with a signature over the next revision (the current one plus one), after rebuilding the tree and its paths. The period actor reads the current revision from its state, expects the next, stores it, and reads the clock again, which restarts the window. From then on, claims must name the new root. Claims already proved against the old root fail and must be proved again, which the restarted window leaves the whole of for.

### 4. Claim (user)

Off-chain, in the wallet:
The wallet is given, for each voucher, its Merkle path, plus the root and leaf count they were built for.

1. Read the period actor: `PeriodState { published, .. }`. Check that its root and leaf count match those given; if not, stop and ask for paths under the current root.
2. For each voucher secret the user holds for this period: compute `cm` and `nf`, and check `cm`'s path against the root; if any fails, stop before proving anything. Drop repeated vouchers, and skip those the wallet's local record shows claimed. The wallet doesn't ask the network about a nullifier before claiming it: that would show the node which nullifiers this client holds.
3. Split the remaining openings into batches of at most `MAX_CLAIM_VOUCHERS`.
4. For each batch, one privacy-preserving transaction rooted at the participant actor, presented blinded with a fresh factor (presented canonically, its account id would appear in the public `Claim`), each waiting for the previous one (every claim replaces the participant's private commitment). The transaction declares the participant as a private signer for the participation program; the period actor and each of the batch's nullifier actors as public non-signing accounts; the recipient's actor, signing; and the fee payer. Declaring is required for every public actor the transaction touches; the nullifier actors, being new, must also be admitted, which the period actor's seeds do.

On-chain, per batch:

```
                       ┌──────────────── private (inside the proof) ────────────────┐
wallet ─ ProveClaim ─▶ │ participant: verify k openings, k distinct nfs, recipient's │
  {period, root,       │              key, peer id; points[period] += k               │
   leaf_count,         └──────────────┬────────────────────────────┬─────────────────┘
   openings,                          │ Claim {period, root,        │ Credit {period, k}
   recipient,                         │        leaf_count, nfs}     │ + recipient's grant
   recipient_key,                     ▼                             ▼
   peer_id}             period: from own program,       recipient: from own program,
                        root is current                 authorized; points[period] += k
                                      │ Spend {period} × k
                                      ▼
                        nullifier(nf_i): from own program, empty → Spent{period}
```

Any failure reverts the whole transaction, the participant's points and the recipient's credit included. If a voucher was already claimed (after a restore from seed, or from another device), the batch fails: usually while the wallet builds it, since proving runs the public part against the state it read, and as a charged revert only if the voucher was claimed between that read and inclusion. The wallet then reads the batch's nullifier actors, which the claim declared and the wallet fetched to build it, so the read tells the sequencer nothing new. It records the spent ones and resubmits the rest; if none is spent, the failure has another cause, and the wallet stops with an error instead of recording anything. A batch sent without a receipt is settled the same way: its nullifiers spent mean it landed.

Public: the period, the root, the k nullifiers (and so k), the recipient and its points. Private: the participant's account, its peer id and points, the secrets, commitments and paths.

### 5. Attempts that fail

| Attempt | Fails at | Because |
| --- | --- | --- |
| Claim a voucher already claimed | nullifier | state not empty |
| Open the same voucher twice in one claim | participant | duplicate nullifier |
| Claim a voucher that is in two periods' trees, a second time | nullifier | the nullifier doesn't depend on the period |
| Claim against a root a fix replaced | period | root isn't current |
| Claim a voucher not in the tree, or a padding leaf | participant | path doesn't verify; index ≥ `leaf_count` |
| Claim for a peer other than the participant's first | participant | the peer id is fixed by the first claim |
| Credit a recipient that isn't its key's public account (a PDA, a private account, another key) | participant | `for_initial_key` doesn't match |
| Credit a recipient that didn't sign | runtime | the `Credit`'s grant isn't held |
| Send `Credit` directly | recipient | not from the program's own actor |
| Send `Claim` or `Spend` directly | period / nullifier | not from the program's own actor |
| Publish or correct without the oracle key | period | signature doesn't verify |
| Resend an earlier signed publication, or use one on another deployment | period | the signature covers the revision and the program |
| A 256th fix | period | the revision would overflow |
| Claim period k at or past its deadline | sequencer | outside the claim's block validity window |
| Fix a period at or past its deadline | sequencer | outside the fix's block validity window |
| Publish period n before period n − 1 | period n − 1 | `ConfirmPublished`: not published |

### 6. Read points (user)

The wallet syncs the participant's private account and decodes `ParticipationState`: its peer id and points per period. No network call is needed beyond the sync. A recipient's points are public: anyone reads the recipient's actor and decodes `PublicPoints`.

### 7. Payout (deferred)

Points are paid out from the recipients' public totals. The design depends on the payout process; see *Deferred* in the implementation plan.

## Points to check in review

- **Admission of public PDAs.** `v0.4.1` delivers to a public account only if it exists, the sending program attaches a seed deriving it, or the transaction carries `PublicAccountEvidence::Pda` for it. So `Publish` always carries the period's PDA evidence (used only on a first publication), and `Spend`'s `with_pda_seeds` is required, since every nullifier PDA is new. Separately, every public actor a transaction touches must be declared in it: the period actors and the clock in `Publish`, and the period, nullifier and recipient actors in a claim. Commit 1's check 2 confirms both.
- **`from_own_program()` for a message from a private actor.** Settled by reading `v0.4.1`: the executor sets a private sender's program id to the program that ran, and the prover can only blind its account id. Commit 1's spike confirms it by running it.
- **The participant's points use the same period numbering as the oracle.** Nothing stops a user claiming into the same participant from many periods; that's intended.
