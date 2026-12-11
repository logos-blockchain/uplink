# Cycle counts and proving cost

User cycles of the built guest, run directly in the RISC Zero executor as LEE runs a delivery (`programs/participation/tests/cycles.rs`), with a period tree of 2^20 leaves, so each Merkle path has 20 levels. Proved cycles are what proving pays for: each segment rounded up to its power of two.

## Claims

| `ProveClaim` | User cycles | Segments | Proved cycles |
| --- | ---: | ---: | ---: |
| 1 voucher | 144,852 | 1 | 262,144 |
| 4 vouchers | 535,718 | 1 | 1,048,576 |
| 8 vouchers | 1,055,642 | 2 | 1,310,720 |
| 16 vouchers (`MAX_CLAIM_VOUCHERS`) | 2,099,904 | 3 | 2,359,296 |

A voucher costs about 130k cycles: its opening (one Poseidon2 permutation, about 100k), its 20-level Merkle path and leaf (21 SHA-256 compressions), its nullifier, and decoding. The opening runs Bedrock's Poseidon2 with its constants built at compile time and its multiplications through RISC Zero's `modmul_256` (124 cycles each, against 1,491 for `ark-ff`'s); additions stay in software (about 120 cycles).

The public part of a claim, which the sequencer runs and nothing proves:

| Delivery | Cycles |
| --- | ---: |
| Period `Claim`, 1 nullifier | 19,134 |
| Period `Claim`, 16 nullifiers | 99,676 |
| `Spend`, each | 9,380 |
| Public part of a 16-voucher claim | 249,756 |
| `Publish` (Ed25519 verification, and on a first publication two messages to earlier periods) | 942,461 |

The tests require a full claim's private and public parts, and a publication, each to fit in a quarter of LEE's default 32M-cycle budget.

## Real proving

`tools/prove_bench` proves a one-voucher claim for real, through `execute_and_prove` as a wallet runs it: the participation guest and LEZ's privacy circuit, down to the succinct receipt. On an i7-1270P (16 threads, CPU only, release build):

| | Proved cycles | Segments |
| --- | ---: | ---: |
| Participation guest | 262,144 | 1 |
| Privacy circuit | 1,048,576 | 1 |
| **Wall time** | **359.5 s** | |
| Peak memory | 9.2 GB | |

That is about 274 µs per proved cycle on this machine; LEZ's own benchmark gives about 50 µs on an Apple M5 Pro. Peak memory is set by the privacy circuit's 2^20 segment, not by the number of vouchers. Scaled from it, a claim takes:

| Claim | Proved cycles, with the circuit | Proving time on the i7-1270P |
| --- | ---: | ---: |
| 1 voucher | about 1.31M | about 6 min (measured) |
| 4 vouchers | about 2.10M | about 10 min |
| 8 vouchers | about 2.36M | about 11 min |
| 16 vouchers | about 3.41M | about 16 min |

For one voucher, the privacy circuit is most of the cost.
