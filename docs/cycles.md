# Cycle counts and proving cost

User cycles of the built guest, run directly in the RISC Zero executor as LEE runs a delivery (`programs/participation/tests/cycles.rs`), with a period tree of 2^20 leaves, so each Merkle path has 20 levels. Proved cycles are what proving pays for: each segment rounded up to its power of two.

## Claims

| `ProveClaim` | User cycles | Segments | Proved cycles |
| --- | ---: | ---: | ---: |
| 1 voucher | 150,409 | 1 | 262,144 |
| 4 vouchers | 540,966 | 1 | 1,048,576 |
| 8 vouchers | 1,061,015 | 2 | 1,310,720 |
| 16 vouchers (`MAX_CLAIM_VOUCHERS`) | 2,105,093 | 3 | 2,359,296 |

A voucher costs about 130k cycles: its opening (one Poseidon2 permutation, about 100k), its 20-level Merkle path and leaf (21 SHA-256 compressions), its nullifier, and decoding. A claim also checks the recipient against its key and records the peer id, about 5k cycles. The opening runs Bedrock's Poseidon2 with its constants built at compile time and its multiplications through RISC Zero's `modmul_256` (124 cycles each, against 1,491 for `ark-ff`'s); additions stay in software (about 120 cycles).

The public part of a claim, which the sequencer runs and nothing proves:

| Delivery | Cycles |
| --- | ---: |
| Period `Claim`, 1 nullifier | 19,068 |
| Period `Claim`, 16 nullifiers | 101,990 |
| `Spend`, each | 9,496 |
| `Credit` to a fresh recipient | 12,686 |
| Public part of a 16-voucher claim | 266,612 |
| `Publish` (Ed25519 verification, and on a first publication a message to its predecessor) | 948,390 |

## Records that grow

A claim decodes and rewrites the participant's state, and its `Credit` the recipient's, each holding every period claimed in, so their cost grows with those periods. For a one-voucher claim (on a one-leaf tree), into a participant and a recipient that each already hold N periods:

| Periods recorded | `ProveClaim`: user cycles | Segments | Proved cycles | `Credit` |
| --- | ---: | ---: | ---: | ---: |
| 1 | 122,454 | 1 | 262,144 | 13,182 |
| 1,000 | 318,780 | 1 | 524,288 | 215,442 |
| 10,000 | 2,187,283 | 3 | 3,145,728 | 2,137,945 |

At 14-day periods, a year is 26 periods; at the three-minute test periods, 10,000 is about three weeks of claiming.

The tests require a full claim's private and public parts, a claim and credit over 10,000 recorded periods, and a publication, each to fit in a quarter of LEE's default 32M-cycle budget.

## Real proving

`tools/prove_bench N` proves a claim of N vouchers for real, through `execute_and_prove` as a wallet runs it: the participation guest and LEZ's privacy circuit, down to the succinct receipt. Its vouchers sit in a 2^20-leaf tree. On an i7-1270P (16 threads, CPU only, release build), each proof verified:

| Claim | Guest: user cycles, segments | Circuit: user cycles, segments | Proved cycles, both | Wall time | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 voucher | 144,852, 1 | 841,721, 1 | 1,310,720 | 346 s | 9.3 GiB |
| 2 vouchers | 275,129, 1 | 855,300, 1 | 1,572,864 | 397 s | 9.3 GiB |
| 4 vouchers | 536,423, 1 | 880,206, 2 | 2,162,688 | 553 s | 9.3 GiB |
| 8 vouchers | 1,057,083, 2 | 935,053, 2 | 2,490,368 | 618 s | 9.3 GiB |

That is about 250–265 µs per proved cycle on this machine; LEZ's own benchmark gives about 50 µs on an Apple M5 Pro. The privacy circuit grows by about 13k cycles per voucher (one more nullifier actor, and a longer `Claim`), and needs a second, small segment from 4 vouchers. Peak memory is set by the 2^20 segment, not by the number of vouchers: more vouchers add segments, proved one after another. A 16-voucher claim, about 3.5M proved cycles, comes to about 15 minutes.

For one voucher, the privacy circuit is most of the cost, so batching pays: 8 vouchers in one claim take 10 minutes, against 46 as eight claims of one.
