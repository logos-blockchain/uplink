# Cycle counts

User cycles of the built guest, run directly in the RISC Zero executor as LEE runs a delivery (`programs/participation/tests/cycles.rs`). Measured with the **toy voucher opening** (one SHA-256 per voucher) and a period tree of 2^20 leaves, so each Merkle path has 20 levels.

| Delivery | Cycles |
| --- | ---: |
| `ProveClaim`, 1 voucher | 49,916 |
| `ProveClaim`, 8 vouchers | 298,617 |
| `ProveClaim`, 32 vouchers | 1,157,664 |
| `ProveClaim`, 64 vouchers | 2,306,341 |
| Period `Claim`, 1 nullifier | 18,943 |
| Period `Claim`, 64 nullifiers | 358,971 |
| `Spend`, each | 9,357 |
| Public part of a 64-voucher claim (period `Claim` and 64 `Spend`s) | 957,819 |
| `Publish` (Ed25519 verification) | 949,888 |

A voucher costs about 36,000 private cycles: the opening, 21 SHA-256 compressions for its path and leaf, and the nullifier.

**Budget.** LEE meters public execution against the transaction's budget, `DEFAULT_PUBLIC_CYCLE_BUDGET` = 32M cycles unless the transaction sets its own; program runs inside a private execution default to the same. The tests require a full claim, private and public parts each, and a publication to fit in a quarter of it (8M), leaving room for the transaction's own execution and for the real opening.

**`MAX_CLAIM_VOUCHERS` = 64.** A 64-voucher claim takes 2.3M private and 1.0M public cycles. The budget would allow a few hundred vouchers, but proving time grows with cycles, and the real opening, one Poseidon2-BN254 hash per voucher without a zkVM accelerator, will cost far more per voucher than the toy one. Measure again when it lands, and set the limit from that.
