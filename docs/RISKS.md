# Technical Risks & Unresolved Consensus Decisions

This document records known risks and decisions that are **not** finalized for mainnet. Honest
documentation is a safety requirement; do not treat early development parameters as immutable.

## High-priority risks

1. **Unaudited cryptography and consensus.** RustCrypto `ml-dsa` is unaudited; QRYPT itself has
   had no independent security audit. Do not deploy to a value-bearing public network.
2. **Initial difficulty is trivial.** The development target (`0x00ff...`) yields ~1/256 hash
   probability, so CPU mining solves blocks in seconds. Mainnet requires a calibrated initial
   target based on measured network hashrate and a documented launch plan.
3. **Economic viability unresolved.** 21M cap, 50 QRT initial reward, 210,000-block halving and
   2-minute target block time (if adopted) are *initial design parameters*. Their implications
   for miner incentives, security budget after halvings, fee market, and distribution have not
   been modeled or validated. No token sale or exchange integration is part of development.
4. **Signature and transaction size.** ML-DSA-65 signatures (3,309 B) + public key (1,952 B) make
   a typical transaction >5.3 KB, ~40x larger than ECDSA transactions. Block size, fee policy,
   UTXO growth, bandwidth and mempool limits must be benchmarked under realistic load. A 1 MB
   block holds roughly 150-180 typical transactions.
5. **No ASIC resistance claim.** SHA3-256 PoW is straightforward to accelerate in hardware.
   QRYPT makes no ASIC-resistance claim until a defensible design (e.g. memory-hard PoW with
   published analysis) and empirical testing exist.
6. **P2P security.** Early P2P implementation has basic message size/rate limits and peer caps,
   but requires eclipse/Sybil analysis, compact block relay, and DoS stress testing before
   public exposure.
7. **Reorg / finality.** Probabilistic PoW finality only; no finality gadget. Depth limits and
   coinbase maturity mitigate, but do not eliminate, reorg risk.
8. **Wallet threat model.** Local keystore encryption protects at rest but does not defend against
   compromised host OS, malware, or hardware side channels.

## Unresolved consensus decisions

| Decision | Current v1 choice | Status |
| --- | --- | --- |
| Target block time | Retarget timespan 14 days / 2016 blocks implies 10 min if retarget aligns | Configurable; no mainnet calibration yet |
| Difficulty adjustment algorithm | Simple Bitcoin-style per-interval retarget | Vulnerable to hashrate oscillation near retarget boundaries; evaluate ASERT/LWMA before mainnet |
| Minimum relay fee | Fixed fee per byte floor (policy, not consensus) | Requires fee-market study |
| Dust / UTXO policy | No consensus dust limit | Needs anti-UTXO-bloat policy |
| `lock_time` | Must be 0 in v1 | Relative/absolute timelocks deferred |
| Coinbase commitment | 32-byte miner extranonce | No segwit / witness commitment; consider transaction malleability implications (signature is part of tx hash) |
| Mining pool protocol | Trait placeholder only | Stratum-like protocol is a future extension |
| Sub-1-QRT decimals | 8 decimals | Fixed-point confirmed; no float |
| Network magic values | Distinct per network | Finalize before genesis launch |

## Validation invariants (must never be disabled)

- PoW hash <= target and target == expected target for height.
- Merkle root matches transaction list.
- Every non-coinbase signature verified with ML-DSA-65.
- Every input exists in UTXO set, is mature, and is not double-spent.
- `coinbase_value == subsidy + fees`, `total_minted <= MAX_SUPPLY`.
- All integer arithmetic checked; no floats in consensus.
- Timestamp > MTP and <= now + 2h.

Tests must never disable these checks to pass. Test fixtures construct genuinely valid blocks.
