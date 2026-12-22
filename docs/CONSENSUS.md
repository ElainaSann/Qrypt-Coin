# QRYPT Consensus Specification (v1)

All consensus arithmetic is integer-only (`u64` base units; `U256` for PoW targets/work).
Deviations from this document are consensus-breaking and require a new `PROTOCOL_VERSION`.

## 1. Parameters

| Parameter | Mainnet | Regtest / Testnet note |
| --- | --- | --- |
| Coin / symbol | QRYPT / QRT | same |
| Decimals | 8 | same |
| Max supply | 21,000,000 QRT (2,100,000,000,000 units) | same cap |
| Initial block subsidy | 50 QRT (5,000,000,000 units) | same |
| Halving interval | 210,000 blocks | configurable for local test networks |
| Retarget interval | 2,016 blocks | configurable |
| Target timespan | 1,209,600 s (14 days) | configurable |
| Min block spacing / MTP window | median of last 11 blocks | same |
| Max future timestamp | median-time-past + 7,200 s (2 h) | same |
| Max target (initial) | `0x00ff_ffff...` (leading zero byte, ~1/256 SHA3 space) | same |
| Min target (floor) | `0x0000_0001...` | configurable lower for regtest |
| Coinbase maturity | 100 blocks | configurable |
| Max block size | 1,000,000 bytes | same |
| Max block weight / tx count | 4,096 transactions | same |

The initial target is intentionally easy so CPU mining on a developer machine produces blocks in
seconds during early development; it is NOT a mainnet difficulty target and must be re-evaluated
before any public network launch.

## 2. Emission schedule

```
subsidy(height) = (INITIAL_SUBSIDY >> (height / HALVING_INTERVAL))
                  capped at (MAX_SUPPLY - total_minted_at(height))
```

`>>` is integer halving (floor division by 2^n). Because the geometric sum
`50 * 210000 * sum(2^-k) < 21,000,000`, integer truncation keeps the total strictly below
`MAX_SUPPLY`. The explicit cap is enforced in `connect_block` as a second line of defense:
`total_minted + coinbase_value <= MAX_SUPPLY`. Coinbase value equals `subsidy(height) +
sum(fee of every included non-coinbase tx)`, and fees are transferred, not newly minted, so only
the subsidy counts toward `total_minted`.

## 3. Proof of Work

`header_hash = SHA3_256(canonical(header))`.
A block is valid iff `U256::from_be_bytes(header_hash) <= U256::from_be_bytes(header.target)`
and `0 < header.target <= max_target(network)`.

Difficulty is presented as `difficulty = MAX_TARGET / target` (integer division, min 1) and chain
work per block is `MAX_TARGET / target` (integer, min 1). Cumulative work is the sum of block
works along the chain. `U256` is used internally; CPU miners compare big-endian 32-byte hashes
lexicographically for speed.

### Retarget
Every `RETARGET_INTERVAL` blocks (at height `h > 0` where `h % interval == 0`):
```
actual = timestamp(h) - timestamp(h - interval)
actual = clamp(actual, target_timespan / 4, target_timespan * 4)
new_target = target * actual / target_timespan   (U256 integer math)
new_target = clamp(new_target, min_target, max_target)
```
Retarget is deterministic and uses only block header timestamps already committed in the chain.

## 4. Timestamp rules

- `timestamp > median(timestamps of previous up to 11 blocks)` (strictly increasing against MTP).
- `timestamp <= current_unix_time + 7200` (2-hour future tolerance).
- Genesis has a fixed timestamp and is exempt from MTP checks.

## 5. Transaction validity

1. Version == 1, 1..=MAX_INPUTS, 1..=MAX_OUTPUTS, no zero-value outputs (dust policy is a
   relay policy, not a consensus rule), total output <= MAX_SUPPLY, sum(inputs) >= sum(outputs).
2. `fee = sum(inputs) - sum(outputs)` computed with checked arithmetic; overflow is invalid.
3. All inputs distinct `(prev_tx, prev_out)`, all present in UTXO set at connection time.
4. Input UTXO is not immature coinbase (`height + maturity <= current_height` required).
5. Regular transactions: `SHA3_256(public_key) == utxo.pubkey_hash` for every input; ML-DSA-65
   signature over the canonical signing preimage verifies.
6. `lock_time` semantics in v1: `lock_time == 0` required for relay and block inclusion (absolute
   time locks are reserved for a later version to keep v1 deterministic and simple).

## 6. Block validity (ordered checks)

1. Size <= MAX_BLOCK_SIZE, tx_count <= MAX_TX_COUNT, format version == 1.
2. `prev_hash` exists and header `version` is supported (`1`).
3. PoW check against `header.target`; `header.target` equals the expected target for this height
   (retarget rule or inherited previous target).
4. Timestamp rules (MTP + future limit).
5. `merkle_root == merkle_root(transactions)`.
6. First transaction is a valid coinbase: single null input, `coinbase_height == Some(height)`,
   `coinbase_value == subsidy(height) + total_fees`, coinbase outputs <= MAX_SUPPLY.
7. Every other transaction passes structural and signature validation, and spends only currently
   available UTXOs (no duplicates in block or against chain).
8. Applying UTXO delta leaves `total_minted <= MAX_SUPPLY`.
9. All integer operations checked; any overflow or malformed length fails validation.

No step may be skipped or weakened.

## 7. Fork choice and reorgs

The active chain is the valid chain with the greatest cumulative work. Ties are broken by lowest
tip hash (lexicographic) for determinism across nodes. Blocks on competing branches are stored
with their parent hash and cumulative work. A branch switch disconnects blocks from the current tip
back to the common ancestor, restoring spent UTXOs and decrementing `total_minted`, then connects
the new branch through the full validation pipeline. If any block on the new branch is invalid, the
reorg is aborted and the original chain remains active. A reorg depth limit (configurable, default
128 for P2P-accepted branches) protects against unbounded work.

## 8. Genesis block

Genesis is hardcoded (not generated at runtime) so every node agrees on the exact header, nonce,
hash, timestamp and target. It is a PoW-valid header with no spendable outputs: the coinbase is
`height = 0` and is immature/unspendable under the maturity rule (and additionally marked
unspendable in the UTXO set), preventing any genesis-output spending ambiguity. The genesis hash
is bound into every transaction signing preimage to prevent cross-chain replay.

Genesis target: `0x00ff_ffff...` (leading zero byte); the fixed nonce satisfies the PoW check and
is verified by unit tests.

## 9. Open consensus decisions

See [RISKS.md](RISKS.md). Items marked *unresolved* are explicitly not finalized for mainnet.
