# QRYPT Implementation Audit

Date: 2026-12-23
Scope: current `main` workspace (`/mnt/d/Qrypt-Coin`), audited before Phase 2 changes and
re-checked after the Phase 2 correctness fixes described below.

> This audit reflects what is **actually implemented** in the repository. A module or crate
> name is not evidence that functionality exists. QRYPT has not been independently audited
> and is not production-ready.

## 1. Verification results

Commands run on the workspace (Rust 1.90, `--offline` with the vendored toolchain/cache):

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo check --workspace --offline` | pass |
| `cargo clippy --workspace --all-targets --offline -- -D warnings` | pass (only Cargo manifest warnings: unused workspace dependencies and `rust-version` metadata) |
| `cargo test --workspace --offline` | pass — 43 tests (consensus 7, core 12, crypto 11, mempool 7, storage 2, transaction 4) |

No compiler warnings are suppressed and no tests are disabled.

## 2. Implemented features

### qrypt-crypto
- SHA3-256 (FIPS 202) hashing and double hashing; known-vector tests for `""` and `"abc"`.
- ML-DSA-65 key generation via `ml-dsa` 0.1.3, 32-byte seed export/restore, signing, and
  verification with length checks; seed zeroized on `KeyPair` drop; `Debug` omits key material.
- Base58Check-style addresses with network prefix and checksum validation.
- Versioned canonical binary codec helpers (`Encode`/`Decode`, bounded `Reader`) and length limits.

### qrypt-core
- Fixed-point `Amount` (`u64` base units, 8 decimals), strict decimal parser/formatter,
  checked add/sub, block subsidy schedule with halving and `MAX_SUPPLY` cap.
- `BlockHeader` (116-byte canonical encoding, PoW hash), `Block`, `Transaction`, `Utxo`.
- Deterministic Merkle tree root and inclusion proofs.
- Integer-only PoW target comparison, difficulty/block work, and U512-intermediate retarget,
  clamped to `[min_target, pow_limit]`.
- Explicit `Params` for mainnet, testnet and regtest, hardcoded genesis per network with
  PoW-valid nonce verified in tests.

### qrypt-transaction
- Domain-separated signing preimage binding domain tag, network magic, genesis hash,
  version, inputs, outputs and `lock_time`.
- Structural validation (version, lock_time, input/output count limits, non-zero outputs,
  supply cap, duplicate inputs, regular tx cannot carry coinbase fields).
- Stateful validation against a UTXO view: owner hash match, coinbase maturity with
  checked arithmetic, fee computation with checked subtraction, ML-DSA-65 verification.
- Coinbase validation: single input, exact height binding, version/lock_time, empty public key,
  32-byte commitment, output limits, exact reward equality.

### qrypt-consensus (after Phase 2 fixes)
- Deterministic `validate_block` pipeline: structural limits, parent/orphan check, expected
  target and PoW, MTP/future timestamp, Merkle root, per-tx signature/UTXO validation,
  coinbase reward equality, supply cap, cumulative work.
- UTXO overlay for intra-block spends; forward/undo application order fixed so an output
  created and spent in the same block is correctly absent from persistent and in-memory state.
- Fork choice by cumulative work, deterministic tie-break by lowest tip hash, reorg depth limit,
  atomic backend commit before in-memory state update.
- `accept_lock` serializes acceptance so validation, fork choice, commit and memory update
  form one critical section.
- Coinbase maturity uses `checked_add`.
- Extensive tests construct real ML-DSA-signed transactions and real PoW blocks; cover rewards,
  supply cap, retarget, reorg UTXO restore, immaturity/double-spend rejection, invalid
  PoW/Merkle/target/signature rejection.

### qrypt-storage
- `redb` backend implementing `ChainBackend`: blocks in canonical binary, metadata/undo/UTXO/
  main-index as JSON; each `commit` is one atomic redb write transaction.
- Explicit schema version and network checks on open; persistence-across-reopen and
  schema-version rejection tests.

### qrypt-mempool
- Bounded, fee-rate-prioritized pool with structural/UTXO/signature checks, ancestor-package
  fee ordering, rejection/caching of invalid entries, block selection, removal after confirmation,
  and eviction planning that avoids partial eviction on failure and protects ancestors/descendants.
- Covered by 7 unit tests.

## 3. Partially implemented features

- **Node stack / P2P / miner / wallet / RPC / CLI / explorer:** the crates exist but
  `qrypt-miner`, `qrypt-network`, `qrypt-wallet`, `qrypt-rpc`, `qrypt-node` contain only
  `// Work in progress: ...`; `apps/qrypt-cli` and `apps/qrypt-explorer` contain only
  `fn main() {}`; all have empty `[dependencies]`. None of the README/docs-described commands
  or endpoints exist yet.
- **Storage recovery:** atomic commit exists, but `Consensus::open`/`RedbStore::open` do not
  verify genesis hash presence, tip/height/main-index consistency, undo/UTXO integrity, or
  reconstruct/validate cumulative work on reopen. No corruption/recovery tests.
- **Retarget:** simple interval retarget exists, but is not timestamp-manipulation-hardened and
  ASERT/LWMA were not evaluated or simulated. No dynamic difficulty beyond scheduled retarget.
- **ML-DSA integration:** pure ML-DSA-65 works, but no FIPS 204 test vectors, no independent
  key validation beyond length, and no zeroization of intermediate signing key objects.
- **Decode limits:** `Block::decode`/`Transaction::decode` hardcode 4,096 transaction/input/
  output caps and 4,096-byte public-key/signature bounds, independent of `Params` limits.
- **Merkle proofs:** helper exists and is tested, but there is no light-client usage.

## 4. Missing features

1. `qrypt-miner`: multithreaded SHA3-256 CPU miner, cancellation, templates, coinbase
   extranonce, hashrate reporting, automatic restart/competing block handling.
2. `qrypt-network`: peer discovery, handshake/version negotiation, block/tx propagation, sync,
   malformed packet rejection, message/connection limits, rate limiting, peer reputation/bans.
3. `qrypt-wallet`: encrypted keystore (Argon2id + ChaCha20-Poly1305), backup/recovery, balance,
   tx creation/signing/broadcast, history/confirmation tracking.
4. `qrypt-rpc`: JSON-RPC server, all required methods, auth for admin methods, rate limiting,
   request validation/size limits.
5. `qrypt-node` and `apps/qrypt-cli`: lifecycle/config/structured logging and usable commands.
6. Multi-node integration/adversarial tests, persistence-recovery tests, fuzz targets.
7. Benchmark suite and `docs/BENCHMARKS.md` (no numbers have been measured or fabricated here).
8. GitHub Actions CI for fmt/check/test/clippy.
9. Documentation correction: `README.md` and `docs/ARCHITECTURE.md`, `docs/RISKS.md` describe
   planned P2P/wallet/CLI/RPC behavior as if implemented; `docs/NETWORK.md` and `docs/RPC.md`
   are linked but missing; `docs/IMPLEMENTATION_AUDIT.md` was missing until this file.

## 5. Security weaknesses

- **Unaudited cryptography:** RustCrypto `ml-dsa` is unaudited; no independent audit of QRYPT.
- **Unimplemented node attack surface:** no P2P code means no Sybil/eclipse/DoS defenses exist
  to test; when built, defaults must cap connections, message sizes and rates.
- **Secret handling:** seed is zeroized on drop, but temporary `SigningKey` objects and
  exported seeds in future wallet/RPC code need explicit zeroization and must never be logged.
- **Decode limits** could cause inconsistency with configured parameters and are hardcoded.
- **Storage corruption:** no integrity checks/recovery on startup.
- **Genesis coinable:** genesis coinbase is intentionally excluded from the UTXO set and is
  unspendable; any change to genesis parameters is consensus-breaking.
- **Difficulty manipulation:** at a retarget boundary, the candidate block timestamp is chosen
  by the miner (bounded by MTP and future limit) and directly enters retarget arithmetic.
- **Unchecked arithmetic:** a few consensus height operations use unchecked add/sub and
  `as u64`/`as u32` conversion; `Amount::from_coins` is unchecked multiplication.
- **Error mapping:** fee-sum overflow in `validate_block` maps to `SupplyCapExceeded` instead of
  an arithmetic error; key-length failures in `validate_transaction` report only signature length.

## 6. Consensus risks

- Retarget interval manipulation (4x clamp) and hashrate oscillation; ASERT/LWMA evaluation is
  required before mainnet. Regtest difficulty is intentionally trivial and must never be used
  with real value.
- Probabilistic PoW finality only; no finality gadget.
- `lock_time` is fixed to 0 in v1; timelocks are deferred.
- Reorg depth limit is a P2P policy parameter; deep natural reorgs beyond it are rejected.
- Undo/UTXO consistency depends on atomic backend commits; recovery validation is not yet
  implemented.
- Large ML-DSA signatures (~5.3 KB/tx) limit transactions per block and increase bandwidth/disk.

## 7. Performance concerns

- Mempool `select_for_block` repeatedly rebuilds ancestor sets and `TemplateUtxoView` scans
  all chosen entries per UTXO lookup; potential O(n²) behavior at large mempool sizes.
- `Consensus::open` loads all blocks' metadata/UTXOs and walks main index linearly.
- ML-DSA verification is ~3.3 KB signatures; block validation cost and storage growth require
  benchmarking.
- No benchmarks exist yet; `docs/BENCHMARKS.md` must contain measured, reproducible results only.

## 8. Required implementation order

1. Keep consensus/storage tests green; add startup integrity checks and persistence recovery tests.
2. Harden arithmetic/error mapping and decode-vs-params consistency.
3. Investigate and simulate ASERT/LWMA before changing difficulty; keep regtest easy and separate
   configs explicit.
4. Implement miner crate and real PoW templates; then network crate with limits/sync.
5. Implement wallet keystore and ML-DSA signing/verification test vectors/zeroization.
6. Implement authenticated JSON-RPC and node orchestration/CLI; add rate limits and safe defaults.
7. Add multi-node adversarial, fuzz, persistence and benchmark suites; add GitHub Actions CI.
8. Update all documentation to match actual behavior before claiming any milestone complete.
