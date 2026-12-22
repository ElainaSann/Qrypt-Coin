# QRYPT Architecture

## 1. Analysis and design goals

QRYPT is a UTXO-based Proof-of-Work Layer-1 blockchain. Consensus-critical logic is isolated in
`qrypt-core`, `qrypt-transaction` and `qrypt-consensus` as pure, deterministic Rust with no I/O,
no randomness and no floating point. Networking, storage, mining and RPC are adapters around this
deterministic core. Every full node independently verifies every block and transaction; no peer,
database, or RPC endpoint is trusted for consensus state.

### Library selection (research summary)

| Need | Crate | Rationale |
| --- | --- | --- |
| SHA3-256 | `sha3` 0.12 (RustCrypto) | FIPS 202, audited Keccak implementation, widely deployed |
| ML-DSA | `ml-dsa` 0.1.3 (RustCrypto) | Pure-Rust FIPS 204 (final), ML-DSA-65 parameter set, `Generate` uses OS CSPRNG |
| 256-bit target math | `primitive-types` `U256` | Established fixed-width integer, no custom big-int |
| Embedded DB | `redb` 5 | Pure Rust, ACID, MVCC, copy-on-write tables, explicit schema versioning, no external C++ toolchain |
| Async networking | `tokio` | Mature async runtime, per-peer task isolation |
| HTTP RPC / explorer | `axum` | Established, typed routing, middleware for auth and rate limiting |
| CLI | `clap` | Derive-based strict argument parsing |
| Serialization | `serde` / `serde_json` | JSON for RPC and wallet metadata; binary canonical codec for consensus |
| Encryption at rest | `chacha20poly1305` + `argon2` + `zeroize` | AEAD with memory-hard KDF, key zeroization |
| Address encoding | `bs58` | Base58Check-style human-readable addresses |
| Property fuzzing | `proptest` | Deterministic regression fuzzing with minimal shrinks |

No cryptographic primitive is implemented from scratch.

## 2. Crate boundaries and dependency direction

```
                    apps/qrypt-cli      apps/qrypt-explorer
                              \              /
                               qrypt-node
                       /      |      |      \      \
              qrypt-rpc  qrypt-network  qrypt-miner  qrypt-wallet
                       \      |      |      /
                        qrypt-consensus
                         /          \
                  qrypt-storage   qrypt-transaction
                          \          /
                           qrypt-core
                              |
                          qrypt-crypto
```

- `qrypt-crypto`: hashing (`sha3_256`), ML-DSA key generation / signing / verification, address
  derivation and parsing, versioned algorithm identifiers, canonical byte encoding helpers.
- `qrypt-core`: fixed-point `Amount`, `Hash`, `BlockHeader`, `Block`, `Transaction`,
  `TransactionInput`, `TransactionOutput`, `Coinbase`, `MerkleTree`, `Network`, `Params`,
  `GenesisBlock`, target/difficulty conversions, emission schedule. **No I/O.**
- `qrypt-transaction`: transaction signing payload construction (domain separated), transaction
  signature verification, structural/semantic checks that do not require chain state.
- `qrypt-consensus`: `ChainState` (UTXO set + tip + cumulative work + supply accounting),
  `validate_block`, `connect_block`, `disconnect_block`, fork choice, difficulty retarget,
  median-time-past, coinbase maturity. Deterministic; receives storage via a narrow trait so
  unit tests can use an in-memory store.
- `qrypt-storage`: `redb` implementation of the consensus store trait, versioned tables,
  atomic commit of block + UTXO delta + chain metadata.
- `qrypt-mempool`: bounded, fee-prioritized unconfirmed transaction pool with ancestor/UTXO checks.
- `qrypt-miner`: `MinerBackend` trait (future GPU/stratum implementations), `CpuMiner` with
  sharded nonces across OS threads, atomic stop flag, hashrate/progress/hash counter telemetry.
- `qrypt-network`: framed binary protocol, handshake/version negotiation, peer manager with
  connection and ban limits, message size/rate caps, block and tx relay, chain synchronization.
- `qrypt-wallet`: encrypted keystore file (Argon2id + ChaCha20-Poly1305), deterministic address
  discovery, balance query against chain UTXOs, tx creation/signing, history, backup/recovery.
  Private keys never cross RPC or log boundaries.
- `qrypt-rpc`: JSON-RPC 2.0 over HTTP on loopback by default, bearer-token auth for admin
  methods, per-client request rate limiting, strict parameter validation.
- `qrypt-node`: wires all subsystems, manages lifecycle and structured tracing output.

## 3. Data formats (version 1)

### Canonical encoding
All consensus-serialized integers are little-endian; byte arrays are length-prefixed with u32 LE
(where variable) or fixed-size. JSON is used only at API/storage-metadata boundaries, never for
signature hashing. Every serialized consensus object begins with a `u16` format version = 1.
Unknown versions are rejected.

### Amount
`Amount(u64)` in base units ("satoshi-equivalents", 1 QRT = 100,000,000 units). All arithmetic
uses checked integer operations; overflow is a validation failure. No floats anywhere in consensus.

### BlockHeader (fixed size)
| Field | Type | Size |
| --- | --- | --- |
| version | u32 LE | 4 |
| prev_hash | [u8;32] | 32 |
| merkle_root | [u8;32] | 32 |
| timestamp | u64 LE (Unix seconds) | 8 |
| target | [u8;32] BE, left-padded | 32 |
| nonce | u64 LE | 8 |
Total: 116 bytes. `block_hash = SHA3_256(canonical(header))`.
PoW rule: `U256::from_be_bytes(block_hash) <= U256::from_be_bytes(target)` and `target <= MAX_TARGET`.

### Block
`version: u16` + `header: BlockHeader` + `tx_count: u32` + `transactions: Vec<Transaction>`.
`transactions[0]` must be the coinbase transaction; all remaining transactions are regular.
`merkle_root` = SHA3-256 Merkle root of transaction hashes (duplicate last hash on odd levels;
empty tree = zero hash, but a block always has at least coinbase).

### Transaction
| Field | Type |
| --- | --- |
| version | u16 (=1) |
| inputs | Vec<TxIn> (1..=MAX_INPUTS) |
| outputs | Vec<TxOut> (1..=MAX_OUTPUTS) |
| lock_time | u64 |

`TxIn { prev_tx: Hash, prev_out: u32, coinbase_height: Option<u64> }`
`TxOut { value: Amount, pubkey_hash: Hash }` (SHA3-256 of ML-DSA-65 verifying key bytes)

Coinbase transaction: exactly one input with `prev_tx = [0;32]`, `prev_out = u32::MAX`,
`coinbase_height = Some(height)`, and a `signature` field carrying an arbitrary 32-byte
commitment (miner-selected extranonce); no public key/signature verification is applied to coinbase.
Regular transaction: `public_key: Vec<u8>` (1952 bytes for ML-DSA-65) and `signature: Vec<u8>`
(3309 bytes for ML-DSA-65). Signing preimage = domain tag + network magic + genesis hash +
version + canonical inputs + canonical outputs + lock_time. All inputs of a regular transaction
must be owned by `SHA3_256(public_key)`.

### Address
`<P><Base58(pubkey_hash[32] || checksum[4])>` where `P` is a network prefix (`Q` mainnet,
`T` testnet, `R` regtest) and `checksum = SHA3_256(network_byte || pubkey_hash)[0..4]`.
Address verification recomputes the checksum and length. Addresses commit to the public key hash;
the full verifying key is revealed in the spending transaction and must hash to the UTXO's
`pubkey_hash`.

### Merkle tree
Binary tree over `SHA3_256(canonical(tx))` leaves, duplicating the last node at each odd level.
`merkle_root` is the single root hash; proof verification is O(log n) and never relies on
transaction ordering beyond the leaf index.

## 4. Node subsystems and data flow

1. **Startup**: load or create `redb` database (check schema version), load genesis if empty,
   reconstruct tip and cumulative work, load mempool from disk (optional), start RPC/P2P/miner.
2. **New transaction**: wallet or RPC submits -> structural validation -> mempool checks UTXO
   availability, fee, maturity, double-spend against mempool -> relay `Tx` to peers.
3. **Mining**: get template from chain tip + mempool (coinbase reward = subsidy + sum of fees),
   build candidate block header, distribute nonce ranges to worker threads, report hashrate and
   progress, stop on valid block or interrupt.
4. **Block acceptance**: local or peer block -> `validate_block` (PoW, timestamp, Merkle root,
   coinbase reward/height, all signatures, UTXO double-spend, supply cap) -> connect atomically to
   DB -> remove included tx from mempool -> relay `Inv`/`Block` to peers.
5. **Fork choice**: tie-break by highest cumulative work; on equal work prefer lowest block hash
   for determinism. Reorgs disconnect blocks back to common ancestor and replay the new branch,
   restoring UTXOs atomically.
6. **Sync**: on peer handshake, exchange best chain height/work; request missing blocks in batches
   with `GetBlocks`/`Inv`/`GetData`; each received block goes through the exact same validation.

## 5. Explicit protocol and database versioning

- `PROTOCOL_VERSION = 1`, `MIN_COMPATIBLE_PROTOCOL = 1` negotiated in the handshake.
- `DB_SCHEMA_VERSION = 1` stored in the `meta` table; opening a newer or incompatible database
  fails with an explicit migration error rather than silent corruption.
- `BLOCK_FORMAT_VERSION = 1`, `TX_FORMAT_VERSION = 1`, `SIG_ALG_ID = 1` (ML-DSA-65),
  `POW_ALG_ID = 1` (SHA3-256). Version fields are included in signature preimages so future
  upgrades cannot replay signatures across forks or algorithm changes.
