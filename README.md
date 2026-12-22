# QRYPT (QRT)

QRYPT is an independent, post-quantum-oriented Layer-1 Proof-of-Work blockchain written in Rust.

> **Development status: pre-mainnet.** QRYPT is under active development. It has not been independently
> security-audited, has no production network, and must not be used to store real value.
> "Post-quantum-oriented" refers to the use of NIST-standardized ML-DSA (FIPS 204) for transaction
> authorization; QRYPT is **not** claimed to be quantum-proof. See [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md).

## Design summary

| Property | Value |
| --- | --- |
| Consensus | Proof of Work, heaviest cumulative work |
| PoW hash | SHA3-256 (FIPS 202), nonce-based |
| Signatures | ML-DSA-65 (FIPS 204, NIST Category 3) |
| Supply | 21,000,000 QRT, 8 decimal places (2,100,000,000,000 base units) |
| Initial subsidy | 50 QRT / block, halving every 210,000 blocks |
| Difficulty retarget | Every 2,016 blocks, target timespan 14 days |
| Storage | Embedded `redb` database with explicit schema version |
| Networking | Length-prefixed TCP frames, versioned protocol |
| API | Authenticated JSON-RPC 2.0 over HTTP |

## Workspace layout

```
crates/
  qrypt-crypto/       SHA3-256, ML-DSA-65, addresses, canonical encoding
  qrypt-core/         Blocks, transactions, amounts, Merkle tree, parameters, genesis
  qrypt-transaction/  Transaction construction, signing payload, validation
  qrypt-consensus/    UTXO state, block/chain validation, fork choice, reorgs
  qrypt-storage/      Versioned redb persistence
  qrypt-miner/        Multithreaded CPU PoW miner + backend abstraction
  qrypt-mempool/      Unconfirmed transaction pool
  qrypt-network/      P2P framing, handshake, peer manager, sync, propagation
  qrypt-wallet/       Encrypted local keystore, signing, backup/recovery
  qrypt-rpc/          JSON-RPC server, auth, rate limiting
  qrypt-node/         Node orchestration and configuration
apps/
  qrypt-cli/          Native CLI
  qrypt-explorer/     Web block explorer backed by node RPC
tests/                Multi-node integration tests, fuzzing harnesses
docs/                 Architecture, consensus, crypto, network, RPC specs
```

## Milestones

1. **M1 (current):** Local functional chain — persistent blocks, valid ML-DSA transactions, real PoW mining, verifiable rewards.
2. **M2:** Full node, P2P networking, multi-node sync and reorgs.
3. **M3:** Wallet, authenticated JSON-RPC, CLI.
4. **M4:** Block explorer, integration + fuzz testing, security review.

## Quick start (once built)

```bash
cargo build --workspace
cargo test --workspace
cargo run -p qrypt-cli -- init --datadir ./qrypt-data --network regtest
cargo run -p qrypt-cli -- mine --datadir ./qrypt-data --threads 4 --blocks 3
cargo run -p qrypt-cli -- blockchain info --datadir ./qrypt-data
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Consensus rules](docs/CONSENSUS.md)
- [Cryptography & security assumptions](docs/CRYPTOGRAPHY.md)
- [Technical risks & open decisions](docs/RISKS.md)
- [P2P protocol](docs/NETWORK.md)
- [JSON-RPC API](docs/RPC.md)

## License

MIT — see [LICENSE](LICENSE).
