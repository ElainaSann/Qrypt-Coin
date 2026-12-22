# Cryptography & Security Assumptions

## Algorithms

| Purpose | Algorithm | Standard / crate | Version ID |
| --- | --- | --- | --- |
| PoW hashing | SHA3-256 | FIPS 202, `sha3` 0.12 | `POW_ALG_ID = 1` |
| Transaction signatures | ML-DSA-65 (NIST Category 3) | FIPS 204 (final), `ml-dsa` 0.1.3 | `SIG_ALG_ID = 1` |
| Address key commitment | SHA3-256 of encoded verifying key | FIPS 202 | `ADDR_ALG_ID = 1` |
| Checksum | first 4 bytes of SHA3-256 | FIPS 202 | — |
| Wallet KDF | Argon2id | RFC 9106, `argon2` 0.6 | — |
| Wallet encryption | ChaCha20-Poly1305 | RFC 8439, `chacha20poly1305` 0.11 | — |
| Randomness | OS CSPRNG (`getrandom`) | OS kernel | — |

ML-DSA-65 offers NIST Post-Quantum Security Category 3 (~192-bit classical security against
lattice attacks). Public key: 1,952 bytes; secret seed: 32 bytes; signature: 3,309 bytes (pure
ML-DSA, deterministic signing as specified in FIPS 204). No proprietary cryptographic primitive
or construction is used.

## Key handling

- `SigningKey::<MlDsa65>::generate()` obtains entropy from the OS CSPRNG via `getrandom`.
- The canonical private key representation is the 32-byte ML-DSA seed (`KeyExport` /
  `KeyInit`), encrypted at rest in the wallet with Argon2id-derived key and a fresh random salt
  and nonce per save. Files are written with `0600` permissions (Unix) and atomic rename.
- Private keys never appear in RPC responses, CLI status output, network messages, or logs.
- `zeroize` is applied to in-memory secret buffers on drop where applicable.

## Signing domain separation

Transaction signature preimage:

```
b"QRYPT_TX_V1" || network_magic(u32 LE) || genesis_hash(32) || version(u16 LE)
              || canonical(inputs) || canonical(outputs) || lock_time(u64 LE)
```

Binding `network_magic` and `genesis_hash` prevents cross-network and cross-fork signature replay.
The verifying key is not included in the preimage (it is bound by the address/UTXO pubkey hash,
which the verifier checks before signature verification).

## Security assumptions and limitations — READ THIS

1. **Not quantum-proof.** ML-DSA is designed to resist known quantum attacks under the hardness of
   module-lattice problems (Module-LWE / Module-SIS). This is an assumption, not a proof. Future
   cryptanalysis or large-scale quantum advances could break it.
2. **Unaudited implementation.** The RustCrypto `ml-dsa` crate explicitly warns that it has never
   been independently audited. QRYPT inherits that risk. An independent audit of both the
   cryptographic implementation and QRYPT's protocol integration is required before mainnet.
3. **PoW is SHA3-256, not post-quantum.** PoW security relies on computational cost and hash
   function properties, not on quantum resistance. Grover's algorithm gives at most a quadratic
   speedup for generic preimage search; SHA3-256 retains ~128-bit preimage security against a
   quantum adversary. ASIC resistance is **not claimed** — no defensible ASIC-resistance design
   or testing exists yet.
4. **Side channels.** ML-DSA implementations can leak information through timing, cache behavior
   or power analysis. `ml-dsa` is constant-time-oriented but has not been formally verified;
   hardware-level side-channel attacks on wallet signing are out of scope of v1.
5. **No anonymity.** All addresses, balances, UTXOs and transactions are public on-chain.
6. **Key custody.** Loss of the wallet passphrase or keystore backup permanently loses funds.
   There is no key recovery, no admin key, and no centralized custodian.
7. **Hash collision/reuse.** Addresses are SHA3-256 hashes of public keys; revealing the public key
   only happens when spending. A future second-preimage attack on SHA3-256 would endanger
   unspent outputs whose pubkey hash is known.
8. **Deterministic signatures.** Pure ML-DSA (not HashML-DSA) is used; signature verification is
   deterministic given message, key and seed. Nonce randomness for the internal algorithm is
   derived deterministically per FIPS 204.

## Migration strategy

- Every consensus object carries a version, and signatures carry `SIG_ALG_ID` via the versioned
  signing preimage.
- A future hard fork can introduce `SIG_ALG_ID = 2` (e.g. ML-DSA-87, SLH-DSA FIPS 205, or a
  hybrid ML-DSA + classical signature) by adding a new transaction version that commits to the
  new algorithm in its signing preimage. Old UTXOs can be migrated to new addresses via an
  explicit, user-signed migration transaction during a defined fork window.
- Key format in the wallet includes an algorithm tag so keys can be re-derived or upgraded.
- No silent algorithm downgrade: nodes reject signature algorithm IDs they do not implement.
