# Dependencies

Complete list of external crates and libraries used by IronDAG. "Requirement" is what `irondag-blockchain/Cargo.toml` asks for; "Locked" is the version in `irondag-blockchain/Cargo.lock`.

---

## Runtime Dependencies

### Core Async Runtime

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `tokio` | 1 | 1.54.1 | Async runtime with full features |
| `futures` | 0.3 | 0.3.34 | Future combinators and utilities |
| `async-trait` | 0.1 | 0.1.92 | Async trait support |
| `rayon` | 1 | 1.12.0 | Parallel signature pre-pass during block validation |
| `num_cpus` | 1.16 | 1.17.0 | Mining thread count |

### Serialization

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `serde` | 1.0 | 1.0.229 | Serialization framework |
| `serde_json` | 1.0 | 1.0.154 | JSON serialization |
| `bincode` | 1.3 | 1.3.3 | Binary serialization |
| `toml` | 0.8 | 0.8.23 | TOML configuration files |
| `alloy-rlp` | 0.3 | 0.3.17 | RLP decoding for Ethereum-format transactions (replaced `rlp` 0.5) |

### Cryptography

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `sha3` | 0.10 | 0.10.9 | Keccak256 hashing (Merkle root, addresses) |
| `sha2` | 0.10 | 0.10.9 | SHA-256 (used by `benches/pq_verify_bench.rs`) |
| `blake3` | 1.5 | 1.8.9 | Stream A proof of work |
| `argon2` | 0.5 | 0.5.3 | Stream B proof of work (Argon2d, no default features) |
| `zeroize` | 1 | 1.9.2 | Wiping key material from memory |
| `siphasher` | 1 | 1.0.4 | Compact block short IDs |
| `ed25519-dalek` | 2.1 | 2.2.0 | Ed25519 verification paths and tests; rejected by consensus |
| `k256` | 0.13 | 0.13.4 | secp256k1 ECDSA verification paths and tests; rejected by consensus |
| `rand` | 0.8 | 0.8.8 | Random number generation |
| `rand_core` | 0.6 | 0.6.4 | RNG traits |
| `rand_core` (as `rand_core_09`) | 0.10 | 0.10.1 | RNG traits expected by `slh-dsa` |

### Post-Quantum Cryptography

All pure Rust (RustCrypto, plus SQIsign). No `pqcrypto-*` crates remain.

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `ml-dsa` | =0.1.2 | 0.1.2 | ML-DSA-65 signatures (FIPS 204); replaced `pqcrypto-mldsa`. Same pin as the desktop wallet |
| `slh-dsa` | =0.2.0-rc.5 | 0.2.0-rc.5 | SLH-DSA-SHA2-192s signatures (FIPS 205); replaced pre-standard SPHINCS+ `pqcrypto-sphincsplus` |
| `sqisign-rs` | =0.6.1 | 0.6.1 | SQIsign round 3 key generation and signing (opt-in accounts, Fork 3). Apache-2.0 OR MIT, not audited |
| `sqisign-verify` | =0.6.1 | 0.6.1 | SQIsign round 3 verification (`no_std`, no allocation). Apache-2.0 OR MIT, not audited |

### EVM Integration

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `evm` | 0.41 | 0.41.1 | SputnikVM, Rust EVM implementation (run with `Config::shanghai()`) |
| `primitive-types` | 0.12 | 0.12.2 | H160, H256, U256 for SputnikVM |
| `alloy-primitives` | 0.8 | 0.8.26 | Declared; no direct use in `src/` |

### Zero-Knowledge Proofs (arkworks)

All optional, enabled only by the `privacy` feature. Pairing-based, so not post-quantum; replacement is design item D6 in [POST_QUANTUM_THREAT_MODEL.md](https://github.com/RunTimeAdmin/IronDAG/blob/main/docs/POST_QUANTUM_THREAT_MODEL.md).

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `ark-bn254` | 0.5 | 0.5.0 | BN254 curve |
| `ark-groth16` | 0.5 | 0.5.0 | Groth16 proof system |
| `ark-relations` | 0.5 | 0.5.1 | Constraint relations |
| `ark-ec` | 0.5 | 0.5.0 | Elliptic curves |
| `ark-ff` | 0.5 | 0.5.0 | Finite fields |
| `ark-std` | 0.5 | 0.5.0 | Standard utilities |
| `ark-poly` | 0.5 | 0.5.0 | Polynomials (KZG) |
| `ark-serialize` | 0.5 | 0.5.0 | Serialization |
| `ark-snark` | 0.5 | 0.5.1 | SNARK traits |

### Storage

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `sled` | 0.34 | 0.34.7 | Embedded database |
| `zstd` | 0.13 | 0.13.6 | Compression for contract code and snapshots |
| `fs2` | 0.4 | 0.4.3 | Exclusive database lock file |
| `tempfile` | 3 | 3.27.0 | Temporary files (also a dev dependency) |

### Concurrency

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `dashmap` | 6.0 | 6.2.1 | Lock-free concurrent HashMap |
| `parking_lot` | 0.12 | 0.12.5 | Locks in the sharding module |
| `scopeguard` | 1.2 | 1.2.0 | Resume mining when sync exits on error |
| `crossbeam-queue` | 0.3 | 0.3.14 | Declared; no direct use in `src/` |

### Networking (gRPC and HTTP)

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `tonic` | 0.12 | 0.12.3 | gRPC framework |
| `prost` | 0.13 | 0.13.5 | Protocol Buffers |
| `prost-types` | 0.13 | 0.13.5 | Declared; no direct use in `src/` |
| `hyper` | 1.0 | 1.13.0 | Declared; no direct use in `src/` |
| `hyper-util` | 0.1 | 0.1.21 | Declared; no direct use in `src/` |
| `h2` | 0.4 | 0.4.21 | HTTP/2 used by tonic (only h2 0.4 is in the lockfile) |
| `rustls` | 0.23 (`aws_lc_rs` feature) | 0.23.47 | TLS for HTTPS RPC and QUIC; the `aws-lc-rs` provider supplies the X25519MLKEM768 hybrid key exchange |
| `tokio-rustls` | 0.26 | 0.26.6 | HTTPS for the JSON-RPC server |
| `rustls-pki-types` | 1 | 1.16.0 | Certificate types (used through `rustls::pki_types`) |
| `reqwest` | 0.12 | 0.12.28 | HTTP client for the `load_test` binary and examples |

### Networking (P2P)

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `quinn` | 0.11 | 0.11.12 | QUIC transport |
| `rcgen` | 0.13 | 0.13.2 | Self-signed node certificates |
| `x509-parser` | 0.16 | 0.16.0 | Peer certificate parsing |
| `time` | 0.3 | 0.3.55 | Certificate validity dates |
| `socket2` | 0.5 | 0.5.10 | `SO_REUSEADDR` on the UDP socket |

### Mining

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `ocl` | 0.19 (optional, feature `gpu`) | 0.19.7 | OpenCL for a GPU backend that is not implemented yet |

### Observability

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `tracing` | 0.1 | 0.1.44 | Structured logging |
| `tracing-subscriber` | 0.3 | 0.3.23 | Log subscribers |
| `prometheus` | 0.14 | 0.14.0 | Metrics collection |

### Error Handling

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `thiserror` | 1.0 | 1.0.69 | Error derive macros |
| `anyhow` | 1.0 | 1.0.105 | Declared; no direct use in `src/` |

### Utilities

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `hex` | 0.4 | 0.4.3 | Hex encoding/decoding |
| `chrono` | 0.4 | 0.4.45 | Date/time handling |
| `config` | 0.14 | 0.14.1 | Declared; no direct use in `src/` (config is parsed with `toml`) |

---

## Build Dependencies

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `prost-build` | 0.13 | 0.13.5 | Protobuf code generation |
| `tonic-build` | 0.12 | 0.12.3 | gRPC server code generation from `proto/rpc.proto` and `proto/rpc_v2.proto` (also listed under `[dependencies]`) |

---

## Dev Dependencies

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `tokio-test` | 0.4 | 0.4.6 | Async test utilities |
| `criterion` | 0.5 | 0.5.1 | Benchmarks (`benches/storage_bench`) |
| `proptest` | 1.4 | 1.12.0 | Property tests |
| `tempfile` | 3 | 3.27.0 | Temporary directories in tests |

---

## Desktop Wallet

`irondag-desktop/src-tauri/Cargo.toml` (crate `irondag-desktop`), versions from its own `Cargo.lock`:

| Crate | Requirement | Locked | Purpose |
|-------|-------------|--------|---------|
| `tauri` | 2 | 2.13.0 | Desktop app framework |
| `tauri-plugin-opener`, `-dialog`, `-fs` | 2 | 2.7.3, 2.9.0, 2.8.0 | Tauri plugins |
| `tauri-build` (build) | 2 | 2.8.0 | Tauri build script |
| `ml-dsa` | =0.1.2 | 0.1.2 | ML-DSA-65 signing; pinned to match the node |
| `slh-dsa` | =0.2.0-rc.5 | 0.2.0-rc.5 | SLH-DSA-SHA2-192s signing; pinned to match the node |
| `sqisign-rs` | =0.6.1 | 0.6.1 | SQIsign level III key generation and signing; pinned to match the node |
| `argon2` | 0.5 | 0.5.3 | Argon2id key derivation for the keystore |
| `aes-gcm` | 0.10 | 0.10.3 | AES-256-GCM keystore encryption |
| `reqwest` | 0.12 (`rustls-tls`) | 0.12.28 | RPC calls to the node |
| `sha3`, `hex`, `rand`, `zeroize` | 0.10, 0.4, 0.8, 1 | 0.10.9, 0.4.3, 0.8.8, 1.9.2 | Hashing, encoding, RNG, key wiping |
| `tokio`, `ctrlc`, `dirs`, `serde`, `serde_json` | 1, 3.4, 5, 1, 1 | 1.54.1, 3.5.3, 5.0.1, 1.0.229, 1.0.154 | Runtime and utilities |

The wallet's dev dependency on `irondag` (path `../../irondag-blockchain`) lets its tests check wallet-signed transactions against the node's consensus checks.

---

## Dependency Tree

```
irondag-blockchain (crate name: irondag)
├── tokio (async runtime)
│   └── full features
├── evm (SputnikVM 0.41)
│   └── primitive-types
├── ml-dsa / slh-dsa (PQC, pure Rust)
├── quinn (QUIC P2P)
│   └── rustls (aws-lc-rs provider, X25519MLKEM768)
├── sled (storage)
├── zstd (value compression)
├── dashmap (concurrency)
├── tonic (gRPC)
│   ├── prost
│   └── h2 0.4
├── ark-* (zk-SNARKs, privacy feature only)
│   ├── ark-bn254
│   ├── ark-groth16
│   └── ...
└── tracing (logging)
```

---

## Feature Flags

### Optional Features

```toml
[features]
privacy = ["ark-groth16", "ark-bn254", "ark-ff", "ark-relations", "ark-serialize", "ark-std", "ark-snark", "ark-ec", "ark-poly"]
gpu = ["ocl"]
```

- `privacy` (off): `privacy` module, Groth16 state-transition proofs, real KZG in `verkle`, and the `zk_setup` binary
- `gpu` (off): pulls in `ocl`; the GPU mining backend still falls back to CPU

---

## System Requirements

### Rust Version

- **Toolchain**: stable (CI uses `dtolnay/rust-toolchain@stable`; no `rust-version` is set in `Cargo.toml`)
- **Edition**: 2021

### Build Tools

| Platform | Requirements |
|----------|--------------|
| Windows | Visual Studio Build Tools 2022 with C++ tools |
| Linux | C compiler, `pkg-config`, OpenSSL headers (`libssl-dev`), as in the `Dockerfile` |
| macOS | Xcode Command Line Tools |

### External Tools

| Tool | Purpose |
|------|---------|
| `protoc` | Protocol Buffers compiler (for gRPC code generation in `build.rs`) |

---

## Cargo.toml

The full manifest is `irondag-blockchain/Cargo.toml`; every dependency in it is listed in the tables above. Package, binaries and profiles:

```toml
[package]
name = "irondag"
version = "1.0.0"
edition = "2021"
authors = ["IronDAG Team"]
description = "IronDAG Protocol ($IDAG) - Dual-stream GhostDAG blockchain with post-quantum P2P and EVM"
license = "BUSL-1.1"

[[bin]]
name = "irondagd"
path = "src/bin/node.rs"

[[bin]]
name = "zk_setup"
path = "src/bin/zk_setup.rs"
required-features = ["privacy"]

[[bin]]
name = "load_test"
path = "src/bin/load_test.rs"

[profile.release]
lto = "thin"
codegen-units = 1
opt-level = 3
strip = "symbols"
```

---

## Security Considerations

### Cryptographic Libraries

| Library | Notes |
|---------|-------|
| `ml-dsa`, `slh-dsa` | Pinned with `=` so the node and wallet produce and verify identical signatures. Both are pre-1.0 (`slh-dsa` is a release candidate) |
| `k256`, `ed25519-dalek` | Kept for verification code paths and tests only; consensus rejects classical transaction signatures |
| `arkworks` | Optional (`privacy` feature); pairing-based, not post-quantum |
| `evm` (SputnikVM) | Pinned to 0.41 |

### Supply Chain Security

- All dependencies from crates.io
- `Cargo.lock` committed for both the node and the desktop wallet
- `cargo audit` runs in CI (`.github/workflows/ci.yml`); accepted advisories and their reasons are listed in `irondag-blockchain/.cargo/audit.toml`

---

## Next Steps

- [Architecture Overview](Architecture-Overview) - System design
- [Module Reference](Module-Reference) - Module documentation
- [Getting Started](Getting-Started) - Setup guide
