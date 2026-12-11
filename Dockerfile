# IronDAG Blockchain Node - Dockerfile
#
# The builder stage is reproducible: the Rust image is pinned by digest (its
# version matches rust-toolchain.toml) and the Debian packages come from a fixed
# snapshot, so two builds of the same commit give a bit-identical irondagd. See
# REPRODUCIBLE_BUILDS.md. `--target binary` exports just the binary.
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder

WORKDIR /app

# Debian packages as of the snapshot date, whatever the mirrors hold today. apt
# still checks the archive signatures.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
    && echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm main" > /etc/apt/sources.list \
    && echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} bookworm-security main" >> /etc/apt/sources.list \
    && apt-get update && apt-get install -y --no-install-recommends \
    libssl-dev \
    pkg-config \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

COPY irondag-blockchain/Cargo.toml irondag-blockchain/Cargo.toml
COPY irondag-blockchain/Cargo.lock irondag-blockchain/Cargo.lock
COPY irondag-blockchain/src irondag-blockchain/src
COPY irondag-blockchain/benches irondag-blockchain/benches
COPY irondag-blockchain/examples irondag-blockchain/examples
COPY irondag-blockchain/build.rs irondag-blockchain/build.rs
COPY irondag-blockchain/proto irondag-blockchain/proto

WORKDIR /app/irondag-blockchain
RUN cargo build --release --locked --bin irondagd

# Just the binary: `docker build --target binary --output type=local,dest=out .`
FROM scratch AS binary
COPY --from=builder /app/irondag-blockchain/target/release/irondagd /irondagd

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/irondag-blockchain/target/release/irondagd /app/irondagd

# --data-dir only accepts relative paths, so data lives in /app/data (mount a volume there).
RUN mkdir -p /app/data

# P2P is QUIC over UDP; JSON-RPC (and /metrics) is TCP. Start the node with
# --rpc-bind 0.0.0.0 to reach RPC from outside the container.
EXPOSE 8080/udp 8546/tcp

RUN addgroup --system irondag && adduser --system --ingroup irondag irondag
RUN chown -R irondag:irondag /app
USER irondag

ENTRYPOINT ["/app/irondagd"]
