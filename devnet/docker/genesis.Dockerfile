# syntax=docker/dockerfile:1
#
# The devnet's genesis generator, built in the node's own workspace at Bedrock 0.4.2: the one piece
# of the devnet the Logos catalog has no build of. The nodes themselves run the published node
# image. `just devnet init` runs this once. Build context: devnet/.

FROM rust:1-trixie AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential clang libclang-dev libssl-dev pkg-config cmake git \
    && rm -rf /var/lib/apt/lists/*

ARG LOGOS_BLOCKCHAIN_REV=a06440b7d56abca3165ebbd2a97ab9a2f6fa4b9f
WORKDIR /src
RUN git init -q . \
    && git remote add origin https://github.com/logos-blockchain/logos-blockchain.git \
    && git fetch -q --depth 1 origin "$LOGOS_BLOCKCHAIN_REV" \
    && git checkout -q FETCH_HEAD

COPY genesis/devnet_config.rs tools/blockchain-tools/src/bin/devnet_config.rs

# `testing` lets the generator serialize KMS keys into the configs; any node can read them back. It
# is the node package's feature, so the node is selected too, though only the generator is built.
RUN --mount=type=cache,id=uplink-devnet-blockchain-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=uplink-devnet-blockchain-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=uplink-devnet-blockchain-target,target=/src/target \
    cargo build --release -p logos-blockchain-tools -p logos-blockchain-node --bin devnet_config \
        --features logos-blockchain-node/testing \
    && cp target/release/devnet_config /usr/local/bin/

FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3t64 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/devnet_config /usr/local/bin/

ENTRYPOINT ["devnet_config"]
