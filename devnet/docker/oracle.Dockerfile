# syntax=docker/dockerfile:1
#
# The participation oracle, which the devnet runs as a service publishing each period. Build context:
# the repository.

FROM rust:1-trixie AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential clang libclang-dev libssl-dev pkg-config cmake ninja-build git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# The participation guest is committed under artifacts/, so nothing here builds it. `prove`
# executes guests in-process, so the image needs no r0vm.
RUN --mount=type=cache,id=participation-devnet-oracle-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=participation-devnet-oracle-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=participation-devnet-oracle-target,target=/src/target \
    cargo build --release -p participation_oracle --bin participation-oracle --features prove \
    && cp target/release/participation-oracle /usr/local/bin/

FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3t64 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/participation-oracle /usr/local/bin/

ENV RISC0_DEV_MODE=1
ENTRYPOINT ["participation-oracle"]
