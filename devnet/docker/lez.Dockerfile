# syntax=docker/dockerfile:1
#
# The LEZ sequencer at the release the workspace pins, built from source with in-process guest
# execution, so it needs no r0vm. It runs with RISC0_DEV_MODE=1, executing guests without proving.
#
# Stands in for LEZ's own logosctl image (lez/sequencer/service/logosctl/Dockerfile) until the
# catalog carries a lez_core built from this release: lez_core 0.7.1 is v0.4.0-rc6, and 0.8.x, which
# pins v0.4.1, is not published yet. Same home, port and start options as that image.

FROM rust:1-trixie AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential clang libclang-dev libssl-dev pkg-config cmake ninja-build git \
    && rm -rf /var/lib/apt/lists/*

ARG LEZ_TAG=v0.4.1
WORKDIR /src
RUN git clone -q --depth 1 --branch "$LEZ_TAG" \
    https://github.com/logos-blockchain/logos-execution-zone.git .

RUN --mount=type=cache,id=participation-devnet-lez-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=participation-devnet-lez-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=participation-devnet-lez-target,target=/src/target \
    cargo build --release -p sequencer_service --bin sequencer_service --features sequencer_service/prove \
    && cp target/release/sequencer_service /usr/local/bin/

FROM debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3t64 libstdc++6 curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/sequencer_service /usr/local/bin/

ENV RISC0_DEV_MODE=1 RUST_LOG=info SEQUENCER_HOME=/var/lib/sequencer_service
ENTRYPOINT ["sequencer_service"]
CMD ["start"]
