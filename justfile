# Same container LEZ builds its guests with, so the participation binary is reproducible.
RISC0_DOCKER_CONTAINER_TAG := "r0.1.91.1"
METHODS_TARGET := "target/programs/participation/methods"
BUILT := METHODS_TARGET + "/riscv32im-risc0-zkvm-elf/docker/participation.bin"

# Build the participation guest in Docker and commit the result under artifacts/.
build-artifacts: build-guest
    @mkdir -p artifacts/programs/participation
    @cp {{BUILT}} artifacts/programs/participation/

# Rebuild the guest in Docker and check it matches the committed binary.
check-artifacts: build-guest
    cmp {{BUILT}} artifacts/programs/participation/participation.bin

[private]
build-guest:
    @echo "Building the participation guest"
    @rm -f {{BUILT}}
    RISC0_DOCKER_CONTAINER_TAG={{RISC0_DOCKER_CONTAINER_TAG}} CARGO_TARGET_DIR={{METHODS_TARGET}} cargo risczero build --features guest --manifest-path programs/participation/methods/Cargo.toml

# Print where Cargo checked out the pinned LEZ release.
lez-checkout:
    @cargo metadata --format-version 1 | python3 -c 'import json, os, sys; print(next(os.path.dirname(os.path.dirname(p["manifest_path"])) for p in json.load(sys.stdin)["packages"] if p["name"] == "test_fixtures"))'

# LEZ's test harness runs a Bedrock node it expects inside its own checkout, so resolve it there.
resolve-bedrock-node:
    bash "$(just lez-checkout)/bedrock/tools/resolve_bedrock_node_in_docker.sh"

# Clippy cannot build the guest, so it skips it and uses the committed artifact.
clippy:
    RISC0_SKIP_BUILD=1 cargo clippy --workspace --all-targets -j 4

# Unit tests only.
test-unit:
    RISC0_DEV_MODE=1 cargo test --workspace --exclude participation_integration_tests -j 4 -- --test-threads 2

# Everything, including the end-to-end tests, which need Docker and `just resolve-bedrock-node`.
test:
    RISC0_DEV_MODE=1 cargo test --workspace -j 4 -- --test-threads 2

# Format with the same nightly rustfmt LEZ uses; rustfmt.toml needs unstable options.
fmt:
    cargo +nightly-2026-10-08 fmt --all

# The local devnet: `just devnet` lists its recipes.
mod devnet
