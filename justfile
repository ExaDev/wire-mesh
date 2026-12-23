# Pure-Rust task dispatcher for ExaDev/wire-mesh

hub_worker := "rust/crates/wire-mesh-hub-worker"
wrangler := "npx --yes wrangler@4.173.1"

default:
    @just --list

build:
    cargo build --manifest-path rust/Cargo.toml --workspace

test:
    cargo test --manifest-path rust/Cargo.toml --workspace

lint:
    cargo clippy --manifest-path rust/Cargo.toml -p wire-mesh-kernel -p wire-mesh-bindings -p xtask --all-targets -- -D warnings

conformance:
    cargo run --manifest-path rust/Cargo.toml -p xtask -- emit-vectors
    cargo run --manifest-path rust/Cargo.toml -p wire-mesh-conformance --bin conformance-check

check-pure-rust:
    cargo run --manifest-path rust/Cargo.toml -p xtask -- check-pure-rust

check-references:
    cargo run --manifest-path rust/Cargo.toml -p xtask -- check-references

emit-c-header:
    cargo run --manifest-path rust/Cargo.toml -p xtask -- emit-c-header
    gcc -fsyntax-only rust/target/bindings/wire_mesh.h

rust-deny:
    cd rust && cargo deny check bans licenses sources

rust-advisories:
    cd rust && cargo deny check advisories

# Install the builder of the hosted hub, at the version of its `worker` crate.
hub-tools:
    cargo install worker-build --version 0.8.6 --locked

# Fetch the web console the hub serves, as the last npm release of the TypeScript implementation built it.
hub-console:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p rust/target/web-console
    curl -fsSL -o rust/target/web-console.tgz https://registry.npmjs.org/wire-mesh/-/wire-mesh-3.6.37.tgz
    echo "2b9d59dc0759f4b97b0d70160b6e0f5981d0b6154486b79a203c0621392fa1252b4fbfe05068feab8ed4d1ff3f1c583d6c4fde9047969d3222286f4ebad2569c  rust/target/web-console.tgz" | shasum -a 512 -c -
    tar -xzf rust/target/web-console.tgz -C rust/target/web-console --strip-components=3 package/dist/web-console

# Build the hosted hub's Worker and bundle it as a deploy would.
hub-build: hub-console
    cd {{hub_worker}} && worker-build --release --out-dir ../../target/hub-worker -- --locked
    cd {{hub_worker}} && {{wrangler}} deploy --dry-run --outdir ../../target/hub-bundle

# Serve the built hub at ws://localhost:8787, with storage under rust/target.
hub-serve:
    cd {{hub_worker}} && {{wrangler}} dev --persist-to ../../target/hub-state

# Relay through a running hub, and again after a quiet spell: `just hub-check ws://localhost:8787/ --store`.
hub-check url *options:
    cargo run --manifest-path rust/Cargo.toml --locked -p wire-mesh-hub-deploy -- check {{url}} {{options}}

# Run the built hub in the Workers runtime and use it as clients do.
hub-test:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --manifest-path rust/Cargo.toml --locked -p wire-mesh-hub-deploy
    rm -rf rust/target/hub-state
    # Job control gives the server a process group of its own, so stopping it also stops the processes wrangler starts.
    set -m
    just hub-serve > rust/target/hub-serve.log 2>&1 &
    serving=$!
    trap 'kill -- "-$serving"; cat rust/target/hub-serve.log' EXIT
    curl -fsS --retry 60 --retry-delay 1 --retry-all-errors http://localhost:8787/health | grep '"ok":true'
    curl -fsS http://localhost:8787/health/hub | grep '"ok":true'
    curl -fsS http://localhost:8787/ | grep 'wire-mesh console'
    curl -fsS http://localhost:8787/manifest.webmanifest | grep 'wire-mesh console'
    curl -fsS http://localhost:8787/any/other/page | grep 'wire-mesh console'
    just hub-check ws://localhost:8787/ --store

# Put the built hub into service in stages, restoring the previous version if anything fails.
hub-rollout message:
    cargo run --manifest-path rust/Cargo.toml --locked -p wire-mesh-hub-deploy -- rollout --worker {{hub_worker}} --name wire-mesh-hub --host mesh.exadev.io --wrangler '{{wrangler}}' --message '{{message}}'

# Replace the live hub with the built one at once. Only for a Durable Object migration, which cannot be staged or rolled back.
hub-replace:
    cd {{hub_worker}} && {{wrangler}} deploy --durable-objects-code-update-mode immediate
