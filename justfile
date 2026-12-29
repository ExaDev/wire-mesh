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

# Serve the built hub at ws://localhost:8787, with storage under rust/target. `yes` has it take a log only from a client that proves its device.
hub-serve require_proof="no":
    cd {{hub_worker}} && {{wrangler}} dev --persist-to ../../target/hub-state --var HUB_NAME:localhost:8787 --var REQUIRE_PROOF_FOR_WRITES:{{require_proof}}

# Relay through a running hub, and again after a quiet spell: `just hub-check ws://localhost:8787/ --store`.
hub-check url *options:
    cargo run --manifest-path rust/Cargo.toml --locked -p wire-mesh-hub-deploy -- check {{url}} {{options}}

# Use a running hub through the released crates, whose log it is expected to have `taken` or `refused`.
hub-check-released url idle log:
    cargo run --manifest-path rust/released-client/Cargo.toml --target-dir rust/target/released-client --locked -- {{url}} {{idle}} {{log}}

# Run the built hub in the Workers runtime and use it as clients do, this version's and the released ones, with and without the setting that has every log need a proof.
hub-test:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --manifest-path rust/Cargo.toml --locked -p wire-mesh-hub-deploy
    cargo build --manifest-path rust/released-client/Cargo.toml --target-dir rust/target/released-client --locked
    rm -rf rust/target/hub-state
    # Job control gives the server a process group of its own, so stopping it also stops the processes wrangler starts.
    set -m
    serve() {
        just hub-serve "$1" >> rust/target/hub-serve.log 2>&1 &
        serving=$!
        trap 'kill -- "-$serving"; cat rust/target/hub-serve.log' EXIT
        curl -fsS --retry 60 --retry-delay 1 --retry-all-errors http://localhost:8787/health | grep '"ok":true'
    }
    : > rust/target/hub-serve.log
    serve no
    curl -fsS http://localhost:8787/health/hub | grep '"ok":true' | grep '"seesSource":true' | grep '"seesUnsent":true'
    restarts() { curl -fsS http://localhost:8787/health/hub | grep -o '"restarts":[0-9]*' | cut -d: -f2; }
    before=$(restarts)
    curl -fsS http://localhost:8787/ | grep 'wire-mesh console'
    curl -fsS http://localhost:8787/manifest.webmanifest | grep 'wire-mesh console'
    curl -fsS http://localhost:8787/any/other/page | grep 'wire-mesh console'
    # A client that says goodbye is answered. The runtime does not do it for a hibernating socket.
    node --input-type=module -e '
        const socket = new WebSocket("ws://localhost:8787/");
        await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
        const closed = new Promise((resolve) => { socket.onclose = resolve; });
        socket.close(1000);
        const late = new Promise((resolve) => setTimeout(resolve, 5000, { wasClean: false }));
        if (!(await Promise.race([closed, late])).wasClean) throw new Error("the hub did not answer a close");
        console.log("ok: a close was answered");
        process.exit(0);
    '
    # Both leave the hub quiet at the same time, so that its object is evicted under both.
    just hub-check-released ws://localhost:8787/ 40 taken &
    released=$!
    just hub-check ws://localhost:8787/ --store
    wait "$released"
    # The hub counts nothing any more for the clients that took nothing: neither the one that read at last nor the one that left.
    for _ in $(seq 12); do
        health=$(curl -fsS http://localhost:8787/health/hub)
        [[ "$health" == *'"unsentBytes":0'* ]] && break
        sleep 5
    done
    grep '"unsentBytes":0' <<< "$health"
    # The only client leaves while the object is evicted, which it is after ten quiet seconds. The hub counts no restart. It notes that it has a client at most once a minute.
    sleep 65
    node --input-type=module -e '
        const socket = new WebSocket("ws://localhost:8787/");
        await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject; });
        await new Promise((resolve) => setTimeout(resolve, 15000));
        const closed = new Promise((resolve) => { socket.onclose = resolve; });
        socket.close(1000);
        const late = new Promise((resolve) => setTimeout(resolve, 5000, "late"));
        if ((await Promise.race([closed, late])) === "late") throw new Error("the hub did not answer a close");
        process.exit(0);
    '
    [ "$(restarts)" = "$before" ]
    # It counts one when it ends under a client, with no time to say so.
    sleep 65
    exec 3< <(node --input-type=module -e '
        const socket = new WebSocket("ws://localhost:8787/");
        socket.onopen = () => console.log("open");
        socket.onerror = socket.onclose = () => process.exit(0);
    ')
    read -r -t 30 opened <&3
    [ "$opened" = open ]
    kill -KILL -- "-$serving"
    wait "$serving" || true
    # Until the port is free the server that is going still answers.
    for _ in $(seq 60); do curl -s -o /dev/null http://localhost:8787/health || break; sleep 1; done
    # The count of what this address connects is kept with the hub's storage and starts again with each minute of the clock. Both parts of this test together are over the limit, so the second begins in a minute of its own.
    sleep $((60 - $(date +%s) % 60))
    serve yes
    [ "$(restarts)" = "$((before + 1))" ]
    just hub-check ws://localhost:8787/ --store --proof-required --idle 0
    just hub-check-released ws://localhost:8787/ 0 refused
    # Last, since it uses up what this address may connect: the Worker refuses it in the end, and still answers for itself.
    answers=$(for _ in $(seq 60); do curl -s -o /dev/null -w '%{http_code} ' http://localhost:8787/health/hub; done)
    [[ "$answers" == *"429 "* ]]
    curl -fsS http://localhost:8787/health | grep '"ok":true'

# Put the built hub into service in stages, restoring the previous version if anything fails.
hub-rollout message:
    cargo run --manifest-path rust/Cargo.toml --locked -p wire-mesh-hub-deploy -- rollout --worker {{hub_worker}} --name wire-mesh-hub --host mesh.exadev.io --wrangler '{{wrangler}}' --message '{{message}}'

# Replace the live hub with the built one at once. Only for a Durable Object migration, which cannot be staged or rolled back.
hub-replace:
    cd {{hub_worker}} && {{wrangler}} deploy --durable-objects-code-update-mode immediate
