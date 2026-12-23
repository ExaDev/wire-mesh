# Pure-Rust task dispatcher for ExaDev/wire-mesh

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
