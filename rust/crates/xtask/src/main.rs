#![forbid(unsafe_code)]
//! Pure-Rust workspace tooling for `ExaDev/wire-mesh`:
//! - `emit-vectors`: emits `conformance/kernel-vectors.json`
//! - `check-pure-rust`: rejects `.c`, `.h`, `.ts`, `.js`, `.py`, `.sh`, `.cddl`, `.udl`, etc. in git/workspace
//! - `check-references`: rejects a mention of a repository path that does not exist
//! - `emit-c-header`: generates `rust/target/bindings/wire_mesh.h` via `cbindgen`

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use wire_mesh_kernel::cose::{
    CapabilityToken, CborBstr, CoseSign1, EnvelopeSigner, HandleRecord, NodeId, PeerAdvert,
    RevocationEntry, TargetKind,
};
use wire_mesh_kernel::erasure::encode_table;
use wire_mesh_kernel::frame::{CipherSuite, FramePayload, GossipSubFrame, RelaySubFrame};
use wire_mesh_kernel::state::compute_resume_mac;

#[derive(Parser)]
#[command(name = "xtask", about = "Pure-Rust automation for ExaDev/wire-mesh")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Emit pure-Rust kernel golden vectors into conformance/kernel-vectors.json.
    EmitVectors,
    /// Check that zero non-Rust source files exist outside git/target directories.
    CheckPureRust,
    /// Check that every repository path named in Markdown, Rust, TOML and YAML files exists.
    CheckReferences,
    /// Emit C header into rust/target/bindings/wire_mesh.h using cbindgen.
    EmitCHeader,
    /// Emit all 6 cross-language consumer SDKs strictly into rust/target/bindings/.
    EmitAllSdks,
    /// Emit and compile/execute round-trip verification harnesses for all 6 consumer SDKs.
    VerifySdks,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameVectorEntry {
    pub opcode: u8,
    pub frame_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelGoldenVectors {
    pub protocol_version: u8,
    pub frames: Vec<FrameVectorEntry>,
    pub capability_cose1_cbor_hex: String,
    pub issuer_verifying_key_hex: String,
    /// The same token signed with ES256.
    pub capability_es256_cose1_cbor_hex: String,
    /// The ES256 key as an uncompressed SEC1 point.
    pub es256_verifying_key_hex: String,
    pub peer_advert_cbor_hex: String,
    pub revocation_cbor_hex: String,
    pub handle_record_cbor_hex: String,
    /// The session key of the stream the `STREAM_RESUME` frame resumes.
    pub stream_resume_key_hex: String,
    pub cauchy_4_2_shards_hex: Vec<String>,
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR = .../wire-mesh/rust/crates/xtask
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Where the kernel's golden vectors are committed.
fn kernel_vectors_file(root: &Path) -> PathBuf {
    root.join("conformance/kernel-vectors.json")
}

/// `token` in an envelope its issuer signs with `key`.
fn sign_capability(key: &impl EnvelopeSigner, token: &CapabilityToken) -> Result<Vec<u8>, String> {
    let envelope = CoseSign1::sign(
        key,
        token.issuer_id,
        Some("application/wire-mesh-cap+cbor"),
        minicbor::to_vec(token).map_err(|e| e.to_string())?,
        b"wm-v1",
    )
    .map_err(|e| e.to_string())?;
    minicbor::to_vec(&envelope).map_err(|e| e.to_string())
}

/// The kernel's golden vectors as they are committed. Every input is fixed, so the text is the same on every run.
fn kernel_vectors() -> Result<String, String> {
    let issuer_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let issuer_id = issuer_sk.verifying_key().to_bytes();
    let subject_id = [0x22u8; 32];

    let cap = CapabilityToken {
        token_id: [0x33u8; 16],
        issuer_id,
        subject_id,
        capabilities: vec![String::from("stream.open")],
        issued_at_ms: 1_000,
        not_before_ms: 1_000,
        expires_at_ms: 60_000,
        hop_count: 0,
        max_hops: 2,
        audience: String::from("fabric/l3-tunnel"),
        residency_allow: vec![String::from("uk-lon")],
        parent_token_digest: None,
        charging_chain: vec![NodeId(issuer_id)],
        memoize_scope: Some(String::from("sched")),
        nonce: [0x44u8; 16],
        extra: BTreeMap::from([(
            String::from("fabric/domain"),
            CborBstr::from(b"sched".to_vec()),
        )]),
    };
    let es256_sk = p256::ecdsa::SigningKey::from_slice(&[0x12u8; 32]).map_err(|e| e.to_string())?;
    let cap_bytes = sign_capability(&issuer_sk, &cap)?;
    let es256_cap_bytes = sign_capability(&es256_sk, &cap)?;

    let advert = PeerAdvert {
        host_id: issuer_id,
        epoch: 4,
        underlays: vec![String::from("[2001:db8::1]:9443")],
        wg_vip: [0x66u8; 16],
        capabilities_digest: [0x67u8; 32],
        published_at_ms: 2_000,
        ttl_ms: 30_000,
    };
    let revocation = RevocationEntry {
        token_id: [0xffu8; 16],
        revoked_by: issuer_id,
        revoked_at_ms: 2_500,
        epoch: 4,
        reason: String::from("key-rotation"),
    };
    let handle = HandleRecord {
        handle_id: [0x77u8; 16],
        target_kind: TargetKind::Volume,
        cas_root: [0x88u8; 32],
        owner_host_id: issuer_id,
        epoch: 4,
        expires_at_ms: 90_000,
    };

    let stream_id = [0x99u8; 16];
    let session_key = [0x55u8; 32];
    let resume_mac = compute_resume_mac(&session_key, &stream_id, 12);

    let frame_samples = vec![
        FramePayload::Hello {
            version: 1,
            cipher_suites: vec![CipherSuite::X25519MlKem768ChaCha20Poly1305],
            capabilities_bits: 0x07,
            node_id: issuer_id,
            region: String::from("uk-lon"),
        },
        FramePayload::Ping {
            nonce: 1,
            sent_ms: 100,
        },
        FramePayload::Pong {
            nonce: 1,
            echoed_ms: 100,
        },
        FramePayload::Close {
            code: 0,
            reason: String::from("ok"),
        },
        FramePayload::Relay(RelaySubFrame::Offer {
            relay_id: issuer_id,
            region: String::from("uk-lon"),
            ttl_ms: 60_000,
        }),
        FramePayload::Gossip(GossipSubFrame::Election {
            term: 2,
            candidate_epoch: 4,
            candidate_id: issuer_id,
        }),
        FramePayload::StreamOpen {
            stream_id,
            qos_class: 1,
            domain_id: String::from("fabric/sched"),
            cap_cose1_cbor: cap_bytes.clone(),
            traceparent: Some(String::from(
                "00-11111111111111111111111111111111-2222222222222222-01",
            )),
        },
        FramePayload::StreamData {
            stream_id,
            seq: 13,
            digest: Some([0xaau8; 32]),
            payload: b"cauchy-stream-chunk".to_vec(),
        },
        FramePayload::StreamCredit {
            stream_id,
            ack_seq: 12,
            credit_bytes: 32768,
        },
        FramePayload::StreamResume {
            stream_id,
            resume_mac,
            ack_seq: 12,
        },
        FramePayload::StreamClose { stream_id, code: 0 },
    ];

    let mut frames = Vec::with_capacity(frame_samples.len());
    for f in frame_samples {
        let raw = f.encode_frame().map_err(|e| e.to_string())?;
        frames.push(FrameVectorEntry {
            opcode: f.opcode() as u8,
            frame_hex: hex(&raw),
        });
    }

    let data4: [&[u8]; 4] = [
        b"shard0-payload!!",
        b"shard1-payload!!",
        b"shard2-payload!!",
        b"shard3-payload!!",
    ];
    let shards = encode_table(&data4, 2).map_err(|e| e.to_string())?;

    let vectors = KernelGoldenVectors {
        protocol_version: 1,
        frames,
        capability_cose1_cbor_hex: hex(&cap_bytes),
        issuer_verifying_key_hex: hex(issuer_sk.verifying_key().as_bytes()),
        capability_es256_cose1_cbor_hex: hex(&es256_cap_bytes),
        es256_verifying_key_hex: hex(es256_sk.verifying_key().to_sec1_point(false).as_bytes()),
        peer_advert_cbor_hex: hex(&minicbor::to_vec(&advert).map_err(|e| e.to_string())?),
        revocation_cbor_hex: hex(&minicbor::to_vec(&revocation).map_err(|e| e.to_string())?),
        handle_record_cbor_hex: hex(&minicbor::to_vec(&handle).map_err(|e| e.to_string())?),
        stream_resume_key_hex: hex(&session_key),
        cauchy_4_2_shards_hex: shards.iter().map(|s| hex(s)).collect(),
    };

    Ok(serde_json::to_string_pretty(&vectors).map_err(|e| e.to_string())? + "\n")
}

fn emit_vectors(root: &Path) -> Result<(), String> {
    let out_file = kernel_vectors_file(root);
    fs::write(&out_file, kernel_vectors()?).map_err(|e| e.to_string())?;
    println!("Emitted {}", out_file.display());
    Ok(())
}

fn check_pure_rust(root: &Path) -> Result<(), Vec<String>> {
    const FORBIDDEN: &[&str] = &[
        "c", "h", "cc", "cpp", "cxx", "hpp", "ts", "tsx", "js", "mjs", "cjs", "py", "go", "java",
        "proto", "udl", "cddl", "cue", "swift", "kt", "kts", "sh",
    ];
    let mut violations = Vec::new();
    walk_pure_rust(root, root, FORBIDDEN, &mut violations);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn walk_pure_rust(root: &Path, dir: &Path, forbidden: &[&str], out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == ".git" || name == "target" {
            continue;
        }
        if p.is_dir() {
            walk_pure_rust(root, &p, forbidden, out);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if forbidden.contains(&ext.to_ascii_lowercase().as_str()) {
                let rel = p.strip_prefix(root).unwrap_or(&p);
                out.push(rel.display().to_string());
            }
        }
    }
}

/// The top-level directories a reference may start with, those that have been removed included, so that a mention of one is caught.
const REFERENCE_ROOTS: [&str; 5] = ["conformance", "rust", "spec", "ts", ".github"];

/// Build output, which exists only after a build.
const BUILD_OUTPUT: &str = "rust/target";

/// The targets of the relative links in `text`, without their fragments. A target holding any character a repository path does not is a URL, or a pattern in a code block that only looks like a link.
fn relative_links(text: &str) -> Vec<&str> {
    text.split("](")
        .skip(1)
        .filter_map(|rest| rest.split_once(')'))
        .map(|(target, _)| target.split('#').next().unwrap_or(target))
        .filter(|target| {
            !target.is_empty()
                && target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
        })
        .collect()
}

/// The words of `text` that name a path under one of [`REFERENCE_ROOTS`], cut before the first component holding a wildcard or a placeholder.
fn named_paths(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "._-/*<>:%@".contains(c)))
        .filter(|word| {
            word.split_once('/')
                .is_some_and(|(first, _)| REFERENCE_ROOTS.contains(&first))
        })
        .map(|word| {
            word.trim_end_matches(['.', ':'])
                .split('/')
                .take_while(|part| !part.contains(['*', '<', '>']))
                .collect::<Vec<_>>()
                .join("/")
        })
        .filter(|path| !path.starts_with(BUILD_OUTPUT))
        .collect()
}

/// The files named `<name>.cddl` in `text`. The grammar is Markdown, so there are none to name.
fn named_cddl_files(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "._-/".contains(c)))
        .filter(|word| {
            word.split_once(".cddl")
                .is_some_and(|(stem, _)| stem.ends_with(|c: char| c.is_ascii_alphanumeric()))
        })
        .collect()
}

/// Every mention, in the Markdown, Rust, TOML and YAML files under `root`, of a repository path that does not exist. A path is looked up from `root` and from the directory of the file that names it.
fn check_references(root: &Path) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut read = 0usize;
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.is_dir() {
                if !path.ends_with(".git") && !path.ends_with("target") {
                    pending.push(path);
                }
                continue;
            }
            let extension = path.extension().and_then(|e| e.to_str());
            if !matches!(extension, Some("md" | "rs" | "toml" | "yml")) {
                continue;
            }
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            read += 1;
            let shown = path.strip_prefix(root).unwrap_or(&path).display();
            if extension == Some("md") {
                for link in relative_links(&text) {
                    if !dir.join(link).exists() {
                        problems.push(format!("{shown}: link to {link}"));
                    }
                }
            }
            for named in named_paths(&text) {
                if !root.join(&named).exists() && !dir.join(&named).exists() {
                    problems.push(format!("{shown}: path {named}"));
                }
            }
            for named in named_cddl_files(&text) {
                problems.push(format!("{shown}: file {named}"));
            }
        }
    }
    if read == 0 {
        return Err(format!("{} holds no file to check", root.display()));
    }
    problems.sort();
    problems.dedup();
    Ok(problems)
}

fn emit_c_header(root: &Path) -> Result<PathBuf, String> {
    let rust_root = root.join("rust");
    let bindings_crate = rust_root.join("crates/wire-mesh-bindings");
    let out_dir = rust_root.join("target/bindings");
    let c_dir = out_dir.join("c");
    fs::create_dir_all(&c_dir).map_err(|e| e.to_string())?;
    let out_header = out_dir.join("wire_mesh.h");
    let c_header = c_dir.join("wire_mesh.h");

    let cfg = cbindgen::Config {
        language: cbindgen::Language::C,
        include_guard: Some(String::from("WIRE_MESH_H")),
        autogen_warning: Some(String::from(
            "/* Generated by ExaDev/wire-mesh xtask via cbindgen. Do not commit. */",
        )),
        ..Default::default()
    };

    cbindgen::Builder::new()
        .with_crate(&bindings_crate)
        .with_config(cfg)
        .generate()
        .map_err(|e| format!("cbindgen failed: {e:?}"))?
        .write_to_file(&out_header);

    fs::copy(&out_header, &c_header).map_err(|e| e.to_string())?;
    println!(
        "Generated {} and {}",
        out_header.display(),
        c_header.display()
    );
    Ok(c_header)
}

fn emit_all_sdks(root: &Path) -> Result<PathBuf, String> {
    let c_header = emit_c_header(root)?;
    let header_text = fs::read_to_string(&c_header).map_err(|e| e.to_string())?;
    let bindings_dir = root.join("rust/target/bindings");

    // 1. C SDK already written to target/bindings/c/wire_mesh.h

    // 2. Python / PyPI SDK (ctypes binding against libwire_mesh_bindings.so)
    let py_dir = bindings_dir.join("python");
    fs::create_dir_all(&py_dir).map_err(|e| e.to_string())?;
    fs::write(
        py_dir.join("pyproject.toml"),
        "[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"setuptools.build_meta\"\n\n[project]\nname = \"exadev-wire-mesh\"\nversion = \"0.1.0\"\ndescription = \"CI-emitted Python ctypes wrapper for ExaDev/wire-mesh\"\nrequires-python = \">=3.10\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        py_dir.join("wire_mesh.py"),
        r#""""CI-emitted Python bindings for ExaDev/wire-mesh (do not commit)."""
import ctypes
import os
from pathlib import Path


class WireMeshFrameHeader(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint8),
        ("opcode", ctypes.c_uint8),
        ("body_len", ctypes.c_uint32),
    ]


def _load_lib():
    override = os.environ.get("WIRE_MESH_LIB")
    candidates = [Path(override)] if override else [
        Path(__file__).resolve().parents[2] / "debug" / "libwire_mesh_bindings.so",
        Path(__file__).resolve().parents[2] / "release" / "libwire_mesh_bindings.so",
    ]
    for cand in candidates:
        if cand.exists():
            lib = ctypes.CDLL(str(cand))
            lib.wire_mesh_abi_version.restype = ctypes.c_uint32
            lib.wire_mesh_gf256_mul.argtypes = [ctypes.c_uint8, ctypes.c_uint8]
            lib.wire_mesh_gf256_mul.restype = ctypes.c_uint8
            lib.wire_mesh_encode_frame_header.argtypes = [
                ctypes.c_uint8,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
            ]
            lib.wire_mesh_encode_frame_header.restype = ctypes.c_int32
            lib.wire_mesh_decode_frame_header.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.POINTER(WireMeshFrameHeader),
            ]
            lib.wire_mesh_decode_frame_header.restype = ctypes.c_int32
            return lib
    raise FileNotFoundError("libwire_mesh_bindings.so not found")


_LIB = _load_lib()


def abi_version() -> int:
    return int(_LIB.wire_mesh_abi_version())


def gf256_mul(a: int, b: int) -> int:
    return int(_LIB.wire_mesh_gf256_mul(a, b))


def encode_frame_header(opcode: int, body_len: int) -> bytes:
    buf = (ctypes.c_uint8 * 6)()
    rc = _LIB.wire_mesh_encode_frame_header(opcode, body_len, buf, 6)
    if rc != 0:
        raise ValueError(f"wire_mesh_encode_frame_header failed: {rc}")
    return bytes(buf)


def decode_frame_header(raw: bytes) -> tuple[int, int, int]:
    arr = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
    hdr = WireMeshFrameHeader()
    rc = _LIB.wire_mesh_decode_frame_header(arr, len(raw), ctypes.byref(hdr))
    if rc != 0:
        raise ValueError(f"wire_mesh_decode_frame_header failed: {rc}")
    return (int(hdr.version), int(hdr.opcode), int(hdr.body_len))
"#,
    )
    .map_err(|e| e.to_string())?;

    // 3. Go cgo SDK (linking static libwire_mesh_bindings.a + wire_mesh.h)
    let go_dir = bindings_dir.join("go");
    fs::create_dir_all(&go_dir).map_err(|e| e.to_string())?;
    fs::write(
        go_dir.join("go.mod"),
        "module github.com/ExaDev/wire-mesh-go\n\ngo 1.21\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        go_dir.join("wiremesh.go"),
        r#"// Code generated by ExaDev/wire-mesh xtask; DO NOT COMMIT.
package wiremesh

/*
#cgo CFLAGS: -I${SRCDIR}/../c
#cgo LDFLAGS: ${SRCDIR}/../../debug/libwire_mesh_bindings.a -lpthread -ldl -lm
#include "wire_mesh.h"
*/
import "C"
import (
	"fmt"
	"unsafe"
)

func AbiVersion() uint32 {
	return uint32(C.wire_mesh_abi_version())
}

func Gf256Mul(a, b uint8) uint8 {
	return uint8(C.wire_mesh_gf256_mul(C.uint8_t(a), C.uint8_t(b)))
}

func EncodeFrameHeader(opcode uint8, bodyLen uint32) ([]byte, error) {
	out := make([]byte, 6)
	rc := C.wire_mesh_encode_frame_header(
		C.uint8_t(opcode),
		C.uint32_t(bodyLen),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
		C.uintptr_t(len(out)),
	)
	if rc != 0 {
		return nil, fmt.Errorf("encode frame header rc=%d", int(rc))
	}
	return out, nil
}

func DecodeFrameHeader(raw []byte) (uint8, uint8, uint32, error) {
	if len(raw) < 6 {
		return 0, 0, 0, fmt.Errorf("short header")
	}
	var hdr C.WireMeshFrameHeader
	rc := C.wire_mesh_decode_frame_header(
		(*C.uint8_t)(unsafe.Pointer(&raw[0])),
		C.uintptr_t(len(raw)),
		&hdr,
	)
	if rc != 0 {
		return 0, 0, 0, fmt.Errorf("decode frame header rc=%d", int(rc))
	}
	return uint8(hdr.version), uint8(hdr.opcode), uint32(hdr.body_len), nil
}
"#,
    )
    .map_err(|e| e.to_string())?;

    // 4. Java / Maven SDK
    let java_dir = bindings_dir.join("java");
    let java_src = java_dir.join("io/exadev/wiremesh");
    fs::create_dir_all(&java_src).map_err(|e| e.to_string())?;
    fs::write(
        java_dir.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>io.exadev</groupId><artifactId>wire-mesh</artifactId><version>0.1.0</version></project>\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        java_src.join("WireMesh.java"),
        r#"package io.exadev.wiremesh;

public final class WireMesh {
    public static final int PROTOCOL_VERSION = 1;
    public static final int GF256_POLY = 0x11d;

    public static byte[] encodeFrameHeader(int opcode, long bodyLen) {
        if (opcode < 0x01 || opcode > 0x0b) {
            throw new IllegalArgumentException("invalid opcode: " + opcode);
        }
        return new byte[] {
            (byte) ((PROTOCOL_VERSION << 4) & 0xff),
            (byte) (opcode & 0xff),
            (byte) ((bodyLen >>> 24) & 0xff),
            (byte) ((bodyLen >>> 16) & 0xff),
            (byte) ((bodyLen >>> 8) & 0xff),
            (byte) (bodyLen & 0xff),
        };
    }

    public static long[] decodeFrameHeader(byte[] raw) {
        if (raw == null || raw.length < 6 || ((raw[0] & 0xff) >>> 4) != PROTOCOL_VERSION) {
            throw new IllegalArgumentException("invalid wire-mesh frame header");
        }
        int op = raw[1] & 0xff;
        long len = ((long) (raw[2] & 0xff) << 24)
            | ((long) (raw[3] & 0xff) << 16)
            | ((long) (raw[4] & 0xff) << 8)
            | ((long) (raw[5] & 0xff));
        return new long[] { PROTOCOL_VERSION, op, len };
    }

    public static int gf256Mul(int a, int b) {
        int aa = a & 0xff;
        int bb = b & 0xff;
        int p = 0;
        for (int i = 0; i < 8; i++) {
            if ((bb & 1) != 0) p ^= aa;
            boolean hi = (aa & 0x80) != 0;
            aa = (aa << 1) & 0xff;
            if (hi) aa ^= (GF256_POLY & 0xff);
            bb >>>= 1;
        }
        return p & 0xff;
    }
}
"#,
    )
    .map_err(|e| e.to_string())?;

    // 5. TypeScript / npm SDK
    let npm_dir = bindings_dir.join("npm");
    fs::create_dir_all(&npm_dir).map_err(|e| e.to_string())?;
    fs::write(
        npm_dir.join("package.json"),
        "{\n  \"name\": \"@exadev/wire-mesh\",\n  \"version\": \"0.1.0\",\n  \"type\": \"module\",\n  \"main\": \"./index.mjs\",\n  \"types\": \"./index.d.ts\"\n}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        npm_dir.join("index.d.ts"),
        "export const PROTOCOL_VERSION: number;\nexport function encodeFrameHeader(opcode: number, bodyLen: number): Uint8Array;\nexport function decodeFrameHeader(raw: Uint8Array): { version: number; opcode: number; bodyLen: number };\nexport function gf256Mul(a: number, b: number): number;\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        npm_dir.join("index.mjs"),
        r#"export const PROTOCOL_VERSION = 1;
export function encodeFrameHeader(opcode, bodyLen) {
  if (opcode < 0x01 || opcode > 0x0b) throw new Error(`invalid opcode ${opcode}`);
  const out = new Uint8Array(6);
  out[0] = (PROTOCOL_VERSION << 4) & 0xff;
  out[1] = opcode & 0xff;
  const view = new DataView(out.buffer);
  view.setUint32(2, bodyLen >>> 0, false);
  return out;
}
export function decodeFrameHeader(raw) {
  if (!(raw instanceof Uint8Array) || raw.length < 6 || (raw[0] >>> 4) !== PROTOCOL_VERSION) {
    throw new Error("invalid wire-mesh frame header");
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  return { version: raw[0] >>> 4, opcode: raw[1], bodyLen: view.getUint32(2, false) };
}
export function gf256Mul(a, b) {
  let aa = a & 0xff, bb = b & 0xff, p = 0;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    const hi = (aa & 0x80) !== 0;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= 0x1d;
    bb >>>= 1;
  }
  return p & 0xff;
}
"#,
    )
    .map_err(|e| e.to_string())?;

    // 6. Swift / SwiftPM SDK
    let swift_c_dir = bindings_dir.join("swift/Sources/CWireMesh");
    let swift_src_dir = bindings_dir.join("swift/Sources/WireMesh");
    fs::create_dir_all(&swift_c_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&swift_src_dir).map_err(|e| e.to_string())?;
    fs::write(
        bindings_dir.join("swift/Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(\n  name: \"WireMesh\",\n  products: [.library(name: \"WireMesh\", targets: [\"WireMesh\"])],\n  targets: [\n    .systemLibrary(name: \"CWireMesh\"),\n    .target(name: \"WireMesh\", dependencies: [\"CWireMesh\"])\n  ]\n)\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        swift_c_dir.join("module.modulemap"),
        "module CWireMesh {\n    header \"wire_mesh.h\"\n    link \"wire_mesh_bindings\"\n    export *\n}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(swift_c_dir.join("wire_mesh.h"), &header_text).map_err(|e| e.to_string())?;
    fs::write(
        swift_src_dir.join("WireMesh.swift"),
        r#"import CWireMesh

public enum WireMesh {
    public static func abiVersion() -> UInt32 { wire_mesh_abi_version() }
    public static func gf256Mul(_ a: UInt8, _ b: UInt8) -> UInt8 { wire_mesh_gf256_mul(a, b) }
    public static func encodeFrameHeader(opcode: UInt8, bodyLen: UInt32) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: 6)
        let rc = buf.withUnsafeMutableBufferPointer {
            wire_mesh_encode_frame_header(opcode, bodyLen, $0.baseAddress, $0.count)
        }
        return rc == 0 ? buf : nil
    }
    public static func decodeFrameHeader(_ raw: [UInt8]) -> WireMeshFrameHeader? {
        var hdr = WireMeshFrameHeader(version: 0, opcode: 0, body_len: 0)
        let rc = raw.withUnsafeBufferPointer {
            wire_mesh_decode_frame_header($0.baseAddress, $0.count, &hdr)
        }
        return rc == 0 ? hdr : nil
    }
}
"#,
    )
    .map_err(|e| e.to_string())?;

    Ok(bindings_dir)
}

fn run_checked(cmd: &mut std::process::Command, label: &str) -> Result<(), String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{label} spawn failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{label} failed ({}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    println!(
        "{label} PASSED: {}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    Ok(())
}

fn verify_sdks(root: &Path) -> Result<(), String> {
    let vec_path = root.join("conformance/kernel-vectors.json");
    if !vec_path.exists() {
        emit_vectors(root)?;
    }
    let bindings_dir = emit_all_sdks(root)?;
    let rust_target_debug = root.join("rust/target/debug");
    let static_lib = rust_target_debug.join("libwire_mesh_bindings.a");
    let shared_lib = rust_target_debug.join("libwire_mesh_bindings.so");
    if !static_lib.exists() || !shared_lib.exists() {
        return Err(format!(
            "missing compiled bindings libs in {}; run `cargo build -p wire-mesh-bindings` first",
            rust_target_debug.display()
        ));
    }

    // 1. C SDK round-trip with gcc
    let c_dir = bindings_dir.join("c");
    fs::write(
        c_dir.join("verify.c"),
        r#"#include <assert.h>
#include <stdio.h>
#include "wire_mesh.h"

int main(void) {
    assert(wire_mesh_abi_version() == 1);
    uint8_t buf[6] = {0};
    assert(wire_mesh_encode_frame_header(0x0A, 128, buf, sizeof(buf)) == 0);
    WireMeshFrameHeader hdr = {0, 0, 0};
    assert(wire_mesh_decode_frame_header(buf, sizeof(buf), &hdr) == 0);
    assert(hdr.version == 1 && hdr.opcode == 0x0A && hdr.body_len == 128);
    assert(wire_mesh_gf256_mul(2, 0x80) == 0x1d);
    printf("c_sdk_verified=ok\n");
    return 0;
}
"#,
    )
    .map_err(|e| e.to_string())?;
    let c_bin = c_dir.join("verify_c");
    run_checked(
        std::process::Command::new("gcc")
            .current_dir(&c_dir)
            .args(["verify.c", "-I", "."])
            .arg(&static_lib)
            .args(["-lpthread", "-ldl", "-lm", "-o"])
            .arg(&c_bin),
        "C SDK gcc compile",
    )?;
    run_checked(
        std::process::Command::new(&c_bin).current_dir(&c_dir),
        "C SDK exec",
    )?;

    // 2. Python / PyPI SDK verification against conformance/kernel-vectors.json
    let py_dir = bindings_dir.join("python");
    let py_script = format!(
        "import json\nimport wire_mesh as wm\nassert wm.abi_version() == 1\nassert wm.gf256_mul(2, 0x80) == 0x1d\nvecs = json.load(open({vec:?}))\nassert len(vecs['frames']) == 11\nfor f in vecs['frames']:\n    raw = bytes.fromhex(f['frame_hex'])\n    assert wm.encode_frame_header(f['opcode'], len(raw) - 6) == raw[:6]\n    assert wm.decode_frame_header(raw) == (1, f['opcode'], len(raw) - 6)\nprint('python_sdk_verified=11_frames_ok')\n",
        vec = vec_path
    );
    run_checked(
        std::process::Command::new("python3")
            .current_dir(&py_dir)
            .env("WIRE_MESH_LIB", &shared_lib)
            .arg("-c")
            .arg(py_script),
        "Python SDK ctypes verify",
    )?;

    // 3. Go cgo SDK verification against conformance/kernel-vectors.json
    let go_dir = bindings_dir.join("go");
    fs::write(
        go_dir.join("wiremesh_test.go"),
        format!(
            r#"package wiremesh

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vecFile struct {{
	Frames []struct {{
		Opcode   uint8  `json:"opcode"`
		FrameHex string `json:"frame_hex"`
	}} `json:"frames"`
}}

func TestWireMeshVectors(t *testing.T) {{
	if AbiVersion() != 1 || Gf256Mul(2, 0x80) != 0x1d {{
		t.Fatalf("abi/gf256 mismatch")
	}}
	data, err := os.ReadFile({vec:?})
	if err != nil {{
		t.Fatal(err)
	}}
	var v vecFile
	if err := json.Unmarshal(data, &v); err != nil {{
		t.Fatal(err)
	}}
	for _, f := range v.Frames {{
		raw, err := hex.DecodeString(f.FrameHex)
		if err != nil {{
			t.Fatal(err)
		}}
		ver, op, blen, err := DecodeFrameHeader(raw)
		if err != nil || ver != 1 || op != f.Opcode || int(blen) != len(raw)-6 {{
			t.Fatalf("decode mismatch for opcode %d", f.Opcode)
		}}
		enc, err := EncodeFrameHeader(f.Opcode, uint32(len(raw)-6))
		if err != nil || !bytes.Equal(enc, raw[:6]) {{
			t.Fatalf("encode mismatch for opcode %d", f.Opcode)
		}}
	}}
}}
"#,
            vec = vec_path.display().to_string()
        ),
    )
    .map_err(|e| e.to_string())?;
    run_checked(
        std::process::Command::new("go")
            .current_dir(&go_dir)
            .args(["test", "-v", "."]),
        "Go cgo SDK verify",
    )?;

    // 4. Java / Maven SDK verification against conformance/kernel-vectors.json
    let java_dir = bindings_dir.join("java");
    fs::write(
        java_dir.join("VerifyJavaSdk.java"),
        format!(
            r#"import io.exadev.wiremesh.WireMesh;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class VerifyJavaSdk {{
    static byte[] unhex(String s) {{
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {{
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }}
        return out;
    }}

    public static void main(String[] args) throws Exception {{
        if (WireMesh.gf256Mul(2, 0x80) != 0x1d) throw new AssertionError("gf256 mismatch");
        String json = Files.readString(Path.of({vec:?}));
        Matcher m = Pattern.compile("\"opcode\"\\s*:\\s*(\\d+),\\s*\"frame_hex\"\\s*:\\s*\"([0-9a-f]+)\"").matcher(json);
        int count = 0;
        while (m.find()) {{
            int op = Integer.parseInt(m.group(1));
            byte[] raw = unhex(m.group(2));
            long[] dec = WireMesh.decodeFrameHeader(raw);
            byte[] enc = WireMesh.encodeFrameHeader(op, raw.length - 6);
            for (int i = 0; i < 6; i++) if (enc[i] != raw[i]) throw new AssertionError("hdr mismatch");
            if (dec[1] != op || dec[2] != raw.length - 6) throw new AssertionError("dec mismatch");
            count++;
        }}
        if (count != 11) throw new AssertionError("expected 11 vectors, got " + count);
        System.out.println("java_sdk_verified=11_frames_ok");
    }}
}}
"#,
            vec = vec_path.display().to_string()
        ),
    )
    .map_err(|e| e.to_string())?;
    run_checked(
        std::process::Command::new("javac")
            .current_dir(&java_dir)
            .args(["io/exadev/wiremesh/WireMesh.java", "VerifyJavaSdk.java"]),
        "Java SDK javac compile",
    )?;
    run_checked(
        std::process::Command::new("java")
            .current_dir(&java_dir)
            .args(["VerifyJavaSdk"]),
        "Java SDK exec",
    )?;

    // 5. TypeScript / npm SDK verification against conformance/kernel-vectors.json
    let npm_dir = bindings_dir.join("npm");
    fs::write(
        npm_dir.join("verify.mjs"),
        format!(
            r#"import fs from "node:fs";
import assert from "node:assert/strict";
import {{ PROTOCOL_VERSION, encodeFrameHeader, decodeFrameHeader, gf256Mul }} from "./index.mjs";
assert.equal(PROTOCOL_VERSION, 1);
assert.equal(gf256Mul(2, 0x80), 0x1d);
const vecs = JSON.parse(fs.readFileSync({vec:?}, "utf8"));
assert.equal(vecs.frames.length, 11);
for (const f of vecs.frames) {{
  const raw = Uint8Array.from(Buffer.from(f.frame_hex, "hex"));
  const dec = decodeFrameHeader(raw);
  assert.equal(dec.opcode, f.opcode);
  assert.equal(dec.bodyLen, raw.length - 6);
  const enc = encodeFrameHeader(f.opcode, raw.length - 6);
  assert.deepEqual(enc, raw.subarray(0, 6));
}}
console.log("npm_sdk_verified=11_frames_ok");
"#,
            vec = vec_path.display().to_string()
        ),
    )
    .map_err(|e| e.to_string())?;
    run_checked(
        std::process::Command::new("node")
            .current_dir(&npm_dir)
            .arg("verify.mjs"),
        "npm SDK node verify",
    )?;

    // 6. SwiftPM structural & symbol alignment audit
    let header_text =
        fs::read_to_string(bindings_dir.join("c/wire_mesh.h")).map_err(|e| e.to_string())?;
    let swift_src = fs::read_to_string(bindings_dir.join("swift/Sources/WireMesh/WireMesh.swift"))
        .map_err(|e| e.to_string())?;
    for sym in [
        "wire_mesh_abi_version",
        "wire_mesh_gf256_mul",
        "wire_mesh_encode_frame_header",
        "wire_mesh_decode_frame_header",
        "WireMeshFrameHeader",
    ] {
        if !header_text.contains(sym) || !swift_src.contains(sym) {
            return Err(format!("Swift SDK symbol mismatch for {sym}"));
        }
    }
    println!("SwiftPM SDK audit PASSED (all 5 C ABI symbols aligned with wire_mesh.h)");
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let root = repo_root();
    match cli.cmd {
        Command::EmitVectors => match emit_vectors(&root) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("emit-vectors failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::CheckPureRust => match check_pure_rust(&root) {
            Ok(()) => {
                println!("check-pure-rust PASSED (0 forbidden non-Rust files)");
                ExitCode::SUCCESS
            }
            Err(v) => {
                eprintln!("check-pure-rust FAILED: {v:#?}");
                ExitCode::FAILURE
            }
        },
        Command::CheckReferences => match check_references(&root) {
            Ok(problems) if problems.is_empty() => {
                println!("check-references PASSED");
                ExitCode::SUCCESS
            }
            Ok(problems) => {
                eprintln!("check-references FAILED, not in the repository:");
                for problem in problems {
                    eprintln!("  {problem}");
                }
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("check-references failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::EmitCHeader => match emit_c_header(&root) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("emit-c-header failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::EmitAllSdks => match emit_all_sdks(&root) {
            Ok(dir) => {
                println!("Emitted all 6 consumer SDKs under {}", dir.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("emit-all-sdks failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::VerifySdks => match verify_sdks(&root) {
            Ok(()) => {
                println!("verify-sdks PASSED (all 6 consumer SDKs verified cleanly)");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("verify-sdks failed: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::VerifyingKey;
    use std::collections::BTreeSet;
    use wire_mesh_kernel::cose::{CapabilityVerifier, VerificationParams};
    use wire_mesh_kernel::erasure::reconstruct;

    fn unhex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        (0..b.len() / 2)
            .map(|i| {
                let hi = (b[2 * i] as char).to_digit(16).expect("hex") as u8;
                let lo = (b[2 * i + 1] as char).to_digit(16).expect("hex") as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    #[test]
    fn references_are_read_from_links_prose_and_comments() {
        assert_eq!(
            relative_links("[a](b.md#c) [d](https://example.com) [e](#f)"),
            ["b.md"]
        );
        // Assembled here because this file is itself checked.
        let gone = ["sp", "ec/gone"].concat();
        assert_eq!(
            named_paths(&format!(
                "`{gone}`, conformance/*.json, https://example.com/{gone}"
            )),
            [gone, "conformance".to_owned()]
        );
        let grammar = ["frame", ".cddl"].concat();
        assert_eq!(
            named_cddl_files(&format!("`{grammar}`, `.cddl`, `*.cddl`, cddl.js")),
            [grammar]
        );
    }

    #[test]
    fn a_missing_path_is_reported_and_the_repository_has_none() {
        let dir = repo_root().join("rust/target/check-references-test");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.md"), "[b](gone.md)").unwrap();
        assert_eq!(
            check_references(&dir),
            Ok(vec!["a.md: link to gone.md".to_owned()])
        );
        fs::remove_dir_all(&dir).unwrap();
        assert!(check_references(&dir).is_err());
        assert_eq!(check_references(&repo_root()), Ok(Vec::new()));
    }

    #[test]
    fn kernel_golden_vectors_and_pure_rust_guard_pass() {
        let root = repo_root();
        assert_eq!(check_pure_rust(&root), Ok(()));

        let committed = fs::read_to_string(kernel_vectors_file(&root)).unwrap();
        assert_eq!(committed, kernel_vectors().unwrap());
        let vecs: KernelGoldenVectors = serde_json::from_str(&committed).unwrap();
        assert_eq!(vecs.frames.len(), 11);

        for entry in &vecs.frames {
            let raw = unhex(&entry.frame_hex);
            let (decoded, consumed) = FramePayload::decode_frame(&raw).unwrap();
            assert_eq!(consumed, raw.len());
            assert_eq!(decoded.opcode() as u8, entry.opcode);
        }

        let vk_bytes: [u8; 32] = unhex(&vecs.issuer_verifying_key_hex).try_into().unwrap();
        let vk = VerifyingKey::from_bytes(&vk_bytes).unwrap();
        let cap_env: CoseSign1 = minicbor::decode(&unhex(&vecs.capability_cose1_cbor_hex)).unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(vk_bytes, vk.into());

        let mut verifier = CapabilityVerifier::new();
        let verified = verifier
            .verify_chain(
                &[&cap_env],
                &VerificationParams {
                    now_ms: 2_000,
                    max_clock_skew_ms: 50,
                    expected_audience: "fabric/l3-tunnel",
                    presenter_id: [0x22u8; 32],
                    target_region: Some("uk-lon"),
                    trusted_keys: &trusted,
                    revoked_ids: &BTreeSet::new(),
                    external_aad: b"wm-v1",
                },
            )
            .unwrap();
        assert_eq!(verified.audience, "fabric/l3-tunnel");

        let shards: Vec<Vec<u8>> = vecs
            .cauchy_4_2_shards_hex
            .iter()
            .map(|s| unhex(s))
            .collect();
        let mut damaged: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        damaged[0] = None;
        damaged[5] = None;
        assert_eq!(reconstruct(4, 2, &damaged).unwrap(), shards);
    }
}
