#![forbid(unsafe_code)]
//! Pure-Rust workspace tooling for `ExaDev/wire-mesh`:
//! - `emit-vectors`: emits `conformance/kernel-vectors.json`
//! - `check-pure-rust`: rejects `.c`, `.h`, `.ts`, `.js`, `.py`, `.sh`, `.cddl`, `.udl`, etc. in git/workspace
//! - `emit-c-header`: generates `rust/target/bindings/wire_mesh.h` via `cbindgen`

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use wire_mesh_kernel::cose::{
    CapabilityToken, CborBstr, CoseSign1, HandleRecord, PeerAdvert, RevocationEntry,
};
use wire_mesh_kernel::erasure::encode_table;
use wire_mesh_kernel::frame::{
    CipherSuite, FramePayload, GossipSubFrame, RelaySubFrame,
};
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
    /// Emit C header into rust/target/bindings/wire_mesh.h using cbindgen.
    EmitCHeader,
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
    pub peer_advert_cbor_hex: String,
    pub revocation_cbor_hex: String,
    pub handle_record_cbor_hex: String,
    pub stream_resume_mac_hex: String,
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

fn emit_vectors(root: &Path) -> Result<(), String> {
    let out_dir = root.join("conformance");
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;

    let issuer_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let issuer_id = issuer_sk.verifying_key().to_bytes();
    let subject_id = [0x22u8; 32];

    let mut ext = BTreeMap::new();
    ext.insert(String::from("fabric/domain"), CborBstr::from(b"sched".to_vec()));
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
        nonce: [0x44u8; 16],
        ext: ext.clone(),
    };
    let cap_env = CoseSign1::sign_ed25519(
        &issuer_sk,
        issuer_id,
        Some("application/wire-mesh-cap+cbor"),
        minicbor::to_vec(&cap).map_err(|e| e.to_string())?,
        b"wm-v1",
    )
    .map_err(|e| e.to_string())?;
    let cap_bytes = minicbor::to_vec(&cap_env).map_err(|e| e.to_string())?;

    let advert = PeerAdvert {
        peer_id: issuer_id,
        epoch: 4,
        addrs: vec![String::from("[fd00::1]:9443")],
        residency_regions: vec![String::from("uk-lon")],
        published_at_ms: 2_000,
        ttl_ms: 30_000,
        ext,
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
        domain_id: String::from("fabric/lease-fs"),
        root_hash: [0x88u8; 32],
        owner_peer_id: issuer_id,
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
        FramePayload::Ping { nonce: 1, sent_ms: 100 },
        FramePayload::Pong { nonce: 1, echoed_ms: 100 },
        FramePayload::Close { code: 0, reason: String::from("ok") },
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
            traceparent: Some(String::from("00-11111111111111111111111111111111-2222222222222222-01")),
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
        peer_advert_cbor_hex: hex(&minicbor::to_vec(&advert).map_err(|e| e.to_string())?),
        revocation_cbor_hex: hex(&minicbor::to_vec(&revocation).map_err(|e| e.to_string())?),
        handle_record_cbor_hex: hex(&minicbor::to_vec(&handle).map_err(|e| e.to_string())?),
        stream_resume_mac_hex: hex(&resume_mac),
        cauchy_4_2_shards_hex: shards.iter().map(|s| hex(s)).collect(),
    };

    let out_file = out_dir.join("kernel-vectors.json");
    fs::write(
        &out_file,
        serde_json::to_string_pretty(&vectors).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;
    println!("Emitted {}", out_file.display());
    Ok(())
}

fn check_pure_rust(root: &Path) -> Result<(), Vec<String>> {
    const FORBIDDEN: &[&str] = &[
        "c", "h", "cc", "cpp", "cxx", "hpp", "ts", "tsx", "js", "mjs", "cjs", "py", "go",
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

fn emit_c_header(root: &Path) -> Result<PathBuf, String> {
    let rust_root = root.join("rust");
    let bindings_crate = rust_root.join("crates/wire-mesh-bindings");
    let out_dir = rust_root.join("target/bindings");
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let out_header = out_dir.join("wire_mesh.h");

    let cfg = cbindgen::Config {
        language: cbindgen::Language::C,
        include_guard: Some(String::from("WIRE_MESH_H")),
        autogen_warning: Some(String::from(
            "/* Generated by ExaDev/wire-mesh xtask emit-c-header via cbindgen. Do not commit. */",
        )),
        ..Default::default()
    };

    cbindgen::Builder::new()
        .with_crate(&bindings_crate)
        .with_config(cfg)
        .generate()
        .map_err(|e| format!("cbindgen failed: {e:?}"))?
        .write_to_file(&out_header);

    println!("Generated {}", out_header.display());
    Ok(out_header)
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
        Command::EmitCHeader => match emit_c_header(&root) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("emit-c-header failed: {e}");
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
    fn kernel_golden_vectors_and_pure_rust_guard_pass() {
        let root = repo_root();
        assert_eq!(check_pure_rust(&root), Ok(()));

        let path = root.join("conformance/kernel-vectors.json");
        if !path.exists() {
            emit_vectors(&root).unwrap();
        }
        let vecs: KernelGoldenVectors =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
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
        trusted.insert(vk_bytes, vk);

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

        let shards: Vec<Vec<u8>> = vecs.cauchy_4_2_shards_hex.iter().map(|s| unhex(s)).collect();
        let mut damaged: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        damaged[0] = None;
        damaged[5] = None;
        assert_eq!(reconstruct(4, 2, &damaged).unwrap(), shards);
    }
}
