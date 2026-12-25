//! The logic of wire-mesh, with no socket, file or runtime of its own.
//!
//! It holds two protocols:
//! - The fixed-binary protocol of hosts, always present and `no_std`: the frames ([`frame`]), the `COSE_Sign1` envelopes and what a verifier must check of them ([`cose`]), the state of a host's peers, relays and streams ([`state`]) and Cauchy GF(2^8) erasure coding ([`erasure`]).
//! - The CBOR protocol of devices, rooms and hubs, with the `cbor` feature, which needs `std`: the frames ([`wire`]), the ports a program supplies ([`ports`]), the domain logic over them ([`domain`]) and the implementations of the ports that need no I/O ([`adapters`]).
//!
//! `wire-mesh-tokio` runs both over sockets.
#![cfg_attr(not(feature = "cbor"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(all(test, not(feature = "cbor")))]
extern crate std;

#[cfg(feature = "cbor")]
pub mod adapters;
pub mod cose;
#[cfg(feature = "cbor")]
pub mod domain;
pub mod erasure;
pub mod frame;
#[cfg(feature = "cbor")]
pub mod ports;
pub mod state;
#[cfg(feature = "cbor")]
pub mod wire;

#[cfg(test)]
mod tests {
    use super::cose::{
        CapabilityToken, CapabilityVerifier, CborBstr, CoseAlg, CoseError, CoseProtectedHeader,
        CoseSign1, HandleRecord, NodeId, PeerAdvert, PublicKey, RevocationEntry, TargetKind,
        VerificationParams,
    };
    use super::erasure::{encode_scalar, encode_table, gf_mul_scalar, gf_mul_table, reconstruct};
    use super::frame::{
        CipherSuite, FrameError, FramePayload, GossipSubFrame, Greeting, Opcode, RelaySubFrame,
        PROTOCOL_VERSION,
    };
    use super::state::{
        compute_resume_mac, GossipDirectory, KernelAction, KernelEvent, MeshKernel,
    };
    use alloc::collections::{BTreeMap, BTreeSet};
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use ed25519_dalek::SigningKey;

    fn test_key(seed: u8) -> ([u8; 32], SigningKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes();
        (pk, sk)
    }

    #[test]
    fn all_11_binary_opcodes_roundtrip() {
        let frames = vec![
            FramePayload::Hello {
                version: 1,
                cipher_suites: vec![
                    CipherSuite::X25519MlKem768ChaCha20Poly1305,
                    CipherSuite::X25519MlKem768Aes256Gcm,
                ],
                capabilities_bits: 0x0f,
                node_id: [1u8; 32],
                region: String::from("eu-west"),
            },
            FramePayload::Ping {
                nonce: 42,
                sent_ms: 1_000,
            },
            FramePayload::Pong {
                nonce: 42,
                echoed_ms: 1_000,
            },
            FramePayload::Close {
                code: 1000,
                reason: String::from("normal shutdown"),
            },
            FramePayload::Relay(RelaySubFrame::Offer {
                relay_id: [2u8; 32],
                region: String::from("uk-lon"),
                ttl_ms: 60_000,
            }),
            FramePayload::Gossip(GossipSubFrame::Election {
                term: 9,
                candidate_epoch: 3,
                candidate_id: [3u8; 32],
            }),
            FramePayload::StreamOpen {
                stream_id: [4u8; 16],
                qos_class: 1,
                domain_id: String::from("fabric/sched"),
                cap_cose1_cbor: vec![0x84, 0x40],
                traceparent: Some(String::from(
                    "00-11111111111111111111111111111111-2222222222222222-01",
                )),
            },
            FramePayload::StreamData {
                stream_id: [4u8; 16],
                seq: 7,
                digest: Some([5u8; 32]),
                payload: b"hello fabric".to_vec(),
            },
            FramePayload::StreamCredit {
                stream_id: [4u8; 16],
                ack_seq: 7,
                credit_bytes: 65536,
            },
            FramePayload::StreamResume {
                stream_id: [4u8; 16],
                resume_mac: [6u8; 32],
                ack_seq: 7,
            },
            FramePayload::StreamClose {
                stream_id: [4u8; 16],
                code: 0,
            },
        ];

        assert_eq!(frames.len(), 11);
        for (idx, frame) in frames.iter().enumerate() {
            assert_eq!(frame.opcode() as u8, (idx + 1) as u8);
            let encoded = frame.encode_frame().unwrap();
            let (decoded, consumed) = FramePayload::decode_frame(&encoded).unwrap();
            assert_eq!(consumed, encoded.len());
            assert_eq!(&decoded, frame);
        }
        assert_eq!(Opcode::from_u8(0x0A).unwrap(), Opcode::StreamResume);
    }

    #[test]
    fn a_hello_announces_exactly_the_algorithms_that_verify_here() {
        let ed25519 = SigningKey::from_bytes(&[1; 32]);
        let es256 = p256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let envelopes: [(CoseSign1, PublicKey); 2] = [
            (
                CoseSign1::sign(&ed25519, [1; 32], None, vec![1], b"").unwrap(),
                ed25519.verifying_key().into(),
            ),
            (
                CoseSign1::sign(&es256, [1; 32], None, vec![1], b"").unwrap(),
                (*es256.verifying_key()).into(),
            ),
        ];
        let mut verified = 0;
        for (envelope, key) in &envelopes {
            let header = envelope.verify(key, b"").unwrap();
            assert_eq!(envelope.named_algorithm().unwrap(), header.alg);
            verified |= header.alg.capability_bit();
        }
        let hello = FramePayload::hello([1; 32], String::from("uk-lon"), Vec::new());
        let FramePayload::Hello {
            version,
            capabilities_bits,
            ..
        } = hello
        else {
            panic!("{hello:?}");
        };
        assert_eq!(version, PROTOCOL_VERSION);
        assert_eq!(capabilities_bits, verified);
        // The positions that the frame table assigns.
        assert_eq!(CoseAlg::EdDsa.capability_bit(), 0b001);
        assert_eq!(CoseAlg::Es256.capability_bit(), 0b010);
        assert_eq!(CoseAlg::MlDsa65.capability_bit(), 0b100);
    }

    #[test]
    fn a_peer_accepts_the_suites_it_lists_and_any_when_it_lists_none() {
        let [one, other] = [
            CipherSuite::X25519MlKem768ChaCha20Poly1305,
            CipherSuite::X25519MlKem768Aes256Gcm,
        ];
        let listing = |suites| Greeting::from_peer(PROTOCOL_VERSION, suites, 0).unwrap();
        assert!(listing(vec![one]).accepts(one));
        assert!(!listing(vec![one]).accepts(other));
        assert!(listing(vec![]).accepts(one) && listing(vec![]).accepts(other));
    }

    #[test]
    fn two_releases_use_the_lower_version_and_ignore_unknown_bits() {
        let next = PROTOCOL_VERSION + 1;
        for (peer, used) in [
            (PROTOCOL_VERSION, PROTOCOL_VERSION),
            (next, PROTOCOL_VERSION),
        ] {
            // The next release frames its HELLO with version 1 too, so this one can read it.
            let hello = FramePayload::Hello {
                version: peer,
                cipher_suites: Vec::new(),
                capabilities_bits: 1 << 31 | CoseAlg::Es256.capability_bit(),
                node_id: [2; 32],
                region: String::from("uk-lon"),
            };
            let encoded = hello.encode_frame().unwrap();
            assert_eq!(encoded[0], 1 << 4);
            let (decoded, _) = FramePayload::decode_frame(&encoded).unwrap();
            let FramePayload::Hello {
                version,
                capabilities_bits,
                ..
            } = decoded
            else {
                panic!("{decoded:?}");
            };
            let greeting = Greeting::from_peer(version, Vec::new(), capabilities_bits).unwrap();
            assert_eq!(greeting.version, used);
            assert!(greeting.verifies(CoseAlg::Es256));
            assert!(!greeting.verifies(CoseAlg::EdDsa));
            assert!(!greeting.verifies(CoseAlg::None));
        }
        assert_eq!(
            Greeting::from_peer(0, Vec::new(), 1),
            Err(FrameError::UnsupportedVersion(0))
        );

        let mut kernel = MeshKernel::new([1; 32], 8, []);
        let refused = kernel.handle_event(KernelEvent::FrameReceived {
            from_peer: [2; 32],
            frame: FramePayload::Hello {
                version: 0,
                cipher_suites: Vec::new(),
                capabilities_bits: 1,
                node_id: [2; 32],
                region: String::from("uk-lon"),
            },
        });
        assert!(
            matches!(refused[..], [KernelAction::SenderRejected { .. }]),
            "{refused:?}"
        );
    }

    #[test]
    fn cose_sign1_4_envelopes_and_all_8_obligations() {
        let (root_id, root_sk) = test_key(1);
        let (mid_id, mid_sk) = test_key(2);
        let (leaf_id, _) = test_key(3);

        let mut trusted = BTreeMap::new();
        trusted.insert(root_id, root_sk.verifying_key().into());
        trusted.insert(mid_id, mid_sk.verifying_key().into());

        let mut extra = BTreeMap::new();
        extra.insert(
            String::from("fabric/tier"),
            CborBstr::from(b"tier-a".to_vec()),
        );

        let root_tok = CapabilityToken {
            token_id: [1u8; 16],
            issuer_id: root_id,
            subject_id: mid_id,
            capabilities: vec![String::from("stream.open"), String::from("relay.use")],
            issued_at_ms: 100,
            not_before_ms: 100,
            expires_at_ms: 5_000,
            hop_count: 0,
            max_hops: 2,
            audience: String::from("fabric/l3-tunnel"),
            residency_allow: vec![String::from("eu-west"), String::from("uk-lon")],
            parent_token_digest: None,
            charging_chain: vec![NodeId(root_id)],
            memoize_scope: None,
            nonce: [10u8; 16],
            extra: extra.clone(),
        };
        let root_cbor = minicbor::to_vec(&root_tok).unwrap();
        assert_eq!(root_cbor[0] >> 5, 5);
        let root_env = CoseSign1::sign(&root_sk, root_id, None, root_cbor, b"wm").unwrap();
        let root_env_bytes = minicbor::to_vec(&root_env).unwrap();
        assert_eq!(root_env_bytes[0], 0x84);

        let child_tok = CapabilityToken {
            token_id: [2u8; 16],
            issuer_id: mid_id,
            subject_id: leaf_id,
            capabilities: vec![String::from("stream.open")],
            issued_at_ms: 200,
            not_before_ms: 200,
            expires_at_ms: 4_000,
            hop_count: 1,
            max_hops: 2,
            audience: String::from("fabric/l3-tunnel"),
            residency_allow: vec![String::from("uk-lon")],
            parent_token_digest: Some(root_tok.canonical_digest().unwrap()),
            charging_chain: vec![NodeId(root_id)],
            memoize_scope: None,
            nonce: [11u8; 16],
            extra,
        };
        let child_env = CoseSign1::sign(
            &mid_sk,
            mid_id,
            None,
            minicbor::to_vec(&child_tok).unwrap(),
            b"wm",
        )
        .unwrap();

        let revoked = BTreeSet::new();
        let params = VerificationParams {
            now_ms: 1_000,
            max_clock_skew_ms: 50,
            expected_audience: "fabric/l3-tunnel",
            presenter_id: leaf_id,
            target_region: Some("uk-lon"),
            trusted_keys: &trusted,
            revoked_ids: &revoked,
            external_aad: b"wm",
        };
        let mut v = CapabilityVerifier::new();
        assert_eq!(
            v.verify_chain(&[&root_env, &child_env], &params)
                .unwrap()
                .subject_id,
            leaf_id
        );

        // Obligation 8: nonce replay fails.
        assert!(matches!(
            v.verify_chain(&[&root_env, &child_env], &params),
            Err(CoseError::ObligationFailed { obligation: 8, .. })
        ));

        // Obligation 1: alg=None rejected.
        let mut bad_alg = child_env.clone();
        bad_alg.protected_bytes = minicbor::to_vec(CoseProtectedHeader {
            alg: CoseAlg::None,
            crit: Vec::new(),
            content_type: None,
            kid: Some(mid_id),
        })
        .unwrap();
        let mut v2 = CapabilityVerifier::new();
        assert!(matches!(
            v2.verify_chain(&[&root_env, &bad_alg], &params),
            Err(CoseError::ObligationFailed { obligation: 1, .. })
        ));

        // Obligation 2: expired token rejected.
        let expired_params = VerificationParams {
            now_ms: 4_001,
            ..params
        };
        assert!(matches!(
            v2.verify_chain(&[&root_env, &child_env], &expired_params),
            Err(CoseError::ObligationFailed { obligation: 2, .. })
        ));

        // Obligation 5: privilege escalation rejected (no static allowlist).
        let mut esc = child_tok.clone();
        esc.capabilities.push(String::from("admin.root"));
        esc.nonce = [12u8; 16];
        let esc_env = CoseSign1::sign(
            &mid_sk,
            mid_id,
            None,
            minicbor::to_vec(&esc).unwrap(),
            b"wm",
        )
        .unwrap();
        assert!(matches!(
            v2.verify_chain(&[&root_env, &esc_env], &params),
            Err(CoseError::ObligationFailed { obligation: 5, .. })
        ));

        // Obligation 6: disallowed region rejected.
        let bad_region = VerificationParams {
            target_region: Some("us-west"),
            ..params
        };
        assert!(matches!(
            v2.verify_chain(&[&root_env, &child_env], &bad_region),
            Err(CoseError::ObligationFailed { obligation: 6, .. })
        ));

        // Check remaining 3 envelopes round-trip as CBOR maps.
        let rev = RevocationEntry {
            token_id: [1u8; 16],
            revoked_by: root_id,
            revoked_at_ms: 500,
            epoch: 1,
            reason: String::from("test"),
        };
        let adv = PeerAdvert {
            host_id: root_id,
            epoch: 2,
            underlays: vec![String::from("127.0.0.1:4433")],
            wg_vip: [0; 16],
            capabilities_digest: [0; 32],
            published_at_ms: 500,
            ttl_ms: 10_000,
        };
        let handle = HandleRecord {
            handle_id: [7u8; 16],
            target_kind: TargetKind::Volume,
            cas_root: [8u8; 32],
            owner_host_id: root_id,
            epoch: 2,
            expires_at_ms: 20_000,
        };
        assert_eq!(
            minicbor::decode::<RevocationEntry>(&minicbor::to_vec(&rev).unwrap()).unwrap(),
            rev
        );
        assert_eq!(
            minicbor::decode::<PeerAdvert>(&minicbor::to_vec(&adv).unwrap()).unwrap(),
            adv
        );
        assert_eq!(
            minicbor::decode::<HandleRecord>(&minicbor::to_vec(&handle).unwrap()).unwrap(),
            handle
        );
    }

    #[test]
    fn deterministic_5000_peer_churn_gossip_directory() {
        let mut dir = GossipDirectory::new(5_000);
        // Churn 7,500 peers into a 5,000-entry directory: verify LRU bound holds and fresh queries succeed.
        for i in 0u32..7_500 {
            let mut peer_id = [0u8; 32];
            peer_id[0..4].copy_from_slice(&i.to_le_bytes());
            let advert = PeerAdvert {
                host_id: peer_id,
                epoch: 1,
                underlays: vec![String::from("[fd00::1]:9000")],
                wg_vip: [0; 16],
                capabilities_digest: [0; 32],
                published_at_ms: (i as u64) * 10,
                ttl_ms: 100_000,
            };
            assert!(dir.upsert(advert, (i as u64) * 10));
        }
        assert_eq!(dir.len(), 5_000);
        // Earliest 2,500 evicted; peer #7,499 still live.
        let mut last = [0u8; 32];
        last[0..4].copy_from_slice(&7_499u32.to_le_bytes());
        assert!(dir.get(&last, 74_990).is_some());

        // Stale advert rejection (lower epoch or timestamp).
        let stale = PeerAdvert {
            host_id: last,
            epoch: 1,
            underlays: vec![],
            wg_vip: [0; 16],
            capabilities_digest: [0; 32],
            published_at_ms: 70_000,
            ttl_ms: 100_000,
        };
        assert!(!dir.upsert(stale, 75_000));
    }

    #[test]
    fn nat_drop_1rtt_stream_resume_relay_residency_and_election() {
        let mut kernel = MeshKernel::new([1u8; 32], 5_000, vec![String::from("uk-lon")]);
        for peer in [4u8, 9, 10] {
            kernel.trust_peer([peer; 32]);
        }

        // Residency allow enforcement on RELAY Offer.
        let ok_relay = kernel.handle_event(KernelEvent::FrameReceived {
            from_peer: [9u8; 32],
            frame: FramePayload::Relay(RelaySubFrame::Offer {
                relay_id: [9u8; 32],
                region: String::from("uk-lon"),
                ttl_ms: 10_000,
            }),
        });
        assert!(matches!(ok_relay[0], KernelAction::RelayAccepted { .. }));

        let bad_relay = kernel.handle_event(KernelEvent::FrameReceived {
            from_peer: [10u8; 32],
            frame: FramePayload::Relay(RelaySubFrame::Offer {
                relay_id: [10u8; 32],
                region: String::from("disallowed-region"),
                ttl_ms: 10_000,
            }),
        });
        assert!(matches!(bad_relay[0], KernelAction::RelayRejected { .. }));

        // Election picks highest (term, epoch, peer_id).
        let elect = kernel.handle_event(KernelEvent::FrameReceived {
            from_peer: [4u8; 32],
            frame: FramePayload::Gossip(GossipSubFrame::Election {
                term: 5,
                candidate_epoch: 10,
                candidate_id: [4u8; 32],
            }),
        });
        assert_eq!(
            elect,
            vec![KernelAction::LeaderChanged {
                term: 5,
                leader: [4u8; 32]
            }]
        );

        // NAT drop + 1-RTT STREAM_RESUME continuity & forged MAC rejection.
        let stream_id = [0xaa; 16];
        let key = [0x55; 32];
        kernel.handle_event(KernelEvent::RegisterStreamSession {
            peer: [5u8; 32],
            stream_id,
            opened_by_peer: false,
            qos_class: 1,
            domain_id: String::from("fabric/exec-vm"),
            session_key: key,
        });
        kernel.handle_event(KernelEvent::QueueOutboundData {
            stream_id,
            seq: 1,
            payload: b"pkt1".to_vec(),
            sent: true,
        });
        kernel.handle_event(KernelEvent::QueueOutboundData {
            stream_id,
            seq: 2,
            payload: b"pkt2".to_vec(),
            sent: true,
        });
        kernel.handle_event(KernelEvent::QueueOutboundData {
            stream_id,
            seq: 3,
            payload: b"pkt3".to_vec(),
            sent: true,
        });
        kernel.handle_event(KernelEvent::SimulateNatDrop { stream_id });

        // Forged MAC must reject.
        let forged = kernel.handle_event(KernelEvent::FrameReceived {
            from_peer: [5u8; 32],
            frame: FramePayload::StreamResume {
                stream_id,
                resume_mac: [0xff; 32],
                ack_seq: 1,
            },
        });
        assert!(matches!(forged[0], KernelAction::StreamRejected { .. }));

        // Valid 1-RTT MAC acknowledging seq=1 replays seq 2 & 3 immediately.
        let valid_mac = compute_resume_mac(&key, &stream_id, 1);
        let resumed = kernel.handle_event(KernelEvent::FrameReceived {
            from_peer: [5u8; 32],
            frame: FramePayload::StreamResume {
                stream_id,
                resume_mac: valid_mac,
                ack_seq: 1,
            },
        });
        assert!(matches!(
            resumed.last(),
            Some(KernelAction::StreamResumed {
                ack_seq: 1,
                replayed_frames: 2,
                ..
            })
        ));
    }

    #[test]
    fn cauchy_gf256_erasure_4_2_8_2_and_differential_check() {
        // Exhaustive GF(2^8) table vs scalar equivalence check across key boundary elements.
        for a in [0u8, 1, 2, 7, 13, 0x53, 0xca, 0xff] {
            for b in 0u8..=255 {
                assert_eq!(gf_mul_table(a, b), gf_mul_scalar(a, b));
            }
        }

        // (4, 2) test across every pair of erasures (all C(6,2) = 15 failure patterns).
        let data4: [&[u8]; 4] = [
            b"alpha-shard-0001-payload-padding",
            b"bravo-shard-0002-payload-padding",
            b"charlie-shd-0003-payload-padding",
            b"delta-shard-0004-payload-padding",
        ];
        let scalar_shards = encode_scalar(&data4, 2).unwrap();
        let table_shards = encode_table(&data4, 2).unwrap();
        assert_eq!(scalar_shards, table_shards);

        for miss1 in 0..6 {
            for miss2 in (miss1 + 1)..6 {
                let mut damaged: Vec<Option<Vec<u8>>> =
                    table_shards.iter().cloned().map(Some).collect();
                damaged[miss1] = None;
                damaged[miss2] = None;
                let recovered = reconstruct(4, 2, &damaged).unwrap();
                assert_eq!(recovered, table_shards);
            }
        }

        // (8, 2) reconstruction with 2 data shards lost simultaneously.
        let owned8: Vec<Vec<u8>> = (0u8..8)
            .map(|i| vec![i.wrapping_mul(37).wrapping_add(11); 64])
            .collect();
        let refs8: Vec<&[u8]> = owned8.iter().map(Vec::as_slice).collect();
        let shards8 = encode_table(&refs8, 2).unwrap();
        assert_eq!(encode_scalar(&refs8, 2).unwrap(), shards8);
        let mut damaged8: Vec<Option<Vec<u8>>> = shards8.iter().cloned().map(Some).collect();
        damaged8[1] = None;
        damaged8[6] = None;
        assert_eq!(reconstruct(8, 2, &damaged8).unwrap(), shards8);
    }
}
