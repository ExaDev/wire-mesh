//! The rotation drill of `conformance/spec/key-rotation.md`: the primary holder of an issuing key is removed, the key is restored from its recovery copy, retired and replaced, with nothing but signed records passed to the verifier. Every key is made here and thrown away.
#![cfg(feature = "cbor")]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::cose::{
    CapabilityToken, CapabilityVerifier, CoseSign1 as KernelSign1, PublicKey, VerificationParams,
};
use wire_mesh_kernel::domain::mint::{
    mint_capability_token, mint_key_retirement, mint_revocation_entry, MintCapabilityToken,
};
use wire_mesh_kernel::domain::tokens::{verify_capability_token, TokenRejection, TokenVerdict};
use wire_mesh_kernel::domain::{RevocationStore, RevocationView};
use wire_mesh_kernel::ports::{Clock, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};

const NOW: u64 = 1_893_456_000_000;
const LATER: u64 = NOW + 3_600_000;

struct FixedClock;

impl Clock for FixedClock {
    fn now_unix_ms(&self) -> u64 {
        NOW
    }
}

/// A token `issuer` mints for `bearer`, one hop narrower than `parent` when there is one.
async fn token(
    issuer: &NodeIdentity,
    bearer: &NodeIdentity,
    id: u8,
    parent: Option<&CoseSign1>,
) -> CoseSign1 {
    mint_capability_token(MintCapabilityToken {
        identity: issuer,
        clock: &FixedClock,
        token_id: vec![id; 16],
        bearer: *bearer.device_id(),
        capability: CapabilityVerb("exec:pty".to_owned()),
        scope: CapabilityScope {
            kind: "folder".to_owned(),
            path: None,
        },
        expires: LATER,
        not_before: None,
        delegations_remaining: Some(if parent.is_some() { 0 } else { 1 }),
        parent,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .expect("mint")
}

/// A verifier that keeps no connection to anyone: the issuers its owner told it to accept, and the revocations it has been handed.
async fn accepts(
    verifier: &NodeIdentity,
    trusted: &BTreeSet<DeviceId>,
    revocations: &RevocationStore,
    presented: &CoseSign1,
) -> Result<(), String> {
    match verify_capability_token(verifier, &FixedClock, revocations, presented, None).await {
        TokenVerdict::Valid { root_issuer, .. } if trusted.contains(&root_issuer) => Ok(()),
        TokenVerdict::Valid { .. } => Err("untrusted issuer".to_owned()),
        TokenVerdict::Invalid(TokenRejection::Revoked { .. }) => Err("revoked".to_owned()),
        TokenVerdict::Invalid(other) => Err(other.to_string()),
    }
}

async fn drill(primary: NodeIdentity) {
    let bearer = NodeIdentity::generate_ed25519();
    let delegate = NodeIdentity::generate_ed25519();
    let verifier = NodeIdentity::generate_ed25519();
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let revocations = RevocationStore::load(Arc::clone(&storage), &verifier)
        .await
        .expect("load");
    let old_id = *primary.device_id();
    let mut trusted = BTreeSet::from([old_id]);

    // Normal running: the primary holder issues. The recovery copy is made once and put away.
    let before = token(&primary, &bearer, 1, None).await;
    let passed_on = token(&bearer, &delegate, 2, Some(&before)).await;
    let recovery = primary.recovery_copy();
    for presented in [&before, &passed_on] {
        assert_eq!(
            accepts(&verifier, &trusted, &revocations, presented).await,
            Ok(())
        );
    }

    // The primary holder is gone. The copy is the second holder, and can still issue.
    drop(primary);
    let restored =
        NodeIdentity::from_recovery_copy(recovery.expose_secret()).expect("the copy restores");
    assert_eq!(*restored.device_id(), old_id);
    let from_copy = token(&restored, &bearer, 3, None).await;
    assert_eq!(
        accepts(&verifier, &trusted, &revocations, &from_copy).await,
        Ok(())
    );

    // Rotation: a new key, the old one retired by itself, and the verifier's owner told of both.
    let successor = NodeIdentity::generate_ed25519();
    let retirement = mint_key_retirement(&restored, NOW).await.expect("retire");
    revocations
        .admit_and_persist(&verifier, retirement)
        .await
        .expect("a retirement verifies by itself");
    trusted.insert(*successor.device_id());

    let after = token(&successor, &bearer, 4, None).await;
    let minted_later = token(&restored, &bearer, 5, None).await;
    let reloaded = RevocationStore::load(storage, &verifier)
        .await
        .expect("reload");
    for revocations in [&revocations, &reloaded] {
        assert_eq!(
            accepts(&verifier, &trusted, revocations, &after).await,
            Ok(())
        );
        for refused in [&before, &passed_on, &from_copy, &minted_later] {
            assert_eq!(
                accepts(&verifier, &trusted, revocations, refused).await,
                Err("revoked".to_owned()),
                "a token of the retired key was accepted"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_ed25519_key_is_rotated_with_the_primary_holder_removed() {
    drill(NodeIdentity::generate_ed25519()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_es256_key_is_rotated_with_the_primary_holder_removed() {
    drill(NodeIdentity::generate_es256()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn only_a_key_itself_retires_it() {
    let issuer = NodeIdentity::generate_ed25519();
    let other = NodeIdentity::generate_ed25519();
    let presented = token(&issuer, &other, 1, None).await;
    let mut view = RevocationView::new();
    let forged = mint_revocation_entry(&other, issuer.device_id().as_bytes().to_vec(), NOW)
        .await
        .expect("mint");
    view.verify_and_insert(&forged, &other)
        .await
        .expect("insert");
    let verdict = verify_capability_token(&other, &FixedClock, &view, &presented, None).await;
    assert!(verdict.is_valid(), "{verdict:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_damaged_recovery_copy_is_refused_without_repeating_it() {
    let issuer = NodeIdentity::generate_ed25519();
    let copy = issuer.recovery_copy();
    let text = copy.expose_secret();
    let last = text.chars().last().expect("not empty");
    let mistyped = format!(
        "{}{}",
        &text[..text.len() - 1],
        if last == '0' { '1' } else { '0' }
    );
    for damaged in [
        mistyped.as_str(),
        &text[..text.len() - 2],
        &text.replace("ed25519", "es256"),
        "wire-mesh-key:1:",
        "",
    ] {
        let Err(error) = NodeIdentity::from_recovery_copy(damaged) else {
            panic!("a damaged copy was restored");
        };
        assert!(!error.to_string().contains(&text[text.len() - 64..]));
    }
    assert!(NodeIdentity::from_recovery_copy(&format!("  {text}\n")).is_ok());
}

/// The fixed-binary tokens of hosts (`kernel-vectors.json`) are verified against the keys the verifier is given, so rotating there is replacing the entry.
#[test]
fn a_host_token_of_a_key_no_longer_trusted_is_refused() {
    const AAD: &[u8] = b"wm";
    let holder = [7u8; 32];
    let issue = |key: &NodeIdentity, id: u8| {
        let signing = ed25519_dalek::SigningKey::from_bytes(&key.export_secret());
        let issuer = key.device_id().0;
        let claims = CapabilityToken {
            token_id: [id; 16],
            issuer_id: issuer,
            subject_id: holder,
            capabilities: Vec::new(),
            issued_at_ms: 0,
            not_before_ms: 0,
            expires_at_ms: 100,
            hop_count: 0,
            max_hops: 1,
            audience: "core/data".to_owned(),
            residency_allow: Vec::new(),
            parent_token_digest: None,
            charging_chain: Vec::new(),
            memoize_scope: None,
            nonce: [id; 16],
            extra: BTreeMap::new(),
        };
        let payload = minicbor::to_vec(&claims).expect("encode");
        let signed = KernelSign1::sign(&signing, issuer, None, payload, AAD).expect("sign");
        (issuer, PublicKey::Ed25519(signing.verifying_key()), signed)
    };
    let accepts = |trusted: &BTreeMap<[u8; 32], PublicKey>, token: &KernelSign1| {
        CapabilityVerifier::new()
            .verify_chain(
                &[token],
                &VerificationParams {
                    now_ms: 1,
                    max_clock_skew_ms: 0,
                    expected_audience: "core/data",
                    presenter_id: holder,
                    target_region: None,
                    trusted_keys: trusted,
                    revoked_ids: &BTreeSet::new(),
                    external_aad: AAD,
                },
            )
            .is_ok()
    };

    let primary = NodeIdentity::generate_ed25519();
    let recovery = primary.recovery_copy();
    let (old_id, old_key, before) = issue(&primary, 1);
    drop(primary);
    let restored = NodeIdentity::from_recovery_copy(recovery.expose_secret()).expect("restores");
    let (_, _, from_copy) = issue(&restored, 2);
    let mut trusted = BTreeMap::from([(old_id, old_key)]);
    assert!(accepts(&trusted, &before) && accepts(&trusted, &from_copy));

    let successor = NodeIdentity::generate_ed25519();
    let (new_id, new_key, after) = issue(&successor, 3);
    trusted.remove(&old_id);
    trusted.insert(new_id, new_key);
    assert!(accepts(&trusted, &after));
    assert!(!accepts(&trusted, &before) && !accepts(&trusted, &from_copy));
}
