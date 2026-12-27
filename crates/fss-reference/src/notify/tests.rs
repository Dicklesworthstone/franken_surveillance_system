#![forbid(unsafe_code)]
//! Unit tests for pure-Rust RFC 7748 X25519, RFC 8032 Ed25519, X.509 v3 verification,
//! RFC 8446 TLS 1.3 handshake/AEAD, webhook HMAC signing, disclosure profiles, and escalation.

mod escalation_binding;

use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

use fss_core::{
    ContentDigest, EffectJournal, EffectState, EventId, IdempotencyKey, ObligationId, OperationId,
    TimestampNs,
};
use fss_vault::LabEntropy;

use super::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey, Sha512Hasher};
use super::escalation::{
    EscalationPolicy, EscalationReason, prepare_escalation, prepare_notification_effect,
};
use super::tls13::Tls13Stream;
use super::webhook::{
    HttpsWebhookTarget, ValidatedHttpsUrl, build_webhook_json_body, compute_webhook_signature,
    verify_webhook_signature,
};
use super::x509::{
    CertBuilderParams, ERR_NOTIFY_TLS_CERT_001, TlsTrustPolicy, build_ed25519_x509_der,
    encode_cert_pem, parse_x509_der, verify_certificate_chain,
};
use super::x25519::{X25519_BASEPOINT, X25519PublicKey, X25519SecretKey, x25519_raw};
use super::{
    DisclosureProfile, ERR_NOTIFY_DISCLOSURE_001, ERR_NOTIFY_ESCALATION_001,
    ERR_NOTIFY_PLAINTEXT_REFUSED_001, H3VisualAttachment, NotifyEventMetadata, NotifyPayload,
    encode_hex_lower,
};

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    assert_eq!(hex.len() % 2, 0);
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(s, 16)?);
    }
    Ok(out)
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let v = decode_hex(hex)?;
    let mut out = [0_u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

#[test]
fn x25519_matches_rfc7748_standard_and_iterated_vectors() -> Result<(), Box<dyn std::error::Error>>
{
    // RFC 7748 §5.2 Vector 1
    let k1 = decode_hex_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")?;
    let u1 = decode_hex_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")?;
    assert_eq!(
        encode_hex_lower(&x25519_raw(&k1, &u1)),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    );

    // RFC 7748 §5.2 Vector 2
    let k2 = decode_hex_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")?;
    let u2 = decode_hex_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")?;
    assert_eq!(
        encode_hex_lower(&x25519_raw(&k2, &u2)),
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    );

    // RFC 7748 §5.2 Iterated 1 and 1,000 times
    let mut k = X25519_BASEPOINT;
    let mut u = X25519_BASEPOINT;
    for iter in 1..=1000 {
        let next = x25519_raw(&k, &u);
        u = k;
        k = next;
        if iter == 1 {
            assert_eq!(
                encode_hex_lower(&k),
                "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
            );
        }
    }
    assert_eq!(
        encode_hex_lower(&k),
        "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
    );

    // RFC 7748 §6.1 Alice / Bob DH exchange
    let alice_sk = X25519SecretKey::from_bytes(decode_hex_32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    )?);
    let bob_sk = X25519SecretKey::from_bytes(decode_hex_32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    )?);
    let alice_pk = alice_sk.public_key();
    let bob_pk = bob_sk.public_key();
    assert_eq!(
        encode_hex_lower(alice_pk.as_bytes()),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        encode_hex_lower(bob_pk.as_bytes()),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    let shared_a = alice_sk.diffie_hellman(&bob_pk)?;
    let shared_b = bob_sk.diffie_hellman(&alice_pk)?;
    assert_eq!(*shared_a, *shared_b);
    assert_eq!(
        encode_hex_lower(&*shared_a),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );

    // Reject low-order all-zero public point
    assert!(
        alice_sk
            .diffie_hellman(&X25519PublicKey([0_u8; 32]))
            .is_err()
    );
    assert_eq!(format!("{alice_sk:?}"), "X25519SecretKey([REDACTED])");
    Ok(())
}

#[test]
fn sha512_and_ed25519_match_rfc8032_test_vectors() -> Result<(), Box<dyn std::error::Error>> {
    // FIPS 180-4 SHA-512("abc")
    assert_eq!(
        encode_hex_lower(&Sha512Hasher::digest(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    // RFC 8032 §7.1 Test Vector 1 (empty message)
    let sk1 = Ed25519SigningKey::from_seed(decode_hex_32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )?);
    let vk1 = sk1.verifying_key();
    assert_eq!(
        encode_hex_lower(vk1.as_bytes()),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let sig1 = sk1.sign(b"");
    assert_eq!(
        encode_hex_lower(&sig1),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    vk1.verify(b"", &sig1)?;

    // RFC 8032 §7.1 Test Vector 2 ([0x72])
    let sk2 = Ed25519SigningKey::from_seed(decode_hex_32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    )?);
    let vk2 = sk2.verifying_key();
    assert_eq!(
        encode_hex_lower(vk2.as_bytes()),
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    );
    let sig2 = sk2.sign(&[0x72]);
    assert_eq!(
        encode_hex_lower(&sig2),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    );
    vk2.verify(&[0x72], &sig2)?;

    // RFC 8032 §7.1 Test Vector 3 ([0xaf, 0x82])
    let sk3 = Ed25519SigningKey::from_seed(decode_hex_32(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    )?);
    let vk3 = sk3.verifying_key();
    assert_eq!(
        encode_hex_lower(vk3.as_bytes()),
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
    );
    let sig3 = sk3.sign(&[0xaf, 0x82]);
    assert_eq!(
        encode_hex_lower(&sig3),
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    );
    vk3.verify(&[0xaf, 0x82], &sig3)?;

    // Tampered message & non-canonical S >= L refused
    assert!(vk3.verify(&[0xaf, 0x83], &sig3).is_err());
    let mut bad_s = sig3;
    bad_s[63] = 0xff;
    assert!(vk3.verify(&[0xaf, 0x82], &bad_s).is_err());
    assert!(Ed25519VerifyingKey::from_bytes([0xff; 32]).is_err());
    assert!(format!("{sk1:?}").contains("[REDACTED]"));
    Ok(())
}

#[test]
fn x509_chain_pem_pin_hostname_and_expiry_verification() -> Result<(), Box<dyn std::error::Error>> {
    let ca_sk = Ed25519SigningKey::from_seed([0x11; 32]);
    let leaf_sk = Ed25519SigningKey::from_seed([0x22; 32]);
    let rogue_sk = Ed25519SigningKey::from_seed([0x33; 32]);

    let ca_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 1,
            issuer_cn: "FSS Test Root CA",
            subject_cn: "FSS Test Root CA",
            san_dns: &[],
            san_ips: &[],
            not_before_unix_s: 1_700_000_000,
            not_after_unix_s: 1_900_000_000,
            is_ca: true,
        },
        &ca_sk.verifying_key(),
        &ca_sk,
    );
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 2,
            issuer_cn: "FSS Test Root CA",
            subject_cn: "hooks.fss.test",
            san_dns: &["hooks.fss.test", "*.relay.fss.test"],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            not_before_unix_s: 1_700_000_000,
            not_after_unix_s: 1_800_000_000,
            is_ca: false,
        },
        &leaf_sk.verifying_key(),
        &ca_sk,
    );
    let parsed_leaf = parse_x509_der(&leaf_der)?;
    let pem = encode_cert_pem(&ca_der);
    let trust = TlsTrustPolicy::from_pem_bundle(&pem)?;
    let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);

    // Exact DNS, single-label wildcard DNS, and IP SAN all pass
    let verified = verify_certificate_chain(
        std::slice::from_ref(&leaf_der),
        &trust,
        "hooks.fss.test",
        now,
    )?;
    assert_eq!(verified.leaf_spki_sha256, parsed_leaf.spki_sha256);
    verify_certificate_chain(
        std::slice::from_ref(&leaf_der),
        &trust,
        "eu.relay.fss.test",
        now,
    )?;
    verify_certificate_chain(std::slice::from_ref(&leaf_der), &trust, "127.0.0.1", now)?;

    // Leaf SPKI pin trust policy passes without CA bundle
    let pin_trust = TlsTrustPolicy::from_pinned_leaf_spki(parsed_leaf.spki_sha256);
    verify_certificate_chain(
        std::slice::from_ref(&leaf_der),
        &pin_trust,
        "hooks.fss.test",
        now,
    )?;

    // Multi-level wildcard or wrong host refused
    let err = verify_certificate_chain(
        std::slice::from_ref(&leaf_der),
        &trust,
        "a.b.relay.fss.test",
        now,
    );
    assert!(err.is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001));
    let err = verify_certificate_chain(
        std::slice::from_ref(&leaf_der),
        &trust,
        "evil.fss.test",
        now,
    );
    assert!(err.is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001));

    // Expired & not-yet-valid refused
    let expired = TimestampNs(1_850_000_000_i128 * 1_000_000_000);
    let err = verify_certificate_chain(
        std::slice::from_ref(&leaf_der),
        &trust,
        "hooks.fss.test",
        expired,
    );
    assert!(err.is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001));

    // Forged / untrusted CA refused
    let forged_leaf = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 9,
            issuer_cn: "FSS Test Root CA",
            subject_cn: "hooks.fss.test",
            san_dns: &["hooks.fss.test"],
            san_ips: &[],
            not_before_unix_s: 1_700_000_000,
            not_after_unix_s: 1_800_000_000,
            is_ca: false,
        },
        &leaf_sk.verifying_key(),
        &rogue_sk,
    );
    let err = verify_certificate_chain(&[forged_leaf], &trust, "hooks.fss.test", now);
    assert!(err.is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001));
    Ok(())
}

#[test]
fn tls13_loopback_handshake_and_application_data_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let ca_sk = Ed25519SigningKey::from_seed([0x41; 32]);
    let leaf_sk = Ed25519SigningKey::from_seed([0x42; 32]);
    let ca_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 10,
            issuer_cn: "Loopback CA",
            subject_cn: "Loopback CA",
            san_dns: &[],
            san_ips: &[],
            not_before_unix_s: 1_700_000_000,
            not_after_unix_s: 1_900_000_000,
            is_ca: true,
        },
        &ca_sk.verifying_key(),
        &ca_sk,
    );
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 11,
            issuer_cn: "Loopback CA",
            subject_cn: "tls.fss.local",
            san_dns: &["tls.fss.local"],
            san_ips: &[],
            not_before_unix_s: 1_700_000_000,
            not_after_unix_s: 1_900_000_000,
            is_ca: false,
        },
        &leaf_sk.verifying_key(),
        &ca_sk,
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);

    std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
        let server_chain = vec![leaf_der.clone()];
        let server_key = leaf_sk.clone();
        let handle = scope.spawn(move || -> Result<Vec<u8>, String> {
            let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
            let mut srv_entropy = LabEntropy::from_seed([0x55; 32]);
            let mut tls =
                Tls13Stream::accept_server(sock, &server_chain, &server_key, &mut srv_entropy)
                    .map_err(|e| e.to_string())?;
            let mut buf = [0_u8; 256];
            let n = tls
                .read_application_data(&mut buf)
                .map_err(|e| e.to_string())?;
            tls.write_application_data(b"pong-tls13")
                .map_err(|e| e.to_string())?;
            let _ = tls.close_notify();
            Ok(buf[..n].to_vec())
        });

        let client_sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        client_sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        client_sock.set_write_timeout(Some(Duration::from_secs(5)))?;
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);
        let mut cli_entropy = LabEntropy::from_seed([0x66; 32]);
        let mut tls = Tls13Stream::connect_client(
            client_sock,
            "tls.fss.local",
            &trust,
            now,
            &mut cli_entropy,
        )?;
        tls.write_application_data(b"ping-tls13")?;
        let mut reply = [0_u8; 64];
        let n = tls.read_application_data(&mut reply)?;
        assert_eq!(&reply[..n], b"pong-tls13");
        tls.close_notify()?;

        let received = handle.join().map_err(|_| "server panicked")??;
        assert_eq!(received, b"ping-tls13");
        Ok(())
    })?;
    Ok(())
}

#[test]
fn url_plaintext_refusal_hmac_signature_and_disclosure_gates()
-> Result<(), Box<dyn std::error::Error>> {
    let err = ValidatedHttpsUrl::parse_production("http://hooks.example.com/alert");
    assert!(err.is_err_and(|e| e.code == ERR_NOTIFY_PLAINTEXT_REFUSED_001));
    assert!(ValidatedHttpsUrl::parse_production("https://user:pass@hooks.example.com/a").is_err());

    let sig = compute_webhook_signature(
        b"hmac-key-unit",
        1_750_000_000,
        "op:alert:1",
        b"{\"ok\":true}",
    );
    assert!(sig.starts_with("sha256="));
    assert!(verify_webhook_signature(
        b"hmac-key-unit",
        1_750_000_000,
        "op:alert:1",
        b"{\"ok\":true}",
        &sig
    ));
    assert!(!verify_webhook_signature(
        b"wrong-key",
        1_750_000_000,
        "op:alert:1",
        b"{\"ok\":true}",
        &sig
    ));

    let mut payload = NotifyPayload {
        operation_id: OperationId::parse("op:notify:disc:1")?,
        idempotency_key: IdempotencyKey::parse("idempotency:notify:disc:1")?,
        event_root: ContentDigest::sha256(b"evt-root"),
        event_revision_digest: ContentDigest::sha256(b"evt-rev"),
        channel: "webhook-primary".to_owned(),
        event_metadata: Some(NotifyEventMetadata {
            event_id: EventId::parse("evt:front:1")?,
            revision: 2,
            kind: "unknown_presence".to_owned(),
            lifecycle: "corroborated".to_owned(),
            zone_ids: vec!["front-porch".to_owned()],
            summary: "Corroborated front porch presence".to_owned(),
        }),
        visual_attachment: None,
    };

    // references-v1 strips all event metadata
    let ref_body = build_webhook_json_body(&payload, DisclosureProfile::ReferencesV1)?;
    assert!(!ref_body.contains("front-porch"));
    assert!(!ref_body.contains("unknown_presence"));

    // event-metadata-v1 refuses visual attachment
    let fake_jpeg = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x02, 0xff, 0xd9];
    let h3 = H3VisualAttachment::build_redacted(
        ContentDigest::sha256(b"imp"),
        ContentDigest::sha256(b"cap"),
        "cam-front-1",
        ContentDigest::sha256(b"mask-policy-v1"),
        320,
        240,
        fake_jpeg,
    )?;
    payload.visual_attachment = Some(h3.clone());
    assert!(
        payload
            .validate_for_profile(DisclosureProfile::EventMetadataV1)
            .is_err_and(|e| e.code == ERR_NOTIFY_DISCLOSURE_001)
    );

    // event-metadata-visual-v1 accepts verified redacted H3 and rejects unredacted tamper
    payload.validate_for_profile(DisclosureProfile::EventMetadataVisualV1)?;
    let mut unredacted = h3;
    unredacted.applied_redaction_transform = "none:unmasked".to_owned();
    assert!(
        unredacted
            .verify()
            .is_err_and(|e| e.code == ERR_NOTIFY_DISCLOSURE_001)
    );

    // HttpsWebhookTarget refuses plaintext http:// in production
    let trust = TlsTrustPolicy::from_pinned_leaf_spki(ContentDigest::sha256(b"spki"));
    let sid = fss_vault::SecretId::parse("secret:webhook:primary")?;
    let target_err = HttpsWebhookTarget::new(
        "webhook-primary",
        "http://127.0.0.1:8080/hook",
        sid,
        trust,
        DisclosureProfile::ReferencesV1,
        None,
        None,
    );
    assert!(target_err.is_err_and(|e| e.code == ERR_NOTIFY_PLAINTEXT_REFUSED_001));
    Ok(())
}

#[test]
fn escalation_policy_enforces_deadlines_and_distinct_child_lineage()
-> Result<(), Box<dyn std::error::Error>> {
    let mut journal = EffectJournal::new();
    let parent_op = OperationId::parse("op:notify:primary:1")?;
    let parent_payload = NotifyPayload {
        operation_id: parent_op.clone(),
        idempotency_key: IdempotencyKey::parse("idempotency:notify:primary:1")?,
        event_root: ContentDigest::sha256(b"root"),
        event_revision_digest: ContentDigest::sha256(b"rev"),
        channel: "webhook-primary".to_owned(),
        event_metadata: None,
        visual_attachment: None,
    };
    let route = ContentDigest::sha256(b"route-primary");
    prepare_notification_effect(
        &mut journal,
        &parent_payload,
        route,
        ContentDigest::sha256(b"precond"),
        ObligationId::parse("obligation:notify:primary:1")?,
        TimestampNs(1_000),
    )?;
    journal.transition(
        &parent_op,
        EffectState::Committed,
        TimestampNs(2_000),
        None,
        None,
    )?;
    journal.transition(
        &parent_op,
        EffectState::AdapterAccepted,
        TimestampNs(3_000),
        Some(ContentDigest::sha256(b"obs")),
        None,
    )?;

    let policy = EscalationPolicy {
        policy_id: "esc-policy-1".to_owned(),
        primary_channel: "webhook-primary".to_owned(),
        fallback_channels: vec!["ntfy-oncall".to_owned(), "email-oncall".to_owned()],
        ack_deadline_ns: 10_000,
        escalate_on_failed: true,
        escalate_on_unacknowledged: true,
        operator_approval_digest: ContentDigest::sha256(b"operator-esc-approval"),
    };

    // Before ack_deadline_ns (3_000 + 10_000 = 13_000): refused!
    let early = prepare_escalation(
        &mut journal,
        &policy,
        &parent_op,
        &parent_payload,
        route,
        0,
        ContentDigest::sha256(b"route-ntfy"),
        TimestampNs(12_999),
    );
    assert!(early.is_err_and(|e| e.code == ERR_NOTIFY_ESCALATION_001));

    // At ack_deadline_ns: distinct child operation prepared; parent untouched!
    let escalated = prepare_escalation(
        &mut journal,
        &policy,
        &parent_op,
        &parent_payload,
        route,
        0,
        ContentDigest::sha256(b"route-ntfy"),
        TimestampNs(13_000),
    )?;
    assert_ne!(escalated.lineage.child_operation_id, parent_op);
    assert_ne!(
        escalated.lineage.child_idempotency_key,
        parent_payload.idempotency_key
    );
    assert_eq!(escalated.lineage.parent_operation_id, parent_op);
    assert!(matches!(
        escalated.lineage.reason,
        EscalationReason::AckDeadlineExpired { .. }
    ));
    assert_eq!(
        journal.operation(&parent_op).map(|r| r.state),
        Some(EffectState::AdapterAccepted)
    );
    assert_eq!(
        journal
            .operation(&escalated.lineage.child_operation_id)
            .map(|r| r.state),
        Some(EffectState::Prepared)
    );
    Ok(())
}

mod webpki_tls13 {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher, TimestampNs, sha256};
    use fss_vault::{
        EntropySource, LabEntropy, hkdf_sha256_expand, hkdf_sha256_extract, hmac_sha256,
    };

    use super::super::aes_gcm::{Aes128Gcm, Aes256Gcm, aes_sbox_ct};
    use super::super::ecdsa_p256::{P256VerifyingKey, P384VerifyingKey};
    use super::super::ed25519::Ed25519SigningKey;
    use super::super::encode_hex_lower;
    use super::super::rsa_verify::{RsaError, RsaHashAlgorithm, RsaPublicKey};
    use super::super::sha384::{
        HKDF_SHA384_MAX_OUTPUT_LEN, Sha384Hasher, hkdf_sha384_expand, hkdf_sha384_extract,
        hmac_sha384, sha384, sha512,
    };
    use super::super::tls13::{
        CipherSuite, Tls13Error, Tls13Stream, parse_certificate_message_for_test,
        parse_client_hello_for_test, parse_encrypted_extensions_for_test,
    };
    use super::super::x509::{
        CertBuilderParams, ERR_NOTIFY_TLS_CERT_001, MAX_CERT_CHAIN_LEN,
        MAX_SYSTEM_ROOT_BUNDLE_BYTES, PublicKey, SYSTEM_ROOT_CA_PATHS,
        TLS_SIG_ECDSA_SECP256R1_SHA256, TLS_SIG_ECDSA_SECP384R1_SHA384, TLS_SIG_RSA_PKCS1_SHA256,
        TLS_SIG_RSA_PKCS1_SHA384, TLS_SIG_RSA_PKCS1_SHA512, TLS_SIG_RSA_PSS_RSAE_SHA256,
        TlsTrustPolicy, build_ed25519_x509_der, dns_pattern_matches, encode_cert_pem,
        load_root_cas_pem_from_path, load_system_root_cas_pem, parse_pem_certificates,
        parse_x509_der, parse_x509_time_der, verify_certificate_chain,
    };
    use super::super::x25519::{X25519PublicKey, X25519SecretKey};
    use super::decode_hex;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("fss_{prefix}_{pid}_{seq}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn sha384_hmac_and_hkdf_match_fips_and_rfc4231_vectors() -> TestResult {
        assert_eq!(
            encode_hex_lower(&sha384(b"")),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            encode_hex_lower(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        let long_msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let expected_long = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039";
        assert_eq!(encode_hex_lower(&sha384(long_msg)), expected_long);

        // Streaming chunked equivalence (crosses 112-byte padding and 128-byte block boundaries)
        for step in [1_usize, 7, 63, 128] {
            let mut h = Sha384Hasher::new();
            for chunk in long_msg.chunks(step) {
                h.update(chunk);
            }
            assert_eq!(encode_hex_lower(&h.finalize()), expected_long);
        }

        // Convenience SHA-512 export matches FIPS 180-4
        assert_eq!(
            encode_hex_lower(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // RFC 4231 HMAC-SHA-384 Test Cases 1, 2, and 6 (key > 128-byte block size)
        assert_eq!(
            encode_hex_lower(hmac_sha384(&[0x0b; 20], b"Hi There").as_slice()),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
        assert_eq!(
            encode_hex_lower(hmac_sha384(b"Jefe", b"what do ya want for nothing?").as_slice()),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        assert_eq!(
            encode_hex_lower(
                hmac_sha384(
                    &[0xaa; 131],
                    b"Test Using Larger Than Block-Size Key - Hash Key First"
                )
                .as_slice()
            ),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );

        // RFC 5869 HKDF-SHA-384 extract + expand
        let ikm = [0x0b_u8; 22];
        let salt: Vec<u8> = (0x00..0x0d).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        let prk = hkdf_sha384_extract(&salt, &ikm);
        assert_eq!(
            encode_hex_lower(&*prk),
            "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade"
        );
        let okm = hkdf_sha384_expand(&prk, &info, 64)?;
        assert_eq!(
            encode_hex_lower(&okm),
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6"
        );
        assert_eq!(
            *hkdf_sha384_extract(&[], &ikm),
            *hkdf_sha384_extract(&[0_u8; 48], &ikm)
        );
        assert!(hkdf_sha384_expand(&prk, &info, 0)?.is_empty());
        assert!(hkdf_sha384_expand(&prk, &info, HKDF_SHA384_MAX_OUTPUT_LEN + 1).is_err());
        Ok(())
    }

    #[test]
    fn aes_128_and_256_gcm_match_nist_sp800_38d_vectors() -> TestResult {
        // Verify constant-time algebraic AES S-box anchors + bijectivity across all 256 bytes
        assert_eq!(aes_sbox_ct(0x00), 0x63);
        assert_eq!(aes_sbox_ct(0x01), 0x7c);
        assert_eq!(aes_sbox_ct(0x53), 0xed);
        assert_eq!(aes_sbox_ct(0x7f), 0xd2);
        assert_eq!(aes_sbox_ct(0xff), 0x16);
        let mut seen = [false; 256];
        for x in 0..=255_u8 {
            seen[usize::from(aes_sbox_ct(x))] = true;
        }
        assert!(seen.iter().all(|&s| s));

        // NIST SP 800-38D AES-128-GCM Test Cases 1, 2, 3, 4
        let cases_128 = [
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "",
                "58e2fccefa7e3061367f1d57a4e7455a",
            ),
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "00000000000000000000000000000000",
                "0388dace60b6a392f328c2b971b2fe78",
                "ab6e47d42cec13bdf53a67b21257bddf",
            ),
            (
                "feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
                "4d5c2af327cd64a62cf35abd2ba6fab4",
            ),
            (
                "feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
                "5bc94fbc3221a5db94fae95ae7121a47",
            ),
        ];
        for (k_hex, iv_hex, aad_hex, pt_hex, ct_hex, tag_hex) in cases_128 {
            let key: [u8; 16] = decode_hex(k_hex)?.try_into().map_err(|_| "bad key128")?;
            let iv: [u8; 12] = decode_hex(iv_hex)?.try_into().map_err(|_| "bad iv")?;
            let aad = decode_hex(aad_hex)?;
            let pt = decode_hex(pt_hex)?;
            let cipher = Aes128Gcm::new(&key);
            assert_eq!(format!("{cipher:?}"), "Aes128Gcm([REDACTED])");
            let out = cipher.encrypt(&iv, &aad, &pt)?;
            assert_eq!(encode_hex_lower(&out), format!("{ct_hex}{tag_hex}"));
            let dec = cipher.decrypt(&iv, &aad, &out)?;
            assert_eq!(&*dec, &pt);
            // Negative controls: flipped bit in tag, ciphertext, AAD, and truncated tag
            let mut bad = out.clone();
            if let Some(last) = bad.last_mut() {
                *last ^= 0x01;
            }
            assert!(cipher.decrypt(&iv, &aad, &bad).is_err());
            if !pt.is_empty() {
                let mut bad_ct = out.clone();
                bad_ct[0] ^= 0x80;
                assert!(cipher.decrypt(&iv, &aad, &bad_ct).is_err());
            }
            let mut bad_aad = aad.clone();
            bad_aad.push(0x00);
            assert!(cipher.decrypt(&iv, &bad_aad, &out).is_err());
            assert!(cipher.decrypt(&iv, &aad, &[0_u8; 15]).is_err());
        }

        // NIST SP 800-38D AES-256-GCM Test Cases 13, 14, 15, 16
        let cases_256 = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "",
                "530f8afbc74536b9a963b4f1c4cb738b",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "00000000000000000000000000000000",
                "cea7403d4d606b6e074ec5d3baf39d18",
                "d0d1c8a799996bf0265b98b5d48ab919",
            ),
            (
                "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
                "b094dac5d93471bdec1a502270e3cc6c",
            ),
            (
                "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                "76fc6ece0f4e1768cddf8853bb2d551b",
            ),
        ];
        for (k_hex, iv_hex, aad_hex, pt_hex, ct_hex, tag_hex) in cases_256 {
            let key: [u8; 32] = decode_hex(k_hex)?.try_into().map_err(|_| "bad key256")?;
            let iv: [u8; 12] = decode_hex(iv_hex)?.try_into().map_err(|_| "bad iv")?;
            let aad = decode_hex(aad_hex)?;
            let pt = decode_hex(pt_hex)?;
            let cipher = Aes256Gcm::new(&key);
            assert_eq!(format!("{cipher:?}"), "Aes256Gcm([REDACTED])");
            let out = cipher.encrypt(&iv, &aad, &pt)?;
            assert_eq!(encode_hex_lower(&out), format!("{ct_hex}{tag_hex}"));
            assert_eq!(&*cipher.decrypt(&iv, &aad, &out)?, &pt);
            let mut bad = out;
            if let Some(last) = bad.last_mut() {
                *last ^= 0x04;
            }
            assert!(cipher.decrypt(&iv, &aad, &bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn ecdsa_p256_and_p384_verify_openssl_vectors_and_reject_forgeries() -> TestResult {
        let msg = b"fss-rc04-ecdsa-verify-vector";
        let p256_sec1 = decode_hex(
            "04eb5bcc9c4ed7deb0295bcda8907709dfe00998d52d84d8e65c7a6f9c0a3f1bd3ba328c554f3e6afdded105c7f0d91c7b04680ed3c89bcc906b53a12cde2e1689",
        )?;
        let p256_sig = decode_hex(
            "3045022100e30eeef5b1fcff36728a1023a96f568e0678f420d285cbc1409d4ef327ecc0430220528d27e6e7e322df9d333b7b2baa43989b50be7f7cf8c4d391fc33923128feb2",
        )?;
        let vk256 = P256VerifyingKey::from_sec1_uncompressed(&p256_sec1)?;
        vk256.verify_sha256(msg, &p256_sig)?;

        // Tampered message & flipped signature bits rejected
        assert!(
            vk256
                .verify_sha256(b"fss-rc04-ecdsa-verify-vectoR", &p256_sig)
                .is_err()
        );
        let mut flipped_r = p256_sig.clone();
        flipped_r[10] ^= 0x01;
        assert!(vk256.verify_sha256(msg, &flipped_r).is_err());
        let mut flipped_s = p256_sig.clone();
        if let Some(last) = flipped_s.last_mut() {
            *last ^= 0x01;
        }
        assert!(vk256.verify_sha256(msg, &flipped_s).is_err());
        // Trailing bytes rejected
        let mut trailing = p256_sig.clone();
        trailing.push(0x00);
        assert!(vk256.verify_sha256(msg, &trailing).is_err());
        // Zero r/s and non-minimal DER rejected
        assert!(
            vk256
                .verify_sha256(msg, &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])
                .is_err()
        );
        assert!(
            vk256
                .verify_sha256(msg, &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00])
                .is_err()
        );
        assert!(
            vk256
                .verify_sha256(msg, &[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01])
                .is_err()
        );
        // Weak 20-byte SHA-1 prehash rejected
        assert!(vk256.verify_prehashed(&[0xab; 20], &p256_sig).is_err());
        // Off-curve point, non-canonical coord >= p, compressed point all rejected
        let mut off_curve = p256_sec1.clone();
        off_curve[64] ^= 0x01;
        assert!(P256VerifyingKey::from_sec1_uncompressed(&off_curve).is_err());
        let mut compressed = vec![0x02];
        compressed.extend_from_slice(&p256_sec1[1..33]);
        assert!(P256VerifyingKey::from_sec1_uncompressed(&compressed).is_err());
        let mut overflow = [0xff_u8; 65];
        overflow[0] = 0x04;
        assert!(P256VerifyingKey::from_sec1_uncompressed(&overflow).is_err());

        // P-384 OpenSSL vector + negative controls
        let p384_sec1 = decode_hex(
            "04c9efbf61f15c23a2c87d0f7bac8b111978282e18dceeb1bf52e1bd109927640a147d281fbe709aad1686fbd365957050dee6d2838b713006cb4419e118697a4a4cb11bb8aeeaf2adc8f89e96412767bb7de25e5606cc08346ed0a8867e6a4aec",
        )?;
        let p384_sig = decode_hex(
            "3065023100d7b3d8bd336930431ecc1f930b5300940544c499fea342748174d9dd2d7df918c7cdcd5262f8caf595850ff2ba564310023056583718d4f140fd51187252b1b053d630321fa8334fcd6d44c721890cf96299ca3d6d89f10a7392f8e4c89570ef3b9f",
        )?;
        let vk384 = P384VerifyingKey::from_sec1_uncompressed(&p384_sec1)?;
        vk384.verify_sha384(msg, &p384_sig)?;
        let mut bad384 = p384_sig.clone();
        bad384[20] ^= 0x02;
        assert!(vk384.verify_sha384(msg, &bad384).is_err());
        let mut off384 = p384_sec1;
        off384[96] ^= 0x01;
        assert!(P384VerifyingKey::from_sec1_uncompressed(&off384).is_err());

        // Curve/scheme mismatch in TLS 1.3 CertificateVerify strictly rejected (RFC 8446 §4.2.3)
        let pk256 = PublicKey::EcdsaP256(Box::new(vk256));
        let pk384 = PublicKey::EcdsaP384(Box::new(vk384));
        pk256.verify_tls13_certificate_verify(TLS_SIG_ECDSA_SECP256R1_SHA256, msg, &p256_sig)?;
        pk384.verify_tls13_certificate_verify(TLS_SIG_ECDSA_SECP384R1_SHA384, msg, &p384_sig)?;
        assert!(
            pk256
                .verify_tls13_certificate_verify(TLS_SIG_ECDSA_SECP384R1_SHA384, msg, &p256_sig)
                .is_err()
        );
        assert!(
            pk384
                .verify_tls13_certificate_verify(TLS_SIG_ECDSA_SECP256R1_SHA256, msg, &p384_sig)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn rsa_2048_pss_and_pkcs1_verify_openssl_vectors_and_reject_weak_or_forged() -> TestResult {
        let msg = b"fss-rc04-ecdsa-verify-vector";
        let pub_der = decode_hex(
            "3082010a02820101009c262804ad2565c9078944e408fad600326f3c977d62782f093a4a5bfe3d5ae1dbed4c416fd15116c156f43a75151da7a1cc068336d60178844261dc2f1797fdfd8a824f110d7aaf777db4c3fb180f9c2c8de37e7e9c01290cb12eb277104564e5cfb59f521b1f630717e0910cad7522cb31604277786479b28a5ef6975efe58707be6c4901e29740129802fe426455629d87036b5468448f9fa283816d306385d42236ab9c06e4d1355ae49930697046525b8cc18e26da19145322f8bc0c31dc55d4b0263833d78a4a21b1b48ee35715dc0be4d049c09e4540b7e47431d13c560486e994a814aa4304628438beab08e597985f91ff64574836e4ff0b28bb8f90203010001",
        )?;
        let rsa = RsaPublicKey::from_pkcs1_der(&pub_der)?;
        assert_eq!(rsa.modulus_bits(), 2048);
        assert_eq!(rsa.exponent(), 65_537);

        let pss_256 = decode_hex(
            "8bf886b21bb496016c7681af880c0de365e9bb26bd0091fa39993e4bc9339abfa68856baa503409007369c39c0fe5dab4cf21153c3fd9e0805b04f77649372941d1b159b916766d444867cf93c0fd283e103de9bfb3799f4f93e5b0cd5a7a6c5d0def95fa0b6868b309396e95564db92a6095a12b612a6f24e9f6b8141f97e55fffb7f6083764efaea9df061dd712636af36b85bc776c165f7844076836adcdf76a6f452c0873eae6ecff94af6e81ed1c13303d77c22c052bd29c5a9a53904d64def0e8dc0a3deab2384eb8cc771729d43a0bb2c5ecaf031957177c0cd31b106d9c5964da420bc09b053b9084876127b53caae32882a16d2e38ebd51c097e9e1",
        )?;
        let pss_384 = decode_hex(
            "21caf807a58e369e575068b17c1eba4f2be2289a721e179dde4e45ac15a44064dff027e9485bfb84989ff02db85a5746825794abb1a7e1a1fd5fe84ac47a28f02237e14d64d33eb89d69ca594074aadbeb6332107b141af50a224a77da3124e5095fbc47b0f03ad297a589a6312af2293e549c0bab269d86d615f6c368548cd583617860593ca2dd28429c2ce73785fd48dd2d70ae505198b2532888afd74a251b1de106978470149b1832206aaef7b074c5c693f7946df7fa70b70f54f164ce0f98d860f98a0aabb87fe955c76a3d493a56a295b4c621ce64bac8733b5b3fb607785dc93569e9089800064c8563c8370ee167115badb610f4890dd66f8f3e7c",
        )?;
        let pss_512 = decode_hex(
            "08aa53a8f38d4e7e51a2cea84cfa8dadba8a35bb368c626673d3f0c2c25ea69fd060b9eb5b48c48a938193c68892f3adfe05fdfcd1071ffbea370d49422821ece81f790bdbca00a19f2b51e962ff4ec39d789cbc20d6ba30bff39d5de6415b886379b03c384185bff245667d3d5a082ed56626e4760b33a676a57dbbba17844d8228fbed2bab7fdca276ab523306942890394822e6f6bb5e3441f7c23a1ce0244b5358869da2ac102e6dd791ab49cda826882f83a17db62603cd801587e9232a72794ef59897261094b1028c71032f35b95d4db2b645acd43729a33f1ca28b71e88be76a9855a3c747f297ac441b1cc1b5e3cae3532462e8216da09fa657faef",
        )?;
        let pkcs1_256 = decode_hex(
            "9ba2b060f9eb154181949a3fae7eae7c39409c6a7e0b973656a21ba7cab2ac4d06ed716bf1e0f51718868201c6f690809f62204e393d1b8d8e04ab6ccc3de776c2befa55488309152f21b4f38f62d8a31e81a6a44e43f9970667b32ac94e347157bc8ab9ade1b9e2897d634af92d103467357864e6ef99a17fd088544df5aa7c7914db06121aba5cb8429fc83aac203603dbb63782021993cd29658ece3cba627560f83579164846505781d0ea0600731560c950113105702474ffcdea85fe149a6678d3a6d9496a9e0c8453a3a830ba8cfac1451a8e398945445e86d39d26e3da23ba831bd236e7c4e1f6d01a503da2a18dfe6284514c89f72eb510f294516d",
        )?;
        let pkcs1_384 = decode_hex(
            "46e1422517d62d5b3ee40868a21291e124443946f7410718aa0ba6edde88bc130f91b868fdc0d8affef0b622b091d9f95caaeba06766e6f4a50117a907bc91ba1c188856959d9abcdff9f6c30798bb5519d04441d3bd13309d0b113efca387fdefbc66eca3d50f1c0820da75859f2bd7656ca036cdfb6d152972d808885961861e3d7c84d2250109d34ac3a473a7d14cd6b3fbd7f1a1e6da551819ce5fe69c1056050333908defdcdcc565a2e3da535e4e2bd997314257a3d8fa647bb85597db6c48d0fd892876de179b779f11d9fae9f8a430a8f116023edb0b58a80dc518d2c28bf76296bbb2d6582d91ca04fb129189709a54d545f167613e019b36e3dce1",
        )?;
        let pkcs1_512 = decode_hex(
            "39b21f9318a7ac78b522d2fc77006d170119dbe0ef631e2daca83f5c724d68c6255b5ece72d5b7a989992763ee4dc1b0c1c5c7a404dfe6876e60fb8a4e293867a1cb1293deb12191bab51884de114c9d961b248aeb6a6f7d786d7845cd91e637522c2d490ba9f5f40dac0d5dfb4542cafd91fa92075c5d22b7bc0366fe9aa485a360f4fd6b6cce18aec6da86dff2228f4b1a6fe42113c08337790e8d4831d3a596fc836306a107e11d07d561bde314d537a6f205b7b4734288df38781f1eb72f8027f611617e65ccadcaebcd3325e4dce23908bd529ad195442b9ea60a843dc04649493d91eca4c657f006ab6bcff02cf008a43297bf9a699cb7969529c914c5",
        )?;

        rsa.verify_pss(RsaHashAlgorithm::Sha256, msg, &pss_256)?;
        rsa.verify_pss(RsaHashAlgorithm::Sha384, msg, &pss_384)?;
        rsa.verify_pss(RsaHashAlgorithm::Sha512, msg, &pss_512)?;
        rsa.verify_pkcs1_v15(RsaHashAlgorithm::Sha256, msg, &pkcs1_256)?;
        rsa.verify_pkcs1_v15(RsaHashAlgorithm::Sha384, msg, &pkcs1_384)?;
        rsa.verify_pkcs1_v15(RsaHashAlgorithm::Sha512, msg, &pkcs1_512)?;

        // Flipped bit & wrong hash & cross-padding negative controls
        let mut bad_pss = pss_256.clone();
        bad_pss[128] ^= 0x10;
        assert!(
            rsa.verify_pss(RsaHashAlgorithm::Sha256, msg, &bad_pss)
                .is_err()
        );
        assert!(
            rsa.verify_pss(RsaHashAlgorithm::Sha256, b"tampered", &pss_256)
                .is_err()
        );
        assert!(
            rsa.verify_pss(RsaHashAlgorithm::Sha384, msg, &pss_256)
                .is_err()
        );
        assert!(
            rsa.verify_pss(RsaHashAlgorithm::Sha256, msg, &pkcs1_256)
                .is_err()
        );

        let mut bad_p1 = pkcs1_256.clone();
        bad_p1[0] ^= 0x01;
        assert!(
            rsa.verify_pkcs1_v15(RsaHashAlgorithm::Sha256, msg, &bad_p1)
                .is_err()
        );
        assert!(
            rsa.verify_pkcs1_v15(RsaHashAlgorithm::Sha384, msg, &pkcs1_256)
                .is_err()
        );
        assert!(
            rsa.verify_pkcs1_v15(RsaHashAlgorithm::Sha256, msg, rsa.modulus_be())
                .is_err()
        );

        // RFC 8446 §4.4.3: PKCS#1 v1.5 MUST be forbidden in TLS 1.3 CertificateVerify!
        let pk = PublicKey::Rsa(Box::new(rsa.clone()));
        pk.verify_tls13_certificate_verify(TLS_SIG_RSA_PSS_RSAE_SHA256, msg, &pss_256)?;
        assert!(
            pk.verify_tls13_certificate_verify(TLS_SIG_RSA_PKCS1_SHA256, msg, &pkcs1_256)
                .is_err()
        );
        assert!(
            pk.verify_tls13_certificate_verify(TLS_SIG_RSA_PKCS1_SHA384, msg, &pkcs1_384)
                .is_err()
        );
        assert!(
            pk.verify_tls13_certificate_verify(TLS_SIG_RSA_PKCS1_SHA512, msg, &pkcs1_512)
                .is_err()
        );

        // Weak RSA-1024 key (< 2048 bits) strictly rejected
        let rsa_1024 = decode_hex(
            "30818902818100c5e3156ef87e3f509976fab0169e801c479ac08a5c0027d5aa1d60c1eb33fe5b0bbe521f5a0a144ad50707cbbf560b5a77b00a3722f23baa18a6aee952c8348bcdba5dbe84b087b1d8a0a7b904813800c8b9e0e3f419f2f5219d99c067252cf871bd5f33cce33c2a6b3aa402e5d5d79fc9a912593f9c42fe8d32eb827218a1910203010001",
        )?;
        assert!(RsaPublicKey::from_pkcs1_der(&rsa_1024).is_err());

        // Even modulus and invalid public exponents rejected
        let mut even_n = rsa.modulus_be().to_vec();
        if let Some(last) = even_n.last_mut() {
            *last &= !1;
        }
        assert!(RsaPublicKey::from_components(&even_n, 65_537).is_err());
        assert!(RsaPublicKey::from_components(rsa.modulus_be(), 1).is_err());
        assert!(RsaPublicKey::from_components(rsa.modulus_be(), 2).is_err());
        assert!(RsaPublicKey::from_components(rsa.modulus_be(), 4).is_err());
        assert!(RsaPublicKey::from_components(rsa.modulus_be(), (1_u64 << 32) + 1).is_err());
        Ok(())
    }

    #[test]
    fn wildcard_san_rfc6125_positive_and_negative_controls() {
        assert!(dns_pattern_matches("*.example.com", "sub.example.com"));
        assert!(dns_pattern_matches("*.example.com", "API-1.Example.COM"));
        assert!(dns_pattern_matches(
            "exact.example.com",
            "EXACT.example.com"
        ));

        // Strictly refused RFC 6125 cases
        assert!(!dns_pattern_matches("*.example.com", "example.com"));
        assert!(!dns_pattern_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_pattern_matches("*.example.com", ".example.com"));
        assert!(!dns_pattern_matches("*.example.com", "-bad.example.com"));
        assert!(!dns_pattern_matches("*.example.com", "bad-.example.com"));
        assert!(!dns_pattern_matches("*", "example.com"));
        assert!(!dns_pattern_matches("*.com", "example.com"));
        assert!(!dns_pattern_matches("a*.example.com", "ab.example.com"));
        assert!(!dns_pattern_matches("*a.example.com", "ba.example.com"));
        assert!(!dns_pattern_matches(
            "sub.*.example.com",
            "sub.a.example.com"
        ));
        assert!(!dns_pattern_matches("*.*.example.com", "a.b.example.com"));
        assert!(!dns_pattern_matches("*.0.0.1", "127.0.0.1"));
        assert!(!dns_pattern_matches("127.0.0.1", "127.0.0.1"));
    }

    #[test]
    fn system_root_ca_bundle_loader_parses_host_roots_and_enforces_4mib_bound() -> TestResult {
        if SYSTEM_ROOT_CA_PATHS.iter().any(|p| Path::new(p).exists()) {
            let roots = load_system_root_cas_pem()?;
            assert!(
                roots.len() >= 50,
                "expected >= 50 supported OS root CAs, got {}",
                roots.len()
            );
            for der in &roots {
                let _parsed = parse_x509_der(der)?;
            }
        }

        let td = TempDirGuard::new("roots")?;
        // Over-4-MiB bundle refused fail-closed
        let big = td.path().join("oversized.pem");
        std::fs::write(&big, vec![b' '; MAX_SYSTEM_ROOT_BUNDLE_BYTES + 1])?;
        assert!(
            load_root_cas_pem_from_path(&big)
                .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );

        // Mixed bundle: unsupported DER skipped safely, valid Ed25519 root retained
        let ca_sk = Ed25519SigningKey::from_seed([0x71; 32]);
        let valid_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "Mixed Root",
                subject_cn: "Mixed Root",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let legacy_stub_der = vec![0x30, 0x03, 0x02, 0x01, 0x01]; // unsupported/malformed cert skipped during index load
        let mixed_pem = format!(
            "{}\n{}",
            encode_cert_pem(&legacy_stub_der),
            encode_cert_pem(&valid_der)
        );
        let mixed_path = td.path().join("mixed.pem");
        std::fs::write(&mixed_path, mixed_pem)?;
        let loaded = load_root_cas_pem_from_path(&mixed_path)?;
        assert_eq!(loaded, vec![valid_der]);

        // Unsupported-only bundle fails closed (zero supported certs)
        let bad_only = td.path().join("bad_only.pem");
        std::fs::write(&bad_only, encode_cert_pem(&legacy_stub_der))?;
        assert!(load_root_cas_pem_from_path(&bad_only).is_err());
        Ok(())
    }

    #[test]
    fn tls13_skips_new_session_tickets_handles_single_hrr_and_refuses_downgrade() -> TestResult {
        let ca_sk = Ed25519SigningKey::from_seed([0x81; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0x82; 32]);
        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 100,
                issuer_cn: "Ticket CA",
                subject_cn: "Ticket CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 101,
                issuer_cn: "Ticket CA",
                subject_cn: "ticket.fss.local",
                san_dns: &["ticket.fss.local"],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);

        // 1. Two post-handshake NewSessionTicket records skipped cleanly before app data
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let mut ent = LabEntropy::from_seed([0x83; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                srv.send_test_new_session_ticket(b"ticket-one-opaque")
                    .map_err(|e| e.to_string())?;
                srv.send_test_new_session_ticket(b"ticket-two-opaque")
                    .map_err(|e| e.to_string())?;
                srv.write_application_data(b"after-tickets")
                    .map_err(|e| e.to_string())?;
                let _ = srv.close_notify();
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0x84; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "ticket.fss.local", &trust, now, &mut ent)?;
            assert_eq!(
                cli.negotiated_cipher_suite(),
                CipherSuite::ChaCha20Poly1305Sha256
            );
            let mut buf = [0_u8; 64];
            let n = cli.read_application_data(&mut buf)?;
            assert_eq!(&buf[..n], b"after-tickets");
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 2. TLS 1.2 downgrade ServerHello refused fail-closed
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = read_plaintext_hs(&mut sock)?;
                // Build a TLS 1.2 ServerHello without TLS 1.3 supported_versions
                let mut sh_body = Vec::new();
                sh_body.extend_from_slice(&[0x03, 0x03]);
                sh_body.extend_from_slice(&[0xaa; 32]);
                sh_body.push(0); // sid len
                sh_body.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher + comp
                sh_body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x03]); // TLS 1.2
                write_plaintext_hs(&mut sock, 2, &sh_body)?;
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0x85; 32]);
            let err = Tls13Stream::connect_client(sock, "ticket.fss.local", &trust, now, &mut ent);
            assert!(matches!(err, Err(Tls13Error::Protocol(_))));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 3. Single HelloRetryRequest with cookie succeeds via synthetic message_hash transcript
        let hrr_random: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        let cookie = b"fss-stateless-cookie-v1";
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain_cert = leaf_der.clone();
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let ch1 = read_plaintext_hs(&mut sock)?;
                let hrr_msg = build_hrr(&hrr_random, [0x13, 0x01], Some(cookie), None);
                write_raw_hs(&mut sock, &hrr_msg)?;
                let ch2 = read_plaintext_hs(&mut sock)?;
                if !ch2.windows(cookie.len()).any(|w| w == cookie) {
                    return Err("ClientHello2 missing echoed HRR cookie".to_owned());
                }
                let client_pk = extract_x25519_key_share(&ch2)?;

                // Build synthetic message_hash transcript for AES-128-GCM-SHA256 (0x1301)
                let mut tr = Sha256Hasher::new();
                let ch1_digest = sha256(&ch1);
                let mut mh = vec![254_u8, 0, 0, 32];
                mh.extend_from_slice(&ch1_digest);
                tr.update(&mh);
                tr.update(&hrr_msg);
                tr.update(&ch2);

                let mut ent = LabEntropy::from_seed([0x86; 32]);
                let mut srv_rand = [0_u8; 32];
                ent.fill_bytes(&mut srv_rand).map_err(|e| e.to_string())?;
                let srv_sk = X25519SecretKey::generate(&mut ent).map_err(|e| e.to_string())?;
                let sh2 = build_sh_aes128(&srv_rand, &srv_sk.public_key());
                tr.update(&sh2);
                write_raw_hs(&mut sock, &sh2)?;

                let shared = srv_sk
                    .diffie_hellman(&client_pk)
                    .map_err(|e| e.to_string())?;
                let empty = sha256(&[]);
                let early = hkdf_sha256_extract(&[0_u8; 32], &[0_u8; 32]);
                let d1 = test_expand_label(&*early, b"derived", &empty, 32)?;
                let hs = hkdf_sha256_extract(&d1, &*shared);
                let ch_sh_hash = tr.clone().finalize().map_err(|_| "sha256".to_owned())?;
                let c_hs = test_expand_label(&*hs, b"c hs traffic", &ch_sh_hash, 32)?;
                let s_hs = test_expand_label(&*hs, b"s hs traffic", &ch_sh_hash, 32)?;

                let s_hs_key: [u8; 16] = test_expand_label(&s_hs, b"key", &[], 16)?
                    .try_into()
                    .map_err(|_| "key".to_owned())?;
                let s_hs_iv: [u8; 12] = test_expand_label(&s_hs, b"iv", &[], 12)?
                    .try_into()
                    .map_err(|_| "iv".to_owned())?;
                let s_hs_aead = Aes128Gcm::new(&s_hs_key);

                let ee = wrap_hs(8, &[0, 0]);
                tr.update(&ee);
                let clen = chain_cert.len() as u32;
                let mut entry = vec![
                    ((clen >> 16) & 0xff) as u8,
                    ((clen >> 8) & 0xff) as u8,
                    (clen & 0xff) as u8,
                ];
                entry.extend_from_slice(&chain_cert);
                entry.extend_from_slice(&[0, 0]);
                let elen = entry.len() as u32;
                let mut cbody = vec![
                    0,
                    ((elen >> 16) & 0xff) as u8,
                    ((elen >> 8) & 0xff) as u8,
                    (elen & 0xff) as u8,
                ];
                cbody.extend_from_slice(&entry);
                let cert_msg = wrap_hs(11, &cbody);
                tr.update(&cert_msg);
                let cert_hash = tr.clone().finalize().map_err(|_| "sha256".to_owned())?;
                let mut cv_content = vec![0x20_u8; 64];
                cv_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
                cv_content.extend_from_slice(&cert_hash);
                let sig = sk.sign(&cv_content);
                let mut cv_body = vec![0x08, 0x07, 0x00, 0x40];
                cv_body.extend_from_slice(&sig);
                let cv_msg = wrap_hs(15, &cv_body);
                tr.update(&cv_msg);
                let cv_hash = tr.clone().finalize().map_err(|_| "sha256".to_owned())?;
                let s_fk = test_expand_label(&s_hs, b"finished", &[], 32)?;
                let sf_mac = hmac_sha256(&s_fk, &cv_hash);
                let sf_msg = wrap_hs(20, &sf_mac);
                tr.update(&sf_msg);
                let sf_hash = tr.clone().finalize().map_err(|_| "sha256".to_owned())?;

                for (seq, m) in [ee, cert_msg, cv_msg, sf_msg].into_iter().enumerate() {
                    write_enc_aes128(&mut sock, &s_hs_aead, &s_hs_iv, seq as u64, 22, &m)?;
                }
                // Consume client Finished
                let mut hdr = [0_u8; 5];
                sock.read_exact(&mut hdr).map_err(|e| e.to_string())?;
                let rlen = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut ct = vec![0_u8; rlen];
                sock.read_exact(&mut ct).map_err(|e| e.to_string())?;
                let _ = c_hs;

                // Derive app traffic secret & send "hrr-ok"
                let d2 = test_expand_label(&*hs, b"derived", &empty, 32)?;
                let master = hkdf_sha256_extract(&d2, &[0_u8; 32]);
                let s_ap = test_expand_label(&*master, b"s ap traffic", &sf_hash, 32)?;
                let s_ap_key: [u8; 16] = test_expand_label(&s_ap, b"key", &[], 16)?
                    .try_into()
                    .map_err(|_| "key".to_owned())?;
                let s_ap_iv: [u8; 12] = test_expand_label(&s_ap, b"iv", &[], 12)?
                    .try_into()
                    .map_err(|_| "iv".to_owned())?;
                let s_ap_aead = Aes128Gcm::new(&s_ap_key);
                write_enc_aes128(&mut sock, &s_ap_aead, &s_ap_iv, 0, 23, b"hrr-ok")?;
                write_enc_aes128(&mut sock, &s_ap_aead, &s_ap_iv, 1, 21, &[1, 0])?;
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0x87; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "ticket.fss.local", &trust, now, &mut ent)?;
            assert_eq!(cli.negotiated_cipher_suite(), CipherSuite::Aes128GcmSha256);
            let mut buf = [0_u8; 32];
            let n = cli.read_application_data(&mut buf)?;
            assert_eq!(&buf[..n], b"hrr-ok");
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 4. Second HRR refused immediately; unsupported HRR group (secp256r1) refused immediately
        for send_second in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            std::thread::scope(|scope| -> TestResult {
                let h = scope.spawn(move || -> Result<(), String> {
                    let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                    let _ = read_plaintext_hs(&mut sock)?;
                    if send_second {
                        let hrr = build_hrr(&hrr_random, [0x13, 0x01], Some(b"c1"), None);
                        write_raw_hs(&mut sock, &hrr)?;
                        let _ = read_plaintext_hs(&mut sock)?;
                        write_raw_hs(&mut sock, &hrr)?;
                    } else {
                        let hrr = build_hrr(&hrr_random, [0x13, 0x01], None, Some([0x00, 0x17]));
                        write_raw_hs(&mut sock, &hrr)?;
                    }
                    Ok(())
                });
                let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
                sock.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut ent = LabEntropy::from_seed([0x88; 32]);
                let err =
                    Tls13Stream::connect_client(sock, "ticket.fss.local", &trust, now, &mut ent);
                assert!(matches!(err, Err(Tls13Error::Protocol(_))));
                h.join().map_err(|_| "server panicked")??;
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn tls13_openssl_s_server_webpki_interop() -> TestResult {
        let openssl_ok = Command::new("openssl")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(openssl_ok, "openssl CLI expected for loopback interop test");
        let td = TempDirGuard::new("openssl_tls13")?;
        let now_s = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i128 + 3_600;
        let now = TimestampNs(now_s * 1_000_000_000);

        // Case 1: ECDSA P-256 CA -> leaf + TLS_AES_128_GCM_SHA256 + ALPN http/1.1
        let (p256_ca, p256_leaf, p256_key) =
            gen_openssl_ca_and_leaf(td.path(), "p256", "ec_p256", "DNS:p256.fss.local", false)?;
        run_openssl_s_server_case(
            &p256_ca,
            &p256_leaf,
            &p256_key,
            "TLS_AES_128_GCM_SHA256",
            "p256.fss.local",
            &[b"http/1.1"],
            CipherSuite::Aes128GcmSha256,
            Some(b"http/1.1"),
            now,
        )?;

        // Case 2: ECDSA P-384 CA -> wildcard leaf + TLS_AES_256_GCM_SHA384
        let (p384_ca, p384_leaf, p384_key) =
            gen_openssl_ca_and_leaf(td.path(), "p384", "ec_p384", "DNS:*.p384.fss.local", false)?;
        run_openssl_s_server_case(
            &p384_ca,
            &p384_leaf,
            &p384_key,
            "TLS_AES_256_GCM_SHA384",
            "edge.p384.fss.local",
            &[],
            CipherSuite::Aes256GcmSha384,
            None,
            now,
        )?;

        // Case 3: RSA-2048 (PKCS#1 v1.5 SHA-256 cert chain + RSA-PSS CertificateVerify) + ChaCha20
        let (rsa_ca, rsa_leaf, rsa_key) =
            gen_openssl_ca_and_leaf(td.path(), "rsa_p1", "rsa2048", "DNS:rsa.fss.local", false)?;
        run_openssl_s_server_case(
            &rsa_ca,
            &rsa_leaf,
            &rsa_key,
            "TLS_CHACHA20_POLY1305_SHA256",
            "rsa.fss.local",
            &[b"http/1.1"],
            CipherSuite::ChaCha20Poly1305Sha256,
            Some(b"http/1.1"),
            now,
        )?;

        // Case 4: RSA-2048 with X.509 id-RSASSA-PSS cert chain + TLS_AES_256_GCM_SHA384
        let (pss_ca, pss_leaf, pss_key) =
            gen_openssl_ca_and_leaf(td.path(), "rsa_pss", "rsa2048", "DNS:pss.fss.local", true)?;
        run_openssl_s_server_case(
            &pss_ca,
            &pss_leaf,
            &pss_key,
            "TLS_AES_256_GCM_SHA384",
            "pss.fss.local",
            &[],
            CipherSuite::Aes256GcmSha384,
            None,
            now,
        )?;

        // Case 5: Real OpenSSL 3-cert chain (Root -> Intermediate pathlen:0 -> Leaf) verification
        let root_der = parse_pem_certificates(&std::fs::read_to_string(&p256_ca)?)?;
        let leaf_der = parse_pem_certificates(&std::fs::read_to_string(&p256_leaf)?)?;
        let wrong_ca_der = parse_pem_certificates(&std::fs::read_to_string(&p384_ca)?)?;
        // Negative controls on real OpenSSL cert: wrong host, untrusted CA, expired timestamp
        let trust = TlsTrustPolicy::from_ca_certs_der(root_der);
        assert!(
            verify_certificate_chain(&leaf_der, &trust, "wrong.fss.local", now)
                .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );
        let untrusted = TlsTrustPolicy::from_ca_certs_der(wrong_ca_der);
        assert!(
            verify_certificate_chain(&leaf_der, &untrusted, "p256.fss.local", now)
                .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );
        let far_future = TimestampNs((now_s + 10 * 365 * 86_400) * 1_000_000_000);
        assert!(
            verify_certificate_chain(&leaf_der, &trust, "p256.fss.local", far_future)
                .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );

        // Case 6: Live negative controls against openssl s_server (wrong host + TLS 1.2 only)
        let port = pick_ephemeral_port()?;
        let _srv = spawn_openssl_server(
            port,
            &p256_leaf,
            &p256_key,
            &[
                "-tls1_3",
                "-ciphersuites",
                "TLS_AES_128_GCM_SHA256",
                "-www",
                "-naccept",
                "1",
            ],
        )?;
        let sock = connect_with_retry(port)?;
        let mut ent = LabEntropy::from_seed([0x91; 32]);
        let err = Tls13Stream::connect_client(sock, "evil.fss.local", &trust, now, &mut ent);
        assert!(err.is_err_and(|e| e.cert_error_code() == Some(ERR_NOTIFY_TLS_CERT_001)));

        let port12 = pick_ephemeral_port()?;
        let _srv12 = spawn_openssl_server(
            port12,
            &p256_leaf,
            &p256_key,
            &["-tls1_2", "-www", "-naccept", "1"],
        )?;
        let sock12 = connect_with_retry(port12)?;
        let mut ent12 = LabEntropy::from_seed([0x92; 32]);
        let err12 = Tls13Stream::connect_client(sock12, "p256.fss.local", &trust, now, &mut ent12);
        let err12_val = err12.err();
        assert!(
            matches!(
                err12_val,
                Some(Tls13Error::PeerAlert { .. } | Tls13Error::Protocol(_))
            ),
            "expected TLS 1.2 refusal alert/protocol error, got {err12_val:?}"
        );

        // Case 7: Multi-tier 3-cert chain (Root -> Intermediate pathlen:0 -> Leaf)
        let (r_pem, i_pem, l_pem) = gen_openssl_three_tier_chain(td.path())?;
        let r_der = parse_pem_certificates(&std::fs::read_to_string(r_pem)?)?;
        let mut chain = parse_pem_certificates(&std::fs::read_to_string(l_pem)?)?;
        chain.extend(parse_pem_certificates(&std::fs::read_to_string(i_pem)?)?);
        let root_trust = TlsTrustPolicy::from_ca_certs_der(r_der);
        verify_certificate_chain(&chain, &root_trust, "deep.fss.local", now)?;
        // Missing intermediate refuses chain
        assert!(
            verify_certificate_chain(&chain[..1], &root_trust, "deep.fss.local", now)
                .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );
        Ok(())
    }

    fn run_openssl(args: &[&str]) -> TestResult {
        let out = Command::new("openssl").args(args).output()?;
        if !out.status.success() {
            return Err(format!(
                "openssl {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }

    fn gen_openssl_key(path: &Path, kind: &str) -> TestResult {
        let p = path.to_str().ok_or("non-utf8 path")?;
        match kind {
            "ec_p256" => run_openssl(&[
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                p,
            ]),
            "ec_p384" => run_openssl(&[
                "ecparam",
                "-name",
                "secp384r1",
                "-genkey",
                "-noout",
                "-out",
                p,
            ]),
            "rsa2048" => run_openssl(&[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                p,
            ]),
            other => Err(format!("unknown key kind {other}").into()),
        }
    }

    fn gen_openssl_ca_and_leaf(
        dir: &Path,
        tag: &str,
        kind: &str,
        san: &str,
        use_pss: bool,
    ) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
        let ca_key = dir.join(format!("{tag}_ca.key"));
        let ca_pem = dir.join(format!("{tag}_ca.pem"));
        let leaf_key = dir.join(format!("{tag}_leaf.key"));
        let leaf_csr = dir.join(format!("{tag}_leaf.csr"));
        let leaf_pem = dir.join(format!("{tag}_leaf.pem"));
        let ca_ext = dir.join(format!("{tag}_ca.ext"));
        let leaf_ext = dir.join(format!("{tag}_leaf.ext"));
        gen_openssl_key(&ca_key, kind)?;
        gen_openssl_key(&leaf_key, kind)?;
        std::fs::write(
            &ca_ext,
            "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=FSS Test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )?;
        std::fs::write(
            &leaf_ext,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n"
            ),
        )?;
        let digest_flag = if kind == "ec_p384" {
            "-sha384"
        } else {
            "-sha256"
        };
        let ca_k = ca_key.to_str().ok_or("path")?;
        let ca_p = ca_pem.to_str().ok_or("path")?;
        let ca_e = ca_ext.to_str().ok_or("path")?;
        let l_k = leaf_key.to_str().ok_or("path")?;
        let l_c = leaf_csr.to_str().ok_or("path")?;
        let l_p = leaf_pem.to_str().ok_or("path")?;
        let l_e = leaf_ext.to_str().ok_or("path")?;

        let mut ca_args = vec![
            "req",
            "-x509",
            "-new",
            "-key",
            ca_k,
            digest_flag,
            "-days",
            "2",
            "-config",
            ca_e,
            "-out",
            ca_p,
        ];
        if use_pss {
            ca_args.extend_from_slice(&[
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-sigopt",
                "rsa_mgf1_md:sha256",
            ]);
        }
        run_openssl(&ca_args)?;
        run_openssl(&[
            "req",
            "-new",
            "-key",
            l_k,
            "-subj",
            "/CN=leaf.fss.local",
            "-out",
            l_c,
        ])?;
        let mut sign_args = vec![
            "x509",
            "-req",
            "-in",
            l_c,
            "-CA",
            ca_p,
            "-CAkey",
            ca_k,
            "-CAcreateserial",
            digest_flag,
            "-days",
            "2",
            "-extfile",
            l_e,
            "-out",
            l_p,
        ];
        if use_pss {
            sign_args.extend_from_slice(&[
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-sigopt",
                "rsa_mgf1_md:sha256",
            ]);
        }
        run_openssl(&sign_args)?;
        Ok((ca_pem, leaf_pem, leaf_key))
    }

    fn gen_openssl_three_tier_chain(
        dir: &Path,
    ) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
        let r_k = dir.join("r3.key");
        let r_p = dir.join("r3.pem");
        let r_e = dir.join("r3.ext");
        let i_k = dir.join("i3.key");
        let i_c = dir.join("i3.csr");
        let i_p = dir.join("i3.pem");
        let i_e = dir.join("i3.ext");
        let l_k = dir.join("l3.key");
        let l_c = dir.join("l3.csr");
        let l_p = dir.join("l3.pem");
        let l_e = dir.join("l3.ext");
        gen_openssl_key(&r_k, "ec_p384")?;
        gen_openssl_key(&i_k, "ec_p256")?;
        gen_openssl_key(&l_k, "ec_p256")?;
        std::fs::write(
            &r_e,
            "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=FSS Root 3\n[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign\n",
        )?;
        std::fs::write(
            &i_e,
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n",
        )?;
        std::fs::write(
            &l_e,
            "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:deep.fss.local\n",
        )?;
        run_openssl(&[
            "req",
            "-x509",
            "-new",
            "-key",
            r_k.to_str().ok_or("p")?,
            "-sha384",
            "-days",
            "2",
            "-config",
            r_e.to_str().ok_or("p")?,
            "-out",
            r_p.to_str().ok_or("p")?,
        ])?;
        run_openssl(&[
            "req",
            "-new",
            "-key",
            i_k.to_str().ok_or("p")?,
            "-subj",
            "/CN=FSS Inter 3",
            "-out",
            i_c.to_str().ok_or("p")?,
        ])?;
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            i_c.to_str().ok_or("p")?,
            "-CA",
            r_p.to_str().ok_or("p")?,
            "-CAkey",
            r_k.to_str().ok_or("p")?,
            "-CAcreateserial",
            "-sha384",
            "-days",
            "2",
            "-extfile",
            i_e.to_str().ok_or("p")?,
            "-out",
            i_p.to_str().ok_or("p")?,
        ])?;
        run_openssl(&[
            "req",
            "-new",
            "-key",
            l_k.to_str().ok_or("p")?,
            "-subj",
            "/CN=deep.fss.local",
            "-out",
            l_c.to_str().ok_or("p")?,
        ])?;
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            l_c.to_str().ok_or("p")?,
            "-CA",
            i_p.to_str().ok_or("p")?,
            "-CAkey",
            i_k.to_str().ok_or("p")?,
            "-CAcreateserial",
            "-sha256",
            "-days",
            "2",
            "-extfile",
            l_e.to_str().ok_or("p")?,
            "-out",
            l_p.to_str().ok_or("p")?,
        ])?;
        Ok((r_p, i_p, l_p))
    }

    fn pick_ephemeral_port() -> Result<u16, Box<dyn std::error::Error>> {
        let l = TcpListener::bind("127.0.0.1:0")?;
        Ok(l.local_addr()?.port())
    }

    fn spawn_openssl_server(
        port: u16,
        cert: &Path,
        key: &Path,
        extra: &[&str],
    ) -> Result<ChildGuard, Box<dyn std::error::Error>> {
        let mut cmd = Command::new("openssl");
        cmd.arg("s_server")
            .arg("-accept")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(cert)
            .arg("-key")
            .arg(key)
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(ChildGuard(cmd.spawn()?))
    }

    fn connect_with_retry(port: u16) -> Result<TcpStream, Box<dyn std::error::Error>> {
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
        for _ in 0..60 {
            if let Ok(sock) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                sock.set_read_timeout(Some(Duration::from_secs(5)))?;
                sock.set_write_timeout(Some(Duration::from_secs(5)))?;
                return Ok(sock);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!("timed out waiting for openssl s_server on port {port}").into())
    }

    #[allow(clippy::too_many_arguments)]
    fn run_openssl_s_server_case(
        ca_pem: &Path,
        leaf_pem: &Path,
        leaf_key: &Path,
        cipher_name: &str,
        sni: &str,
        alpn: &[&[u8]],
        expected_suite: CipherSuite,
        expected_alpn: Option<&[u8]>,
        now: TimestampNs,
    ) -> TestResult {
        let port = pick_ephemeral_port()?;
        let mut extra = vec![
            "-tls1_3",
            "-ciphersuites",
            cipher_name,
            "-groups",
            "X25519",
            "-www",
            "-naccept",
            "1",
        ];
        if !alpn.is_empty() {
            extra.extend_from_slice(&["-alpn", "http/1.1"]);
        }
        let _guard = spawn_openssl_server(port, leaf_pem, leaf_key, &extra)?;
        let sock = connect_with_retry(port)?;
        let trust = TlsTrustPolicy::from_pem_bundle(&std::fs::read_to_string(ca_pem)?)?;
        let mut entropy = LabEntropy::from_seed([0x99; 32]);
        let mut tls =
            Tls13Stream::connect_client_with_alpn(sock, sni, &trust, now, &mut entropy, alpn)?;
        assert_eq!(tls.negotiated_cipher_suite(), expected_suite);
        assert_eq!(tls.negotiated_alpn(), expected_alpn);
        assert!(tls.verified_peer_cert().is_some());

        let req = format!("GET / HTTP/1.0\r\nHost: {sni}\r\n\r\n");
        tls.write_application_data(req.as_bytes())?;
        let mut resp = Vec::new();
        let mut buf = [0_u8; 1024];
        loop {
            match tls.read_application_data(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    resp.extend_from_slice(&buf[..n]);
                    if resp.len() >= 1024 {
                        break;
                    }
                }
                Err(Tls13Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
        }
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.to_ascii_lowercase().starts_with("http/1.0 200 ok"),
            "unexpected OpenSSL response for {cipher_name}: {text}"
        );
        let _ = tls.close_notify();
        Ok(())
    }

    fn read_plaintext_hs(sock: &mut TcpStream) -> Result<Vec<u8>, String> {
        let mut hdr = [0_u8; 5];
        sock.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        sock.read_exact(&mut body).map_err(|e| e.to_string())?;
        Ok(body)
    }

    fn wrap_hs(ty: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len() as u32;
        let mut out = vec![
            ty,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ];
        out.extend_from_slice(body);
        out
    }

    fn write_raw_hs(sock: &mut TcpStream, hs: &[u8]) -> Result<(), String> {
        let len = hs.len() as u16;
        sock.write_all(&[22, 0x03, 0x03, (len >> 8) as u8, len as u8])
            .map_err(|e| e.to_string())?;
        sock.write_all(hs).map_err(|e| e.to_string())?;
        sock.flush().map_err(|e| e.to_string())
    }

    fn write_plaintext_hs(sock: &mut TcpStream, ty: u8, body: &[u8]) -> Result<(), String> {
        write_raw_hs(sock, &wrap_hs(ty, body))
    }

    fn build_hrr(
        random: &[u8; 32],
        cipher: [u8; 2],
        cookie: Option<&[u8]>,
        group: Option<[u8; 2]>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(random);
        body.push(0);
        body.extend_from_slice(&[cipher[0], cipher[1], 0x00]);
        let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        if let Some(c) = cookie {
            let ext_len = (2 + c.len()) as u16;
            exts.extend_from_slice(&[0x00, 0x2c]);
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&(c.len() as u16).to_be_bytes());
            exts.extend_from_slice(c);
        }
        if let Some(g) = group {
            exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, g[0], g[1]]);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        wrap_hs(2, &body)
    }

    fn build_sh_aes128(random: &[u8; 32], pk: &X25519PublicKey) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(random);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
        exts.extend_from_slice(pk.as_bytes());
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        wrap_hs(2, &body)
    }

    fn extract_x25519_key_share(ch: &[u8]) -> Result<X25519PublicKey, String> {
        let body = &ch[4..];
        let sid_len = usize::from(body[34]);
        let mut pos = 35 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2 + cs_len;
        let comp_len = usize::from(body[pos]);
        pos += 1 + comp_len;
        let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        let exts = &body[pos..pos + ext_len];
        let mut ep = 0;
        while ep + 4 <= exts.len() {
            let et = u16::from_be_bytes([exts[ep], exts[ep + 1]]);
            let el = usize::from(u16::from_be_bytes([exts[ep + 2], exts[ep + 3]]));
            ep += 4;
            if et == 0x0033 && el == 38 {
                let mut raw = [0_u8; 32];
                raw.copy_from_slice(&exts[ep + 6..ep + 38]);
                return Ok(X25519PublicKey(raw));
            }
            ep += el;
        }
        Err("missing x25519 key_share in CH2".to_owned())
    }

    fn test_expand_label(
        secret: &[u8],
        label: &[u8],
        ctx: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, String> {
        let key: [u8; 32] = secret.try_into().map_err(|_| "bad secret".to_owned())?;
        let mut info = Vec::new();
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(ctx.len() as u8);
        info.extend_from_slice(ctx);
        hkdf_sha256_expand(&key, &info, len)
            .map(|z| (*z).clone())
            .map_err(|_| "hkdf".to_owned())
    }

    fn write_enc_aes128(
        sock: &mut TcpStream,
        aead: &Aes128Gcm,
        iv: &[u8; 12],
        seq: u64,
        ct_type: u8,
        plain: &[u8],
    ) -> Result<(), String> {
        let mut inner = plain.to_vec();
        inner.push(ct_type);
        let ct_len = inner.len() + 16;
        let hdr = [23, 0x03, 0x03, (ct_len >> 8) as u8, ct_len as u8];
        let mut nonce = *iv;
        for (slot, b) in nonce[4..12].iter_mut().zip(seq.to_be_bytes()) {
            *slot ^= b;
        }
        let ct = aead
            .encrypt(&nonce, &hdr, &inner)
            .map_err(|e| e.to_string())?;
        sock.write_all(&hdr).map_err(|e| e.to_string())?;
        sock.write_all(&ct).map_err(|e| e.to_string())?;
        sock.flush().map_err(|e| e.to_string())
    }

    fn test_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.extend_from_slice(&[0x81, body.len() as u8]);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn test_ext_tlv(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut inner = test_tlv(0x06, oid);
        if critical {
            inner.extend_from_slice(&test_tlv(0x01, &[0xff]));
        }
        inner.extend_from_slice(&test_tlv(0x04, value));
        test_tlv(0x30, &inner)
    }

    fn test_cn_name(cn: &str) -> Vec<u8> {
        let atv = test_tlv(
            0x30,
            &[
                test_tlv(0x06, &[0x55, 0x04, 0x03]),
                test_tlv(0x0c, cn.as_bytes()),
            ]
            .concat(),
        );
        test_tlv(0x30, &test_tlv(0x31, &atv))
    }

    fn build_custom_ed25519_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_sk: &Ed25519SigningKey,
        issuer_sk: &Ed25519SigningKey,
        exts_inner: &[u8],
    ) -> Vec<u8> {
        let oid_ed25519 = [0x2b, 0x65, 0x70];
        let version = test_tlv(0xa0, &test_tlv(0x02, &[0x02]));
        let serial_tlv = test_tlv(0x02, &[serial]);
        let alg = test_tlv(0x30, &test_tlv(0x06, &oid_ed25519));
        let issuer = test_cn_name(issuer_cn);
        let validity = test_tlv(
            0x30,
            &[
                test_tlv(0x17, b"240101000000Z"),
                test_tlv(0x17, b"300101000000Z"),
            ]
            .concat(),
        );
        let subject = test_cn_name(subject_cn);
        let spki = test_tlv(
            0x30,
            &[
                alg.clone(),
                test_tlv(
                    0x03,
                    &[&[0x00][..], subject_sk.verifying_key().as_bytes()].concat(),
                ),
            ]
            .concat(),
        );
        let mut tbs_inner = [
            version,
            serial_tlv,
            alg.clone(),
            issuer,
            validity,
            subject,
            spki,
        ]
        .concat();
        if !exts_inner.is_empty() {
            tbs_inner.extend_from_slice(&test_tlv(0xa3, &test_tlv(0x30, exts_inner)));
        }
        let tbs = test_tlv(0x30, &tbs_inner);
        let sig = issuer_sk.sign(&tbs);
        test_tlv(
            0x30,
            &[tbs, alg, test_tlv(0x03, &[&[0x00][..], &sig].concat())].concat(),
        )
    }

    #[test]
    fn x509_audit_hardening_extensions_ku_eku_san_der_and_time() -> TestResult {
        const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f];
        const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
        const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
        const OID_NC: &[u8] = &[0x55, 0x1d, 0x1e]; // NameConstraints 2.5.29.30
        const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
        const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
        const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
        const OID_ANY_EKU: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

        let ca_sk = Ed25519SigningKey::from_seed([0xa1; 32]);
        let inter_sk = Ed25519SigningKey::from_seed([0xa2; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0xa3; 32]);
        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);

        let bc_ca = test_ext_tlv(OID_BC, true, &test_tlv(0x30, &[0x01, 0x01, 0xff]));
        let bc_leaf = test_ext_tlv(OID_BC, true, &test_tlv(0x30, &[]));
        let san_leaf = test_ext_tlv(
            OID_SAN,
            false,
            &test_tlv(0x30, &test_tlv(0x82, b"leaf.test")),
        );
        let ku_ca = test_ext_tlv(OID_KU, true, &test_tlv(0x03, &[0x02, 0x04]));
        let ku_leaf = test_ext_tlv(OID_KU, true, &test_tlv(0x03, &[0x07, 0x80]));
        let ku_key_enc = test_ext_tlv(OID_KU, true, &test_tlv(0x03, &[0x05, 0x20]));

        // 1. Unknown critical extension (NameConstraints 2.5.29.30) rejected; non-critical allowed
        let crit_nc = [
            bc_leaf.clone(),
            test_ext_tlv(OID_NC, true, &test_tlv(0x30, &[])),
        ]
        .concat();
        let crit_cert = build_custom_ed25519_cert(1, "CA", "leaf.test", &leaf_sk, &ca_sk, &crit_nc);
        assert!(parse_x509_der(&crit_cert).is_err());

        let noncrit_nc = [
            bc_leaf.clone(),
            test_ext_tlv(OID_NC, false, &test_tlv(0x30, &[])),
        ]
        .concat();
        let noncrit_cert =
            build_custom_ed25519_cert(2, "CA", "leaf.test", &leaf_sk, &ca_sk, &noncrit_nc);
        parse_x509_der(&noncrit_cert)?;

        // Duplicate extension OID rejected
        let dup_exts = [bc_leaf.clone(), bc_leaf.clone()].concat();
        let dup_cert = build_custom_ed25519_cert(3, "CA", "leaf.test", &leaf_sk, &ca_sk, &dup_exts);
        assert!(parse_x509_der(&dup_cert).is_err());

        // Explicit BOOLEAN FALSE (01 01 00) in extension critical flag rejected
        let bad_crit_bool = test_tlv(
            0x30,
            &[
                test_tlv(0x06, OID_BC),
                test_tlv(0x01, &[0x00]),
                test_tlv(0x04, &test_tlv(0x30, &[])),
            ]
            .concat(),
        );
        let bad_bool_cert =
            build_custom_ed25519_cert(4, "CA", "leaf.test", &leaf_sk, &ca_sk, &bad_crit_bool);
        assert!(parse_x509_der(&bad_bool_cert).is_err());

        // pathLenConstraint on non-CA rejected
        let bad_bc_pl = test_ext_tlv(OID_BC, true, &test_tlv(0x30, &test_tlv(0x02, &[0x00])));
        let bad_pl_cert =
            build_custom_ed25519_cert(5, "CA", "leaf.test", &leaf_sk, &ca_sk, &bad_bc_pl);
        assert!(parse_x509_der(&bad_pl_cert).is_err());

        // Non-zero unused trailing bits in KeyUsage BIT STRING rejected
        let bad_ku = test_ext_tlv(OID_KU, true, &test_tlv(0x03, &[0x07, 0x81]));
        let bad_ku_cert =
            build_custom_ed25519_cert(6, "CA", "leaf.test", &leaf_sk, &ca_sk, &bad_ku);
        assert!(parse_x509_der(&bad_ku_cert).is_err());

        // High-tag-number ASN.1 encoding (low 5 bits == 0x1f) rejected
        assert!(parse_x509_der(&[0x3f, 0x01, 0x00]).is_err());

        // 2. KeyUsage & ExtendedKeyUsage enforcement
        let good_ca = build_custom_ed25519_cert(
            10,
            "Root CA",
            "Root CA",
            &ca_sk,
            &ca_sk,
            &[bc_ca.clone(), ku_ca.clone()].concat(),
        );
        let ca_no_certsign = build_custom_ed25519_cert(
            11,
            "Root CA",
            "Root CA",
            &ca_sk,
            &ca_sk,
            &[bc_ca.clone(), ku_leaf.clone()].concat(),
        );
        let good_leaf = build_custom_ed25519_cert(
            12,
            "Root CA",
            "leaf.test",
            &leaf_sk,
            &ca_sk,
            &[
                bc_leaf.clone(),
                san_leaf.clone(),
                ku_leaf.clone(),
                test_ext_tlv(
                    OID_EKU,
                    false,
                    &test_tlv(0x30, &test_tlv(0x06, OID_SERVER_AUTH)),
                ),
            ]
            .concat(),
        );
        verify_certificate_chain(
            std::slice::from_ref(&good_leaf),
            &TlsTrustPolicy::from_ca_certs_der(vec![good_ca.clone()]),
            "leaf.test",
            now,
        )?;
        // CA without keyCertSign rejected
        assert!(
            verify_certificate_chain(
                std::slice::from_ref(&good_leaf),
                &TlsTrustPolicy::from_ca_certs_der(vec![ca_no_certsign]),
                "leaf.test",
                now,
            )
            .is_err()
        );
        // Leaf without digitalSignature rejected
        let leaf_no_ds = build_custom_ed25519_cert(
            13,
            "Root CA",
            "leaf.test",
            &leaf_sk,
            &ca_sk,
            &[bc_leaf.clone(), san_leaf.clone(), ku_key_enc].concat(),
        );
        assert!(
            verify_certificate_chain(
                &[leaf_no_ds],
                &TlsTrustPolicy::from_ca_certs_der(vec![good_ca.clone()]),
                "leaf.test",
                now,
            )
            .is_err()
        );
        // Leaf with clientAuth-only EKU or anyExtendedKeyUsage-only EKU rejected
        for eku_oid in [OID_CLIENT_AUTH, OID_ANY_EKU] {
            let bad_eku_leaf = build_custom_ed25519_cert(
                14,
                "Root CA",
                "leaf.test",
                &leaf_sk,
                &ca_sk,
                &[
                    bc_leaf.clone(),
                    san_leaf.clone(),
                    ku_leaf.clone(),
                    test_ext_tlv(OID_EKU, false, &test_tlv(0x30, &test_tlv(0x06, eku_oid))),
                ]
                .concat(),
            );
            assert!(
                verify_certificate_chain(
                    &[bad_eku_leaf],
                    &TlsTrustPolicy::from_ca_certs_der(vec![good_ca.clone()]),
                    "leaf.test",
                    now,
                )
                .is_err()
            );
        }
        // Intermediate with anyExtendedKeyUsage accepted; clientAuth-only rejected
        let inter_any_eku = build_custom_ed25519_cert(
            15,
            "Root CA",
            "Inter CA",
            &inter_sk,
            &ca_sk,
            &[
                bc_ca.clone(),
                ku_ca.clone(),
                test_ext_tlv(
                    OID_EKU,
                    false,
                    &test_tlv(0x30, &test_tlv(0x06, OID_ANY_EKU)),
                ),
            ]
            .concat(),
        );
        let inter_client_eku = build_custom_ed25519_cert(
            16,
            "Root CA",
            "Inter CA",
            &inter_sk,
            &ca_sk,
            &[
                bc_ca,
                ku_ca,
                test_ext_tlv(
                    OID_EKU,
                    false,
                    &test_tlv(0x30, &test_tlv(0x06, OID_CLIENT_AUTH)),
                ),
            ]
            .concat(),
        );
        let leaf_under_inter = build_custom_ed25519_cert(
            17,
            "Inter CA",
            "leaf.test",
            &leaf_sk,
            &inter_sk,
            &[bc_leaf.clone(), san_leaf.clone(), ku_leaf].concat(),
        );
        let ca_trust = TlsTrustPolicy::from_ca_certs_der(vec![good_ca.clone()]);
        verify_certificate_chain(
            &[leaf_under_inter.clone(), inter_any_eku.clone()],
            &ca_trust,
            "leaf.test",
            now,
        )?;
        assert!(
            verify_certificate_chain(
                &[leaf_under_inter.clone(), inter_client_eku],
                &ca_trust,
                "leaf.test",
                now,
            )
            .is_err()
        );

        // 3. Non-CA pinned self-signed leaf re-signed with different SAN rejected (exact match!)
        let pinned_leaf = build_custom_ed25519_cert(
            20,
            "self.test",
            "self.test",
            &leaf_sk,
            &leaf_sk,
            &[
                bc_leaf.clone(),
                test_ext_tlv(
                    OID_SAN,
                    false,
                    &test_tlv(0x30, &test_tlv(0x82, b"self.test")),
                ),
            ]
            .concat(),
        );
        let resigned_leaf = build_custom_ed25519_cert(
            20,
            "self.test",
            "self.test",
            &leaf_sk,
            &leaf_sk,
            &[
                bc_leaf.clone(),
                test_ext_tlv(
                    OID_SAN,
                    false,
                    &test_tlv(0x30, &test_tlv(0x82, b"evil.test")),
                ),
            ]
            .concat(),
        );
        let leaf_pin_trust = TlsTrustPolicy::from_ca_certs_der(vec![pinned_leaf.clone()]);
        verify_certificate_chain(&[pinned_leaf], &leaf_pin_trust, "self.test", now)?;
        assert!(
            verify_certificate_chain(&[resigned_leaf], &leaf_pin_trust, "evil.test", now).is_err()
        );

        // 4. Shorter valid chain with trailing expired / unparseable cert accepted
        let expired_trailing = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 99,
                issuer_cn: "Old Root",
                subject_cn: "Old Root",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_500_000_000,
                not_after_unix_s: 1_600_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let garbage_trailing = vec![0xde, 0xad, 0xbe, 0xef];
        verify_certificate_chain(
            &[
                good_leaf.clone(),
                expired_trailing.clone(),
                garbage_trailing.clone(),
            ],
            &ca_trust,
            "leaf.test",
            now,
        )?;
        verify_certificate_chain(
            &[
                leaf_under_inter,
                inter_any_eku,
                expired_trailing,
                garbage_trailing.clone(),
            ],
            &ca_trust,
            "leaf.test",
            now,
        )?;
        let spki_pin = parse_x509_der(&good_leaf)?.spki_sha256;
        verify_certificate_chain(
            &[good_leaf, garbage_trailing],
            &TlsTrustPolicy::from_pinned_leaf_spki(spki_pin),
            "leaf.test",
            now,
        )?;

        // 5. SAN-only non-DNS entry MUST NOT fall back to CN; empty SAN rejected
        let email_san_leaf = build_custom_ed25519_cert(
            30,
            "Root CA",
            "cn-only.test",
            &leaf_sk,
            &ca_sk,
            &[
                bc_leaf.clone(),
                test_ext_tlv(
                    OID_SAN,
                    false,
                    &test_tlv(0x30, &test_tlv(0x81, b"ops@cn-only.test")),
                ),
            ]
            .concat(),
        );
        let parsed_email_san = parse_x509_der(&email_san_leaf)?;
        assert!(parsed_email_san.has_san_extension);
        assert!(parsed_email_san.san_entries.is_empty());
        assert!(
            verify_certificate_chain(&[email_san_leaf], &ca_trust, "cn-only.test", now).is_err()
        );

        let empty_san_leaf = build_custom_ed25519_cert(
            31,
            "Root CA",
            "empty-san.test",
            &leaf_sk,
            &ca_sk,
            &[bc_leaf, test_ext_tlv(OID_SAN, false, &test_tlv(0x30, &[]))].concat(),
        );
        assert!(parse_x509_der(&empty_san_leaf).is_err());

        // 6. Outer vs inner signatureAlgorithm raw DER mismatch (NULL present vs omitted) rejected
        let oid_sha256_rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let alg_with_null = test_tlv(
            0x30,
            &[test_tlv(0x06, &oid_sha256_rsa), test_tlv(0x05, &[])].concat(),
        );
        let alg_no_null = test_tlv(0x30, &test_tlv(0x06, &oid_sha256_rsa));
        let ed_alg = test_tlv(0x30, &test_tlv(0x06, &[0x2b, 0x65, 0x70]));
        let mismatch_tbs = test_tlv(
            0x30,
            &[
                test_tlv(0xa0, &test_tlv(0x02, &[0x02])),
                test_tlv(0x02, &[0x01]),
                alg_no_null,
                test_cn_name("CA"),
                test_tlv(
                    0x30,
                    &[
                        test_tlv(0x17, b"240101000000Z"),
                        test_tlv(0x17, b"300101000000Z"),
                    ]
                    .concat(),
                ),
                test_cn_name("leaf.test"),
                test_tlv(
                    0x30,
                    &[
                        ed_alg,
                        test_tlv(
                            0x03,
                            &[&[0x00][..], leaf_sk.verifying_key().as_bytes()].concat(),
                        ),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        let mismatch_cert = test_tlv(
            0x30,
            &[mismatch_tbs, alg_with_null, test_tlv(0x03, &[0x00, 0xaa])].concat(),
        );
        assert!(parse_x509_der(&mismatch_cert).is_err());

        // 7. Timestamp UTF-8 DoS, sign chars, Gregorian days, leap sec 60, GeneralizedTime < 2050
        assert!(parse_x509_time_der(&test_tlv(0x17, b"2\xc3\xa9010101010Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x18, b"202\xc3\xa9010101010Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x18, b"-9990101000000Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x18, b"+2060101000000Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x17, b"260230000000Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x17, b"260229000000Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x17, b"240229000000Z")).is_ok());
        assert!(parse_x509_time_der(&test_tlv(0x17, b"260101000060Z")).is_err());
        assert!(parse_x509_time_der(&test_tlv(0x18, b"20491231235959Z")).is_err());
        assert_eq!(
            parse_x509_time_der(&test_tlv(0x18, b"20500101000000Z"))?,
            2_524_608_000
        );
        let mixed_time_cert = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 40,
                issuer_cn: "CA",
                subject_cn: "future.test",
                san_dns: &["future.test"],
                san_ips: &[],
                not_before_unix_s: 1_750_000_000, // 2025 -> UTCTime (0x17)
                not_after_unix_s: 2_556_144_000,  // 2051 -> GeneralizedTime (0x18)
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        let parsed_mixed = parse_x509_der(&mixed_time_cert)?;
        assert_eq!(parsed_mixed.not_before_unix_s, 1_750_000_000);
        assert_eq!(parsed_mixed.not_after_unix_s, 2_556_144_000);

        // 8. Base64 strict padding + non-UTF-8 comments outside PEM blocks
        assert_eq!(
            parse_pem_certificates(
                "-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n"
            )?,
            vec![vec![0x01]]
        );
        assert!(
            parse_pem_certificates(
                "-----BEGIN CERTIFICATE-----\nAR==\n-----END CERTIFICATE-----\n"
            )
            .is_err()
        );
        assert!(
            parse_pem_certificates(
                "-----BEGIN CERTIFICATE-----\nAQJ=\n-----END CERTIFICATE-----\n"
            )
            .is_err()
        );
        assert!(
            parse_pem_certificates(
                "-----BEGIN CERTIFICATE-----\nAQ==AQ==\n-----END CERTIFICATE-----\n"
            )
            .is_err()
        );
        let td = TempDirGuard::new("nonutf8_pem")?;
        let pem_path = td.path().join("latin1_comment.pem");
        let mut raw_bundle = b"# Cert\xe9 Latin-1 comment\n".to_vec();
        raw_bundle.extend_from_slice(encode_cert_pem(&good_ca).as_bytes());
        std::fs::write(&pem_path, &raw_bundle)?;
        assert_eq!(
            load_root_cas_pem_from_path(&pem_path)?,
            vec![good_ca.clone()]
        );

        // 9. TlsTrustPolicy::digest() is order-insensitive, deduplicating, and domain-separated
        let d_a = ContentDigest::sha256(b"pin-a");
        let d_b = ContentDigest::sha256(b"pin-b");
        let d_b_blake = ContentDigest::new(DigestAlgorithm::Blake3, d_b.bytes());
        let d_b_lab = d_b.with_laboratory(true);
        let p1 = TlsTrustPolicy {
            trusted_ca_certs_der: vec![b"ca-1".to_vec(), b"ca-2".to_vec()],
            pinned_leaf_spki_sha256: vec![d_a, d_b],
        };
        let p2 = TlsTrustPolicy {
            trusted_ca_certs_der: vec![b"ca-2".to_vec(), b"ca-1".to_vec(), b"ca-2".to_vec()],
            pinned_leaf_spki_sha256: vec![d_b, d_a, d_a],
        };
        let p_blake = TlsTrustPolicy {
            trusted_ca_certs_der: vec![b"ca-1".to_vec(), b"ca-2".to_vec()],
            pinned_leaf_spki_sha256: vec![d_a, d_b_blake],
        };
        let p_lab = TlsTrustPolicy {
            trusted_ca_certs_der: vec![b"ca-1".to_vec(), b"ca-2".to_vec()],
            pinned_leaf_spki_sha256: vec![d_a, d_b_lab],
        };
        let p_swapped = TlsTrustPolicy {
            trusted_ca_certs_der: vec![b"pin-a".to_vec(), b"pin-b".to_vec()],
            pinned_leaf_spki_sha256: vec![
                ContentDigest::sha256(b"ca-1"),
                ContentDigest::sha256(b"ca-2"),
            ],
        };
        assert_eq!(p1.digest(), p2.digest());
        assert_ne!(p1.digest(), p_blake.digest());
        assert_ne!(p1.digest(), p_lab.digest());
        assert_ne!(p1.digest(), p_swapped.digest());

        // 10. Oversized RSA modulus fails cleanly with InvalidPublicKey
        let huge_n = vec![0xff_u8; 513];
        assert_eq!(
            RsaPublicKey::from_components(&huge_n, 65_537),
            Err(RsaError::InvalidPublicKey)
        );
        Ok(())
    }

    #[test]
    fn tls13_audit_hardening_boundaries_dos_key_update_hrr_and_extensions() -> TestResult {
        let ca_sk = Ed25519SigningKey::from_seed([0xb1; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0xb2; 32]);
        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "Audit CA",
                subject_cn: "Audit CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 2,
                issuer_cn: "Audit CA",
                subject_cn: "audit.fss.local",
                san_dns: &["audit.fss.local"],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);
        let hrr_random: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];

        // 1. Invalid server_name rejected before handshake
        for bad_name in ["", "bad\r\n.local", "caf\u{00e9}.local"] {
            let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
            let mut ent = LabEntropy::from_seed([0xb3; 32]);
            let err = Tls13Stream::connect_client(&mut cursor, bad_name, &trust, now, &mut ent);
            assert!(matches!(err, Err(Tls13Error::Protocol(_))));
        }

        // 2. Key-change record-boundary smuggling: SH || EE coalesced in one plaintext record
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = read_plaintext_hs(&mut sock)?;
                let mut ent = LabEntropy::from_seed([0xb4; 32]);
                let srv_sk = X25519SecretKey::generate(&mut ent).map_err(|e| e.to_string())?;
                let mut coalesced = build_sh_aes128(&[0x11; 32], &srv_sk.public_key());
                coalesced.extend_from_slice(&wrap_hs(8, &[0x00, 0x00]));
                write_raw_hs(&mut sock, &coalesced)
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xb5; 32]);
            let err = Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent);
            assert!(matches!(err, Err(Tls13Error::Protocol(_))));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 3. Repeated ChangeCipherSpec (> 2) rejected on client; CCS before ClientHello rejected on server
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = read_plaintext_hs(&mut sock)?;
                for _ in 0..3 {
                    sock.write_all(&[20, 0x03, 0x03, 0x00, 0x01, 0x01])
                        .map_err(|e| e.to_string())?;
                }
                sock.flush().map_err(|e| e.to_string())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xb6; 32]);
            let err = Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent);
            assert!(matches!(err, Err(Tls13Error::Protocol(_))));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut ent = LabEntropy::from_seed([0xb7; 32]);
                let res = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent);
                if matches!(res, Err(Tls13Error::Protocol(_))) {
                    Ok(())
                } else {
                    Err("expected Protocol error for CCS before ClientHello".to_owned())
                }
            });
            let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.write_all(&[20, 0x03, 0x03, 0x00, 0x01, 0x01])?;
            sock.flush()?;
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 4. Zero-length inner encrypted Handshake fragment rejected
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let ch1 = read_plaintext_hs(&mut sock)?;
                let client_pk = extract_x25519_key_share(&ch1)?;
                let mut ent = LabEntropy::from_seed([0xb8; 32]);
                let srv_sk = X25519SecretKey::generate(&mut ent).map_err(|e| e.to_string())?;
                let sh = build_sh_aes128(&[0x22; 32], &srv_sk.public_key());
                write_raw_hs(&mut sock, &sh)?;
                let mut tr = Sha256Hasher::new();
                tr.update(&ch1);
                tr.update(&sh);
                let shared = srv_sk
                    .diffie_hellman(&client_pk)
                    .map_err(|e| e.to_string())?;
                let empty = sha256(&[]);
                let early = hkdf_sha256_extract(&[0_u8; 32], &[0_u8; 32]);
                let d1 = test_expand_label(&*early, b"derived", &empty, 32)?;
                let hs = hkdf_sha256_extract(&d1, &*shared);
                let ch_sh = tr.finalize().map_err(|_| "sha256".to_owned())?;
                let s_hs = test_expand_label(&*hs, b"s hs traffic", &ch_sh, 32)?;
                let s_key: [u8; 16] = test_expand_label(&s_hs, b"key", &[], 16)?
                    .try_into()
                    .map_err(|_| "key".to_owned())?;
                let s_iv: [u8; 12] = test_expand_label(&s_hs, b"iv", &[], 12)?
                    .try_into()
                    .map_err(|_| "iv".to_owned())?;
                let aead = Aes128Gcm::new(&s_key);
                write_enc_aes128(&mut sock, &aead, &s_iv, 0, 22, &[])
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xb9; 32]);
            let err = Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent);
            assert!(matches!(err, Err(Tls13Error::Protocol(_))));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 5. HRR with key_share = X25519 (with or without cookie) rejected; HRR with no cookie rejected
        for (cookie_opt, group_opt) in [
            (None, Some([0x00, 0x1d])),
            (Some(&b"tok"[..]), Some([0x00, 0x1d])),
            (None, None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            std::thread::scope(|scope| -> TestResult {
                let h = scope.spawn(move || -> Result<(), String> {
                    let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                    let _ = read_plaintext_hs(&mut sock)?;
                    let hrr = build_hrr(&hrr_random, [0x13, 0x01], cookie_opt, group_opt);
                    write_raw_hs(&mut sock, &hrr)
                });
                let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
                sock.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut ent = LabEntropy::from_seed([0xba; 32]);
                let err =
                    Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent);
                assert!(matches!(err, Err(Tls13Error::Protocol(_))));
                h.join().map_err(|_| "server panicked")??;
                Ok(())
            })?;
        }

        // 6. Duplicate and unsolicited ServerHello extensions rejected
        for extra_ext in [
            &[0x00_u8, 0x2b, 0x00, 0x02, 0x03, 0x04][..], // duplicate supported_versions
            &[0x00_u8, 0x00, 0x00, 0x00][..],             // unsolicited server_name in SH
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            std::thread::scope(|scope| -> TestResult {
                let h = scope.spawn(move || -> Result<(), String> {
                    let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                    let _ = read_plaintext_hs(&mut sock)?;
                    let mut ent = LabEntropy::from_seed([0xbb; 32]);
                    let srv_sk = X25519SecretKey::generate(&mut ent).map_err(|e| e.to_string())?;
                    let mut body = Vec::new();
                    body.extend_from_slice(&[0x03, 0x03]);
                    body.extend_from_slice(&[0x33; 32]);
                    body.push(0);
                    body.extend_from_slice(&[0x13, 0x01, 0x00]);
                    let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
                    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
                    exts.extend_from_slice(srv_sk.public_key().as_bytes());
                    exts.extend_from_slice(extra_ext);
                    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    body.extend_from_slice(&exts);
                    write_plaintext_hs(&mut sock, 2, &body)
                });
                let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
                sock.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut ent = LabEntropy::from_seed([0xbc; 32]);
                let err =
                    Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent);
                assert!(matches!(err, Err(Tls13Error::Protocol(_))));
                h.join().map_err(|_| "server panicked")??;
                Ok(())
            })?;
        }

        // 7. Post-handshake KeyUpdate (request_update = 0 and 1) rotates keys in both directions,
        //    and <= 4 empty ApplicationData records succeed while > 4 trigger BudgetExceeded + fatal
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<Vec<u8>, String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut ent = LabEntropy::from_seed([0xbd; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                // KeyUpdate(0): server rotates send only
                srv.send_test_key_update(0).map_err(|e| e.to_string())?;
                for _ in 0..4 {
                    srv.send_test_empty_app_data().map_err(|e| e.to_string())?;
                }
                srv.write_application_data(b"after-ku0")
                    .map_err(|e| e.to_string())?;
                // KeyUpdate(1): server rotates send, expects client KeyUpdate(0) + rotated send
                srv.send_test_key_update(1).map_err(|e| e.to_string())?;
                srv.write_application_data(b"after-ku1")
                    .map_err(|e| e.to_string())?;
                let mut rbuf = [0_u8; 64];
                let rn = srv
                    .read_application_data(&mut rbuf)
                    .map_err(|e| e.to_string())?;
                // Send 5 consecutive empty ApplicationData records to trip cap (> 4)
                for _ in 0..5 {
                    srv.send_test_empty_app_data().map_err(|e| e.to_string())?;
                }
                Ok(rbuf[..rn].to_vec())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xbe; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent)?;
            let mut buf = [0_u8; 64];
            let n0 = cli.read_application_data(&mut buf)?;
            assert_eq!(&buf[..n0], b"after-ku0");
            let n1 = cli.read_application_data(&mut buf)?;
            assert_eq!(&buf[..n1], b"after-ku1");
            cli.write_application_data(b"client-rotated")?;
            let err = cli.read_application_data(&mut buf);
            assert!(matches!(err, Err(Tls13Error::BudgetExceeded(_))));
            // Connection is now poisoned (fatal == true)
            assert!(matches!(
                cli.write_application_data(b"nope"),
                Err(Tls13Error::Protocol(_))
            ));
            let received = h.join().map_err(|_| "server panicked")??;
            assert_eq!(received, b"client-rotated");
            Ok(())
        })?;

        // 8. close_notify during fragmented post-handshake rejected + write_closed enforced
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let mut ent = LabEntropy::from_seed([0xbf; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                // Partial NewSessionTicket (header declares 10-byte body, only 2 bytes sent)
                srv.send_test_post_hs_raw(&[4, 0, 0, 10, 0xaa, 0xbb])
                    .map_err(|e| e.to_string())?;
                srv.close_notify().map_err(|e| e.to_string())?;
                if srv.write_application_data(b"after-close").is_ok() {
                    return Err("write after close_notify must fail".to_owned());
                }
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xc0; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "audit.fss.local", &trust, now, &mut ent)?;
            let mut buf = [0_u8; 16];
            assert!(matches!(
                cli.read_application_data(&mut buf),
                Err(Tls13Error::Protocol(_))
            ));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 9. EncryptedExtensions, Certificate, and ClientHello strict parser checks
        // Valid empty server_name when sent_sni=true; rejected when sent_sni=false or non-empty
        let ee_sni_empty = [0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            parse_encrypted_extensions_for_test(&ee_sni_empty, &[], true)?,
            None
        );
        assert!(parse_encrypted_extensions_for_test(&ee_sni_empty, &[], false).is_err());
        let ee_sni_nonempty = [0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00];
        assert!(parse_encrypted_extensions_for_test(&ee_sni_nonempty, &[], true).is_err());
        // Duplicate server_name in EE rejected; unsolicited extension 0x001c rejected
        let ee_dup = [0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(parse_encrypted_extensions_for_test(&ee_dup, &[], true).is_err());
        let ee_unsolicited = [0x00, 0x04, 0x00, 0x1c, 0x00, 0x00];
        assert!(parse_encrypted_extensions_for_test(&ee_unsolicited, &[], true).is_err());
        // Valid supported_groups in EE accepted
        let ee_groups = [0x00, 0x08, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d];
        assert_eq!(
            parse_encrypted_extensions_for_test(&ee_groups, &[], true)?,
            None
        );

        // Certificate message: empty entry (clen == 0), non-zero extensions, and > MAX_CERT_CHAIN_LEN rejected
        let cert_zero_len = [0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(parse_certificate_message_for_test(&cert_zero_len).is_err());
        let cert_with_ext = [
            0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x01, 0x00,
        ];
        assert!(parse_certificate_message_for_test(&cert_with_ext).is_err());
        let mut too_many = vec![0x00, 0x00, 0x00, ((MAX_CERT_CHAIN_LEN + 1) * 6) as u8];
        for _ in 0..=MAX_CERT_CHAIN_LEN {
            too_many.extend_from_slice(&[0x00, 0x00, 0x01, 0xaa, 0x00, 0x00]);
        }
        assert!(parse_certificate_message_for_test(&too_many).is_err());

        // ClientHello: odd cipher_suites length and non-null compression rejected
        let mut bad_ch = vec![0x03, 0x03];
        bad_ch.extend_from_slice(&[0x00; 32]);
        bad_ch.push(0); // sid_len
        bad_ch.extend_from_slice(&[0x00, 0x03, 0x13, 0x03, 0x00]); // odd cs_len
        bad_ch.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        assert!(parse_client_hello_for_test(&bad_ch).is_err());
        let mut bad_comp_ch = vec![0x03, 0x03];
        bad_comp_ch.extend_from_slice(&[0x00; 32]);
        bad_comp_ch.push(0);
        bad_comp_ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x03]);
        bad_comp_ch.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]); // non-null compression
        assert!(parse_client_hello_for_test(&bad_comp_ch).is_err());
        Ok(())
    }

    #[test]
    fn pass3_smtp_post_data_5xx_indeterminate_pre_send_parse_dot_stuff_and_ehlo() -> TestResult {
        use fss_core::{
            BudgetVector, ContextAuthority, IdempotencyKey, OperationId, RootAuthoritySpec,
        };
        use fss_vault::{
            CAP_SECRET_READ_001, CAP_SECRET_WRITE_001, KdfParams, LocalEncryptedVault,
            SecretAccessCx, SecretBytes, SecretId, SecretStore,
        };

        use super::super::smtp::{
            SmtpSecurityMode, SmtpTlsTarget, dispatch_smtp_tls, dot_stuff_rfc5321,
            try_parse_complete_smtp_reply,
        };
        use super::super::{
            DisclosureProfile, DnsResolutionReceipt, DnsResolver, ERR_NOTIFY_INDETERMINATE_001,
            ERR_NOTIFY_TRANSPORT_001, NotifyDeadlineCx, NotifyError, NotifyLimits, NotifyPayload,
            PinnedDnsResolver,
        };

        struct EmptyDnsResolver;
        impl DnsResolver for EmptyDnsResolver {
            fn resolve(
                &self,
                hostname: &str,
                port: u16,
                now: TimestampNs,
            ) -> Result<DnsResolutionReceipt, NotifyError> {
                Ok(DnsResolutionReceipt {
                    hostname: hostname.to_ascii_lowercase(),
                    port,
                    resolved_addrs: Vec::new(),
                    resolved_at_ns: now,
                    resolution_digest: ContentDigest::sha256(b"empty-dns-smtp"),
                })
            }
        }

        fn read_tls_until(
            tls: &mut Tls13Stream<TcpStream>,
            buf: &mut Vec<u8>,
            delim: &[u8],
        ) -> Result<Vec<u8>, String> {
            let mut tmp = [0_u8; 512];
            loop {
                if let Some(pos) = buf.windows(delim.len()).position(|w| w == delim) {
                    let rest = buf.split_off(pos + delim.len());
                    return Ok(core::mem::replace(buf, rest));
                }
                let n = tls
                    .read_application_data(&mut tmp)
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("unexpected EOF reading TLS SMTP command".to_owned());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        // Bare \r and bare \n normalized to \r\n BEFORE dot-stuffing (CVE-2023-51764).
        assert_eq!(dot_stuff_rfc5321(b"a\r.\r\n"), b"a\r\n..\r\n.\r\n");
        assert_eq!(dot_stuff_rfc5321(b"a\n.\n"), b"a\r\n..\r\n.\r\n");
        assert_eq!(dot_stuff_rfc5321(b"a\r\r.\r\n"), b"a\r\n\r\n..\r\n.\r\n");
        assert_eq!(dot_stuff_rfc5321(b"a\r"), b"a\r\n.\r\n");
        assert_eq!(
            dot_stuff_rfc5321(b".lead\r\na.b\r\n"),
            b"..lead\r\na.b\r\n.\r\n"
        );

        // Pre-DATA malformed SMTP replies classify as pre_send; post-DATA as Indeterminate.
        for bad in [&b"250 \xff\r\n"[..], b"XYZ ok\r\n", b"250?ok\r\n"] {
            let pre = try_parse_complete_smtp_reply(bad, false);
            assert!(
                pre.is_err_and(|e| e.is_pre_send_failure() && e.code == ERR_NOTIFY_TRANSPORT_001)
            );
            let post = try_parse_complete_smtp_reply(bad, true);
            assert!(
                post.is_err_and(
                    |e| !e.is_pre_send_failure() && e.code == ERR_NOTIFY_INDETERMINATE_001
                )
            );
        }
        assert_eq!(
            try_parse_complete_smtp_reply(b"250-hello\r\n250 ok\r\n", false)?,
            Some((250, "250-hello\n250 ok".to_owned()))
        );

        let ca_sk = Ed25519SigningKey::from_seed([0xd1; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0xd2; 32]);
        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "SMTP Pass3 CA",
                subject_cn: "SMTP Pass3 CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 2,
                issuer_cn: "SMTP Pass3 CA",
                subject_cn: "smtp.fss.test",
                san_dns: &["smtp.fss.test"],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);
        let user_sid = SecretId::parse("secret:relay:smtp-pass3-user")?;
        let pass_sid = SecretId::parse("secret:relay:smtp-pass3-pass")?;

        // client_ehlo_domain containing ASCII space (0x20) rejected pre-send.
        let bad_ehlo = SmtpTlsTarget::new(
            "smtp-bad-ehlo",
            "smtp.fss.test",
            465,
            SmtpSecurityMode::ImplicitTls,
            "bad host.local",
            "alerts@fss.test",
            vec!["owner@fss.test".to_owned()],
            user_sid.clone(),
            pass_sid.clone(),
            trust.clone(),
            DisclosureProfile::ReferencesV1,
            None,
            None,
        );
        assert!(
            bad_ehlo.is_err_and(|e| e.is_pre_send_failure() && e.code == ERR_NOTIFY_TRANSPORT_001)
        );

        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let target = SmtpTlsTarget::new(
            "smtp-5xx",
            "smtp.fss.test",
            addr.port(),
            SmtpSecurityMode::ImplicitTls,
            "site.fss.local",
            "alerts@fss.test",
            vec!["owner@fss.test".to_owned()],
            user_sid.clone(),
            pass_sid.clone(),
            trust,
            DisclosureProfile::ReferencesV1,
            None,
            None,
        )?;

        let td = TempDirGuard::new("pass3_smtp_5xx")?;
        let master = SecretBytes::from_slice(b"pass3-smtp-vault-passphrase")?;
        let mut vault = LocalEncryptedVault::open_with_entropy(
            td.path().join("vault"),
            KdfParams::for_testing(1)?,
            LabEntropy::from_seed([0xd3; 32]),
        );
        vault.initialize(&master)?;
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:notify-pass3-smtp".to_owned(),
            operation_id: OperationId::parse("op:vault:notify-pass3-smtp")?,
            principal: "principal:operator:pass3".to_owned(),
            capabilities: vec![
                CAP_SECRET_READ_001.to_owned(),
                CAP_SECRET_WRITE_001.to_owned(),
            ],
            deadline: None,
            priority: 100,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:owner".to_owned(),
            retention_scope: "retention:standard".to_owned(),
            anchor_universe: ContentDigest::sha256(b"universe"),
            generation: 1,
        })?;
        let secret_cx = SecretAccessCx::new(authority, target.secret_scope.clone(), now)?;
        vault.store(
            &secret_cx,
            &user_sid,
            SecretBytes::from_slice(b"relay-user")?,
        )?;
        vault.store(
            &secret_cx,
            &pass_sid,
            SecretBytes::from_slice(b"relay-pass")?,
        )?;

        let payload = NotifyPayload {
            operation_id: OperationId::parse("op:notify:smtp:pass3:5xx")?,
            idempotency_key: IdempotencyKey::parse("idempotency:notify:smtp:pass3:5xx")?,
            event_root: ContentDigest::sha256(b"evt-root-5xx"),
            event_revision_digest: ContentDigest::sha256(b"evt-rev-5xx"),
            channel: "smtp-5xx".to_owned(),
            event_metadata: None,
            visual_attachment: None,
        };

        // Empty DNS resolved_addrs fails closed pre-send instead of panicking.
        let empty_deadline = NotifyDeadlineCx::new(now, Duration::from_secs(5))?;
        let mut empty_ent = LabEntropy::from_seed([0xd4; 32]);
        let empty_err = dispatch_smtp_tls(
            &target,
            &payload,
            &vault,
            &secret_cx,
            &EmptyDnsResolver,
            &empty_deadline,
            NotifyLimits::default(),
            &mut empty_ent,
        );
        assert!(empty_err.is_err_and(|e| {
            e.is_pre_send_failure() && e.code == ERR_NOTIFY_TRANSPORT_001 && e.dns_receipt.is_some()
        }));

        // Post-DATA SMTP 550 MUST classify as Indeterminate (bytes already hit the wire).
        let dns = PinnedDnsResolver::new().with_entry("smtp.fss.test", addr);
        let deadline = NotifyDeadlineCx::new(now, Duration::from_secs(5))?;
        let mut cli_ent = LabEntropy::from_seed([0xd5; 32]);
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der];
            let sk = leaf_sk;
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                let mut srv_ent = LabEntropy::from_seed([0xd6; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut srv_ent)
                    .map_err(|e| e.to_string())?;
                srv.write_application_data(b"220 smtp.fss.test ESMTP\r\n")
                    .map_err(|e| e.to_string())?;
                let mut buf = Vec::new();
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n")?; // EHLO
                srv.write_application_data(b"250 smtp.fss.test\r\n")
                    .map_err(|e| e.to_string())?;
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n")?; // AUTH PLAIN
                srv.write_application_data(b"235 Auth OK\r\n")
                    .map_err(|e| e.to_string())?;
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n")?; // MAIL FROM
                srv.write_application_data(b"250 OK\r\n")
                    .map_err(|e| e.to_string())?;
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n")?; // RCPT TO
                srv.write_application_data(b"250 OK\r\n")
                    .map_err(|e| e.to_string())?;
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n")?; // DATA
                srv.write_application_data(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .map_err(|e| e.to_string())?;
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n.\r\n")?; // body
                srv.write_application_data(b"550 5.7.1 rejected after DATA\r\n")
                    .map_err(|e| e.to_string())?;
                let _ = read_tls_until(&mut srv, &mut buf, b"\r\n"); // best-effort QUIT
                let _ = srv.close_notify();
                Ok(())
            });
            let res = dispatch_smtp_tls(
                &target,
                &payload,
                &vault,
                &secret_cx,
                &dns,
                &deadline,
                NotifyLimits::default(),
                &mut cli_ent,
            );
            assert!(res.is_err_and(|e| {
                !e.is_pre_send_failure()
                    && e.code == ERR_NOTIFY_INDETERMINATE_001
                    && e.dns_receipt.is_some()
            }));
            h.join().map_err(|_| "SMTP 5xx server panicked")??;
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn pass3_x509_rejects_ca_leaf_and_non_ca_key_cert_sign() -> TestResult {
        const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f];
        const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
        const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
        const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
        const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

        let ca_sk = Ed25519SigningKey::from_seed([0xe1; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0xe2; 32]);
        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);

        let bc_ca = test_ext_tlv(OID_BC, true, &test_tlv(0x30, &[0x01, 0x01, 0xff]));
        let bc_leaf = test_ext_tlv(OID_BC, true, &test_tlv(0x30, &[]));
        let san_leaf = test_ext_tlv(
            OID_SAN,
            false,
            &test_tlv(0x30, &test_tlv(0x82, b"ca-leaf.test")),
        );
        let ku_ca = test_ext_tlv(OID_KU, true, &test_tlv(0x03, &[0x02, 0x04]));
        let ku_ds_and_ca = test_ext_tlv(OID_KU, true, &test_tlv(0x03, &[0x02, 0x84]));
        let eku_srv = test_ext_tlv(
            OID_EKU,
            false,
            &test_tlv(0x30, &test_tlv(0x06, OID_SERVER_AUTH)),
        );

        let root_ca = build_custom_ed25519_cert(
            1,
            "Root CA",
            "Root CA",
            &ca_sk,
            &ca_sk,
            &[ku_ca.clone(), bc_ca.clone()].concat(), // KU before BC must still parse cleanly
        );
        assert!(parse_x509_der(&root_ca)?.is_ca);

        // Leaf asserting BasicConstraints cA = TRUE rejected under CA trust AND SPKI pin trust.
        let ca_flagged_leaf = build_custom_ed25519_cert(
            2,
            "Root CA",
            "ca-leaf.test",
            &leaf_sk,
            &ca_sk,
            &[
                bc_ca.clone(),
                san_leaf.clone(),
                ku_ds_and_ca.clone(),
                eku_srv,
            ]
            .concat(),
        );
        let ca_leaf_spki = parse_x509_der(&ca_flagged_leaf)?.spki_sha256;
        assert!(
            verify_certificate_chain(
                std::slice::from_ref(&ca_flagged_leaf),
                &TlsTrustPolicy::from_ca_certs_der(vec![root_ca]),
                "ca-leaf.test",
                now,
            )
            .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );
        assert!(
            verify_certificate_chain(
                std::slice::from_ref(&ca_flagged_leaf),
                &TlsTrustPolicy::from_pinned_leaf_spki(ca_leaf_spki),
                "ca-leaf.test",
                now,
            )
            .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );

        // Self-signed CA root directly pinned in trust roots cannot be presented as a leaf.
        let self_signed_ca_with_san = build_custom_ed25519_cert(
            3,
            "ca-leaf.test",
            "ca-leaf.test",
            &ca_sk,
            &ca_sk,
            &[bc_ca, san_leaf.clone(), ku_ds_and_ca].concat(),
        );
        assert!(
            verify_certificate_chain(
                std::slice::from_ref(&self_signed_ca_with_san),
                &TlsTrustPolicy::from_ca_certs_der(vec![self_signed_ca_with_san.clone()]),
                "ca-leaf.test",
                now,
            )
            .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );

        // Non-CA certificate asserting KeyUsage keyCertSign rejected (with or without BC).
        let non_ca_with_bc = build_custom_ed25519_cert(
            4,
            "Root CA",
            "ca-leaf.test",
            &leaf_sk,
            &ca_sk,
            &[bc_leaf, san_leaf.clone(), ku_ca.clone()].concat(),
        );
        assert!(
            parse_x509_der(&non_ca_with_bc)
                .is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );
        let non_ca_no_bc = build_custom_ed25519_cert(
            5,
            "Root CA",
            "ca-leaf.test",
            &leaf_sk,
            &ca_sk,
            &[san_leaf, ku_ca].concat(),
        );
        assert!(
            parse_x509_der(&non_ca_no_bc).is_err_and(|e| e.error_code() == ERR_NOTIFY_TLS_CERT_001)
        );
        Ok(())
    }

    #[test]
    fn pass3_tls13_key_update_cap_half_close_client_nst_ccs_and_fatal_io() -> TestResult {
        let ca_sk = Ed25519SigningKey::from_seed([0xe5; 32]);
        let leaf_sk = Ed25519SigningKey::from_seed([0xe6; 32]);
        let ca_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "TLS Pass3 CA",
                subject_cn: "TLS Pass3 CA",
                san_dns: &[],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: true,
            },
            &ca_sk.verifying_key(),
            &ca_sk,
        );
        let leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 2,
                issuer_cn: "TLS Pass3 CA",
                subject_cn: "pass3.fss.local",
                san_dns: &["pass3.fss.local"],
                san_ips: &[],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &ca_sk,
        );
        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);

        // 1. Per-connection KeyUpdate cap (<= 32 succeeds even across app data; 33rd fails + fatal).
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                let mut ent = LabEntropy::from_seed([0xe7; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                for _ in 0..32 {
                    srv.send_test_key_update(0).map_err(|e| e.to_string())?;
                    srv.write_application_data(b"x")
                        .map_err(|e| e.to_string())?;
                }
                srv.send_test_key_update(0).map_err(|e| e.to_string())?;
                let _ = srv.write_application_data(b"y");
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xe8; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "pass3.fss.local", &trust, now, &mut ent)?;
            let mut buf = [0_u8; 8];
            for _ in 0..32 {
                let n = cli.read_application_data(&mut buf)?;
                assert_eq!(&buf[..n], b"x");
            }
            assert!(matches!(
                cli.read_application_data(&mut buf),
                Err(Tls13Error::BudgetExceeded(_))
            ));
            assert!(matches!(
                cli.write_application_data(b"poisoned"),
                Err(Tls13Error::Protocol(_))
            ));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 2. Half-closed KeyUpdate(1) after client close_notify rotates recv without writing reply.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let (tx_closed, rx_closed) = std::sync::mpsc::channel::<()>();
            let (tx_done, rx_done) = std::sync::mpsc::channel::<()>();
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
                let mut ent = LabEntropy::from_seed([0xe9; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                rx_closed
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                srv.send_test_key_update(1).map_err(|e| e.to_string())?;
                srv.write_application_data(b"after-half-close")
                    .map_err(|e| e.to_string())?;
                rx_done
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                let mut rbuf = [0_u8; 16];
                let rn = srv
                    .read_application_data(&mut rbuf)
                    .map_err(|e| e.to_string())?;
                if rn != 0 {
                    return Err(format!("expected close_notify EOF, got {rn} bytes"));
                }
                let mut raw: &TcpStream = srv.get_ref();
                let mut trailing = [0_u8; 16];
                let tn = raw.read(&mut trailing).map_err(|e| e.to_string())?;
                if tn != 0 {
                    return Err(format!("client emitted {tn} bytes after close_notify"));
                }
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xea; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "pass3.fss.local", &trust, now, &mut ent)?;
            cli.close_notify()?;
            tx_closed.send(())?;
            let mut buf = [0_u8; 32];
            let n = cli.read_application_data(&mut buf)?;
            assert_eq!(&buf[..n], b"after-half-close");
            drop(cli);
            tx_done.send(())?;
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 3. Client-sent NewSessionTicket rejected on server stream.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut ent = LabEntropy::from_seed([0xeb; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                let mut rbuf = [0_u8; 16];
                if matches!(
                    srv.read_application_data(&mut rbuf),
                    Err(Tls13Error::Protocol(_))
                ) {
                    Ok(())
                } else {
                    Err("server must reject client-sent NewSessionTicket".to_owned())
                }
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xec; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "pass3.fss.local", &trust, now, &mut ent)?;
            cli.send_test_new_session_ticket(b"client-nst")?;
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 4. Plaintext ChangeCipherSpec interleaved inside fragmented ServerHello rejected.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let h = scope.spawn(move || -> Result<(), String> {
                let (mut sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let _ = read_plaintext_hs(&mut sock)?;
                let mut ent = LabEntropy::from_seed([0xed; 32]);
                let srv_sk = X25519SecretKey::generate(&mut ent).map_err(|e| e.to_string())?;
                let sh = build_sh_aes128(&[0x44; 32], &srv_sk.public_key());
                write_raw_hs(&mut sock, &sh[..10])?;
                sock.write_all(&[20, 0x03, 0x03, 0x00, 0x01, 0x01])
                    .map_err(|e| e.to_string())?;
                let _ = sock.flush();
                let _ = write_raw_hs(&mut sock, &sh[10..]);
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xee; 32]);
            let err = Tls13Stream::connect_client(sock, "pass3.fss.local", &trust, now, &mut ent);
            assert!(matches!(err, Err(Tls13Error::Protocol(_))));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 5. consecutive_empty_app persists across TimedOut without resetting.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let (tx_sent3, rx_sent3) = std::sync::mpsc::channel::<()>();
            let (tx_more, rx_more) = std::sync::mpsc::channel::<()>();
            let chain = vec![leaf_der.clone()];
            let sk = leaf_sk.clone();
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let mut ent = LabEntropy::from_seed([0xef; 32]);
                let mut srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                for _ in 0..3 {
                    srv.send_test_empty_app_data().map_err(|e| e.to_string())?;
                }
                tx_sent3.send(()).map_err(|e| e.to_string())?;
                rx_more
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                for _ in 0..2 {
                    srv.send_test_empty_app_data().map_err(|e| e.to_string())?;
                }
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xf0; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "pass3.fss.local", &trust, now, &mut ent)?;
            rx_sent3.recv_timeout(Duration::from_secs(5))?;
            cli.get_ref()
                .set_read_timeout(Some(Duration::from_millis(120)))?;
            let mut buf = [0_u8; 8];
            let first = cli.read_application_data(&mut buf);
            assert!(matches!(
                &first,
                Err(Tls13Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    )
            ));
            cli.get_ref()
                .set_read_timeout(Some(Duration::from_secs(5)))?;
            tx_more.send(())?;
            assert!(matches!(
                cli.read_application_data(&mut buf),
                Err(Tls13Error::BudgetExceeded(_))
            ));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;

        // 6. UnexpectedEof at record boundary latches fatal = true.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        std::thread::scope(|scope| -> TestResult {
            let chain = vec![leaf_der];
            let sk = leaf_sk;
            let h = scope.spawn(move || -> Result<(), String> {
                let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
                let mut ent = LabEntropy::from_seed([0xf1; 32]);
                let srv = Tls13Stream::accept_server(sock, &chain, &sk, &mut ent)
                    .map_err(|e| e.to_string())?;
                drop(srv);
                Ok(())
            });
            let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut ent = LabEntropy::from_seed([0xf2; 32]);
            let mut cli =
                Tls13Stream::connect_client(sock, "pass3.fss.local", &trust, now, &mut ent)?;
            let mut buf = [0_u8; 8];
            let eof_err = cli.read_application_data(&mut buf);
            assert!(matches!(
                &eof_err,
                Err(Tls13Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
            ));
            assert!(matches!(
                cli.read_application_data(&mut buf),
                Err(Tls13Error::Protocol(_))
            ));
            h.join().map_err(|_| "server panicked")??;
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn pass3_url_ntfy_approvals_json_len_empty_dns_and_aop013() -> TestResult {
        use fss_core::{
            BudgetVector, CanonicalEncode, CanonicalEncoder, ContextAuthority, EventId,
            IdempotencyKey, OperationId, RootAuthoritySpec,
        };
        use fss_vault::{
            CAP_SECRET_READ_001, CAP_SECRET_WRITE_001, KdfParams, LocalEncryptedVault,
            SecretAccessCx, SecretBytes, SecretId, SecretStore,
        };

        use super::super::relays::NtfyTarget;
        use super::super::webhook::{
            HttpsWebhookTarget, ValidatedHttpsUrl, WebhookFeedbackAction, WebhookStandingMetadata,
            build_webhook_json_body_with_standing, dispatch_https_webhook,
        };
        use super::super::{
            DisclosureProfile, DnsResolutionReceipt, DnsResolver, ERR_NOTIFY_DISCLOSURE_001,
            ERR_NOTIFY_TRANSPORT_001, NOTIFY_WEBHOOK_ROUTE_DOMAIN, NotifyDeadlineCx, NotifyError,
            NotifyEventMetadata, NotifyLimits, NotifyPayload, json_str_encoded_len, push_json_str,
        };

        // Invalid bracketed hosts refused; valid IPv6 accepted.
        for bad in ["https://[]/h", "https://[bad!]/h", "https://[127.0.0.1]/h"] {
            assert!(
                ValidatedHttpsUrl::parse_production(bad)
                    .is_err_and(|e| e.code == ERR_NOTIFY_TRANSPORT_001),
                "expected refusal for {bad}"
            );
        }
        let v6 = ValidatedHttpsUrl::parse_production("https://[::1]:8443/h")?;
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8443);
        assert_eq!(v6.path, "/h");

        // Dot segments before '?' refused; '..' strictly inside query string accepted.
        for bad in [
            "https://hooks.fss.test/v1/..?x=1",
            "https://hooks.fss.test/v1/.?x=1",
        ] {
            assert!(
                ValidatedHttpsUrl::parse_production(bad)
                    .is_err_and(|e| e.code == ERR_NOTIFY_TRANSPORT_001),
                "expected refusal for {bad}"
            );
        }
        let with_query =
            ValidatedHttpsUrl::parse_production("https://hooks.fss.test/v1/hook?ref=../ok")?;
        assert_eq!(with_query.path, "/v1/hook?ref=../ok");

        // ntfy rejects base URLs with query strings.
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(ContentDigest::sha256(b"spki-pass3"));
        let ntfy_sid = SecretId::parse("secret:relay:ntfy-pass3")?;
        for bad_base in [
            "https://ntfy.fss.test/base?foo=1",
            "https://ntfy.fss.test/?foo=1",
        ] {
            let err = NtfyTarget::new(
                "ntfy-q",
                bad_base,
                "alerts",
                ntfy_sid.clone(),
                trust.clone(),
                DisclosureProfile::ReferencesV1,
                None,
                None,
                4,
                Vec::new(),
            );
            assert!(err.is_err_and(|e| e.code == ERR_NOTIFY_TRANSPORT_001));
        }

        // Laboratory approval digests refused fail-closed.
        let real = ContentDigest::sha256(b"approval-real-pass3");
        let lab = real.with_laboratory(true);
        assert!(
            DisclosureProfile::EventMetadataV1
                .validate_approvals(Some(lab), None)
                .is_err_and(|e| e.code == ERR_NOTIFY_DISCLOSURE_001)
        );
        assert!(
            DisclosureProfile::EventMetadataVisualV1
                .validate_approvals(Some(lab), Some(real))
                .is_err_and(|e| e.code == ERR_NOTIFY_DISCLOSURE_001)
        );
        assert!(
            DisclosureProfile::EventMetadataVisualV1
                .validate_approvals(Some(real), Some(lab))
                .is_err_and(|e| e.code == ERR_NOTIFY_DISCLOSURE_001)
        );
        DisclosureProfile::EventMetadataVisualV1.validate_approvals(Some(real), Some(real))?;

        // Exact JSON string length helper matches push_json_str across escapes and UTF-8.
        for sample in [
            "",
            "plain",
            "a\"b\\c\nd\re\tf\x00\x1f",
            "caf\u{00e9}-\u{1f600}",
        ] {
            let mut rendered = String::new();
            push_json_str(&mut rendered, sample);
            assert_eq!(json_str_encoded_len(sample), Some(rendered.len()));
        }

        // SSO-01: webhook feedback payload and route_digest bind AOP-013 (never AOP-014).
        let rev_digest = ContentDigest::sha256(b"evt-standing-rev-1");
        let standing = WebhookStandingMetadata {
            corroboration: None,
            policy_basis: None,
            rule_id: None,
            feedback: Some(WebhookFeedbackAction {
                event_id: "evt:standing:1".to_owned(),
                revision_digest: rev_digest,
                verdicts: vec!["confirmed".to_owned(), "false_alarm".to_owned()],
            }),
        };
        let payload = NotifyPayload {
            operation_id: OperationId::parse("op:notify:wh:aop013")?,
            idempotency_key: IdempotencyKey::parse("idempotency:notify:wh:aop013")?,
            event_root: ContentDigest::sha256(b"evt-root-aop013"),
            event_revision_digest: rev_digest,
            channel: "wh-aop013".to_owned(),
            event_metadata: Some(NotifyEventMetadata {
                event_id: EventId::parse("evt:standing:1")?,
                revision: 1,
                kind: "unknown_presence".to_owned(),
                lifecycle: "observed".to_owned(),
                zone_ids: vec!["entry".to_owned()],
                summary: "Standing alert feedback check".to_owned(),
            }),
            visual_attachment: None,
        };
        let body = build_webhook_json_body_with_standing(
            &payload,
            DisclosureProfile::EventMetadataV1,
            Some(&standing),
        )?;
        assert!(body.contains("\"feedback\":{\"op\":\"AOP-013\",\"event_id\":\"evt:standing:1\""));
        assert!(!body.contains("AOP-014"));

        let wh_sid = SecretId::parse("secret:webhook:aop013")?;
        let target = HttpsWebhookTarget::new(
            "wh-aop013",
            "https://hooks.fss.test/alert",
            wh_sid.clone(),
            trust.clone(),
            DisclosureProfile::EventMetadataV1,
            Some(real),
            None,
        )?
        .with_standing_metadata(standing);

        let expected_digest = |op_code: &str| {
            let mut enc = CanonicalEncoder::new();
            enc.text(NOTIFY_WEBHOOK_ROUTE_DOMAIN);
            enc.text("wh-aop013");
            enc.text("hooks.fss.test");
            enc.u32(443);
            enc.text("/alert");
            wh_sid.encode_canonical(&mut enc);
            enc.digest(trust.digest());
            enc.text(DisclosureProfile::EventMetadataV1.as_str());
            enc.bool(true);
            enc.digest(real);
            enc.bool(false);
            enc.text("standing_metadata");
            enc.bool(false);
            enc.bool(false);
            enc.bool(false);
            enc.bool(true);
            enc.text(op_code);
            enc.text("evt:standing:1");
            enc.digest(rev_digest);
            enc.u64(2);
            enc.text("confirmed");
            enc.text("false_alarm");
            ContentDigest::sha256(&enc.finish())
        };
        assert_eq!(target.route_digest, expected_digest("AOP-013"));
        assert_ne!(target.route_digest, expected_digest("AOP-014"));

        // Empty DNS resolved_addrs on webhook fails closed pre-send instead of panicking.
        struct EmptyDnsResolver;
        impl DnsResolver for EmptyDnsResolver {
            fn resolve(
                &self,
                hostname: &str,
                port: u16,
                now: TimestampNs,
            ) -> Result<DnsResolutionReceipt, NotifyError> {
                Ok(DnsResolutionReceipt {
                    hostname: hostname.to_ascii_lowercase(),
                    port,
                    resolved_addrs: Vec::new(),
                    resolved_at_ns: now,
                    resolution_digest: ContentDigest::sha256(b"empty-dns-wh"),
                })
            }
        }
        let now = TimestampNs(1_750_000_000_i128 * 1_000_000_000);
        let td = TempDirGuard::new("pass3_wh_dns")?;
        let master = SecretBytes::from_slice(b"pass3-wh-vault-passphrase")?;
        let mut vault = LocalEncryptedVault::open_with_entropy(
            td.path().join("vault"),
            KdfParams::for_testing(1)?,
            LabEntropy::from_seed([0xf3; 32]),
        );
        vault.initialize(&master)?;
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:notify-pass3-wh".to_owned(),
            operation_id: OperationId::parse("op:vault:notify-pass3-wh")?,
            principal: "principal:operator:pass3".to_owned(),
            capabilities: vec![
                CAP_SECRET_READ_001.to_owned(),
                CAP_SECRET_WRITE_001.to_owned(),
            ],
            deadline: None,
            priority: 100,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:owner".to_owned(),
            retention_scope: "retention:standard".to_owned(),
            anchor_universe: ContentDigest::sha256(b"universe"),
            generation: 1,
        })?;
        let secret_cx = SecretAccessCx::new(authority, target.secret_scope.clone(), now)?;
        vault.store(
            &secret_cx,
            &wh_sid,
            SecretBytes::from_slice(b"hmac-secret-pass3")?,
        )?;
        let deadline = NotifyDeadlineCx::new(now, Duration::from_secs(5))?;
        let mut ent = LabEntropy::from_seed([0xf4; 32]);
        let err = dispatch_https_webhook(
            &target,
            &payload,
            &vault,
            &secret_cx,
            &EmptyDnsResolver,
            &deadline,
            NotifyLimits::default(),
            &mut ent,
        );
        assert!(err.is_err_and(|e| {
            e.is_pre_send_failure() && e.code == ERR_NOTIFY_TRANSPORT_001 && e.dns_receipt.is_some()
        }));
        Ok(())
    }

    #[test]
    fn canonical_endpoint_scope_brackets_ipv6_consistently_across_webhook_and_relays() -> TestResult
    {
        use fss_core::ContentDigest;
        use fss_vault::SecretId;

        use super::super::DisclosureProfile;
        use super::super::relays::{NtfyTarget, PushoverTarget};
        use super::super::webhook::{HttpsWebhookTarget, ValidatedHttpsUrl};
        use super::super::x509::TlsTrustPolicy;

        let trust = TlsTrustPolicy::from_pinned_leaf_spki(ContentDigest::sha256(b"spki-ipv6"));
        let parsed = ValidatedHttpsUrl::parse_production("https://[2001:db8::1]:8443/hook")?;
        assert_eq!(
            parsed.canonical_endpoint_scope(),
            "https://[2001:db8::1]:8443/hook"
        );

        let wh = HttpsWebhookTarget::new(
            "wh-v6",
            "https://[2001:db8::1]:8443/hook",
            SecretId::parse("secret:webhook:v6")?,
            trust.clone(),
            DisclosureProfile::ReferencesV1,
            None,
            None,
        )?;
        assert_eq!(
            wh.secret_scope.endpoint_scope(),
            "https://[2001:db8::1]:8443/hook"
        );

        let ntfy = NtfyTarget::new(
            "ntfy-v6",
            "https://[2001:db8::1]:8443/base",
            "alerts",
            SecretId::parse("secret:relay:ntfy-v6")?,
            trust.clone(),
            DisclosureProfile::ReferencesV1,
            None,
            None,
            4,
            Vec::new(),
        )?;
        assert_eq!(
            ntfy.secret_scope.endpoint_scope(),
            "https://[2001:db8::1]:8443/base/alerts"
        );

        let pushover = PushoverTarget::new(
            "po-v6",
            "https://[2001:db8::1]:8443/1/messages.json",
            SecretId::parse("secret:relay:po-app-v6")?,
            SecretId::parse("secret:relay:po-user-v6")?,
            trust,
            DisclosureProfile::ReferencesV1,
            None,
            None,
            0,
        )?;
        assert_eq!(
            pushover.secret_scope.endpoint_scope(),
            "https://[2001:db8::1]:8443/1/messages.json"
        );

        // Hostname and IPv4 canonical scopes remain byte-identical.
        assert_eq!(
            ValidatedHttpsUrl::parse_production("https://hooks.fss.test/alert")?
                .canonical_endpoint_scope(),
            "https://hooks.fss.test:443/alert"
        );
        assert_eq!(
            ValidatedHttpsUrl::parse_production("https://192.0.2.10:8443/hook")?
                .canonical_endpoint_scope(),
            "https://192.0.2.10:8443/hook"
        );
        Ok(())
    }
}
