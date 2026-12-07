#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSTMF01`), canonical sorted-key JSON v1, every-byte wire
//! tamper, wire-preserved `SchemaMismatch` / `RootLastViolation`, non-canonical decode, self-binding
//! `closureDigest`, root-last ordering & acyclicity, immutable-identity compatibility, all 11
//! missing required fields, unknown keys on root/child/`sourceAnchor`, embedded `sourceAnchor`
//! `SchemaMismatch` preservation, seeded property round-trip, and Draft 2020-12 JSON Schema oracle
//! test suite for `SCHEMA-TRANSFER-MANIFEST-001` (`fss.transfer_manifest.v1`).

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, EvidenceAnchorRecordV1, MAX_TRANSFER_MANIFEST_WIRE_BYTES, RecoveryClass,
    Sha256Hasher, TRANSFER_MANIFEST_FORMAT_VERSION, TRANSFER_MANIFEST_WIRE_MAGIC,
    TransferManifestChildV1, TransferManifestError, TransferManifestV1,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct SeededRng(u64);

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_digest(&mut self, tag: &str) -> ContentDigest {
        let mut buf = Vec::with_capacity(tag.len() + 16);
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        ContentDigest::sha256(&buf)
    }
}

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn sample_anchor() -> EvidenceAnchorRecordV1 {
    EvidenceAnchorRecordV1 {
        deployment_id: "dep:site-01".to_owned(),
        observation_epoch: 12,
        capsule_sequence: 440,
        authority_root: d("anchor:authority:001").to_text(),
        device_generation: "devgen:cam01:v2".to_owned(),
        stream_generation: "streamgen:cam01:v4".to_owned(),
        schema_epoch: 3,
        policy_epoch: 5,
        adapter_epoch: 2,
        model_generation: Some("modelgen:det:v1".to_owned()),
        calibration_generation: Some("calgen:site01:v3".to_owned()),
        graph_generation: None,
        search_generation: None,
        privacy_epoch: Some(7),
    }
}

fn full_sealed_manifest() -> TestResult<TransferManifestV1> {
    let manifest = TransferManifestV1 {
        root_id: d("manifest:root:full").to_text(),
        manifest_id: format!("manifest:{}", d("manifest:root:full")),
        object_class: "media_segment_bundle".to_owned(),
        children: vec![
            TransferManifestChildV1 {
                id: d("child:chunk:001").to_text(),
                length: 4096,
                role: "media_chunk".to_owned(),
                repair_group: Some("raptorq-g0".to_owned()),
            },
            TransferManifestChildV1 {
                id: d("child:chunk:002").to_text(),
                length: 2048,
                role: "media_chunk".to_owned(),
                repair_group: Some("raptorq-g0".to_owned()),
            },
            TransferManifestChildV1 {
                id: d("child:meta:001").to_text(),
                length: 512,
                role: "metadata".to_owned(),
                repair_group: None,
            },
        ],
        total_bytes: 6656,
        chunking_policy: "fixed-4096-v1".to_owned(),
        repair_policy: "raptorq-gf256-overhead-15pct".to_owned(),
        encryption_context: "aead:chacha20poly1305:dek-epoch-4".to_owned(),
        source_anchor: Some(sample_anchor()),
        closure_digest: String::new(),
    }
    .sealed_closure()?;
    Ok(manifest)
}

fn minimal_empty_children_manifest() -> TestResult<TransferManifestV1> {
    let manifest = TransferManifestV1 {
        root_id: d("manifest:root:empty").to_text(),
        manifest_id: format!("manifest:{}", d("manifest:root:empty")),
        object_class: "empty_marker".to_owned(),
        children: Vec::new(),
        total_bytes: 0,
        chunking_policy: "none-v1".to_owned(),
        repair_policy: "none-v1".to_owned(),
        encryption_context: "plaintext-lab-only".to_owned(),
        source_anchor: None,
        closure_digest: String::new(),
    }
    .sealed_closure()?;
    Ok(manifest)
}

#[test]
fn transfer_manifest_v1_roundtrips_wire_json_and_closure_digest() -> TestResult {
    assert_eq!(TransferManifestV1::SCHEMA, "fss.transfer_manifest.v1");
    assert_eq!(
        TransferManifestV1::DIGEST_DOMAIN,
        "fss.transfer_manifest.record.v1"
    );

    let full = full_sealed_manifest()?;
    assert!(!full.grants_effect_authority());
    full.verify_closure_digest()?;
    // Prefix-free domain separation: closureDigest and full manifest_digest are strictly distinct.
    assert_ne!(full.closure_digest, full.manifest_digest()?.to_text());

    let wire = full.to_canonical_bytes()?;
    assert_eq!(&wire[..8], &TRANSFER_MANIFEST_WIRE_MAGIC);
    let ver: [u8; 4] = wire[8..12].try_into()?;
    assert_eq!(u32::from_be_bytes(ver), TRANSFER_MANIFEST_FORMAT_VERSION);
    let from_wire = TransferManifestV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, full);
    from_wire.verify_closure_digest()?;
    assert_eq!(from_wire.manifest_digest()?, full.manifest_digest()?);

    let json_a = full.to_canonical_json()?;
    let json_b = full.to_canonical_json()?;
    assert_eq!(json_a, json_b);
    let from_json = TransferManifestV1::from_json(&json_a)?;
    assert_eq!(from_json, full);
    assert_eq!(from_json.to_canonical_bytes()?, wire);

    // Minimal empty-children manifest with null sourceAnchor roundtrips cleanly.
    let empty = minimal_empty_children_manifest()?;
    empty.verify_closure_digest()?;
    let empty_json = empty.to_canonical_json()?;
    assert!(empty_json.contains("\"sourceAnchor\":null"));
    assert_eq!(TransferManifestV1::from_json(&empty_json)?, empty);
    assert_eq!(
        TransferManifestV1::from_canonical_bytes(&empty.to_canonical_bytes()?)?,
        empty
    );

    // Optional repairGroup omission in incoming JSON parses identically to null.
    let omitted_rg = json_a.replacen(",\"repairGroup\":null", "", 1);
    assert_ne!(omitted_rg, json_a);
    assert_eq!(TransferManifestV1::from_json(&omitted_rg)?, full);

    Ok(())
}

#[test]
fn transfer_manifest_v1_rejects_every_wire_byte_tamper_and_preserves_wire_errors() -> TestResult {
    let manifest = full_sealed_manifest()?;
    let wire = manifest.to_canonical_bytes()?;

    // Every single byte flip in FSSTMF01 envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            TransferManifestV1::from_canonical_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST fail",
            wire.len()
        );
    }

    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert_eq!(
            TransferManifestV1::from_canonical_bytes(&wire[..cut]),
            Err(TransferManifestError::Truncated)
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(
        TransferManifestV1::from_canonical_bytes(&trailing),
        Err(TransferManifestError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        TransferManifestV1::from_canonical_bytes(&bad_magic),
        Err(TransferManifestError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_be_bytes());
    assert_eq!(
        TransferManifestV1::from_canonical_bytes(&bad_ver),
        Err(TransferManifestError::UnsupportedVersion(99))
    );

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = TransferManifestV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, TransferManifestError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let body_end = wire.len() - 32;
    let mut h = Sha256Hasher::new();
    h.update(TransferManifestV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire[..body_end]);
    assert_eq!(&wire[body_end..], &h.finalize()?);

    let huge = vec![0u8; MAX_TRANSFER_MANIFEST_WIRE_BYTES + 1];
    assert_eq!(
        TransferManifestV1::from_canonical_bytes(&huge)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-SCHEMA-UNSUPPORTED-001")
    );

    // Checksum-valid wire envelope with wrong schema MUST preserve SchemaMismatch.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.transfer_manifest.v99");
    let bad_schema_payload = bad_schema_enc.finish();
    let mut bad_schema_wire = Vec::new();
    bad_schema_wire.extend_from_slice(&TRANSFER_MANIFEST_WIRE_MAGIC);
    bad_schema_wire.extend_from_slice(&TRANSFER_MANIFEST_FORMAT_VERSION.to_be_bytes());
    bad_schema_wire.extend_from_slice(&(bad_schema_payload.len() as u32).to_be_bytes());
    bad_schema_wire.extend_from_slice(&bad_schema_payload);
    let mut h_schema = Sha256Hasher::new();
    h_schema.update(TransferManifestV1::SCHEMA.as_bytes());
    h_schema.update(&[0]);
    h_schema.update(&bad_schema_wire);
    bad_schema_wire.extend_from_slice(&h_schema.finalize()?);
    let schema_err = TransferManifestV1::from_canonical_bytes(&bad_schema_wire)
        .err()
        .ok_or("wire schema mismatch must fail")?;
    assert_eq!(
        schema_err,
        TransferManifestError::SchemaMismatch {
            expected: TransferManifestV1::SCHEMA,
            observed: "fss.transfer_manifest.v99".to_owned(),
        }
    );
    assert_eq!(schema_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    // Checksum-valid wire envelope with mismatched totalBytes MUST preserve RootLastViolation
    // (ERR-PUBLICATION-PARTIAL-001).
    let mut bad_sum_manifest = full_sealed_manifest()?;
    bad_sum_manifest.total_bytes += 1;
    let bad_sum_payload = bad_sum_manifest.canonical_bytes();
    let mut bad_sum_wire = Vec::new();
    bad_sum_wire.extend_from_slice(&TRANSFER_MANIFEST_WIRE_MAGIC);
    bad_sum_wire.extend_from_slice(&TRANSFER_MANIFEST_FORMAT_VERSION.to_be_bytes());
    bad_sum_wire.extend_from_slice(&(bad_sum_payload.len() as u32).to_be_bytes());
    bad_sum_wire.extend_from_slice(&bad_sum_payload);
    let mut h_rl = Sha256Hasher::new();
    h_rl.update(TransferManifestV1::SCHEMA.as_bytes());
    h_rl.update(&[0]);
    h_rl.update(&bad_sum_wire);
    bad_sum_wire.extend_from_slice(&h_rl.finalize()?);
    let rl_err = TransferManifestV1::from_canonical_bytes(&bad_sum_wire)
        .err()
        .ok_or("wire totalBytes mismatch must fail")?;
    assert!(matches!(
        rl_err,
        TransferManifestError::RootLastViolation(_)
    ));
    assert_eq!(rl_err.error_id(), "ERR-PUBLICATION-PARTIAL-001");

    // Pre-allocation bound defense: claiming 500_000 children in tiny payload MUST fail cleanly.
    let mut oom_enc = CanonicalEncoder::new();
    oom_enc.text(TransferManifestV1::SCHEMA);
    oom_enc.text(&manifest.root_id);
    oom_enc.text(&manifest.manifest_id);
    oom_enc.text("media");
    oom_enc.u64(500_000);
    let oom_raw = oom_enc.finish();
    let mut oom_dec = CanonicalDecoder::new(&oom_raw);
    assert_eq!(
        TransferManifestV1::decode_canonical(&mut oom_dec),
        Err(ContractError::CountBoundExceeded)
    );

    Ok(())
}

#[test]
fn transfer_manifest_v1_enforces_root_last_closure_and_immutable_identity() -> TestResult {
    let base = full_sealed_manifest()?;
    base.verify_immutable_identity(&base)?;

    // 1. Root-last order verification: all children MUST appear strictly before rootId & manifestId.
    let c0 = base.children[0].id.as_str();
    let c1 = base.children[1].id.as_str();
    let c2 = base.children[2].id.as_str();
    let root = base.root_id.as_str();
    let mid = base.manifest_id.as_str();

    base.verify_root_last_order(&[c0, c1, c2, root])?;
    base.verify_root_last_order(&[c2, c0, c1, mid, root])?;

    // Root published before child c2 MUST fail with ERR-PUBLICATION-PARTIAL-001.
    let early_root = base
        .verify_root_last_order(&[c0, c1, root, c2])
        .err()
        .ok_or("root before child must fail")?;
    assert!(matches!(
        early_root,
        TransferManifestError::RootLastViolation(_)
    ));
    assert_eq!(early_root.error_id(), "ERR-PUBLICATION-PARTIAL-001");

    // Manifest published before child c2 MUST fail.
    assert!(matches!(
        base.verify_root_last_order(&[c0, c1, mid, c2, root]),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    // Missing child before root MUST fail.
    assert!(matches!(
        base.verify_root_last_order(&[c0, c1, root]),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    // Missing root MUST fail.
    assert!(matches!(
        base.verify_root_last_order(&[c0, c1, c2]),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    // 2. Self-referential rootId or manifestId in children MUST fail root-last acyclicity.
    let mut self_root = base.clone();
    self_root.children[0].id = self_root.root_id.clone();
    assert!(matches!(
        self_root.validate(),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    let mut self_manifest = base.clone();
    self_manifest.children[0].id = self_manifest.manifest_id.clone();
    assert!(matches!(
        self_manifest.validate(),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    // 3. totalBytes mismatch or u64 overflow MUST fail with RootLastViolation.
    let mut wrong_total = base.clone();
    wrong_total.total_bytes += 1;
    assert!(matches!(
        wrong_total.validate(),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    let mut overflow = base.clone();
    overflow.children[0].length = u64::MAX;
    overflow.children[1].length = 1;
    assert!(matches!(
        overflow.validate(),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    // 4. Tampering with closureDigest or body fails verify_closure_digest with ClosureDigestMismatch.
    let mut tampered_closure = base.clone();
    tampered_closure.closure_digest = d("forged:closure").to_text();
    let cerr = tampered_closure
        .verify_closure_digest()
        .err()
        .ok_or("tampered closureDigest must fail")?;
    assert!(matches!(
        cerr,
        TransferManifestError::ClosureDigestMismatch { .. }
    ));
    assert_eq!(cerr.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let mut tampered_body = base.clone();
    tampered_body.repair_policy = "none-v1".to_owned();
    assert!(matches!(
        tampered_body.verify_closure_digest(),
        Err(TransferManifestError::ClosureDigestMismatch { .. })
    ));

    // 5. Immutable object/closure identity drift MUST fail with CompatibilityViolation (RebaseRequired).
    let mut resealed_drift = base.clone();
    resealed_drift.chunking_policy = "fixed-8192-v1".to_owned();
    let resealed_drift = resealed_drift.sealed_closure()?;
    let compat_err = resealed_drift
        .verify_immutable_identity(&base)
        .err()
        .ok_or("identity drift must fail")?;
    assert!(matches!(
        compat_err,
        TransferManifestError::CompatibilityViolation(_)
    ));
    assert_eq!(compat_err.recovery_class(), RecoveryClass::RebaseRequired);

    Ok(())
}

#[test]
fn transfer_manifest_v1_rejects_hostile_json_missing_fields_and_anchor_mismatch() -> TestResult {
    let base = full_sealed_manifest()?;
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(TransferManifestV1::from_json(raw).is_err());
    }
    let dup = valid_json.replacen(
        "\"objectClass\":\"media_segment_bundle\"",
        "\"objectClass\":\"media_segment_bundle\",\"objectClass\":\"media_segment_bundle\"",
        1,
    );
    assert!(TransferManifestV1::from_json(&dup).is_err());

    let bad_schema = valid_json.replace("fss.transfer_manifest.v1", "fss.transfer_manifest.v2");
    assert_eq!(
        TransferManifestV1::from_json(&bad_schema),
        Err(TransferManifestError::SchemaMismatch {
            expected: TransferManifestV1::SCHEMA,
            observed: "fss.transfer_manifest.v2".to_owned(),
        })
    );

    // Embedded sourceAnchor schema mismatch MUST preserve SchemaMismatch (ERR-SCHEMA-UNSUPPORTED-001).
    let bad_anchor_schema = valid_json.replace("fss.evidence_anchor.v1", "fss.evidence_anchor.v99");
    let anchor_err = TransferManifestV1::from_json(&bad_anchor_schema)
        .err()
        .ok_or("bad embedded anchor schema must fail")?;
    assert_eq!(
        anchor_err,
        TransferManifestError::SchemaMismatch {
            expected: "fss.evidence_anchor.v1",
            observed: "fss.evidence_anchor.v99".to_owned(),
        }
    );
    assert_eq!(anchor_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    // Unknown keys (`additionalProperties: false`) on root, child, and sourceAnchor.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"children\":[{", "\"children\":[{\"rogue\":1,"),
        ("\"sourceAnchor\":{", "\"sourceAnchor\":{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(TransferManifestV1::from_json(&tampered).is_err());
    }

    // Missing EACH of the 11 required root fields MUST be rejected.
    let required = [
        "schema",
        "rootId",
        "manifestId",
        "objectClass",
        "children",
        "totalBytes",
        "chunkingPolicy",
        "repairPolicy",
        "encryptionContext",
        "sourceAnchor",
        "closureDigest",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for req_key in required {
        let mut clone = root_obj.clone();
        assert!(clone.remove(req_key).is_some(), "missing {req_key}");
        assert!(
            TransferManifestV1::from_json_value(&fss_core::json_input::Value::Object(clone))
                .is_err(),
            "omitting required field '{req_key}' MUST fail"
        );
    }

    // Direct Value::Number with leading '+' MUST fail.
    let mut plus_obj = root_obj.clone();
    plus_obj.insert(
        "totalBytes".to_owned(),
        fss_core::json_input::Value::Number("+6656".to_owned()),
    );
    assert!(
        TransferManifestV1::from_json_value(&fss_core::json_input::Value::Object(plus_obj))
            .is_err()
    );

    // Pattern violations (uppercase, too short < 8, leading punctuation), duplicate child IDs,
    // whitespace-only policy, and bidi chars MUST fail.
    for bad_id in ["short", "UPPERCASE123", "-leadingdash", "has space!!"] {
        let mut m = base.clone();
        m.root_id = bad_id.to_owned();
        assert!(m.validate().is_err(), "bad rootId '{bad_id}' must fail");
    }

    let mut dup_child = base.clone();
    dup_child.children[1].id = dup_child.children[0].id.clone();
    assert!(dup_child.validate().is_err());

    let mut ws_policy = base.clone();
    ws_policy.chunking_policy = "   ".to_owned();
    assert!(ws_policy.validate().is_err());

    let mut bidi_enc = base;
    bidi_enc.encryption_context = "aead\u{202E}spoof".to_owned();
    assert!(bidi_enc.validate().is_err());

    Ok(())
}

#[test]
fn transfer_manifest_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0012;
    let mut rng = SeededRng::new(SEED);

    for idx in 0..24usize {
        let child_count = idx % 5;
        let mut children = Vec::with_capacity(child_count);
        let mut total_bytes: u64 = 0;
        for cidx in 0..child_count {
            let len = 512 + (rng.next_u64() % 16_384);
            total_bytes += len;
            children.push(TransferManifestChildV1 {
                id: rng.next_digest(&format!("child:{idx}:{cidx}")).to_text(),
                length: len,
                role: if cidx == 0 {
                    "metadata".to_owned()
                } else {
                    "child".to_owned()
                },
                repair_group: (cidx % 2 == 1).then(|| format!("rg-{}", cidx % 3)),
            });
        }
        let root_digest = rng.next_digest(&format!("root:{idx}"));
        let manifest = TransferManifestV1 {
            root_id: root_digest.to_text(),
            manifest_id: format!("manifest:{root_digest}"),
            object_class: format!("evidence_pack_class_{}", idx % 3),
            children,
            total_bytes,
            chunking_policy: format!("chunk-v{}", 1 + (idx % 2)),
            repair_policy: format!("raptorq-v{}", 1 + (idx % 2)),
            encryption_context: format!("aead:epoch:{}", idx + 1),
            source_anchor: (idx % 2 == 0).then(sample_anchor),
            closure_digest: String::new(),
        }
        .sealed_closure()?;

        manifest.verify_closure_digest()?;
        let wire = manifest.to_canonical_bytes()?;
        let json = manifest.to_canonical_json()?;
        let from_wire = TransferManifestV1::from_canonical_bytes(&wire)?;
        let from_json = TransferManifestV1::from_json(&json)?;
        assert_eq!(from_wire, manifest);
        assert_eq!(from_json, manifest);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.manifest_digest()?, manifest.manifest_digest()?);
    }
    Ok(())
}

#[test]
fn transfer_manifest_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle()
-> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/transfer_manifest.v1.json");

    let cases = [
        (
            "full_with_anchor_and_children",
            full_sealed_manifest()?.to_canonical_json()?,
        ),
        (
            "minimal_empty_children_null_anchor",
            minimal_empty_children_manifest()?.to_canonical_json()?,
        ),
    ];

    let tmp_dir = std::env::temp_dir().join(format!(
        "fss-transfer-manifest-oracle-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir)?;
    for (name, json_text) in cases {
        let out_file = tmp_dir.join(format!("{name}.json"));
        std::fs::write(&out_file, &json_text)?;
        let output = Command::new("python3")
            .arg(&validator)
            .arg(&schema)
            .arg(&out_file)
            .output()?;
        let _ = std::fs::remove_file(&out_file);
        assert!(
            output.status.success(),
            "json_instance_validate.py failed for {name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(())
}
