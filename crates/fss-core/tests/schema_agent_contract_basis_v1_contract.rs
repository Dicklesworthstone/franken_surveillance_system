#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSBAS01`), canonical JSON v1, golden/historical fixture replay,
//! seeded property round-trip, every-byte tamper, hostile JSON, compatibility/staleness refusal,
//! cross-consumer parity, and Draft 2020-12 JSON Schema oracle test suite for
//! `SCHEMA-AGENT-CONTRACT-BASIS-001` (`fss.agent_contract_basis.v1`).

use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::contract_basis::{
    CANONICAL_ONTOLOGY_GENERATION_ID, CANONICAL_PRODUCER_RELEASE_ID, CANONICAL_SEMANTIC_PROTOCOL,
    CONTRACT_BASIS_FORMAT_VERSION, CONTRACT_BASIS_MAGIC, CompatibilityResult, ContractBasisError,
    ContractBasisRefusal, MAX_ACCEPTED_NIGHTLY_LEN, MAX_CONTRACT_BASIS_BINARY_BYTES,
    MAX_IDENTIFIER_LEN, MAX_NOTE_LEN, MAX_NOTES_COUNT, SCHEMA_CONTRACT_BASIS, StaleBasisReason,
    check_compatibility, hydration_contract_basis, negotiate_basis_with_superseded,
    probe_contract_basis, reference_contract_basis, superseded_registry_digests,
    validate_contract_basis,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, ContentDigest, ContractBasis,
    ContractError, DigestAlgorithm, Sha256Hasher,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Deterministic SplitMix64 generator for recorded-seed property tests.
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

#[test]
fn agent_contract_basis_v1_identity_wire_json_and_all_golden_fixtures() -> TestResult {
    assert_eq!(ContractBasis::SCHEMA, "fss.agent_contract_basis.v1");
    assert_eq!(SCHEMA_CONTRACT_BASIS, ContractBasis::SCHEMA);

    let reference = reference_contract_basis();
    assert!(!reference.grants_effect_authority());

    // Reference, probe, and hydration profiles round-trip deterministically across wire & JSON.
    let active_profiles = [
        ("reference_v4", reference.clone()),
        ("probe_v3", probe_contract_basis()),
        ("hydration_v2", hydration_contract_basis()),
    ];
    for (name, basis) in &active_profiles {
        assert!(!basis.grants_effect_authority());
        validate_contract_basis(basis)?;

        let wire = basis.to_wire_bytes()?;
        assert_eq!(&wire[..8], &CONTRACT_BASIS_MAGIC);
        let ver_bytes: [u8; 4] = wire[8..12].try_into()?;
        assert_eq!(u32::from_be_bytes(ver_bytes), CONTRACT_BASIS_FORMAT_VERSION);
        assert_eq!(ContractBasis::from_wire_bytes(&wire)?, *basis);

        let json_a = basis.to_canonical_json()?;
        let json_b = basis.to_canonical_json()?;
        assert_eq!(json_a, json_b, "{name}: JSON must be byte-deterministic");
        assert!(json_a.contains("\"schema\":\"fss.agent_contract_basis.v1\""));
        assert!(!json_a.contains("\"acceptedNightly\""));
        assert!(!json_a.contains("\"compatibilityNotes\""));
        let decoded = ContractBasis::from_json(&json_a)?;
        assert_eq!(decoded, *basis);
        assert_eq!(decoded.basis_digest(), basis.basis_digest());
        assert_eq!(decoded.to_wire_bytes()?, wire);
    }

    // Round-trip with acceptedNightly and compatibilityNotes preserved losslessly.
    let mut with_nightly = reference.clone();
    with_nightly.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    let notes = vec![
        "producer release compatible: fss:release:v1 -> fss:client:v2".to_owned(),
        "pinned nightly verified against rust-toolchain.toml".to_owned(),
    ];
    let json_notes = with_nightly.to_canonical_json_with_notes(&notes)?;
    assert!(json_notes.contains("\"acceptedNightly\":\"nightly-2026-08-31\""));
    assert!(json_notes.contains("\"compatibilityNotes\":["));
    let (parsed_basis, parsed_notes) = ContractBasis::from_json_with_notes(&json_notes)?;
    assert_eq!(parsed_basis, with_nightly);
    assert_eq!(parsed_notes, notes);

    // Reordered JSON keys + whitespace MUST parse identically and re-emit identical canonical JSON.
    let reordered = format!(
        "{{ \"viewRegistryDigest\": \"{}\", \"semanticProtocol\": \"fss/1\", \
         \"schemaCatalogDigest\": \"{}\", \"schema\": \"fss.agent_contract_basis.v1\", \
         \"producerReleaseId\": \"{}\", \"operationRegistryDigest\": \"{}\", \
         \"ontologyGenerationId\": \"{}\", \"errorRegistryDigest\": \"{}\", \
         \"costRegistryDigest\": \"{}\", \"capabilityRegistryDigest\": \"{}\", \
         \"acceptedNightly\": null }}",
        reference.view_registry_digest.to_text(),
        reference.schema_catalog_digest.to_text(),
        reference.producer_release_id,
        reference.operation_registry_digest.to_text(),
        reference.ontology_generation_id,
        reference.error_registry_digest.to_text(),
        reference.cost_registry_digest.to_text(),
        reference.capability_registry_digest.to_text(),
    );
    let parsed_reordered = ContractBasis::from_json(&reordered)?;
    assert_eq!(parsed_reordered, reference);
    assert_eq!(
        parsed_reordered.to_canonical_json()?,
        reference.to_canonical_json()?
    );

    // All historical & active golden fixtures remain readable deterministically, and historical
    // superseded fixtures fail closed with ERR-AGENT-SESSION-STALE-001 against active reference.
    let active_fixtures: [(&str, &[u8], ContractBasis); 3] = [
        (
            "contract_basis_v4.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_v4.bin"),
            reference.clone(),
        ),
        (
            "contract_basis_probe_v3.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_probe_v3.bin"),
            probe_contract_basis(),
        ),
        (
            "contract_basis_event_hydration_v2.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_event_hydration_v2.bin"),
            hydration_contract_basis(),
        ),
    ];
    for (name, bytes, expected) in active_fixtures {
        let decoded = ContractBasis::from_wire_bytes(bytes)?;
        assert_eq!(decoded, expected, "golden fixture {name} drifted");
        assert_eq!(decoded.to_wire_bytes()?.as_slice(), bytes);
        let rt_json = decoded.to_canonical_json()?;
        assert_eq!(ContractBasis::from_json(&rt_json)?, expected);
    }

    let superseded_fixtures: [(&str, &[u8]); 7] = [
        (
            "contract_basis_v1.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_v1.bin"),
        ),
        (
            "contract_basis_v2.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_v2.bin"),
        ),
        (
            "contract_basis_v3.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_v3.bin"),
        ),
        (
            "contract_basis_capabilities_v1_superseded.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_capabilities_v1_superseded.bin"),
        ),
        (
            "contract_basis_event_hydration_v1.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_event_hydration_v1.bin"),
        ),
        (
            "contract_basis_probe_v1.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_probe_v1.bin"),
        ),
        (
            "contract_basis_probe_v2.bin",
            include_bytes!("../../../tests/fixtures/contract_basis_probe_v2.bin"),
        ),
    ];
    let tombstones = superseded_registry_digests();
    for (name, bytes) in superseded_fixtures {
        let historical = ContractBasis::from_wire_bytes(bytes)?;
        // Historical fixture remains deterministically decodable & JSON round-trippable:
        let hist_json = historical.to_canonical_json()?;
        assert_eq!(ContractBasis::from_json(&hist_json)?, historical);
        // Yet fails closed against current active reference basis!
        let err = negotiate_basis_with_superseded(&reference, &historical, &tombstones)
            .err()
            .ok_or(format!("historical {name} must not negotiate as active"))?;
        assert!(
            matches!(
                err,
                ContractBasisError::StaleBasis {
                    reason: StaleBasisReason::TombstonedRegistryDigest { .. }
                } | ContractBasisError::IncompatibleBasis { .. }
            ),
            "historical {name} unexpected refusal: {err:?}"
        );
    }

    Ok(())
}

#[test]
fn agent_contract_basis_v1_every_wire_byte_tamper_and_direct_decode_bounds() -> TestResult {
    let mut basis = reference_contract_basis();
    basis.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    let wire = basis.to_wire_bytes()?;

    // Every single byte flip in the wire envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            ContractBasis::from_wire_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST be rejected",
            wire.len()
        );
    }

    // Truncated at every prefix length, trailing byte, and oversized envelope MUST fail.
    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert!(ContractBasis::from_wire_bytes(&wire[..cut]).is_err());
    }
    let mut with_extra = wire.clone();
    with_extra.push(0x00);
    assert!(ContractBasis::from_wire_bytes(&with_extra).is_err());
    let huge = vec![0u8; MAX_CONTRACT_BASIS_BINARY_BYTES + 1];
    assert_eq!(
        ContractBasis::from_wire_bytes(&huge),
        Err(ContractBasisError::InputOversized {
            limit: MAX_CONTRACT_BASIS_BINARY_BYTES,
            actual_len: MAX_CONTRACT_BASIS_BINARY_BYTES + 1,
        })
    );

    // Validly re-checksummed unknown versions (v0, v2, v99) MUST fail with UnknownVersion.
    for bad_ver in [0u32, 2, 99] {
        let mut env = wire.clone();
        env[8..12].copy_from_slice(&bad_ver.to_be_bytes());
        let payload_len = env.len() - 32;
        let mut hasher = Sha256Hasher::new();
        hasher.update(ContractBasis::SCHEMA.as_bytes());
        hasher.update(&env[..payload_len]);
        let sum = hasher.finalize()?;
        env[payload_len..].copy_from_slice(&sum);
        assert_eq!(
            ContractBasis::from_wire_bytes(&env),
            Err(ContractBasisError::UnknownVersion {
                expected: CONTRACT_BASIS_FORMAT_VERSION,
                actual: bad_ver,
            })
        );
    }

    // Direct CanonicalDecode MUST reject malformed identifiers, regex violations, and bidi chars.
    let hostile_mutations: Vec<ContractBasis> = vec![
        {
            let mut b = reference_contract_basis();
            b.ontology_generation_id = "-leading-hyphen".to_owned();
            b
        },
        {
            let mut b = reference_contract_basis();
            b.producer_release_id = "fss:release:\u{202E}spoof".to_owned();
            b
        },
        {
            let mut b = reference_contract_basis();
            b.producer_release_id = "a".repeat(MAX_IDENTIFIER_LEN + 1);
            b
        },
        {
            let mut b = reference_contract_basis();
            b.accepted_nightly = Some("n".repeat(MAX_ACCEPTED_NIGHTLY_LEN + 1));
            b
        },
        {
            let mut b = reference_contract_basis();
            b.accepted_nightly = Some("nightly\u{200B}hidden".to_owned());
            b
        },
        {
            let mut b = reference_contract_basis();
            b.semantic_protocol = "fss/1\u{202E}".to_owned();
            b
        },
    ];
    for bad in hostile_mutations {
        let raw = bad.canonical_bytes();
        let mut dec = CanonicalDecoder::new(&raw);
        assert_eq!(
            ContractBasis::decode_canonical(&mut dec),
            Err(ContractError::InvalidIdentifier)
        );
    }

    Ok(())
}

#[test]
fn registry_pins_require_sha256_across_admission_and_codecs() -> TestResult {
    let reference = reference_contract_basis();
    let json = reference.to_canonical_json()?;
    let unsupported = ContentDigest::new(DigestAlgorithm::Blake3, [42; 32]);
    let pins: [fn(&mut ContractBasis) -> &mut ContentDigest; 6] = [
        |b| &mut b.schema_catalog_digest,
        |b| &mut b.operation_registry_digest,
        |b| &mut b.view_registry_digest,
        |b| &mut b.capability_registry_digest,
        |b| &mut b.error_registry_digest,
        |b| &mut b.cost_registry_digest,
    ];
    for pin in pins {
        let mut basis = reference.clone();
        let original = std::mem::replace(pin(&mut basis), unsupported);
        let input = json.replace(&original.to_text(), &unsupported.to_text());
        assert_eq!(
            basis.validate(),
            Err(ContractError::UnsupportedDigestAlgorithm)
        );
        let bytes = basis.canonical_bytes();
        assert_eq!(
            ContractBasis::decode_canonical(&mut CanonicalDecoder::new(&bytes)),
            Err(ContractError::UnsupportedDigestAlgorithm)
        );
        for err in [
            basis.to_canonical_json().err(),
            basis.to_wire_bytes().err(),
            ContractBasis::from_json(&input).err(),
        ] {
            assert_eq!(
                err.ok_or("unsupported registry pin accepted")?.error_id(),
                "ERR-AGENT-BASIS-ALGORITHM-001"
            );
        }
        assert!(matches!(
            check_compatibility(&basis, &basis),
            CompatibilityResult::Incompatible(_)
        ));
    }
    Ok(())
}

#[test]
fn compatibility_note_length_counts_unicode_characters() -> TestResult {
    let basis = reference_contract_basis();
    let limit = "📷".repeat(MAX_NOTE_LEN);
    let notes = vec![limit.clone(); MAX_NOTES_COUNT];
    let json = basis.to_canonical_json_with_notes(&notes)?;
    assert_eq!(
        ContractBasis::from_json_with_notes(&json)?,
        (basis.clone(), notes)
    );
    let over = format!("{limit}x");
    assert!(ContractBasis::from_json(&json.replacen(&limit, &over, 1)).is_err());
    assert!(basis.to_canonical_json_with_notes(&[over]).is_err());
    Ok(())
}

#[test]
fn agent_contract_basis_v1_rejects_every_hostile_json_and_export_violation() -> TestResult {
    let basis = reference_contract_basis();
    let valid_json = basis.to_canonical_json()?;

    // 1. Non-object root and malformed JSON.
    for raw in ["", "[]", "null", "42", "\"text\"", "{bad"] {
        assert!(ContractBasis::from_json(raw).is_err());
    }

    // 2. Duplicate keys in JSON MUST fail closed (json_input strict duplicate rejection).
    let dup_key = valid_json.replacen(
        "\"semanticProtocol\":\"fss/1\"",
        "\"semanticProtocol\":\"fss/1\",\"semanticProtocol\":\"fss/1\"",
        1,
    );
    assert!(ContractBasis::from_json(&dup_key).is_err());

    // 3. Unknown root property (additionalProperties: false).
    let rogue = valid_json.replacen('{', "{\"rogueField\":true,", 1);
    let err = ContractBasis::from_json(&rogue)
        .err()
        .ok_or("rogue field must fail")?;
    assert_eq!(err.error_id(), "ERR-AGENT-PROTOCOL-001");

    // 4. Schema mismatch yields typed SchemaMismatch with ERR-AGENT-PROTOCOL-001.
    let bad_schema =
        valid_json.replace("fss.agent_contract_basis.v1", "fss.agent_contract_basis.v2");
    assert_eq!(
        ContractBasis::from_json(&bad_schema),
        Err(ContractBasisError::SchemaMismatch {
            expected: ContractBasis::SCHEMA,
            observed: "fss.agent_contract_basis.v2".to_owned(),
        })
    );

    // 5. Protocol mismatch yields typed IncompatibleProtocol.
    let bad_proto = valid_json.replace("\"fss/1\"", "\"fss/2\"");
    assert_eq!(
        ContractBasis::from_json(&bad_proto),
        Err(ContractBasisError::IncompatibleProtocol {
            expected: CANONICAL_SEMANTIC_PROTOCOL.to_owned(),
            actual: "fss/2".to_owned(),
        })
    );

    // 6. Missing EACH of the 10 required fields MUST be rejected.
    let required_pairs = [
        ("schema", "\"schema\":\"fss.agent_contract_basis.v1\","),
        ("semanticProtocol", "\"semanticProtocol\":\"fss/1\","),
        (
            "ontologyGenerationId",
            &format!("\"ontologyGenerationId\":\"{CANONICAL_ONTOLOGY_GENERATION_ID}\","),
        ),
        (
            "producerReleaseId",
            &format!("\"producerReleaseId\":\"{CANONICAL_PRODUCER_RELEASE_ID}\","),
        ),
        (
            "capabilityRegistryDigest",
            &format!(
                "\"capabilityRegistryDigest\":\"{}\",",
                basis.capability_registry_digest.to_text()
            ),
        ),
        (
            "costRegistryDigest",
            &format!(
                "\"costRegistryDigest\":\"{}\",",
                basis.cost_registry_digest.to_text()
            ),
        ),
        (
            "errorRegistryDigest",
            &format!(
                "\"errorRegistryDigest\":\"{}\",",
                basis.error_registry_digest.to_text()
            ),
        ),
        (
            "operationRegistryDigest",
            &format!(
                "\"operationRegistryDigest\":\"{}\",",
                basis.operation_registry_digest.to_text()
            ),
        ),
        (
            "schemaCatalogDigest",
            &format!(
                "\"schemaCatalogDigest\":\"{}\",",
                basis.schema_catalog_digest.to_text()
            ),
        ),
        (
            "viewRegistryDigest",
            &format!(
                ",\"viewRegistryDigest\":\"{}\"",
                basis.view_registry_digest.to_text()
            ),
        ),
    ];
    for (field, snippet) in required_pairs {
        let stripped = valid_json.replacen(snippet, "", 1);
        assert_ne!(stripped, valid_json, "snippet for {field} did not match");
        assert!(
            ContractBasis::from_json(&stripped).is_err(),
            "missing required field {field} must fail"
        );
    }

    // 7. Regex / length / bidi violations on ontologyGenerationId, producerReleaseId, acceptedNightly.
    for bad_id in [
        "",
        "-leading-dash",
        ":leading-colon",
        "has space",
        "bad$char",
        "bidi\u{202E}id",
        &"x".repeat(MAX_IDENTIFIER_LEN + 1),
    ] {
        let bad_ont = valid_json.replace(CANONICAL_ONTOLOGY_GENERATION_ID, bad_id);
        assert_eq!(
            ContractBasis::from_json(&bad_ont),
            Err(ContractBasisError::InvalidIdentifier {
                field: "ontology_generation_id"
            })
        );
        let bad_rel = valid_json.replace(CANONICAL_PRODUCER_RELEASE_ID, bad_id);
        assert_eq!(
            ContractBasis::from_json(&bad_rel),
            Err(ContractBasisError::InvalidIdentifier {
                field: "producer_release_id"
            })
        );
    }

    for bad_nightly_json in [
        "\"acceptedNightly\":123,",
        "\"acceptedNightly\":\"\",",
        "\"acceptedNightly\":\"nightly with space\",",
        "\"acceptedNightly\":\"nightly\u{FEFF}bom\",",
        &format!(
            "\"acceptedNightly\":\"{}\",",
            "n".repeat(MAX_ACCEPTED_NIGHTLY_LEN + 1)
        ),
    ] {
        let tampered = valid_json.replacen('{', &format!("{{{bad_nightly_json}"), 1);
        assert!(ContractBasis::from_json(&tampered).is_err());
    }

    // 8. compatibilityNotes bounds (import AND export): > 64 items, empty, > 1024 bytes, bidi, wrong type.
    assert!(
        basis
            .to_canonical_json_with_notes(&vec!["ok".to_owned(); MAX_NOTES_COUNT + 1])
            .is_err()
    );
    assert!(
        basis
            .to_canonical_json_with_notes(&[String::new()])
            .is_err()
    );
    assert!(
        basis
            .to_canonical_json_with_notes(&["n".repeat(MAX_NOTE_LEN + 1)])
            .is_err()
    );
    assert!(
        basis
            .to_canonical_json_with_notes(&["note\u{202E}spoof".to_owned()])
            .is_err()
    );
    let bad_notes_type = valid_json.replacen('{', "{\"compatibilityNotes\":\"not-array\",", 1);
    assert!(ContractBasis::from_json(&bad_notes_type).is_err());
    let bad_notes_empty = valid_json.replacen('{', "{\"compatibilityNotes\":[\"\"],", 1);
    assert!(ContractBasis::from_json(&bad_notes_empty).is_err());

    // 9. Malformed digest on EACH of the six registry digest fields.
    for good_digest in [
        basis.capability_registry_digest.to_text(),
        basis.cost_registry_digest.to_text(),
        basis.error_registry_digest.to_text(),
        basis.operation_registry_digest.to_text(),
        basis.schema_catalog_digest.to_text(),
        basis.view_registry_digest.to_text(),
    ] {
        let bad = valid_json.replacen(&good_digest, "sha256:NOTHEX", 1);
        assert!(ContractBasis::from_json(&bad).is_err());
    }

    Ok(())
}

#[test]
fn agent_contract_basis_v1_seeded_property_roundtrip_and_compatibility_matrix() -> TestResult {
    const SEED: u64 = 0x5CA1_EBA5_1500_0001;
    let mut rng = SeededRng::new(SEED);

    for idx in 0..32u32 {
        let nightly = if idx % 2 == 0 {
            Some(format!("nightly-2026-08-{:02}", (idx % 28) + 1))
        } else {
            None
        };
        let basis = ContractBasis {
            semantic_protocol: CANONICAL_SEMANTIC_PROTOCOL.to_owned(),
            schema_catalog_digest: rng.next_digest("schema"),
            ontology_generation_id: format!("ontology:gen.{idx}/v1+ref"),
            operation_registry_digest: rng.next_digest("op"),
            view_registry_digest: rng.next_digest("view"),
            capability_registry_digest: rng.next_digest("cap"),
            error_registry_digest: rng.next_digest("err"),
            cost_registry_digest: rng.next_digest("cost"),
            producer_release_id: format!("fss:release:v1.{idx}-rc_{idx}"),
            accepted_nightly: nightly,
        };
        let notes = if idx % 3 == 0 {
            vec![format!("seed:{SEED}:case:{idx}")]
        } else {
            Vec::new()
        };

        let wire = basis.to_wire_bytes()?;
        let from_wire = ContractBasis::from_wire_bytes(&wire)?;
        assert_eq!(from_wire, basis);

        let json = basis.to_canonical_json_with_notes(&notes)?;
        let (from_json, rt_notes) = ContractBasis::from_json_with_notes(&json)?;
        assert_eq!(from_json, basis);
        assert_eq!(rt_notes, notes);
        assert_eq!(from_json.basis_digest(), basis.basis_digest());

        // Exact self-compatibility MUST be Identical.
        assert_eq!(
            check_compatibility(&basis, &from_json),
            CompatibilityResult::Identical
        );

        // Mutating ANY of the 6 registry digests or ontology MUST fail closed as Incompatible.
        let mut drifted = basis.clone();
        match idx % 7 {
            0 => drifted.schema_catalog_digest = rng.next_digest("drift"),
            1 => drifted.operation_registry_digest = rng.next_digest("drift"),
            2 => drifted.view_registry_digest = rng.next_digest("drift"),
            3 => drifted.capability_registry_digest = rng.next_digest("drift"),
            4 => drifted.error_registry_digest = rng.next_digest("drift"),
            5 => drifted.cost_registry_digest = rng.next_digest("drift"),
            _ => drifted.ontology_generation_id = format!("ontology:drifted:{idx}"),
        }
        assert!(matches!(
            check_compatibility(&basis, &drifted),
            CompatibilityResult::Incompatible(_)
        ));
    }

    // CompatibleWithNotes when producer_release_id diverges while all registries & nightly match.
    let server = reference_contract_basis();
    let mut client = server.clone();
    client.producer_release_id = "fss:client:v2.1".to_owned();
    match check_compatibility(&server, &client) {
        CompatibilityResult::CompatibleWithNotes { notes } => {
            assert!(!notes.is_empty());
            let json_with_notes = client.to_canonical_json_with_notes(&notes)?;
            let (rt, rt_notes) = ContractBasis::from_json_with_notes(&json_with_notes)?;
            assert_eq!(rt, client);
            assert_eq!(rt_notes, notes);
        }
        other => return Err(format!("expected CompatibleWithNotes, got {other:?}").into()),
    }

    // Pinned nightly omission MUST fail closed with IncompatibleNightly (F3).
    let mut pinned = server;
    pinned.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    let mut omitted = pinned.clone();
    omitted.accepted_nightly = None;
    assert!(matches!(
        check_compatibility(&pinned, &omitted),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleNightly { .. })
    ));

    Ok(())
}

#[test]
fn agent_contract_basis_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle()
-> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/agent_contract_basis.v1.json");

    let mut nightly_notes = reference_contract_basis();
    nightly_notes.accepted_nightly = Some("nightly-2026-08-31".to_owned());

    let cases = [
        (
            "reference_v4",
            reference_contract_basis().to_canonical_json()?,
        ),
        ("probe_v3", probe_contract_basis().to_canonical_json()?),
        (
            "hydration_v2",
            hydration_contract_basis().to_canonical_json()?,
        ),
        (
            "nightly_and_notes",
            nightly_notes.to_canonical_json_with_notes(&[
                "producer release compatible: fss:release:v1".to_owned(),
                "verified on pinned nightly-2026-08-31".to_owned(),
            ])?,
        ),
    ];

    let tmp_dir =
        std::env::temp_dir().join(format!("fss-contract-basis-oracle-{}", std::process::id()));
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

#[test]
fn agent_contract_basis_v1_fresh_eyes_hardening_regressions() -> TestResult {
    // 1. Direct ContractBasis::validate() MUST enforce exact schema identifier, nightly, and
    //    control/bidi invariants (not merely non-empty whitespace).
    for mutate in [
        (|b: &mut ContractBasis| b.producer_release_id = "-leading-hyphen".to_owned())
            as fn(&mut ContractBasis),
        |b| b.ontology_generation_id = "ontology with spaces".to_owned(),
        |b| b.producer_release_id = "fss:rel\u{202E}spoof".to_owned(),
        |b| b.accepted_nightly = Some(String::new()),
        |b| b.accepted_nightly = Some("nightly\u{200B}hidden".to_owned()),
        |b| b.accepted_nightly = Some("n".repeat(MAX_ACCEPTED_NIGHTLY_LEN + 1)),
        |b| b.semantic_protocol = String::new(),
        |b| b.semantic_protocol = "fss/1\u{202E}".to_owned(),
    ] {
        let mut basis = reference_contract_basis();
        mutate(&mut basis);
        assert_eq!(basis.validate(), Err(ContractError::InvalidIdentifier));
    }

    // 2. Direct check_compatibility() MUST refuse malformed candidate.accepted_nightly even when
    //    server expected.accepted_nightly is None (never returns CompatibleWithNotes).
    let server = reference_contract_basis();
    for bad_nightly in ["", "nightly with space", "nightly\u{202E}spoof"] {
        let mut candidate = server.clone();
        candidate.accepted_nightly = Some(bad_nightly.to_owned());
        assert!(
            matches!(
                check_compatibility(&server, &candidate),
                CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleNightly { .. })
            ),
            "malformed accepted_nightly '{bad_nightly}' must be refused"
        );
    }

    // 3. Direct check_compatibility() MUST refuse malformed ontology or non-fss/1 protocol even
    //    when expected == candidate.
    let mut bad_ont = server.clone();
    bad_ont.ontology_generation_id = "-bad-ontology".to_owned();
    assert!(matches!(
        check_compatibility(&bad_ont, &bad_ont),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleOntology { .. })
    ));

    let mut bad_proto = server;
    bad_proto.semantic_protocol = "fss/99".to_owned();
    assert!(matches!(
        check_compatibility(&bad_proto, &bad_proto),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleProtocol { .. })
    ));

    Ok(())
}
