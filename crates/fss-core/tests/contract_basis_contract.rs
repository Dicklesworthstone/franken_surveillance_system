#![forbid(unsafe_code)]
//! Normative contract and planted-bypass tests for ContractBasis (FSS-241).
//!
//! Verifies:
//! 1. Canonical encoding and bit-level stability against golden fixture `contract_basis_v4.bin` (cost-v1 predecessor `contract_basis_v1.bin` is the superseded fixture)
//!    (binary format v1; reference generation `gen:fss1:reference-v4` binding `capabilities-v4`).
//! 2. Pinned freeze digests for reference contract basis and its canonical binary envelope.
//! 3. Registry-digest computation from raw byte slices.
//! 4. Fail-closed compatibility negotiation under semantic protocol `fss/1`.
//! 5. Stale-basis refusal semantics mapped to `ERR-AGENT-SESSION-STALE-001`.
//! 6. Exact-equality planted-bypass tests for corrupted magic, unknown version,
//!    truncated input, trailing bytes, checksum bit-flips, and mutated registry fields.

use std::error::Error;

use fss_core::contract_basis::{
    CANONICAL_ONTOLOGY_GENERATION_ID, CANONICAL_PRODUCER_RELEASE_ID, CANONICAL_SEMANTIC_PROTOCOL,
    CONTRACT_BASIS_FORMAT_VERSION, CONTRACT_BASIS_MAGIC, CompatibilityResult, ContractBasisError,
    ContractBasisRefusal, HYDRATION_RESPONSE_SCHEMA_DIGEST, MAX_CONTRACT_BASIS_BINARY_BYTES,
    MAX_IDENTIFIER_LEN, PROBE_OPERATION_REGISTRY_DIGEST, REFERENCE_CAPABILITY_REGISTRY_DIGEST,
    REFERENCE_CONTRACT_BASIS_CANONICAL_DIGEST, REFERENCE_CONTRACT_BASIS_FREEZE_DIGEST,
    REFERENCE_CONTRACT_BASIS_GENERATION, REFERENCE_COST_REGISTRY_DIGEST,
    REFERENCE_ERROR_REGISTRY_DIGEST, REFERENCE_OPERATION_REGISTRY_DIGEST,
    REFERENCE_SCHEMA_CATALOG_DIGEST, REFERENCE_VIEW_REGISTRY_DIGEST, SCHEMA_CONTRACT_BASIS,
    SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V1, SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V2,
    SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V3,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V1,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V2,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V3,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_COST_V1, SUPERSEDED_COST_REGISTRY_DIGEST_V1,
    SUPERSEDED_REGISTRY_DIGESTS, StaleBasisReason, check_basis_freshness, check_compatibility,
    compute_registry_digests, decode_canonical_binary, encode_canonical_binary,
    is_valid_basis_identifier, is_valid_registry_digest, is_valid_schema_id, negotiate_basis,
    negotiate_basis_at_anchor, negotiate_basis_with_superseded, reference_contract_basis,
    refuse_stale_anchor, registered_operation, superseded_registry_digests,
    validate_contract_basis,
};
use fss_core::{
    CanonicalDecode, CanonicalEncode, ContentDigest, ContractBasis, ContractBasisRegistryBytes,
    DigestAlgorithm, LedgerAnchor, Sha256Hasher,
};

#[test]
fn test_reference_contract_basis_golden_fixture_and_pinned_digests() -> Result<(), Box<dyn Error>> {
    let basis = reference_contract_basis();

    // 1. Verify exact fields of the reference contract basis
    assert_eq!(basis.semantic_protocol, CANONICAL_SEMANTIC_PROTOCOL);
    assert_eq!(
        basis.ontology_generation_id,
        CANONICAL_ONTOLOGY_GENERATION_ID
    );
    assert_eq!(basis.producer_release_id, CANONICAL_PRODUCER_RELEASE_ID);
    assert_eq!(basis.accepted_nightly, None);

    // 2. Verify all six registry digests match pinned constants
    assert_eq!(
        basis.schema_catalog_digest.to_text(),
        REFERENCE_SCHEMA_CATALOG_DIGEST
    );
    assert_eq!(
        basis.operation_registry_digest.to_text(),
        REFERENCE_OPERATION_REGISTRY_DIGEST
    );
    assert_eq!(
        basis.view_registry_digest.to_text(),
        REFERENCE_VIEW_REGISTRY_DIGEST
    );
    assert_eq!(
        basis.capability_registry_digest.to_text(),
        REFERENCE_CAPABILITY_REGISTRY_DIGEST
    );
    assert_eq!(
        basis.error_registry_digest.to_text(),
        REFERENCE_ERROR_REGISTRY_DIGEST
    );
    assert_eq!(
        basis.cost_registry_digest.to_text(),
        REFERENCE_COST_REGISTRY_DIGEST
    );

    // 3. Verify inner canonical basis digest matches pinned constant
    let inner_digest = basis.basis_digest();
    assert_eq!(
        inner_digest.to_text(),
        REFERENCE_CONTRACT_BASIS_CANONICAL_DIGEST,
        "inner canonical basis digest must match pinned constant"
    );

    // 4. Encode to canonical binary envelope
    let binary = encode_canonical_binary(&basis)?;

    // 5. Compare against golden fixture file
    let fixture_bytes = include_bytes!("../../../tests/fixtures/contract_basis_v4.bin");
    assert_eq!(
        binary.as_slice(),
        fixture_bytes,
        "encoded canonical binary must exactly match golden fixture"
    );

    // 6. Verify binary freeze digest over envelope bytes
    let binary_digest = ContentDigest::sha256(&binary);
    assert_eq!(
        binary_digest.to_text(),
        REFERENCE_CONTRACT_BASIS_FREEZE_DIGEST,
        "binary freeze digest must match pinned constant"
    );

    // 7. Verify header format: magic + version
    assert_eq!(&binary[0..8], &CONTRACT_BASIS_MAGIC);
    let ver_bytes: [u8; 4] = binary[8..12].try_into()?;
    assert_eq!(u32::from_be_bytes(ver_bytes), CONTRACT_BASIS_FORMAT_VERSION);

    // 8. Decode back from golden fixture bytes and verify round-trip identity
    let decoded = decode_canonical_binary(fixture_bytes)?;
    assert_eq!(decoded, basis);

    Ok(())
}

#[test]
fn test_contract_basis_canonical_decode_trait_roundtrip() -> Result<(), Box<dyn Error>> {
    let basis = reference_contract_basis();
    let canonical_bytes = basis.try_canonical_bytes()?;
    let decoded = ContractBasis::from_canonical_bytes(&canonical_bytes)?;
    assert_eq!(decoded, basis);

    // Test with accepted nightly specified
    let mut basis_with_nightly = basis.clone();
    basis_with_nightly.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    let bytes_nightly = basis_with_nightly.try_canonical_bytes()?;
    let decoded_nightly = ContractBasis::from_canonical_bytes(&bytes_nightly)?;
    assert_eq!(decoded_nightly, basis_with_nightly);
    assert_ne!(decoded_nightly.basis_digest(), basis.basis_digest());

    Ok(())
}

#[test]
fn test_registry_digest_computation_from_raw_bytes() -> Result<(), Box<dyn Error>> {
    let schema_catalog = b"test:schemas:v1";
    let operations = b"test:operations:v1";
    let views = b"test:views:v1";
    let capabilities = b"test:capabilities:v1";
    let errors = b"test:errors:v1";
    let costs = b"test:costs:v1";

    let spec = ContractBasisRegistryBytes::new(
        schema_catalog,
        operations,
        views,
        capabilities,
        errors,
        costs,
        "test:release:v1",
    );

    let digests = compute_registry_digests(spec);
    assert_eq!(
        digests.schema_catalog_digest,
        ContentDigest::sha256(schema_catalog)
    );
    assert_eq!(
        digests.operation_registry_digest,
        ContentDigest::sha256(operations)
    );
    assert_eq!(digests.view_registry_digest, ContentDigest::sha256(views));
    assert_eq!(
        digests.capability_registry_digest,
        ContentDigest::sha256(capabilities)
    );
    assert_eq!(digests.error_registry_digest, ContentDigest::sha256(errors));
    assert_eq!(digests.cost_registry_digest, ContentDigest::sha256(costs));

    let basis = digests.into_contract_basis("test:release:v1", None);
    assert_eq!(basis.semantic_protocol, CANONICAL_SEMANTIC_PROTOCOL);
    assert_eq!(basis.producer_release_id, "test:release:v1");
    assert_eq!(basis.schema_catalog_digest, digests.schema_catalog_digest);

    // Verify roundtrip encoding
    let encoded = encode_canonical_binary(&basis)?;
    let decoded = decode_canonical_binary(&encoded)?;
    assert_eq!(decoded, basis);

    Ok(())
}

#[test]
fn test_compatibility_negotiation_exact_match() -> Result<(), Box<dyn Error>> {
    let server_basis = reference_contract_basis();
    let client_basis = reference_contract_basis();

    let compat = check_compatibility(&server_basis, &client_basis);
    assert_eq!(compat, CompatibilityResult::Identical);

    let negotiated = negotiate_basis(&server_basis, &client_basis)?;
    assert_eq!(negotiated, server_basis);

    Ok(())
}

#[test]
fn test_compatibility_negotiation_with_notes() -> Result<(), Box<dyn Error>> {
    let server_basis = reference_contract_basis();
    let mut client_basis = reference_contract_basis();
    client_basis.producer_release_id = "fss:client-driver:v2".to_owned();

    let compat = check_compatibility(&server_basis, &client_basis);
    match compat {
        CompatibilityResult::CompatibleWithNotes { notes } => {
            assert!(!notes.is_empty());
            assert!(notes[0].contains("producer release divergence"));
        }
        other => return Err(format!("expected CompatibleWithNotes, got {other:?}").into()),
    }

    // Negotiation succeeds: server basis governs interpretation
    let negotiated = negotiate_basis(&server_basis, &client_basis)?;
    assert_eq!(negotiated, server_basis);

    Ok(())
}

#[test]
fn test_planted_bypass_incompatible_protocol() -> Result<(), Box<dyn Error>> {
    let server_basis = reference_contract_basis();
    let mut candidate = reference_contract_basis();
    candidate.semantic_protocol = "fss/2".to_owned();

    // Planted mutant check 1: basis digest changes
    assert_ne!(candidate.basis_digest(), server_basis.basis_digest());

    // Planted mutant check 2: validation rejects non-fss/1
    let val_err = validate_contract_basis(&candidate)
        .err()
        .ok_or("expected error")?;
    assert_eq!(val_err.error_id(), "ERR-AGENT-PROTOCOL-001");

    // Planted mutant check 3: binary encode fails closed
    let enc_err = encode_canonical_binary(&candidate)
        .err()
        .ok_or("expected error")?;
    assert_eq!(enc_err.error_id(), "ERR-AGENT-PROTOCOL-001");

    // Planted mutant check 4: check_compatibility refuses
    let compat = check_compatibility(&server_basis, &candidate);
    match compat {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            match refusal {
                ContractBasisRefusal::IncompatibleProtocol { expected, actual } => {
                    assert_eq!(expected, "fss/1");
                    assert_eq!(actual, "fss/2");
                }
                other => return Err(format!("unexpected refusal variant: {other:?}").into()),
            }
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    // Planted mutant check 5: negotiate_basis fails closed
    let neg_err = negotiate_basis(&server_basis, &candidate)
        .err()
        .ok_or("expected error")?;
    assert_eq!(neg_err.error_id(), "ERR-AGENT-PROTOCOL-001");

    Ok(())
}

#[test]
fn test_planted_bypass_incompatible_registries() -> Result<(), Box<dyn Error>> {
    let server_basis = reference_contract_basis();
    let mutant_digest = ContentDigest::sha256(b"mutant:registry:drift");

    // 1. Incompatible schema catalog
    let mut b1 = server_basis.clone();
    b1.schema_catalog_digest = mutant_digest;
    assert_ne!(b1.basis_digest(), server_basis.basis_digest());
    let c1 = check_compatibility(&server_basis, &b1);
    match c1 {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::IncompatibleSchemaCatalog { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }
    assert_eq!(
        negotiate_basis(&server_basis, &b1)
            .err()
            .ok_or("err")?
            .error_id(),
        "ERR-AGENT-PROTOCOL-001"
    );

    // 2. Incompatible operation registry
    let mut b2 = server_basis.clone();
    b2.operation_registry_digest = mutant_digest;
    assert_ne!(b2.basis_digest(), server_basis.basis_digest());
    let c2 = check_compatibility(&server_basis, &b2);
    match c2 {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::IncompatibleOperationRegistry { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    // 3. Incompatible view registry
    let mut b3 = server_basis.clone();
    b3.view_registry_digest = mutant_digest;
    assert_ne!(b3.basis_digest(), server_basis.basis_digest());
    let c3 = check_compatibility(&server_basis, &b3);
    match c3 {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::IncompatibleViewRegistry { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    // 4. Incompatible capability registry
    let mut b4 = server_basis.clone();
    b4.capability_registry_digest = mutant_digest;
    assert_ne!(b4.basis_digest(), server_basis.basis_digest());
    let c4 = check_compatibility(&server_basis, &b4);
    match c4 {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::IncompatibleCapabilityRegistry { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    // 5. Incompatible error registry
    let mut b5 = server_basis.clone();
    b5.error_registry_digest = mutant_digest;
    assert_ne!(b5.basis_digest(), server_basis.basis_digest());
    let c5 = check_compatibility(&server_basis, &b5);
    match c5 {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::IncompatibleErrorRegistry { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    // 6. Incompatible cost registry
    let mut b6 = server_basis.clone();
    b6.cost_registry_digest = mutant_digest;
    assert_ne!(b6.basis_digest(), server_basis.basis_digest());
    let c6 = check_compatibility(&server_basis, &b6);
    match c6 {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::IncompatibleCostRegistry { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_planted_bypass_incompatible_ontology() -> Result<(), Box<dyn Error>> {
    let server_basis = reference_contract_basis();
    let mut candidate = reference_contract_basis();
    candidate.ontology_generation_id = "ontology:custom:v9".to_owned();

    assert_ne!(candidate.basis_digest(), server_basis.basis_digest());
    let compat = check_compatibility(&server_basis, &candidate);
    match compat {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            match refusal {
                ContractBasisRefusal::IncompatibleOntology { expected, actual } => {
                    assert_eq!(expected, CANONICAL_ONTOLOGY_GENERATION_ID);
                    assert_eq!(actual, "ontology:custom:v9");
                }
                other => return Err(format!("unexpected refusal: {other:?}").into()),
            }
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_planted_bypass_stale_basis_tombstoned_registry() -> Result<(), Box<dyn Error>> {
    let current_basis = reference_contract_basis();
    let tombstoned_digest = ContentDigest::sha256(b"tombstoned:legacy:ops:v0");

    let mut candidate = reference_contract_basis();
    candidate.operation_registry_digest = tombstoned_digest;

    let res = check_basis_freshness(&candidate, &current_basis, &[tombstoned_digest]);
    let err = res.err().ok_or("expected stale basis error")?;
    assert_eq!(err.error_id(), "ERR-AGENT-SESSION-STALE-001");

    match err {
        ContractBasisError::StaleBasis { reason } => match reason {
            StaleBasisReason::TombstonedRegistryDigest {
                registry,
                tombstoned_digest: td,
            } => {
                assert_eq!(registry, "operation");
                assert_eq!(td, tombstoned_digest);
            }
            other => return Err(format!("unexpected staleness reason: {other:?}").into()),
        },
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_planted_bypass_stale_basis_superseded_ontology() -> Result<(), Box<dyn Error>> {
    let current_basis = reference_contract_basis();
    let mut candidate = reference_contract_basis();
    candidate.ontology_generation_id = "ontology:legacy:v0".to_owned();

    let res = check_basis_freshness(&candidate, &current_basis, &[]);
    let err = res.err().ok_or("expected stale basis error")?;
    assert_eq!(err.error_id(), "ERR-AGENT-SESSION-STALE-001");

    match err {
        ContractBasisError::StaleBasis { reason } => match reason {
            StaleBasisReason::SupersededGeneration {
                registry,
                current_generation,
                basis_generation,
            } => {
                assert_eq!(registry, "ontology");
                assert_eq!(current_generation, CANONICAL_ONTOLOGY_GENERATION_ID);
                assert_eq!(basis_generation, "ontology:legacy:v0");
            }
            other => return Err(format!("unexpected staleness reason: {other:?}").into()),
        },
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_planted_bypass_stale_anchor_refusal() -> Result<(), Box<dyn Error>> {
    let mut current = LedgerAnchor::genesis("site:delta");
    current.ledger_epoch = 1;
    current.commit_sequence = 100;
    // Case 1: exact matching valid canonical anchor succeeds
    let exact = current.clone();
    assert!(refuse_stale_anchor(&exact, &current).is_ok());

    // Case 2: strictly older commit sequence is refused as stale (F2)
    let mut older_seq = current.clone();
    older_seq.commit_sequence = 99;
    let err_older_seq = refuse_stale_anchor(&older_seq, &current)
        .err()
        .ok_or("expected stale anchor error for older commit_sequence")?;
    assert_eq!(err_older_seq.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Case 3: strictly older ledger epoch is refused as stale (F2)
    let mut older_epoch = current.clone();
    older_epoch.ledger_epoch = 0;
    older_epoch.commit_sequence = 999;
    let err_older_epoch = refuse_stale_anchor(&older_epoch, &current)
        .err()
        .ok_or("expected stale anchor error for older ledger_epoch")?;
    assert_eq!(err_older_epoch.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Case 4: future anchor is refused
    let mut anchor_future = current.clone();
    anchor_future.commit_sequence = 105;
    let err_future = refuse_stale_anchor(&anchor_future, &current)
        .err()
        .ok_or("expected stale anchor error for future anchor")?;
    assert_eq!(err_future.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Case 5: divergent site lineage is refused
    let mut anchor_other_site = current.clone();
    anchor_other_site.site_lineage = "site:divergent".to_owned();
    let err_site = refuse_stale_anchor(&anchor_other_site, &current)
        .err()
        .ok_or("expected lineage divergence error")?;
    assert_eq!(err_site.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Case 6: forked state_root at equal (epoch, sequence) is refused (F2)
    let mut forked_root = current.clone();
    forked_root.state_root = ContentDigest::sha256(b"forked:state_root");
    let err_root = refuse_stale_anchor(&forked_root, &current)
        .err()
        .ok_or("expected state_root divergence error")?;
    assert_eq!(err_root.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Case 7: epoch vector divergence at equal (epoch, sequence) is refused (F2)
    for field in 0..4 {
        let mut diverged = current.clone();
        match field {
            0 => diverged.adapter_registry_epoch += 1,
            1 => diverged.schema_epoch += 1,
            2 => diverged.policy_epoch += 1,
            _ => diverged.privacy_epoch += 1,
        }
        let err = refuse_stale_anchor(&diverged, &current)
            .err()
            .ok_or("expected epoch divergence error")?;
        assert_eq!(err.error_id(), "ERR-AGENT-SESSION-STALE-001");
    }

    // Case 8: malformed anchors (zero state_root, laboratory state_root, empty lineage) are refused
    let mut zero_root = current.clone();
    zero_root.state_root = ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]);
    assert_eq!(
        refuse_stale_anchor(&zero_root, &zero_root)
            .err()
            .ok_or("zero state_root must fail")?
            .error_id(),
        "ERR-AGENT-SESSION-STALE-001"
    );

    let mut lab_root = current.clone();
    lab_root.state_root = ContentDigest::sha256(b"lab").with_laboratory(true);
    assert_eq!(
        refuse_stale_anchor(&lab_root, &lab_root)
            .err()
            .ok_or("laboratory state_root must fail")?
            .error_id(),
        "ERR-AGENT-SESSION-STALE-001"
    );

    let mut empty_lineage = current.clone();
    empty_lineage.site_lineage = "   ".to_owned();
    assert_eq!(
        refuse_stale_anchor(&empty_lineage, &empty_lineage)
            .err()
            .ok_or("empty site_lineage must fail")?
            .error_id(),
        "ERR-AGENT-SESSION-STALE-001"
    );

    Ok(())
}

#[test]
fn test_planted_bypass_omitted_nightly_and_malformed_identifiers_refused()
-> Result<(), Box<dyn Error>> {
    // F3: server pins an accepted_nightly; client omitting it MUST NOT bypass.
    let mut server = reference_contract_basis();
    server.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    let client_omitted = reference_contract_basis();
    assert_eq!(client_omitted.accepted_nightly, None);
    let compat = check_compatibility(&server, &client_omitted);
    match compat {
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleNightly {
            required,
            actual,
        }) => {
            assert_eq!(required, "nightly-2026-08-31");
            assert_eq!(actual, None);
        }
        other => return Err(format!("expected IncompatibleNightly(None), got {other:?}").into()),
    }
    let neg_err = negotiate_basis(&server, &client_omitted)
        .err()
        .ok_or("negotiate_basis must refuse omitted nightly")?;
    assert_eq!(neg_err.error_id(), "ERR-AGENT-PROTOCOL-001");

    // Matching nightly succeeds.
    let mut client_ok = reference_contract_basis();
    client_ok.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    assert_eq!(negotiate_basis(&server, &client_ok)?, server);

    // F5 & F6: whitespace/control characters in identifiers are refused by both validate and negotiate.
    let mut bad_server = reference_contract_basis();
    bad_server.ontology_generation_id = "ontology:bad\nid".to_owned();
    assert!(validate_contract_basis(&bad_server).is_err());
    assert!(negotiate_basis(&bad_server, &bad_server).is_err());

    let mut bad_client = reference_contract_basis();
    bad_client.producer_release_id = "fss release with spaces".to_owned();
    assert!(validate_contract_basis(&bad_client).is_err());
    assert!(negotiate_basis(&reference_contract_basis(), &bad_client).is_err());

    Ok(())
}

#[test]
fn test_planted_bypass_binary_bad_magic() -> Result<(), Box<dyn Error>> {
    let basis = reference_contract_basis();
    let mut bytes = encode_canonical_binary(&basis)?;

    // Tamper with magic header
    bytes[0..8].copy_from_slice(b"BADMAGIC");

    // Recompute trailer checksum so it bypasses checksum to reach magic check
    let payload_len = bytes.len() - 32;
    let (payload, _) = bytes.split_at(payload_len);
    let mut hasher = Sha256Hasher::new();
    hasher.update(SCHEMA_CONTRACT_BASIS.as_bytes());
    hasher.update(payload);
    let new_checksum = hasher.finalize()?;
    bytes[payload_len..].copy_from_slice(&new_checksum);

    let err = decode_canonical_binary(&bytes)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    match err {
        ContractBasisError::BadMagic { expected, actual } => {
            assert_eq!(expected, CONTRACT_BASIS_MAGIC);
            assert_eq!(&actual, b"BADMAGIC");
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_planted_bypass_binary_unknown_version() -> Result<(), Box<dyn Error>> {
    let basis = reference_contract_basis();
    let mut bytes = encode_canonical_binary(&basis)?;

    // Tamper with format version (set to 99)
    bytes[8..12].copy_from_slice(&99u32.to_be_bytes());

    // Recompute trailer checksum
    let payload_len = bytes.len() - 32;
    let (payload, _) = bytes.split_at(payload_len);
    let mut hasher = Sha256Hasher::new();
    hasher.update(SCHEMA_CONTRACT_BASIS.as_bytes());
    hasher.update(payload);
    let new_checksum = hasher.finalize()?;
    bytes[payload_len..].copy_from_slice(&new_checksum);

    let err = decode_canonical_binary(&bytes)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    match err {
        ContractBasisError::UnknownVersion { expected, actual } => {
            assert_eq!(expected, CONTRACT_BASIS_FORMAT_VERSION);
            assert_eq!(actual, 99);
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_planted_bypass_binary_corrupt_checksum() -> Result<(), Box<dyn Error>> {
    let fixture_bytes = include_bytes!("../../../tests/fixtures/contract_basis_v1.bin");
    let mut tampered = fixture_bytes.to_vec();

    // Flip 1 bit in trailing checksum byte
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;

    let err = decode_canonical_binary(&tampered)
        .err()
        .ok_or("expected checksum error")?;
    assert_eq!(err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");
    assert!(matches!(err, ContractBasisError::ChecksumMismatch { .. }));

    Ok(())
}

#[test]
fn test_planted_bypass_binary_truncated_input() -> Result<(), Box<dyn Error>> {
    let fixture_bytes = include_bytes!("../../../tests/fixtures/contract_basis_v1.bin");

    // Case 1: length below minimum envelope size (48 bytes)
    let too_short = &fixture_bytes[..40];
    let err1 = decode_canonical_binary(too_short)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err1.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    assert!(matches!(err1, ContractBasisError::Truncated { .. }));

    // Case 2: inner payload truncated relative to declared length
    let mut truncated_inner = fixture_bytes.to_vec();
    truncated_inner.drain(50..60); // remove 10 bytes from inner payload
    let payload_len = truncated_inner.len() - 32;
    let (payload, _) = truncated_inner.split_at(payload_len);
    let mut hasher = Sha256Hasher::new();
    hasher.update(SCHEMA_CONTRACT_BASIS.as_bytes());
    hasher.update(payload);
    let new_checksum = hasher.finalize()?;
    truncated_inner[payload_len..].copy_from_slice(&new_checksum);

    let err2 = decode_canonical_binary(&truncated_inner)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err2.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    assert!(matches!(err2, ContractBasisError::Truncated { .. }));

    Ok(())
}

#[test]
fn test_planted_bypass_binary_trailing_bytes() -> Result<(), Box<dyn Error>> {
    let basis = reference_contract_basis();
    let original = encode_canonical_binary(&basis)?;

    // Append extra byte inside the envelope before trailer
    let mut with_trailing = original.clone();
    // Insert an extra byte at end of inner payload (before trailer)
    let trailer_start = with_trailing.len() - 32;
    with_trailing.insert(trailer_start, 0xEE);
    // Recompute trailer
    let payload_len = with_trailing.len() - 32;
    let (payload, _) = with_trailing.split_at(payload_len);
    let mut hasher = Sha256Hasher::new();
    hasher.update(SCHEMA_CONTRACT_BASIS.as_bytes());
    hasher.update(payload);
    let new_checksum = hasher.finalize()?;
    with_trailing[payload_len..].copy_from_slice(&new_checksum);

    let err = decode_canonical_binary(&with_trailing)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    assert!(matches!(err, ContractBasisError::TrailingBytes { .. }));

    Ok(())
}

#[test]
fn test_planted_bypass_binary_oversized() -> Result<(), Box<dyn Error>> {
    let oversized = vec![0u8; MAX_CONTRACT_BASIS_BINARY_BYTES + 1];
    let err = decode_canonical_binary(&oversized)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");
    assert!(matches!(err, ContractBasisError::InputOversized { .. }));

    Ok(())
}

#[test]
fn test_planted_bypass_empty_producer_release_id() -> Result<(), Box<dyn Error>> {
    let mut basis = reference_contract_basis();
    basis.producer_release_id = "   ".to_owned();

    let err = validate_contract_basis(&basis)
        .err()
        .ok_or("expected error")?;
    assert_eq!(err.error_id(), "ERR-AGENT-PROTOCOL-001");

    let compat = check_compatibility(&reference_contract_basis(), &basis);
    match compat {
        CompatibilityResult::Incompatible(refusal) => {
            assert_eq!(refusal.error_code(), "ERR-AGENT-PROTOCOL-001");
            assert!(matches!(
                refusal,
                ContractBasisRefusal::InvalidProducerRelease { .. }
            ));
        }
        other => return Err(format!("expected Incompatible, got {other:?}").into()),
    }

    Ok(())
}

#[test]
fn test_schema_identifier_constant() {
    assert_eq!(SCHEMA_CONTRACT_BASIS, "fss.agent_contract_basis.v1");
    assert_eq!(REFERENCE_CONTRACT_BASIS_GENERATION, "gen:fss1:reference-v4");
}

/// fss-31cjo: a client still bound to the superseded capability registry generation
/// (`gen:fss1:capabilities-v1`) decodes cleanly from its retained historical fixture and is
/// refused with a typed error, never a panic: plain negotiation reports the capability digest
/// divergence (`ERR-AGENT-PROTOCOL-001`), and supersession-aware negotiation reports the
/// documented stale-basis refusal (`ERR-AGENT-SESSION-STALE-001`).
#[test]
fn test_superseded_capabilities_v1_client_is_refused_as_stale() -> Result<(), Box<dyn Error>> {
    let server = reference_contract_basis();
    let v1_bytes =
        include_bytes!("../../../tests/fixtures/contract_basis_capabilities_v1_superseded.bin");
    let v1_client = decode_canonical_binary(v1_bytes)?;

    // The historical fixture is exactly the pre-bump reference basis.
    assert_eq!(
        ContentDigest::sha256(v1_bytes).to_text(),
        "sha256:a28c7480524a6e5763a433ebe2ebcfe1df771cd8f6e29998f37ee6d68d4516ab"
    );
    assert_eq!(
        v1_client.basis_digest().to_text(),
        SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V1
    );
    assert_eq!(
        v1_client.capability_registry_digest.to_text(),
        SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V1
    );
    assert_ne!(
        SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V1,
        REFERENCE_CAPABILITY_REGISTRY_DIGEST
    );
    assert_eq!(
        SUPERSEDED_REGISTRY_DIGESTS,
        &[
            SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V1,
            SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V2,
            SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V3,
            SUPERSEDED_COST_REGISTRY_DIGEST_V1
        ]
    );

    // The capability digest is not the only drift: this historical fixture also
    // predates the cost v1→v2 supersession, so rebasing it to the current basis
    // requires repairing both digests.
    let mut rebased = v1_client.clone();
    rebased.capability_registry_digest = server.capability_registry_digest;
    assert_ne!(
        rebased, server,
        "cost-v1 drift remains after the capability repair"
    );
    rebased.cost_registry_digest = server.cost_registry_digest;
    assert_eq!(rebased, server);

    // Plain negotiation: typed capability-registry mismatch.
    let err = negotiate_basis(&server, &v1_client)
        .err()
        .ok_or("v1 client must not negotiate against v2 server")?;
    assert_eq!(err.error_id(), "ERR-AGENT-PROTOCOL-001");
    match err {
        ContractBasisError::IncompatibleBasis {
            refusal: ContractBasisRefusal::IncompatibleCapabilityRegistry { expected, actual },
        } => {
            assert_eq!(expected, server.capability_registry_digest);
            assert_eq!(actual, v1_client.capability_registry_digest);
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    // Supersession-aware negotiation: documented stale-basis refusal.
    let superseded = superseded_registry_digests();
    let err = negotiate_basis_with_superseded(&server, &v1_client, &superseded)
        .err()
        .ok_or("v1 client must be refused as stale")?;
    assert_eq!(err.error_id(), "ERR-AGENT-SESSION-STALE-001");
    match err {
        ContractBasisError::StaleBasis {
            reason:
                StaleBasisReason::TombstonedRegistryDigest {
                    registry,
                    tombstoned_digest,
                },
        } => {
            assert_eq!(registry, "capability");
            assert_eq!(
                tombstoned_digest.to_text(),
                SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V1
            );
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    // A current (v2) client still negotiates through the supersession-aware path.
    assert_eq!(
        negotiate_basis_with_superseded(&server, &server, &superseded)?,
        server
    );
    Ok(())
}

/// The cost-registry v1→v2 supersession (bead fss-fbeo8 / FSS-241): the
/// pre-migration golden fixture is retained as the stale-cost-basis evidence,
/// and a client carrying it must be refused as stale through the
/// supersession-aware negotiation path.
#[test]
fn test_superseded_cost_v1_client_is_refused_as_stale() -> Result<(), Box<dyn Error>> {
    let server = reference_contract_basis();
    let v1_bytes = include_bytes!("../../../tests/fixtures/contract_basis_v1.bin");
    let v1_client = decode_canonical_binary(v1_bytes)?;

    // The retained fixture is exactly the pre-migration reference basis.
    assert_eq!(
        ContentDigest::sha256(v1_bytes).to_text(),
        "sha256:c595258d1674d3345fcfca5dc0e671c40278411aa5bf8c0d2e157d2e494c1986"
    );
    assert_eq!(
        v1_client.basis_digest().to_text(),
        SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_COST_V1
    );
    assert_eq!(
        v1_client.cost_registry_digest.to_text(),
        SUPERSEDED_COST_REGISTRY_DIGEST_V1
    );
    assert_ne!(
        SUPERSEDED_COST_REGISTRY_DIGEST_V1,
        REFERENCE_COST_REGISTRY_DIGEST
    );
    assert!(SUPERSEDED_REGISTRY_DIGESTS.contains(&SUPERSEDED_COST_REGISTRY_DIGEST_V1));

    // The historical client also carries capabilities-v2. Rebase that axis
    // to test cost-v1 refusal independently, while retaining the exact fixture.
    let mut cost_only = v1_client.clone();
    cost_only.capability_registry_digest = server.capability_registry_digest;
    let mut rebased = cost_only.clone();
    rebased.cost_registry_digest = server.cost_registry_digest;
    assert_eq!(rebased, server);

    // Plain negotiation: typed cost-registry mismatch.
    let err = negotiate_basis(&server, &cost_only)
        .err()
        .ok_or("cost-v1 client must not negotiate against the v2 server")?;
    assert_eq!(err.error_id(), "ERR-AGENT-PROTOCOL-001");

    // Supersession-aware negotiation: documented stale-basis refusal naming the cost registry.
    let superseded = superseded_registry_digests();
    let err = negotiate_basis_with_superseded(&server, &cost_only, &superseded)
        .err()
        .ok_or("cost-v1 client must be refused as stale")?;
    assert_eq!(err.error_id(), "ERR-AGENT-SESSION-STALE-001");
    match err {
        ContractBasisError::StaleBasis {
            reason:
                StaleBasisReason::TombstonedRegistryDigest {
                    registry,
                    tombstoned_digest,
                },
        } => {
            assert_eq!(registry, "cost");
            assert_eq!(
                tombstoned_digest.to_text(),
                SUPERSEDED_COST_REGISTRY_DIGEST_V1
            );
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    // A current (v2) client still negotiates through the supersession-aware path.
    assert_eq!(
        negotiate_basis_with_superseded(&server, &server, &superseded)?,
        server
    );
    Ok(())
}

#[test]
fn test_superseded_capabilities_v2_client_is_refused_as_stale() -> Result<(), Box<dyn Error>> {
    let server = reference_contract_basis();
    let bytes = include_bytes!("../../../tests/fixtures/contract_basis_v2.bin");
    let old = decode_canonical_binary(bytes)?;
    assert_eq!(
        old.basis_digest().to_text(),
        SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V2
    );
    assert_eq!(
        old.capability_registry_digest.to_text(),
        SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V2
    );
    assert!(matches!(
        negotiate_basis(&server, &old),
        Err(ContractBasisError::IncompatibleBasis {
            refusal: ContractBasisRefusal::IncompatibleCapabilityRegistry { .. }
        })
    ));
    let Err(error) = negotiate_basis_with_superseded(&server, &old, &superseded_registry_digests())
    else {
        return Err("old capability generation must be stale".into());
    };
    assert!(matches!(
        error,
        ContractBasisError::StaleBasis {
            reason: StaleBasisReason::TombstonedRegistryDigest {
                registry: "capability",
                ..
            }
        }
    ));
    Ok(())
}

#[test]
fn test_superseded_capabilities_v3_client_is_refused_as_stale() -> Result<(), Box<dyn Error>> {
    let server = reference_contract_basis();
    let bytes = include_bytes!("../../../tests/fixtures/contract_basis_v3.bin");
    let old = decode_canonical_binary(bytes)?;
    assert_eq!(
        old.basis_digest().to_text(),
        SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V3
    );
    assert_eq!(
        old.capability_registry_digest.to_text(),
        SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V3
    );
    assert!(matches!(
        negotiate_basis_with_superseded(&server, &old, &superseded_registry_digests()),
        Err(ContractBasisError::StaleBasis {
            reason: StaleBasisReason::TombstonedRegistryDigest {
                registry: "capability",
                ..
            }
        })
    ));
    Ok(())
}

/// F1: verify pinned contract-basis registry digests against the live repository registry files
/// (never circularly against hardcoded constants alone), so registry drift cannot go undetected.
#[test]
fn test_pinned_registry_digests_match_live_repository_registries() -> Result<(), Box<dyn Error>> {
    // 1. Live view registry bytes match REFERENCE_VIEW_REGISTRY_DIGEST bit-for-bit.
    let views_bytes = include_bytes!("../../../architecture/agent_views.json");
    assert_eq!(
        ContentDigest::sha256(views_bytes).to_text(),
        REFERENCE_VIEW_REGISTRY_DIGEST,
        "architecture/agent_views.json bytes drifted from REFERENCE_VIEW_REGISTRY_DIGEST"
    );

    // 2. Live v1 public operation registry freezeDigest matches REFERENCE_OPERATION_REGISTRY_DIGEST.
    let ops_v1_json = include_str!("../../../architecture/fss1_public_registry.v1.json");
    assert!(
        ops_v1_json.contains(&format!(
            "\"freezeDigest\": \"{REFERENCE_OPERATION_REGISTRY_DIGEST}\""
        )),
        "architecture/fss1_public_registry.v1.json freezeDigest drifted from REFERENCE_OPERATION_REGISTRY_DIGEST"
    );

    // 3. Live v2 public operation registry freezeDigest matches PROBE_OPERATION_REGISTRY_DIGEST.
    let ops_v2_json = include_str!("../../../architecture/fss1_public_registry.json");
    assert!(
        ops_v2_json.contains(&format!(
            "\"freezeDigest\": \"{PROBE_OPERATION_REGISTRY_DIGEST}\""
        )),
        "architecture/fss1_public_registry.json freezeDigest drifted from PROBE_OPERATION_REGISTRY_DIGEST"
    );

    // 4. Live capability registry digest matches REFERENCE_CAPABILITY_REGISTRY_DIGEST.
    let caps_json = include_str!("../../../architecture/capabilities.json");
    assert!(
        caps_json.contains(&format!(
            "\"registryDigest\": \"{REFERENCE_CAPABILITY_REGISTRY_DIGEST}\""
        )),
        "architecture/capabilities.json registryDigest drifted from REFERENCE_CAPABILITY_REGISTRY_DIGEST"
    );

    // 5. Live operation cost registry digest (v2) matches REFERENCE_COST_REGISTRY_DIGEST.
    let costs_toml = include_str!("../../../architecture/operation_cost_registry.toml");
    assert!(
        costs_toml.contains(&format!(
            "registry_digest = \"{REFERENCE_COST_REGISTRY_DIGEST}\""
        )),
        "architecture/operation_cost_registry.toml registry_digest drifted from REFERENCE_COST_REGISTRY_DIGEST"
    );

    // 6. Live hydration profile pins the exact same base schema catalog, operation, and wrapper schema digests.
    let hydration_profile = include_str!("../../../architecture/agent_hydration_profile.v2.json");
    assert!(
        hydration_profile.contains(&format!(
            "\"baseSchemaCatalogDigest\": \"{REFERENCE_SCHEMA_CATALOG_DIGEST}\""
        )),
        "hydration profile baseSchemaCatalogDigest drifted from REFERENCE_SCHEMA_CATALOG_DIGEST"
    );
    assert!(
        hydration_profile.contains(&format!(
            "\"baseOperationRegistryDigest\": \"{REFERENCE_OPERATION_REGISTRY_DIGEST}\""
        )),
        "hydration profile baseOperationRegistryDigest drifted from REFERENCE_OPERATION_REGISTRY_DIGEST"
    );
    let hydration_schema = include_bytes!("../../../schemas/agent_evidence_hydration.v1.json");
    assert_eq!(
        ContentDigest::sha256(hydration_schema).to_text(),
        HYDRATION_RESPONSE_SCHEMA_DIGEST,
        "schemas/agent_evidence_hydration.v1.json drifted from HYDRATION_RESPONSE_SCHEMA_DIGEST"
    );

    // 7. All six reference registry digests must be valid non-zero non-laboratory digests.
    let basis = reference_contract_basis();
    for digest in [
        basis.schema_catalog_digest,
        basis.operation_registry_digest,
        basis.view_registry_digest,
        basis.capability_registry_digest,
        basis.error_registry_digest,
        basis.cost_registry_digest,
    ] {
        assert!(is_valid_registry_digest(digest));
    }

    Ok(())
}

/// F3: when the server pins `accepted_nightly = Some(...)`, a client omitting it (`None`)
/// or presenting a different nightly must fail closed with `IncompatibleNightly`.
#[test]
fn test_planted_bypass_nightly_omission_and_mismatch_refused() -> Result<(), Box<dyn Error>> {
    let mut server = reference_contract_basis();
    server.accepted_nightly = Some("nightly-2026-08-31".to_owned());

    // Client omits nightly completely -> MUST NOT bypass server requirement!
    let client_omitted = reference_contract_basis();
    assert_eq!(client_omitted.accepted_nightly, None);
    match check_compatibility(&server, &client_omitted) {
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleNightly {
            required,
            actual,
        }) => {
            assert_eq!(required, "nightly-2026-08-31");
            assert_eq!(actual, None);
        }
        other => {
            return Err(format!(
                "omitted nightly must be refused as IncompatibleNightly, got {other:?}"
            )
            .into());
        }
    }
    let err = negotiate_basis(&server, &client_omitted)
        .err()
        .ok_or("negotiate_basis must refuse omitted nightly")?;
    assert_eq!(err.error_id(), "ERR-AGENT-PROTOCOL-001");
    let err_sup =
        negotiate_basis_with_superseded(&server, &client_omitted, &superseded_registry_digests())
            .err()
            .ok_or("negotiate_basis_with_superseded must refuse omitted nightly")?;
    assert_eq!(err_sup.error_id(), "ERR-AGENT-PROTOCOL-001");

    // Client presents wrong nightly -> refused with actual = Some(...)
    let mut client_wrong = reference_contract_basis();
    client_wrong.accepted_nightly = Some("nightly-2026-09-01".to_owned());
    match check_compatibility(&server, &client_wrong) {
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleNightly {
            required,
            actual,
        }) => {
            assert_eq!(required, "nightly-2026-08-31");
            assert_eq!(actual.as_deref(), Some("nightly-2026-09-01"));
        }
        other => {
            return Err(format!("mismatched nightly must be refused, got {other:?}").into());
        }
    }

    // Matching nightly negotiates cleanly as Identical.
    let mut client_match = reference_contract_basis();
    client_match.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    assert_eq!(
        check_compatibility(&server, &client_match),
        CompatibilityResult::Identical
    );
    assert_eq!(negotiate_basis(&server, &client_match)?, server);

    // Server without pinned nightly accepts valid client nightly with notes.
    let unpinned_server = reference_contract_basis();
    assert!(matches!(
        check_compatibility(&unpinned_server, &client_match),
        CompatibilityResult::CompatibleWithNotes { .. }
    ));

    Ok(())
}

/// F5: schema ID pattern/length enforcement and basis identifier validation.
#[test]
fn test_planted_bypass_schema_id_and_identifier_validation() {
    assert!(is_valid_schema_id(SCHEMA_CONTRACT_BASIS));
    assert!(is_valid_schema_id("fss.acquisition.session_checkpoint.v1"));
    assert!(is_valid_schema_id("fss.agent_cognitive_envelope.v2"));
    assert!(is_valid_schema_id("fss.canonical.v10"));

    for bad_schema in [
        "",
        "agent_contract_basis.v1",
        "other.agent_contract_basis.v1",
        "fss..v1",
        "fss.Agent.v1",
        "fss.agent_contract_basis",
        "fss.agent_contract_basis.v0",
        "fss.agent_contract_basis.v01",
        "fss.agent__basis.v1",
        "fss.agent_basis_.v1",
        "fss.1agent.v1",
        "fss.agent_basis.v1 ",
        "fss.agent_basis.v123456789",
    ] {
        assert!(
            !is_valid_schema_id(bad_schema),
            "bad schema ID must be refused: {bad_schema:?}"
        );
    }
    let oversized_schema = format!("fss.{}.v1", "a".repeat(MAX_IDENTIFIER_LEN));
    assert!(!is_valid_schema_id(&oversized_schema));

    assert!(is_valid_basis_identifier("fss:release:v1"));
    assert!(is_valid_basis_identifier("nightly-2026-08-31"));
    for bad_id in [
        "",
        "   ",
        " fss:release:v1",
        "fss:release:v1 ",
        "fss release v1",
        "fss:release\x00v1",
        "fss:release\nv1",
        "fss:\u{202E}v1",
    ] {
        assert!(
            !is_valid_basis_identifier(bad_id),
            "bad identifier must be refused: {bad_id:?}"
        );
    }
    let oversized_id = "x".repeat(MAX_IDENTIFIER_LEN + 1);
    assert!(!is_valid_basis_identifier(&oversized_id));
}

/// F6: public decode, compatibility, freshness, negotiation, and operation resolution
/// paths must all validate basis invariants and never silently accept malformed inputs.
#[test]
fn test_planted_bypass_public_decode_and_negotiate_reject_invalid_bases()
-> Result<(), Box<dyn Error>> {
    let valid = reference_contract_basis();

    // 1. CanonicalDecode::from_canonical_bytes refuses bad protocol, oversized/bad nightly, zero & lab digests
    let mut bad_proto = valid.clone();
    bad_proto.semantic_protocol = "fss/9".to_owned();
    let bad_proto_bytes = bad_proto.try_canonical_bytes()?;
    assert!(ContractBasis::from_canonical_bytes(&bad_proto_bytes).is_err());

    let mut bad_nightly = valid.clone();
    bad_nightly.accepted_nightly = Some("nightly 2026".to_owned());
    let bad_nightly_bytes = bad_nightly.try_canonical_bytes()?;
    assert!(ContractBasis::from_canonical_bytes(&bad_nightly_bytes).is_err());

    let mut zero_digest = valid.clone();
    zero_digest.view_registry_digest = ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]);
    let zero_digest_bytes = zero_digest.try_canonical_bytes()?;
    assert!(ContractBasis::from_canonical_bytes(&zero_digest_bytes).is_err());

    let mut lab_digest = valid.clone();
    lab_digest.cost_registry_digest = lab_digest.cost_registry_digest.with_laboratory(true);
    // Laboratory-tainted digests must fail closed at encode time and never be silently laundered
    // onto the wire as production digests.
    assert!(lab_digest.try_canonical_bytes().is_err());
    assert!(encode_canonical_binary(&lab_digest).is_err());
    assert!(validate_contract_basis(&lab_digest).is_err());
    assert!(matches!(
        check_compatibility(&lab_digest, &lab_digest),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleCostRegistry { .. })
    ));

    // 2. check_compatibility & negotiate_basis refuse matching invalid bases (never return Identical!)
    assert!(matches!(
        check_compatibility(&bad_proto, &bad_proto),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleProtocol { .. })
    ));
    assert!(negotiate_basis(&bad_proto, &bad_proto).is_err());

    assert!(matches!(
        check_compatibility(&zero_digest, &zero_digest),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleViewRegistry { .. })
    ));
    assert!(negotiate_basis(&zero_digest, &zero_digest).is_err());

    assert!(matches!(
        check_compatibility(&bad_nightly, &bad_nightly),
        CompatibilityResult::Incompatible(ContractBasisRefusal::IncompatibleNightly { .. })
    ));
    assert!(negotiate_basis(&bad_nightly, &bad_nightly).is_err());

    // 3. check_basis_freshness refuses malformed bases and tombstoned server basis
    assert_eq!(
        check_basis_freshness(&bad_proto, &valid, &[])
            .err()
            .ok_or("bad protocol must fail freshness")?
            .error_id(),
        "ERR-AGENT-PROTOCOL-001"
    );
    assert_eq!(
        check_basis_freshness(&valid, &valid, &[valid.view_registry_digest])
            .err()
            .ok_or("tombstoned server basis must fail freshness")?
            .error_id(),
        "ERR-AGENT-SESSION-STALE-001"
    );

    // 4. registered_operation refuses invalid basis even when semantic_protocol == "fss/1"
    assert_eq!(
        registered_operation(&zero_digest, "session.open")
            .err()
            .ok_or("zero digest must fail registered_operation")?
            .error_id(),
        "ERR-AGENT-PROTOCOL-001"
    );
    assert_eq!(
        registered_operation(&bad_nightly, "session.open")
            .err()
            .ok_or("bad nightly must fail registered_operation")?
            .error_id(),
        "ERR-AGENT-PROTOCOL-001"
    );

    Ok(())
}

/// F2 + F4: unified negotiation composes superseded-registry freshness, nightly checks,
/// and exact canonical anchor freshness without contradictory error codes.
#[test]
fn test_negotiate_basis_at_anchor_composes_freshness_and_anchor_checks()
-> Result<(), Box<dyn Error>> {
    let mut server = reference_contract_basis();
    server.accepted_nightly = Some("nightly-2026-08-31".to_owned());
    let client = server.clone();
    let superseded = superseded_registry_digests();

    let mut current = LedgerAnchor::genesis("site:alpha");
    current.ledger_epoch = 2;
    current.commit_sequence = 42;

    // Exact match succeeds.
    assert_eq!(
        negotiate_basis_at_anchor(&server, &client, &current, &current, &superseded)?,
        server
    );

    // Stale anchor fails with ERR-AGENT-SESSION-STALE-001.
    let mut stale_anchor = current.clone();
    stale_anchor.commit_sequence = 41;
    let err_anchor =
        negotiate_basis_at_anchor(&server, &client, &stale_anchor, &current, &superseded)
            .err()
            .ok_or("stale anchor must fail")?;
    assert_eq!(err_anchor.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Tombstoned registry digest fails with ERR-AGENT-SESSION-STALE-001.
    let mut stale_client = client.clone();
    stale_client.cost_registry_digest = ContentDigest::parse(SUPERSEDED_COST_REGISTRY_DIGEST_V1)?;
    let err_stale_reg =
        negotiate_basis_at_anchor(&server, &stale_client, &current, &current, &superseded)
            .err()
            .ok_or("tombstoned cost registry must fail as stale")?;
    assert_eq!(err_stale_reg.error_id(), "ERR-AGENT-SESSION-STALE-001");

    // Omitted required nightly fails with ERR-AGENT-PROTOCOL-001.
    let mut no_nightly_client = client;
    no_nightly_client.accepted_nightly = None;
    let err_nightly =
        negotiate_basis_at_anchor(&server, &no_nightly_client, &current, &current, &superseded)
            .err()
            .ok_or("omitted required nightly must fail")?;
    assert_eq!(err_nightly.error_id(), "ERR-AGENT-PROTOCOL-001");

    Ok(())
}

#[test]
fn test_decode_canonical_binary_rejects_u32_max_declared_len_without_overflow()
-> Result<(), Box<dyn Error>> {
    let mut payload = Vec::with_capacity(48);
    payload.extend_from_slice(&CONTRACT_BASIS_MAGIC);
    payload.extend_from_slice(&CONTRACT_BASIS_FORMAT_VERSION.to_be_bytes());
    payload.extend_from_slice(&u32::MAX.to_be_bytes());

    let mut hasher = fss_core::Sha256Hasher::new();
    hasher.update(SCHEMA_CONTRACT_BASIS.as_bytes());
    hasher.update(&payload);
    let checksum = hasher.finalize()?;
    payload.extend_from_slice(&checksum);

    let err = decode_canonical_binary(&payload);
    assert!(matches!(
        err,
        Err(ContractBasisError::Truncated { actual_len: 48, .. })
    ));
    Ok(())
}

#[test]
fn test_pinned_registry_digests_match_live_repository_artifacts() -> Result<(), Box<dyn Error>> {
    let basis = reference_contract_basis();

    // 1. View registry: exact byte SHA-256 of live `architecture/agent_views.json`.
    let views_bytes = include_bytes!("../../../architecture/agent_views.json");
    assert_eq!(
        ContentDigest::sha256(views_bytes),
        basis.view_registry_digest,
        "REFERENCE_VIEW_REGISTRY_DIGEST drifted from live architecture/agent_views.json"
    );

    // 2. Public operation registry (gen:fss1:public-v1): live `architecture/fss1_public_registry.v1.json`.
    let ops_json = include_str!("../../../architecture/fss1_public_registry.v1.json");
    assert!(
        ops_json.contains(&format!(
            "\"freezeDigest\": \"{}\"",
            basis.operation_registry_digest.to_text()
        )),
        "REFERENCE_OPERATION_REGISTRY_DIGEST drifted from architecture/fss1_public_registry.v1.json"
    );

    // 3. Capability registry (gen:fss1:capabilities-v4): live `architecture/capabilities.json` and `registries/CAPABILITIES.md`.
    let caps_json = include_str!("../../../architecture/capabilities.json");
    assert!(
        caps_json.contains(&format!(
            "\"registryDigest\": \"{}\"",
            basis.capability_registry_digest.to_text()
        )),
        "REFERENCE_CAPABILITY_REGISTRY_DIGEST drifted from architecture/capabilities.json"
    );
    let caps_md = include_str!("../../../registries/CAPABILITIES.md");
    assert!(
        caps_md.contains(&format!(
            "| `gen:fss1:capabilities-v4` | `{}` |",
            basis.capability_registry_digest.to_text()
        )),
        "REFERENCE_CAPABILITY_REGISTRY_DIGEST drifted from registries/CAPABILITIES.md"
    );

    // 4. Operation cost registry (gen:fss1:operation-cost-v2): live `architecture/operation_cost_registry.toml` and `registries/OPERATION_COSTS.md`.
    let cost_toml = include_str!("../../../architecture/operation_cost_registry.toml");
    assert!(
        cost_toml.contains(&format!(
            "registry_digest = \"{}\"",
            basis.cost_registry_digest.to_text()
        )),
        "REFERENCE_COST_REGISTRY_DIGEST drifted from architecture/operation_cost_registry.toml"
    );
    let cost_md = include_str!("../../../registries/OPERATION_COSTS.md");
    assert!(
        cost_md.contains(&basis.cost_registry_digest.to_text()),
        "REFERENCE_COST_REGISTRY_DIGEST drifted from registries/OPERATION_COSTS.md"
    );

    // 5 & 6. Frozen baseline schema catalog & error registry pins cross-checked against live
    // `architecture/agent_hydration_profile.v2.json` and `scripts/agent_hydration_profile_checker.py`.
    let hydration_profile = include_str!("../../../architecture/agent_hydration_profile.v2.json");
    assert!(
        hydration_profile.contains(&format!(
            "\"baseSchemaCatalogDigest\": \"{}\"",
            basis.schema_catalog_digest.to_text()
        )),
        "REFERENCE_SCHEMA_CATALOG_DIGEST drifted from architecture/agent_hydration_profile.v2.json"
    );
    assert!(
        hydration_profile.contains(&format!(
            "\"baseOperationRegistryDigest\": \"{}\"",
            basis.operation_registry_digest.to_text()
        )),
        "REFERENCE_OPERATION_REGISTRY_DIGEST drifted from architecture/agent_hydration_profile.v2.json"
    );
    let checker_py = include_str!("../../../scripts/agent_hydration_profile_checker.py");
    for (label, digest) in [
        ("schema", basis.schema_catalog_digest),
        ("operation", basis.operation_registry_digest),
        ("view", basis.view_registry_digest),
        ("capability", basis.capability_registry_digest),
        ("error", basis.error_registry_digest),
        ("cost", basis.cost_registry_digest),
    ] {
        assert!(
            checker_py.contains(&format!("\"{label}\": \"{}\"", digest.to_text())),
            "ContractBasis `{label}` digest drifted from scripts/agent_hydration_profile_checker.py"
        );
    }

    Ok(())
}
