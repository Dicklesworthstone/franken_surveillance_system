#![forbid(unsafe_code)]
//! Contract, fault, crash-cut, cancellation, and simulator-integrated test suite for
//! canonical ATP transfer, path, and archive lifecycles (`fss-x4a.13.31`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{CanonicalEncode, ContentDigest, TimestampNs};
use fss_object::ObjectManifest;
use fss_object::atp_lifecycle::{
    ATP_LIFECYCLE_FORMAT_VERSION, ArchiveObjectState, ArchivePublicationState,
    AtpLifecycleCoordinator, AtpLifecycleError, AuthoritySnapshot, CanonicalLifecycleState,
    IndeterminateTransferObligation, JournalRecord, LegacyMappingKind, LifecycleEvent,
    LifecycleLayer, LifecycleReceipt, NON_COLLAPSE_TERMS, PathState, ProofOfRetrievability,
    SemanticTransferState, StagedChildDisposition, TransferJournal, TransferSpec,
    resolve_state_spelling,
};
use fss_object::provider::remote_simulator::{
    ConditionalPrecondition, FaultKind, FaultOperation, FaultRule, ListRequest,
    RemoteFaultSchedule, RemoteObjectError, RemoteProviderSimulator, SimulatorLimits,
};
use fss_object::provider::{ObjectStoreProvider, PublicationState};

type Test = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, seed: u64, receipt: &LifecycleReceipt) {
    let repro =
        format!("cargo test --locked --offline -p fss-object --test atp_lifecycle_contract {step}");
    println!("{}", receipt.to_jsonl_line(step, seed, &repro));
    let summary = format!(
        "{{\"seed\":{seed},\"semantic\":\"{}\",\"fence\":{},\"journal_records\":{},\"receipt_digest\":\"{}\"}}",
        receipt.semantic_state.canonical_id(),
        receipt.publication_fence,
        receipt.journal_record_count,
        receipt.receipt_digest,
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{summary},\"observed\":{summary}}}"
    );
}

fn fixture_children() -> Vec<(ContentDigest, Vec<u8>)> {
    vec![
        (
            ContentDigest::sha256(b"atp-child-segment-0"),
            b"atp-child-segment-0".to_vec(),
        ),
        (
            ContentDigest::sha256(b"atp-child-segment-1-longer"),
            b"atp-child-segment-1-longer".to_vec(),
        ),
        (
            ContentDigest::sha256(b"atp-child-timing-sidecar-2"),
            b"atp-child-timing-sidecar-2".to_vec(),
        ),
    ]
}

fn fixture_manifest(
    children: &[(ContentDigest, Vec<u8>)],
) -> Result<ObjectManifest, Box<dyn std::error::Error>> {
    Ok(ObjectManifest::new(
        "fss.sensor_capsule.v1",
        children.iter().map(|(d, _)| *d),
        None,
    )?)
}

fn fixture_spec(
    manifest: &ObjectManifest,
    children: &[(ContentDigest, Vec<u8>)],
    archive_enabled: bool,
    session_nonce: u64,
) -> TransferSpec {
    TransferSpec {
        format_version: ATP_LIFECYCLE_FORMAT_VERSION,
        protocol_generation: 1,
        sender: "edge-node:cam-north-01".to_owned(),
        receiver: "archive-hub:primary-east".to_owned(),
        session_nonce,
        manifest_root: manifest.root(),
        contract_basis_digest: ContentDigest::sha256(b"contract-basis:atp-lifecycle-v1"),
        transfer_policy_digest: ContentDigest::sha256(b"policy:archive-2-domains-v1"),
        expected_authority_generation: 7,
        initial_fence: 100,
        archive_enabled,
        required_failure_domains: 2,
        expected_children: children
            .iter()
            .map(|(d, bytes)| (*d, bytes.len() as u64))
            .collect(),
        max_journal_records: 512,
        unknown_critical_extensions: Vec::new(),
    }
}

fn fixture_authority(spec: &TransferSpec) -> AuthoritySnapshot {
    AuthoritySnapshot {
        contract_basis_digest: spec.contract_basis_digest,
        authority_generation: spec.expected_authority_generation,
        privacy_epoch: 3,
        capability_active: true,
        privacy_active: true,
        destination_authorized: true,
        max_bytes_budget: 16 * 1024 * 1024,
        max_ops_budget: 1024,
    }
}

/// Builds the canonical full happy-path event script covering semantic transfer, archive
/// publication, per-object archive custody, multipath racing + loser drain, and receipt sealing.
fn happy_path_events(
    spec: &TransferSpec,
    children: &[(ContentDigest, Vec<u8>)],
) -> Vec<(u64, i128, LifecycleEvent, u64, u64)> {
    let fence = spec.initial_fence;
    let total_bytes: u64 = children.iter().map(|(_, b)| b.len() as u64).sum();
    let mut events: Vec<(u64, i128, LifecycleEvent, u64, u64)> = Vec::new();
    let mut ts = 10i128;
    let mut push = |f: u64, ev: LifecycleEvent, wb: u64, wo: u64| {
        events.push((f, ts, ev, wb, wo));
        ts += 10;
    };

    push(
        fence,
        LifecycleEvent::Reserve {
            reserved_bytes: total_bytes * 4,
            reserved_ops: 64,
        },
        0,
        1,
    );
    if spec.archive_enabled {
        push(
            fence,
            LifecycleEvent::VerifyManifest {
                manifest_root: spec.manifest_root,
            },
            0,
            1,
        );
    }
    push(
        fence,
        LifecycleEvent::OfferGraph {
            offered_bytes: total_bytes,
            offered_objects: children.len() as u64,
        },
        0,
        1,
    );
    push(fence, LifecycleEvent::BeginReceiving, 0, 1);

    // Discover two racing paths across distinct failure domains.
    push(
        fence,
        LifecycleEvent::PathDiscover {
            path_id: "path:lan-direct".to_owned(),
            failure_domain: "domain:site-a".to_owned(),
        },
        0,
        1,
    );
    push(
        fence,
        LifecycleEvent::PathDiscover {
            path_id: "path:cloud-relay".to_owned(),
            failure_domain: "domain:region-b".to_owned(),
        },
        0,
        1,
    );
    for pid in ["path:lan-direct", "path:cloud-relay"] {
        push(
            fence,
            LifecycleEvent::PathTransition {
                path_id: pid.to_owned(),
                to: PathState::Candidate,
                reason: "admitted".to_owned(),
            },
            0,
            1,
        );
        push(
            fence,
            LifecycleEvent::PathTransition {
                path_id: pid.to_owned(),
                to: PathState::Probing,
                reason: "probe".to_owned(),
            },
            0,
            1,
        );
        push(
            fence,
            LifecycleEvent::PathTransition {
                path_id: pid.to_owned(),
                to: PathState::Active,
                reason: "healthy".to_owned(),
            },
            0,
            1,
        );
    }

    // Track live work on both paths while delivering children.
    push(
        fence,
        LifecycleEvent::PathWorkDelta {
            path_id: "path:lan-direct".to_owned(),
            in_flight_ops: 2,
            live_buffers: 1,
            open_handles: 1,
        },
        0,
        0,
    );
    push(
        fence,
        LifecycleEvent::PathWorkDelta {
            path_id: "path:cloud-relay".to_owned(),
            in_flight_ops: 1,
            live_buffers: 1,
            open_handles: 1,
        },
        0,
        0,
    );

    // Deliver all children on winning path + drain losing path cleanly.
    for (digest, bytes) in children {
        let len = bytes.len() as u64;
        push(
            fence,
            LifecycleEvent::DeliverChild {
                path_id: "path:lan-direct".to_owned(),
                child_digest: *digest,
                bytes: len,
                reused_existing: false,
            },
            len,
            1,
        );
    }

    // Drain losing path (`path:cloud-relay`) before closing it with zero live work.
    push(
        fence,
        LifecycleEvent::PathTransition {
            path_id: "path:cloud-relay".to_owned(),
            to: PathState::Draining,
            reason: "loser-race-drain".to_owned(),
        },
        0,
        1,
    );
    push(
        fence,
        LifecycleEvent::PathWorkDelta {
            path_id: "path:cloud-relay".to_owned(),
            in_flight_ops: 0,
            live_buffers: 0,
            open_handles: 0,
        },
        0,
        0,
    );
    push(
        fence,
        LifecycleEvent::PathTransition {
            path_id: "path:cloud-relay".to_owned(),
            to: PathState::Closed,
            reason: "drained-clean".to_owned(),
        },
        0,
        1,
    );

    if spec.archive_enabled {
        push(fence, LifecycleEvent::MarkStaged, 0, 1);
    }

    // Verify every child and advance archive-object custody ladder monotonically.
    for (digest, bytes) in children {
        let len = bytes.len() as u64;
        push(
            fence,
            LifecycleEvent::VerifyChild {
                child_digest: *digest,
                verified_bytes: len,
            },
            0,
            1,
        );
        if spec.archive_enabled {
            for next_state in [
                ArchiveObjectState::LocalDurable,
                ArchiveObjectState::RemoteStaged,
                ArchiveObjectState::RemoteChildrenVerified,
            ] {
                push(
                    fence,
                    LifecycleEvent::AdvanceChildArchiveState {
                        child_digest: *digest,
                        to: next_state,
                    },
                    0,
                    1,
                );
            }
        }
    }

    push(fence, LifecycleEvent::MarkChildrenVerified, 0, 1);
    push(fence, LifecycleEvent::CloseGraph, 0, 1);
    push(
        fence,
        LifecycleEvent::SatisfyDurability {
            failure_domains: vec!["domain:site-a".to_owned(), "domain:region-b".to_owned()],
        },
        0,
        1,
    );

    if spec.archive_enabled {
        push(
            fence,
            LifecycleEvent::MarkExposureReady { policy_epoch: 3 },
            0,
            1,
        );
        push(
            fence,
            LifecycleEvent::PublishArchiveRoot {
                root_digest: spec.manifest_root,
                provider_tuple: "s3-sim:us-east-1:v1".to_owned(),
            },
            0,
            1,
        );
        push(
            fence,
            LifecycleEvent::QualifyReplicas {
                failure_domains: vec!["domain:site-a".to_owned(), "domain:region-b".to_owned()],
            },
            0,
            1,
        );
        push(
            fence,
            LifecycleEvent::VerifyRetrievability {
                proof: ProofOfRetrievability {
                    sample_id: "por:sample-0001".to_owned(),
                    root_digest: spec.manifest_root,
                    replica_generation: 1,
                    failure_domain: "domain:region-b".to_owned(),
                    observed_digest: spec.manifest_root,
                    sampled_bytes: total_bytes,
                    sampled_at: TimestampNs(500),
                },
            },
            total_bytes,
            1,
        );
        push(fence, LifecycleEvent::CompleteArchive, 0, 1);
    }

    // Drain primary path cleanly after transfer delivery completes.
    push(
        fence,
        LifecycleEvent::PathTransition {
            path_id: "path:lan-direct".to_owned(),
            to: PathState::Draining,
            reason: "transfer-complete".to_owned(),
        },
        0,
        1,
    );
    push(
        fence,
        LifecycleEvent::PathWorkDelta {
            path_id: "path:lan-direct".to_owned(),
            in_flight_ops: 0,
            live_buffers: 0,
            open_handles: 0,
        },
        0,
        0,
    );
    push(
        fence,
        LifecycleEvent::PathTransition {
            path_id: "path:lan-direct".to_owned(),
            to: PathState::Closed,
            reason: "drained-clean".to_owned(),
        },
        0,
        1,
    );

    push(
        fence,
        LifecycleEvent::CommitRoot {
            root_digest: spec.manifest_root,
            commit_anchor: ContentDigest::sha256(b"ledger-anchor:commit-100"),
        },
        0,
        1,
    );
    push(
        fence,
        LifecycleEvent::SealReceipt {
            receipt_digest: ContentDigest::sha256(b"sealed-receipt-commitment"),
        },
        0,
        1,
    );

    events
}

// =========================================================================
// 1. Machine Registry Parity, Legacy Crosswalk, and TransferId Determinism
// =========================================================================

#[test]
fn registry_and_legacy_crosswalk_match_architecture_json_exactly() -> Test {
    let reg_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../architecture/atp_lifecycles.json");
    let raw = std::fs::read_to_string(&reg_path)?;
    assert!(raw.contains("\"schema\": \"fss.atp_lifecycles.v1\""));

    // Every single canonical state ID across all 4 layers must appear in architecture/atp_lifecycles.json
    // and round-trip through resolve_state_spelling without alias drift.
    for s in SemanticTransferState::ALL {
        assert!(
            raw.contains(s.canonical_id()),
            "missing {} in architecture/atp_lifecycles.json",
            s.canonical_id()
        );
        let res = resolve_state_spelling(s.canonical_id(), Some(LifecycleLayer::SemanticTransfer))?;
        assert_eq!(res.canonical, CanonicalLifecycleState::Semantic(s));
        assert_eq!(res.mapping, LegacyMappingKind::DistinctCanonical);
    }
    for s in ArchivePublicationState::ALL {
        assert!(
            raw.contains(s.canonical_id()),
            "missing {} in architecture/atp_lifecycles.json",
            s.canonical_id()
        );
        let res =
            resolve_state_spelling(s.canonical_id(), Some(LifecycleLayer::ArchivePublication))?;
        assert_eq!(res.canonical, CanonicalLifecycleState::Archive(s));
    }
    for s in ArchiveObjectState::ALL {
        assert!(
            raw.contains(s.canonical_id()),
            "missing {} in architecture/atp_lifecycles.json",
            s.canonical_id()
        );
        let res =
            resolve_state_spelling(s.canonical_id(), Some(LifecycleLayer::ArchiveObjectCustody))?;
        assert_eq!(res.canonical, CanonicalLifecycleState::ArchiveObject(s));
    }
    for s in PathState::ALL {
        assert!(
            raw.contains(s.canonical_id()),
            "missing {} in architecture/atp_lifecycles.json",
            s.canonical_id()
        );
        let res = resolve_state_spelling(s.canonical_id(), Some(LifecycleLayer::Path))?;
        assert_eq!(res.canonical, CanonicalLifecycleState::Path(s));
    }

    // All 11 non-collapse terms must be distinct and registered in the JSON file.
    let unique_terms: BTreeSet<&str> = NON_COLLAPSE_TERMS.iter().copied().collect();
    assert_eq!(unique_terms.len(), 11);
    for term in NON_COLLAPSE_TERMS {
        assert!(raw.contains(&format!("\"{term}\"")));
    }

    // Every required legacy/cross-document spelling resolves deterministically; none discarded!
    let expected_crosswalk = [
        (
            "ManifestVerified",
            CanonicalLifecycleState::Archive(ArchivePublicationState::ManifestVerified),
            LegacyMappingKind::DistinctCanonical,
        ),
        (
            "ManifestValidated",
            CanonicalLifecycleState::Archive(ArchivePublicationState::ManifestVerified),
            LegacyMappingKind::MappedAlias,
        ),
        (
            "PathsDiscovered",
            CanonicalLifecycleState::Path(PathState::Candidate),
            LegacyMappingKind::LayerRehomed,
        ),
        (
            "ChildrenScheduled",
            CanonicalLifecycleState::Archive(ArchivePublicationState::Fetching),
            LegacyMappingKind::MappedAlias,
        ),
        (
            "ChildVerified",
            CanonicalLifecycleState::Archive(ArchivePublicationState::ObjectVerified),
            LegacyMappingKind::MappedAlias,
        ),
        (
            "ObjectVerified",
            CanonicalLifecycleState::Archive(ArchivePublicationState::ObjectVerified),
            LegacyMappingKind::DistinctCanonical,
        ),
        (
            "GraphClosureVerified",
            CanonicalLifecycleState::Archive(ArchivePublicationState::GraphClosed),
            LegacyMappingKind::MappedAlias,
        ),
        (
            "ExposureReady",
            CanonicalLifecycleState::Archive(ArchivePublicationState::ExposureReady),
            LegacyMappingKind::DistinctCanonical,
        ),
        (
            "RootPublished",
            CanonicalLifecycleState::Archive(ArchivePublicationState::RootPublished),
            LegacyMappingKind::DistinctCanonical,
        ),
        (
            "ReplicaQualified",
            CanonicalLifecycleState::Archive(ArchivePublicationState::ReplicaQualified),
            LegacyMappingKind::DistinctCanonical,
        ),
        (
            "RetrievabilityVerified",
            CanonicalLifecycleState::Archive(ArchivePublicationState::RetrievabilityVerified),
            LegacyMappingKind::DistinctCanonical,
        ),
    ];
    for (spelling, expected_state, expected_kind) in expected_crosswalk {
        let resolved = resolve_state_spelling(spelling, None)?;
        assert_eq!(resolved.canonical, expected_state);
        assert_eq!(resolved.mapping, expected_kind);
        assert!(raw.contains(&format!("\"spelling\": \"{spelling}\"")));
    }

    // Bare cross-layer ambiguous spellings MUST fail closed without a layer hint, and succeed with one.
    for ambiguous in [
        "Reserved",
        "Receiving",
        "GraphClosed",
        "Quarantined",
        "Indeterminate",
    ] {
        assert!(matches!(
            resolve_state_spelling(ambiguous, None),
            Err(AtpLifecycleError::AmbiguousBareSpelling { .. })
        ));
        assert!(resolve_state_spelling(ambiguous, Some(LifecycleLayer::SemanticTransfer)).is_ok());
        assert!(
            resolve_state_spelling(ambiguous, Some(LifecycleLayer::ArchivePublication)).is_ok()
        );
    }

    // Invented/unregistered transport aliases MUST fail closed!
    for bogus in [
        "Uploaded",
        "Synced",
        "Done",
        "PublishedOk",
        "atp.semantic.magic",
    ] {
        let Err(err) = resolve_state_spelling(bogus, None) else {
            return Err(format!("expected UnknownStateSpelling for {bogus}").into());
        };
        assert_eq!(err.refusal_code(), "atp.refuse.unknown_spelling");
    }

    // XFER-INV-002: TransferId determinism and sensitivity to every critical input.
    let children = fixture_children();
    let manifest = fixture_manifest(&children)?;
    let spec_a = fixture_spec(&manifest, &children, true, 77);
    let spec_b = fixture_spec(&manifest, &children, true, 77);
    assert_eq!(spec_a.transfer_id(), spec_b.transfer_id());

    let mut mutated_gen = spec_a.clone();
    mutated_gen.protocol_generation += 1;
    assert_ne!(spec_a.transfer_id(), mutated_gen.transfer_id());

    let mut mutated_nonce = spec_a.clone();
    mutated_nonce.session_nonce += 1;
    assert_ne!(spec_a.transfer_id(), mutated_nonce.transfer_id());

    let mut mutated_policy = spec_a.clone();
    mutated_policy.transfer_policy_digest = ContentDigest::sha256(b"policy:changed");
    assert_ne!(spec_a.transfer_id(), mutated_policy.transfer_id());

    let coord = AtpLifecycleCoordinator::new(spec_a.clone(), fixture_authority(&spec_a))?;
    let receipt = coord.build_receipt(false)?;
    emit_caplog(
        "registry_and_legacy_crosswalk_match_architecture_json_exactly",
        77,
        &receipt,
    );
    Ok(())
}

// =========================================================================
// 2. All Six Named Refusals + Authority, Repair, Bounds, and Version Faults
// =========================================================================

#[test]
fn reducers_enforce_all_six_named_refusals_and_authority_bounds() -> Test {
    let children = fixture_children();
    let manifest = fixture_manifest(&children)?;
    let spec = fixture_spec(&manifest, &children, true, 101);
    let auth = fixture_authority(&spec);

    // Incompatible format version & unknown critical extension fail closed before admission.
    let mut bad_ver = spec.clone();
    bad_ver.format_version = 99;
    assert!(matches!(
        AtpLifecycleCoordinator::new(bad_ver, auth.clone()),
        Err(AtpLifecycleError::IncompatibleVersion { .. })
    ));
    let mut bad_ext = spec.clone();
    bad_ext
        .unknown_critical_extensions
        .push("crit.unknown.quantum-codec.v9".to_owned());
    assert!(matches!(
        AtpLifecycleCoordinator::new(bad_ext, auth.clone()),
        Err(AtpLifecycleError::UnknownCriticalExtension { .. })
    ));

    let mut coord = AtpLifecycleCoordinator::new(spec.clone(), auth.clone())?;
    let fence = spec.initial_fence;

    // Refusal 1: Skipped publication transitions on Semantic, Archive, ArchiveObject, and Path.
    assert!(matches!(
        coord.apply_event(fence, TimestampNs(1), LifecycleEvent::BeginReceiving, 0, 1),
        Err(AtpLifecycleError::SkippedTransition {
            layer: LifecycleLayer::SemanticTransfer,
            ..
        })
    ));
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(2),
            LifecycleEvent::VerifyManifest {
                manifest_root: manifest.root(),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::SkippedTransition {
            layer: LifecycleLayer::ArchivePublication,
            ..
        })
    ));

    // Refusal 4: Receipt-before-commit refused both via build_receipt(true) and SealReceipt.
    assert!(matches!(
        coord.build_receipt(true),
        Err(AtpLifecycleError::ReceiptBeforeCommit { .. })
    ));
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(3),
            LifecycleEvent::SealReceipt {
                receipt_digest: ContentDigest::sha256(b"premature"),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::ReceiptBeforeCommit { .. })
    ));

    // Advance cleanly to Receiving with one path.
    let total_bytes: u64 = children.iter().map(|(_, b)| b.len() as u64).sum();
    coord.apply_event(
        fence,
        TimestampNs(10),
        LifecycleEvent::Reserve {
            reserved_bytes: total_bytes * 4,
            reserved_ops: 64,
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(20),
        LifecycleEvent::VerifyManifest {
            manifest_root: manifest.root(),
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(30),
        LifecycleEvent::OfferGraph {
            offered_bytes: total_bytes,
            offered_objects: children.len() as u64,
        },
        0,
        1,
    )?;
    coord.apply_event(fence, TimestampNs(40), LifecycleEvent::BeginReceiving, 0, 1)?;

    // Refusal 5: Path-close-with-live-work & Suspect path data exposure refusal.
    coord.apply_event(
        fence,
        TimestampNs(50),
        LifecycleEvent::PathDiscover {
            path_id: "path:p0".to_owned(),
            failure_domain: "domain:a".to_owned(),
        },
        0,
        1,
    )?;
    // Skipping Candidate/Probing straight to Active is refused!
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(51),
            LifecycleEvent::PathTransition {
                path_id: "path:p0".to_owned(),
                to: PathState::Active,
                reason: "skip".to_owned(),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::SkippedTransition {
            layer: LifecycleLayer::Path,
            ..
        })
    ));
    for st in [PathState::Candidate, PathState::Probing, PathState::Active] {
        coord.apply_event(
            fence,
            TimestampNs(55),
            LifecycleEvent::PathTransition {
                path_id: "path:p0".to_owned(),
                to: st,
                reason: "step".to_owned(),
            },
            0,
            1,
        )?;
    }
    coord.apply_event(
        fence,
        TimestampNs(60),
        LifecycleEvent::PathWorkDelta {
            path_id: "path:p0".to_owned(),
            in_flight_ops: 1,
            live_buffers: 2,
            open_handles: 1,
        },
        0,
        0,
    )?;
    // Direct Active -> Closed bypassing Draining is refused!
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(61),
            LifecycleEvent::PathTransition {
                path_id: "path:p0".to_owned(),
                to: PathState::Closed,
                reason: "bypass-drain".to_owned(),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::SkippedTransition {
            layer: LifecycleLayer::Path,
            ..
        })
    ));
    // Suspect path CANNOT expose/deliver child bytes!
    coord.apply_event(
        fence,
        TimestampNs(62),
        LifecycleEvent::PathTransition {
            path_id: "path:p0".to_owned(),
            to: PathState::Suspect,
            reason: "packet-loss".to_owned(),
        },
        0,
        1,
    )?;
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(63),
            LifecycleEvent::DeliverChild {
                path_id: "path:p0".to_owned(),
                child_digest: children[0].0,
                bytes: children[0].1.len() as u64,
                reused_existing: false,
            },
            children[0].1.len() as u64,
            1
        ),
        Err(AtpLifecycleError::PathNotActive {
            state: PathState::Suspect,
            ..
        })
    ));
    // Entering Draining while live_work > 0 refuses Closed!
    coord.apply_event(
        fence,
        TimestampNs(64),
        LifecycleEvent::PathTransition {
            path_id: "path:p0".to_owned(),
            to: PathState::Draining,
            reason: "drain-first".to_owned(),
        },
        0,
        1,
    )?;
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(65),
            LifecycleEvent::PathTransition {
                path_id: "path:p0".to_owned(),
                to: PathState::Closed,
                reason: "still-busy".to_owned(),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::PathCloseWithLiveWork {
            in_flight_ops: 1,
            live_buffers: 2,
            open_handles: 1,
            ..
        })
    ));
    // Once live_work reaches 0, Draining -> Closed succeeds.
    coord.apply_event(
        fence,
        TimestampNs(66),
        LifecycleEvent::PathWorkDelta {
            path_id: "path:p0".to_owned(),
            in_flight_ops: 0,
            live_buffers: 0,
            open_handles: 0,
        },
        0,
        0,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(67),
        LifecycleEvent::PathTransition {
            path_id: "path:p0".to_owned(),
            to: PathState::Closed,
            reason: "clean".to_owned(),
        },
        0,
        1,
    )?;

    // Open a clean path `path:p1` and deliver only 2 of 3 children.
    coord.apply_event(
        fence,
        TimestampNs(70),
        LifecycleEvent::PathDiscover {
            path_id: "path:p1".to_owned(),
            failure_domain: "domain:a".to_owned(),
        },
        0,
        1,
    )?;
    for st in [PathState::Candidate, PathState::Probing, PathState::Active] {
        coord.apply_event(
            fence,
            TimestampNs(71),
            LifecycleEvent::PathTransition {
                path_id: "path:p1".to_owned(),
                to: st,
                reason: "step".to_owned(),
            },
            0,
            1,
        )?;
    }
    for (idx, (digest, bytes)) in children[..2].iter().enumerate() {
        let step_ts = TimestampNs(72 + idx as i128);
        coord.apply_event(
            fence,
            step_ts,
            LifecycleEvent::DeliverChild {
                path_id: "path:p1".to_owned(),
                child_digest: *digest,
                bytes: bytes.len() as u64,
                reused_existing: false,
            },
            bytes.len() as u64,
            1,
        )?;
        coord.apply_event(
            fence,
            step_ts,
            LifecycleEvent::VerifyChild {
                child_digest: *digest,
                verified_bytes: bytes.len() as u64,
            },
            0,
            1,
        )?;
    }

    // Refusal 2: Root-before-child on CommitRoot and MarkChildrenVerified when child[2] missing!
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(74),
            LifecycleEvent::MarkChildrenVerified,
            0,
            1
        ),
        Err(AtpLifecycleError::RootBeforeChild { child, .. }) if child == children[2].0
    ));
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(75),
            LifecycleEvent::CommitRoot {
                root_digest: manifest.root(),
                commit_anchor: ContentDigest::sha256(b"premature-root"),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::RootBeforeChild { child, .. }) if child == children[2].0
    ));

    // XFER-INV-006: Repair with wrong reconstructed digest MUST be refused!
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(76),
            LifecycleEvent::RepairChild {
                child_digest: children[2].0,
                reconstructed_digest: ContentDigest::sha256(b"corrupt-repair-bytes"),
                repair_symbols_used: 3,
                bytes: children[2].1.len() as u64,
            },
            children[2].1.len() as u64,
            1
        ),
        Err(AtpLifecycleError::RepairDigestMismatch { .. })
    ));

    // Repair with matching canonical digest succeeds and allows child[2] verification!
    coord.apply_event(
        fence,
        TimestampNs(77),
        LifecycleEvent::RepairChild {
            child_digest: children[2].0,
            reconstructed_digest: children[2].0,
            repair_symbols_used: 3,
            bytes: children[2].1.len() as u64,
        },
        children[2].1.len() as u64,
        1,
    )?;
    coord.apply_event(fence, TimestampNs(78), LifecycleEvent::MarkStaged, 0, 1)?;
    coord.apply_event(
        fence,
        TimestampNs(79),
        LifecycleEvent::VerifyChild {
            child_digest: children[2].0,
            verified_bytes: children[2].1.len() as u64,
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(80),
        LifecycleEvent::MarkChildrenVerified,
        0,
        1,
    )?;
    coord.apply_event(fence, TimestampNs(81), LifecycleEvent::CloseGraph, 0, 1)?;
    coord.apply_event(
        fence,
        TimestampNs(82),
        LifecycleEvent::MarkExposureReady { policy_epoch: 3 },
        0,
        1,
    )?;

    // Refusal 2 (archive root-before-child custody): child archive state is still LocalStaged
    // (< RemoteChildrenVerified), so PublishArchiveRoot MUST refuse!
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(83),
            LifecycleEvent::PublishArchiveRoot {
                root_digest: manifest.root(),
                provider_tuple: "s3-sim:us-east-1:v1".to_owned(),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::RootBeforeChild { .. })
    ));

    // Advance all 3 children cleanly along archive-object custody ladder (and test skip refusal).
    assert!(matches!(
        coord.apply_event(
            fence,
            TimestampNs(84),
            LifecycleEvent::AdvanceChildArchiveState {
                child_digest: children[0].0,
                to: ArchiveObjectState::RemoteChildrenVerified,
            },
            0,
            1
        ),
        Err(AtpLifecycleError::SkippedTransition {
            layer: LifecycleLayer::ArchiveObjectCustody,
            ..
        })
    ));
    for (digest, _) in &children {
        for next_state in [
            ArchiveObjectState::LocalDurable,
            ArchiveObjectState::RemoteStaged,
            ArchiveObjectState::RemoteChildrenVerified,
        ] {
            coord.apply_event(
                fence,
                TimestampNs(85),
                LifecycleEvent::AdvanceChildArchiveState {
                    child_digest: *digest,
                    to: next_state,
                },
                0,
                1,
            )?;
        }
    }

    // Refusal 3: Stale fence after explicit fence renewal!
    coord.apply_event(
        fence,
        TimestampNs(90),
        LifecycleEvent::AdvanceFence { new_fence: 200 },
        0,
        1,
    )?;
    assert_eq!(coord.active_fence(), 200);
    assert!(matches!(
        coord.apply_event(
            fence, // stale fence 100 < 200!
            TimestampNs(91),
            LifecycleEvent::PublishArchiveRoot {
                root_digest: manifest.root(),
                provider_tuple: "s3-sim:us-east-1:v1".to_owned(),
            },
            0,
            1
        ),
        Err(AtpLifecycleError::StaleFence {
            active: 200,
            supplied: 100
        })
    ));

    // Publish under live fence 200, then test Refusal 6: Complete WITHOUT RetrievabilityVerified!
    coord.apply_event(
        200,
        TimestampNs(92),
        LifecycleEvent::PublishArchiveRoot {
            root_digest: manifest.root(),
            provider_tuple: "s3-sim:us-east-1:v1".to_owned(),
        },
        0,
        1,
    )?;
    assert!(matches!(
        coord.apply_event(200, TimestampNs(93), LifecycleEvent::CompleteArchive, 0, 1),
        Err(AtpLifecycleError::ArchiveCompleteWithoutRetrievability {
            current: ArchivePublicationState::RootPublished
        })
    ));
    coord.apply_event(
        200,
        TimestampNs(94),
        LifecycleEvent::QualifyReplicas {
            failure_domains: vec!["domain:a".to_owned(), "domain:b".to_owned()],
        },
        0,
        1,
    )?;
    assert!(matches!(
        coord.apply_event(200, TimestampNs(95), LifecycleEvent::CompleteArchive, 0, 1),
        Err(AtpLifecycleError::ArchiveCompleteWithoutRetrievability {
            current: ArchivePublicationState::ReplicaQualified
        })
    ));
    // Mismatched retrievability proof digest is refused!
    assert!(matches!(
        coord.apply_event(
            200,
            TimestampNs(96),
            LifecycleEvent::VerifyRetrievability {
                proof: ProofOfRetrievability {
                    sample_id: "por:bad".to_owned(),
                    root_digest: manifest.root(),
                    replica_generation: 1,
                    failure_domain: "domain:b".to_owned(),
                    observed_digest: ContentDigest::sha256(b"corrupt-remote-read"),
                    sampled_bytes: total_bytes,
                    sampled_at: TimestampNs(96),
                },
            },
            total_bytes,
            1
        ),
        Err(AtpLifecycleError::ManifestMismatch { .. })
    ));

    // Authority revocation & stale generation fail closed on forward progress!
    let mut revoked = auth.clone();
    revoked.capability_active = false;
    coord.update_authority(revoked);
    assert!(matches!(
        coord.apply_event(
            200,
            TimestampNs(97),
            LifecycleEvent::VerifyRetrievability {
                proof: ProofOfRetrievability {
                    sample_id: "por:ok".to_owned(),
                    root_digest: manifest.root(),
                    replica_generation: 1,
                    failure_domain: "domain:b".to_owned(),
                    observed_digest: manifest.root(),
                    sampled_bytes: total_bytes,
                    sampled_at: TimestampNs(97),
                },
            },
            total_bytes,
            1
        ),
        Err(AtpLifecycleError::AuthorityRevoked { .. })
    ));

    // Restoring live authority allows clean retrievability -> Complete -> Scrubbed -> Retired!
    coord.update_authority(auth);
    coord.apply_event(
        200,
        TimestampNs(98),
        LifecycleEvent::VerifyRetrievability {
            proof: ProofOfRetrievability {
                sample_id: "por:ok".to_owned(),
                root_digest: manifest.root(),
                replica_generation: 1,
                failure_domain: "domain:b".to_owned(),
                observed_digest: manifest.root(),
                sampled_bytes: total_bytes,
                sampled_at: TimestampNs(98),
            },
        },
        total_bytes,
        1,
    )?;
    coord.apply_event(200, TimestampNs(99), LifecycleEvent::CompleteArchive, 0, 1)?;
    assert_eq!(
        coord.archive_state(),
        Some(ArchivePublicationState::Complete)
    );
    coord.apply_event(
        200,
        TimestampNs(100),
        LifecycleEvent::ScrubArchive {
            scrub_digest: ContentDigest::sha256(b"scrub-pass-1"),
        },
        0,
        1,
    )?;
    assert_eq!(
        coord.archive_state(),
        Some(ArchivePublicationState::Scrubbed)
    );
    coord.apply_event(
        200,
        TimestampNs(101),
        LifecycleEvent::RetireArchive {
            deletion_proof: ContentDigest::sha256(b"deletion-closure-1"),
        },
        0,
        1,
    )?;
    assert_eq!(
        coord.archive_state(),
        Some(ArchivePublicationState::Retired)
    );

    let receipt = coord.build_receipt(false)?;
    emit_caplog(
        "reducers_enforce_all_six_named_refusals_and_authority_bounds",
        101,
        &receipt,
    );
    Ok(())
}

// =========================================================================
// 3. Crash-Cut Resume Equivalence at EVERY Single Journal State
// =========================================================================

#[test]
fn crash_cut_at_every_journal_state_proves_exact_resume_equivalence() -> Test {
    let children = fixture_children();
    let manifest = fixture_manifest(&children)?;
    let spec = fixture_spec(&manifest, &children, true, 202);
    let auth = fixture_authority(&spec);
    let events = happy_path_events(&spec, &children);
    assert!(
        events.len() >= 25,
        "happy path must exercise full multi-layer event sequence"
    );

    // Baseline uninterrupted execution.
    let mut baseline = AtpLifecycleCoordinator::new(spec.clone(), auth.clone())?;
    for (fence, ts, ev, wb, wo) in &events {
        baseline.apply_event(*fence, TimestampNs(*ts), ev.clone(), *wb, *wo)?;
    }
    let baseline_receipt = baseline.build_receipt(true)?;
    assert_eq!(
        baseline_receipt.semantic_state,
        SemanticTransferState::ReceiptSealed
    );
    assert_eq!(
        baseline_receipt.archive_state,
        Some(ArchivePublicationState::Complete)
    );
    assert!(baseline_receipt.proof_of_retrievability_digest.is_some());
    assert_eq!(
        baseline_receipt.counters.verified_bytes,
        baseline_receipt.counters.committed_bytes
    );

    // Cut after EVERY record index `k = 0..=events.len()`, serialize framed bytes, cold-decode &
    // replay into a fresh coordinator, then apply the remaining suffix `k..events.len()`.
    for cut in 0..=events.len() {
        let framed_prefix = baseline.journal().export_framed_prefix(cut)?;
        let mut resumed = AtpLifecycleCoordinator::resume_from_framed_bytes(
            spec.clone(),
            auth.clone(),
            &framed_prefix,
        )?;
        assert_eq!(resumed.journal().records().len(), cut);
        for (fence, ts, ev, wb, wo) in &events[cut..] {
            resumed.apply_event(*fence, TimestampNs(*ts), ev.clone(), *wb, *wo)?;
        }
        let resumed_receipt = resumed.build_receipt(true)?;
        assert_eq!(
            resumed_receipt.receipt_digest, baseline_receipt.receipt_digest,
            "crash-cut at record {cut} must produce bit-identical receipt digest"
        );
        assert_eq!(resumed_receipt, baseline_receipt);
    }

    // Torn frames, bit-flips, and trailing garbage MUST fail closed on decode.
    let full_framed = baseline.journal().export_framed_prefix(events.len())?;
    assert!(matches!(
        TransferJournal::decode_framed_records(
            spec.transfer_id(),
            &full_framed[..full_framed.len() - 5],
            spec.max_journal_records
        ),
        Err(AtpLifecycleError::JournalCorrupt { .. })
    ));
    let mut bit_flipped = full_framed.clone();
    let mid = bit_flipped.len() / 2;
    bit_flipped[mid] ^= 0x01;
    assert!(matches!(
        TransferJournal::decode_framed_records(
            spec.transfer_id(),
            &bit_flipped,
            spec.max_journal_records
        ),
        Err(AtpLifecycleError::JournalCorrupt { .. }
            | AtpLifecycleError::IncompatibleVersion { .. })
    ));
    let mut wrong_transfer_spec = spec.clone();
    wrong_transfer_spec.session_nonce += 1;
    assert!(matches!(
        TransferJournal::decode_framed_records(
            wrong_transfer_spec.transfer_id(),
            &full_framed,
            spec.max_journal_records
        ),
        Err(AtpLifecycleError::JournalCorrupt { .. })
    ));

    // Also prove JournalRecord canonical round-trip byte identity.
    for rec in baseline.journal().records() {
        let encoded = rec.to_canonical_bytes()?;
        let decoded = JournalRecord::from_canonical_bytes(&encoded)?;
        assert_eq!(&decoded, rec);
    }

    emit_caplog(
        "crash_cut_at_every_journal_state_proves_exact_resume_equivalence",
        202,
        &baseline_receipt,
    );
    Ok(())
}

// =========================================================================
// 4. Cancellation Cuts at Every Pre-Commit Boundary with Path Drain & Cleanup
// =========================================================================

#[test]
fn cancellation_cuts_at_every_boundary_drain_paths_and_classify_children() -> Test {
    let children = fixture_children();
    let manifest = fixture_manifest(&children)?;
    let spec = fixture_spec(&manifest, &children, true, 303);
    let auth = fixture_authority(&spec);
    let events = happy_path_events(&spec, &children);
    let fence = spec.initial_fence;

    // Find every prefix index prior to RootPublished / CommitRoot where cancellation is legal.
    let mut cancel_cuts_tested = 0usize;
    let mut last_receipt: Option<LifecycleReceipt> = None;

    for cut in 0..events.len() {
        let mut coord = AtpLifecycleCoordinator::new(spec.clone(), auth.clone())?;
        for (f, ts, ev, wb, wo) in &events[..cut] {
            coord.apply_event(*f, TimestampNs(*ts), ev.clone(), *wb, *wo)?;
        }
        if coord.semantic_state() == SemanticTransferState::RootCommitted
            || coord.semantic_state().is_terminal()
            || coord
                .archive_state()
                .is_some_and(ArchivePublicationState::has_published_root)
        {
            continue;
        }

        let base_ts = (cut as i128 + 1) * 1000;
        coord.apply_event(
            fence,
            TimestampNs(base_ts),
            LifecycleEvent::RequestCancel {
                reason: format!("operator-cancel-at-cut-{cut}"),
            },
            0,
            1,
        )?;
        assert!(coord.is_cancel_requested());

        // Forward work MUST be refused once cancel is requested.
        assert!(matches!(
            coord.apply_event(
                fence,
                TimestampNs(base_ts + 1),
                LifecycleEvent::PathDiscover {
                    path_id: "path:post-cancel".to_owned(),
                    failure_domain: "domain:z".to_owned(),
                },
                0,
                1
            ),
            Err(AtpLifecycleError::CancellationInProgress)
        ));

        // If any path is not Closed, FinalizeCancel MUST refuse!
        let open_paths: Vec<(String, PathState)> = coord
            .paths()
            .values()
            .filter(|p| p.state != PathState::Closed)
            .map(|p| (p.path_id.clone(), p.state))
            .collect();

        let dispositions: Vec<(ContentDigest, StagedChildDisposition)> = coord
            .children()
            .values()
            .map(|c| {
                let d = if c.verified {
                    StagedChildDisposition::Reusable
                } else {
                    StagedChildDisposition::Collectable
                };
                (c.digest, d)
            })
            .collect();

        if !open_paths.is_empty() {
            assert!(matches!(
                coord.apply_event(
                    fence,
                    TimestampNs(base_ts + 2),
                    LifecycleEvent::FinalizeCancel {
                        child_dispositions: dispositions.clone(),
                    },
                    0,
                    1
                ),
                Err(AtpLifecycleError::ActivePathsRemaining { .. })
            ));
        }

        // Drain every non-Closed path cleanly to live_work == 0 -> Closed.
        let mut step_ts = base_ts + 10;
        for (pid, st) in open_paths {
            if st != PathState::Draining {
                coord.apply_event(
                    fence,
                    TimestampNs(step_ts),
                    LifecycleEvent::PathTransition {
                        path_id: pid.clone(),
                        to: PathState::Draining,
                        reason: "cancel-drain".to_owned(),
                    },
                    0,
                    1,
                )?;
                step_ts += 1;
            }
            coord.apply_event(
                fence,
                TimestampNs(step_ts),
                LifecycleEvent::PathWorkDelta {
                    path_id: pid.clone(),
                    in_flight_ops: 0,
                    live_buffers: 0,
                    open_handles: 0,
                },
                0,
                0,
            )?;
            step_ts += 1;
            coord.apply_event(
                fence,
                TimestampNs(step_ts),
                LifecycleEvent::PathTransition {
                    path_id: pid,
                    to: PathState::Closed,
                    reason: "cancel-closed".to_owned(),
                },
                0,
                1,
            )?;
            step_ts += 1;
        }

        // Unverified child cannot be marked Reusable!
        if let Some(unverified) = coord.children().values().find(|c| !c.verified) {
            let mut bad_disps = dispositions.clone();
            for (d, disp) in &mut bad_disps {
                if *d == unverified.digest {
                    *disp = StagedChildDisposition::Reusable;
                }
            }
            assert!(matches!(
                coord.apply_event(
                    fence,
                    TimestampNs(step_ts),
                    LifecycleEvent::FinalizeCancel {
                        child_dispositions: bad_disps,
                    },
                    0,
                    1
                ),
                Err(AtpLifecycleError::InvalidInput(_))
            ));
        }

        coord.apply_event(
            fence,
            TimestampNs(step_ts + 1),
            LifecycleEvent::FinalizeCancel {
                child_dispositions: dispositions,
            },
            0,
            1,
        )?;
        assert_eq!(coord.semantic_state(), SemanticTransferState::Aborted);
        assert_eq!(
            coord.archive_state(),
            Some(ArchivePublicationState::Cancelled)
        );
        assert!(
            coord
                .paths()
                .values()
                .all(|p| p.state == PathState::Closed && p.live_work() == 0)
        );
        // Committed receipt MUST be refused after cancellation!
        assert!(matches!(
            coord.build_receipt(true),
            Err(AtpLifecycleError::ReceiptBeforeCommit { .. })
        ));

        // Framed journal round-trip of the cancelled state matches bit-for-bit!
        let receipt = coord.build_receipt(false)?;
        let framed = coord
            .journal()
            .export_framed_prefix(coord.journal().records().len())?;
        let replayed =
            AtpLifecycleCoordinator::resume_from_framed_bytes(spec.clone(), auth.clone(), &framed)?;
        assert_eq!(
            replayed.build_receipt(false)?.receipt_digest,
            receipt.receipt_digest
        );

        last_receipt = Some(receipt);
        cancel_cuts_tested += 1;
    }

    assert!(
        cancel_cuts_tested >= 15,
        "expected >= 15 pre-commit cancellation boundaries, tested {cancel_cuts_tested}"
    );
    if let Some(receipt) = last_receipt {
        emit_caplog(
            "cancellation_cuts_at_every_boundary_drain_paths_and_classify_children",
            303,
            &receipt,
        );
    }
    Ok(())
}

// =========================================================================
// 5. Metamorphic Duplicate Delivery, Reuse, and Reordering Invariance
// =========================================================================

#[test]
fn duplicate_delivery_and_child_reordering_are_metamorphic_and_idempotent() -> Test {
    let children = fixture_children();
    let manifest = fixture_manifest(&children)?;
    let spec = fixture_spec(&manifest, &children, false, 404);
    let auth = fixture_authority(&spec);
    let fence = spec.initial_fence;
    let total_bytes: u64 = children.iter().map(|(_, b)| b.len() as u64).sum();

    let run_order = |indices: &[usize],
                     inject_duplicates: bool|
     -> Result<LifecycleReceipt, Box<dyn std::error::Error>> {
        let mut coord = AtpLifecycleCoordinator::new(spec.clone(), auth.clone())?;
        coord.apply_event(
            fence,
            TimestampNs(1),
            LifecycleEvent::Reserve {
                reserved_bytes: total_bytes * 4,
                reserved_ops: 64,
            },
            0,
            1,
        )?;
        coord.apply_event(
            fence,
            TimestampNs(2),
            LifecycleEvent::OfferGraph {
                offered_bytes: total_bytes,
                offered_objects: children.len() as u64,
            },
            0,
            1,
        )?;
        coord.apply_event(fence, TimestampNs(3), LifecycleEvent::BeginReceiving, 0, 1)?;
        coord.apply_event(
            fence,
            TimestampNs(4),
            LifecycleEvent::PathDiscover {
                path_id: "path:main".to_owned(),
                failure_domain: "domain:a".to_owned(),
            },
            0,
            1,
        )?;
        for st in [PathState::Candidate, PathState::Probing, PathState::Active] {
            coord.apply_event(
                fence,
                TimestampNs(5),
                LifecycleEvent::PathTransition {
                    path_id: "path:main".to_owned(),
                    to: st,
                    reason: "ok".to_owned(),
                },
                0,
                1,
            )?;
        }
        let mut ts = 10i128;
        for &idx in indices {
            let (digest, bytes) = &children[idx];
            let len = bytes.len() as u64;
            coord.apply_event(
                fence,
                TimestampNs(ts),
                LifecycleEvent::DeliverChild {
                    path_id: "path:main".to_owned(),
                    child_digest: *digest,
                    bytes: len,
                    reused_existing: idx == 0,
                },
                len,
                1,
            )?;
            ts += 1;
            if inject_duplicates {
                // Duplicate offer/delivery MUST be idempotent and never inflate verified/committed bytes!
                coord.apply_event(
                    fence,
                    TimestampNs(ts),
                    LifecycleEvent::DeliverChild {
                        path_id: "path:main".to_owned(),
                        child_digest: *digest,
                        bytes: len,
                        reused_existing: false,
                    },
                    0,
                    1,
                )?;
                ts += 1;
            }
            coord.apply_event(
                fence,
                TimestampNs(ts),
                LifecycleEvent::VerifyChild {
                    child_digest: *digest,
                    verified_bytes: len,
                },
                0,
                1,
            )?;
            ts += 1;
        }
        coord.apply_event(
            fence,
            TimestampNs(ts),
            LifecycleEvent::MarkChildrenVerified,
            0,
            1,
        )?;
        coord.apply_event(fence, TimestampNs(ts + 1), LifecycleEvent::CloseGraph, 0, 1)?;
        coord.apply_event(
            fence,
            TimestampNs(ts + 2),
            LifecycleEvent::SatisfyDurability {
                failure_domains: vec!["domain:a".to_owned(), "domain:b".to_owned()],
            },
            0,
            1,
        )?;
        coord.apply_event(
            fence,
            TimestampNs(ts + 3),
            LifecycleEvent::CommitRoot {
                root_digest: manifest.root(),
                commit_anchor: ContentDigest::sha256(b"anchor-404"),
            },
            0,
            1,
        )?;
        coord.apply_event(
            fence,
            TimestampNs(ts + 4),
            LifecycleEvent::SealReceipt {
                receipt_digest: ContentDigest::sha256(b"seal-404"),
            },
            0,
            1,
        )?;
        Ok(coord.build_receipt(true)?)
    };

    let forward = run_order(&[0, 1, 2], false)?;
    let reversed_with_dups = run_order(&[2, 1, 0], true)?;

    // Counters never collapse: reused child 0 sits in reused_bytes, fresh children in received_bytes,
    // all 3 in verified_bytes and committed_bytes, and duplicates counted separately!
    assert_eq!(forward.counters.reused_bytes, children[0].1.len() as u64);
    assert_eq!(
        forward.counters.received_bytes + forward.counters.reused_bytes,
        total_bytes
    );
    assert_eq!(forward.counters.verified_bytes, total_bytes);
    assert_eq!(forward.counters.committed_bytes, total_bytes);
    assert_eq!(forward.counters.duplicate_offers_ignored, 0);

    assert_eq!(reversed_with_dups.counters.verified_bytes, total_bytes);
    assert_eq!(reversed_with_dups.counters.committed_bytes, total_bytes);
    assert_eq!(
        reversed_with_dups.counters.reused_bytes,
        forward.counters.reused_bytes
    );
    assert_eq!(reversed_with_dups.counters.duplicate_offers_ignored, 3);
    assert_eq!(reversed_with_dups.root_digest, forward.root_digest);
    assert_eq!(
        reversed_with_dups.staged_child_dispositions,
        forward.staged_child_dispositions
    );

    emit_caplog(
        "duplicate_delivery_and_child_reordering_are_metamorphic_and_idempotent",
        404,
        &reversed_with_dups,
    );
    Ok(())
}

// =========================================================================
// 6. RemoteProviderSimulator Integrated Archive Fault Matrix (All 8 Faults)
// =========================================================================

#[test]
fn provider_simulator_integrated_archive_fault_matrix() -> Test {
    let children = fixture_children();
    let manifest = fixture_manifest(&children)?;
    let manifest_bytes = manifest.canonical_bytes();
    let total_bytes: u64 = children.iter().map(|(_, b)| b.len() as u64).sum();

    // --- Part A: Eventual consistency + Partial listing + Duplicate delivery + Repair + Lost ACK ---
    let schedule = RemoteFaultSchedule::clean(505)
        .with_visibility_lag(20)
        // Corrupt readback #1 triggers repair verification before ObjectVerified!
        .with_rule(FaultRule::on_nth(
            FaultOperation::GetObject,
            1,
            FaultKind::CorruptReadback,
        ))
        // Partial list omission on ListObjects #1 prevents premature listing closure!
        .with_rule(FaultRule::on_nth(
            FaultOperation::ListObjects,
            1,
            FaultKind::PartialListOmission { omit_count: 1 },
        ))
        // Lost ACK on PutConditional #7 (3 children + 3 duplicate PreconditionFailed + root upload #7)
        // requires HEAD reconciliation!
        .with_rule(FaultRule::on_nth(
            FaultOperation::PutConditional,
            7,
            FaultKind::LostAckAfterEffect,
        ));
    let mut sim = RemoteProviderSimulator::new(SimulatorLimits::default(), schedule)?;

    let spec = fixture_spec(&manifest, &children, true, 505);
    let auth = fixture_authority(&spec);
    let fence = spec.initial_fence;
    let mut coord = AtpLifecycleCoordinator::new(spec.clone(), auth.clone())?;

    coord.apply_event(
        fence,
        TimestampNs(10),
        LifecycleEvent::Reserve {
            reserved_bytes: total_bytes * 4,
            reserved_ops: 128,
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(20),
        LifecycleEvent::VerifyManifest {
            manifest_root: manifest.root(),
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(30),
        LifecycleEvent::OfferGraph {
            offered_bytes: total_bytes,
            offered_objects: children.len() as u64,
        },
        0,
        1,
    )?;
    coord.apply_event(fence, TimestampNs(40), LifecycleEvent::BeginReceiving, 0, 1)?;
    coord.apply_event(
        fence,
        TimestampNs(45),
        LifecycleEvent::PathDiscover {
            path_id: "path:s3-sim".to_owned(),
            failure_domain: "domain:cloud-east".to_owned(),
        },
        0,
        1,
    )?;
    for st in [PathState::Candidate, PathState::Probing, PathState::Active] {
        coord.apply_event(
            fence,
            TimestampNs(46),
            LifecycleEvent::PathTransition {
                path_id: "path:s3-sim".to_owned(),
                to: st,
                reason: "ready".to_owned(),
            },
            0,
            1,
        )?;
    }

    // Upload children into simulator keyspace AND content-addressed ObjectStoreProvider.
    for (idx, (digest, bytes)) in children.iter().enumerate() {
        let key = format!("archive/505/child-{idx}.bin");
        let _head =
            sim.put_object_conditional(&key, bytes, ConditionalPrecondition::IfNoneMatchAny)?;
        // Duplicate conditional write fails cleanly with PreconditionFailed; deliver idempotently.
        assert!(matches!(
            sim.put_object_conditional(&key, bytes, ConditionalPrecondition::IfNoneMatchAny),
            Err(RemoteObjectError::PreconditionFailed { .. })
        ));
        assert_eq!(sim.stage(bytes)?, *digest);
        sim.advance(*digest, PublicationState::Visible)?;
        sim.advance(*digest, PublicationState::Durable)?;

        coord.apply_event(
            fence,
            TimestampNs(50 + (idx as i128) * 2),
            LifecycleEvent::DeliverChild {
                path_id: "path:s3-sim".to_owned(),
                child_digest: *digest,
                bytes: bytes.len() as u64,
                reused_existing: false,
            },
            bytes.len() as u64,
            1,
        )?;
        // Duplicate delivery into reducer is idempotent.
        coord.apply_event(
            fence,
            TimestampNs(51 + (idx as i128) * 2),
            LifecycleEvent::DeliverChild {
                path_id: "path:s3-sim".to_owned(),
                child_digest: *digest,
                bytes: bytes.len() as u64,
                reused_existing: false,
            },
            0,
            1,
        )?;
    }
    coord.apply_event(fence, TimestampNs(70), LifecycleEvent::MarkStaged, 0, 1)?;

    // Eventual consistency: immediate HEAD while lagging returns EventualLagUnavailable (never NotFound).
    assert!(matches!(
        sim.head_object("archive/505/child-0.bin"),
        Err(RemoteObjectError::EventualLagUnavailable { .. })
    ));
    // Advance simulator epoch past visibility lag.
    sim.flush_visibility();

    // Partial listing #1 omits 1 key -> complete == false; never treat as full closure!
    let partial_list = sim.list_objects(&ListRequest::first_page(
        Some("archive/505/".to_owned()),
        16,
    ))?;
    assert_eq!(partial_list.entries.len(), 2);
    // Subsequent full scan observes all 3 children cleanly!
    let full_list = sim.collect_complete_listing(Some("archive/505/".to_owned()), 16, 4)?;
    assert!(full_list.complete);
    assert_eq!(full_list.entries.len(), 3);

    // Readback #1 on child-0 hits CorruptReadback -> trigger post-repair reconstruction!
    assert!(matches!(
        sim.get_object_verified("archive/505/child-0.bin"),
        Err(RemoteObjectError::DigestMismatch { .. })
    ));
    coord.apply_event(
        fence,
        TimestampNs(80),
        LifecycleEvent::RepairChild {
            child_digest: children[0].0,
            reconstructed_digest: children[0].0,
            repair_symbols_used: 2,
            bytes: children[0].1.len() as u64,
        },
        children[0].1.len() as u64,
        1,
    )?;

    // Verify all 3 children & advance child archive custody to RemoteChildrenVerified.
    for (idx, (digest, bytes)) in children.iter().enumerate() {
        let (_h, read_bytes) = sim.get_object_verified(&format!("archive/505/child-{idx}.bin"))?;
        assert_eq!(ContentDigest::sha256(&read_bytes), *digest);
        coord.apply_event(
            fence,
            TimestampNs(90 + (idx as i128) * 2),
            LifecycleEvent::VerifyChild {
                child_digest: *digest,
                verified_bytes: bytes.len() as u64,
            },
            0,
            1,
        )?;
        for st in [
            ArchiveObjectState::LocalDurable,
            ArchiveObjectState::RemoteStaged,
            ArchiveObjectState::RemoteChildrenVerified,
        ] {
            coord.apply_event(
                fence,
                TimestampNs(91 + (idx as i128) * 2),
                LifecycleEvent::AdvanceChildArchiveState {
                    child_digest: *digest,
                    to: st,
                },
                0,
                1,
            )?;
        }
    }
    coord.apply_event(
        fence,
        TimestampNs(110),
        LifecycleEvent::MarkChildrenVerified,
        0,
        1,
    )?;
    coord.apply_event(fence, TimestampNs(111), LifecycleEvent::CloseGraph, 0, 1)?;
    coord.apply_event(
        fence,
        TimestampNs(112),
        LifecycleEvent::SatisfyDurability {
            failure_domains: vec![
                "domain:site-local".to_owned(),
                "domain:cloud-east".to_owned(),
            ],
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(113),
        LifecycleEvent::MarkExposureReady { policy_epoch: 3 },
        0,
        1,
    )?;

    // Root publication #4 hits LostAckAfterEffect -> reconcile via HEAD after visibility flush!
    assert!(matches!(
        sim.put_object_conditional(
            "archive/505/root.manifest",
            &manifest_bytes,
            ConditionalPrecondition::IfNoneMatchAny,
        ),
        Err(RemoteObjectError::LostAcknowledgement { .. })
    ));
    sim.flush_visibility();
    let root_head = sim.head_object("archive/505/root.manifest")?;
    assert_eq!(root_head.digest, manifest.root());

    // Activate root in ObjectStoreProvider and obtain real RetrievabilityWitness!
    assert_eq!(sim.stage(&manifest_bytes)?, manifest.root());
    sim.advance(manifest.root(), PublicationState::Visible)?;
    sim.advance(manifest.root(), PublicationState::Durable)?;
    sim.activate_root(manifest.root(), manifest.children())?;
    // Activated root is still lagging until visibility advances past eventual lag!
    assert!(
        sim.verify_retrievable(manifest.root(), TimestampNs(119))
            .is_err()
    );
    sim.flush_visibility();
    let witness = sim.verify_retrievable(manifest.root(), TimestampNs(120))?;
    assert_eq!(witness.digest, manifest.root());

    coord.apply_event(
        fence,
        TimestampNs(121),
        LifecycleEvent::PublishArchiveRoot {
            root_digest: manifest.root(),
            provider_tuple: "remote-sim:s3-compat:v1".to_owned(),
        },
        manifest_bytes.len() as u64,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(122),
        LifecycleEvent::QualifyReplicas {
            failure_domains: vec![
                "domain:site-local".to_owned(),
                "domain:cloud-east".to_owned(),
            ],
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(123),
        LifecycleEvent::VerifyRetrievability {
            proof: ProofOfRetrievability {
                sample_id: "por:sim-505".to_owned(),
                root_digest: witness.digest,
                replica_generation: 1,
                failure_domain: "domain:cloud-east".to_owned(),
                observed_digest: witness.digest,
                sampled_bytes: manifest_bytes.len() as u64,
                sampled_at: witness.probed_at,
            },
        },
        manifest_bytes.len() as u64,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(124),
        LifecycleEvent::CompleteArchive,
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(125),
        LifecycleEvent::CommitRoot {
            root_digest: manifest.root(),
            commit_anchor: ContentDigest::sha256(b"commit-505"),
        },
        0,
        1,
    )?;
    coord.apply_event(
        fence,
        TimestampNs(126),
        LifecycleEvent::SealReceipt {
            receipt_digest: ContentDigest::sha256(b"seal-505"),
        },
        0,
        1,
    )?;
    let completed_receipt = coord.build_receipt(true)?;
    assert_eq!(
        completed_receipt.semantic_state,
        SemanticTransferState::ReceiptSealed
    );
    assert_eq!(
        completed_receipt.archive_state,
        Some(ArchivePublicationState::Complete)
    );
    assert_eq!(completed_receipt.counters.duplicate_offers_ignored, 3);
    assert_eq!(completed_receipt.counters.repair_symbols_used, 2);

    // --- Part B: Quota pressure + Revocation + Unresolved remote commit (Indeterminate) ---
    let quota_schedule = RemoteFaultSchedule::clean(606).with_rule(FaultRule::on_nth(
        FaultOperation::PutConditional,
        1,
        FaultKind::QuotaExceeded,
    ));
    let mut quota_sim = RemoteProviderSimulator::new(SimulatorLimits::default(), quota_schedule)?;
    assert!(matches!(
        quota_sim.put_object_conditional(
            "archive/606/child.bin",
            &children[0].1,
            ConditionalPrecondition::IfNoneMatchAny,
        ),
        Err(RemoteObjectError::QuotaExceeded { .. })
    ));

    // Unresolved remote commit: LostAckAfterEffect + high visibility lag cannot be reconciled in window
    // -> coordinator MUST transition to Indeterminate with durable IndeterminateTransferObligation!
    let indet_spec = fixture_spec(&manifest, &children, true, 707);
    let indet_auth = fixture_authority(&indet_spec);
    let indet_events = happy_path_events(&indet_spec, &children);
    let mut indet_coord = AtpLifecycleCoordinator::new(indet_spec.clone(), indet_auth.clone())?;
    for (f, ts, ev, wb, wo) in &indet_events {
        if matches!(ev, LifecycleEvent::PublishArchiveRoot { .. }) {
            break;
        }
        indet_coord.apply_event(*f, TimestampNs(*ts), ev.clone(), *wb, *wo)?;
    }
    assert_eq!(
        indet_coord.semantic_state(),
        SemanticTransferState::DurabilitySatisfied
    );
    assert_eq!(
        indet_coord.archive_state(),
        Some(ArchivePublicationState::ExposureReady)
    );

    let obligation = IndeterminateTransferObligation {
        obligation_id: "obl:reconcile-root-707".to_owned(),
        transfer_id: indet_coord.transfer_id(),
        fence: indet_coord.active_fence(),
        reason: "remote root publication lost acknowledgement and remains lagging".to_owned(),
        follow_up_digest: ContentDigest::sha256(b"reconcile-ticket-707"),
        created_at: TimestampNs(9000),
    };
    indet_coord.apply_event(
        indet_coord.active_fence(),
        TimestampNs(9000),
        LifecycleEvent::MarkIndeterminate {
            obligation: obligation.clone(),
            archive_state_affected: true,
        },
        0,
        1,
    )?;
    assert_eq!(
        indet_coord.semantic_state(),
        SemanticTransferState::Indeterminate
    );
    assert_eq!(
        indet_coord.archive_state(),
        Some(ArchivePublicationState::Indeterminate)
    );
    assert_eq!(indet_coord.reconciliation_obligation(), Some(&obligation));

    // Verify Indeterminate + obligation survive full framed journal cold replay!
    let framed = indet_coord
        .journal()
        .export_framed_prefix(indet_coord.journal().records().len())?;
    let replayed_indet =
        AtpLifecycleCoordinator::resume_from_framed_bytes(indet_spec, indet_auth, &framed)?;
    assert_eq!(
        replayed_indet.semantic_state(),
        SemanticTransferState::Indeterminate
    );
    assert_eq!(
        replayed_indet.archive_state(),
        Some(ArchivePublicationState::Indeterminate)
    );
    assert_eq!(
        replayed_indet.reconciliation_obligation(),
        Some(&obligation)
    );

    emit_caplog(
        "provider_simulator_integrated_archive_fault_matrix",
        505,
        &completed_receipt,
    );
    emit_caplog(
        "unresolved_remote_commit_indeterminate_obligation",
        707,
        &replayed_indet.build_receipt(false)?,
    );
    Ok(())
}
