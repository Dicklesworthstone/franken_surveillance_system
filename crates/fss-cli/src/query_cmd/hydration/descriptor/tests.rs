#![forbid(unsafe_code)]
//! Native session/descriptor regressions at the H2/H3 boundary, without a media decoder.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fss_core::{
    AgentView, BudgetVector, CaptureInterval, ContextAuthority, DecisionPath, EventEvidence,
    EventHypothesis, EventId, EventKind, EventState, EvidenceClass, EvidenceEdgeRelation,
    HydrationLevel, OperationId, ProbabilityInterval, RootAuthoritySpec,
};
use fss_reference::agent_follow::AnchorToken;
use fss_reference::agent_orient::{OrientLimits, read_deployment};
use fss_reference::agent_session::SessionRefresh;
use fss_reference::agent_session::checkpoint::journal::{
    DurableSessionLimits, DurableSessionStore, inspect_session_bytes,
};
use fss_reference::agent_session::work_claims::WorkClaimLimits;
use fss_reference::deployment_session::cancellation::{CAP_SESSION_CANCEL, cancel_session};
use fss_reference::deployment_session::evidence_hydration::{
    EvidenceHydrationAnswer, EvidenceHydrationRequest, hydrate_event_evidence,
};
use fss_reference::deployment_session::{
    OpenSessionRequest, SESSION_JOURNAL_FILE, SESSION_ROOT_PIN_FILE, SESSIONS_RELPATH,
    SessionContext, SessionTimeAuthority, SessionTimeError, open_session,
};
use fss_reference::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};
use fss_reference::retained_source::ImmutableRetainedReadLimits;
use fss_reference::{
    ADP_REPLAY_ROW_ID, ReferenceDeployment, ReferencePolicyAction, ReferencePolicyDecision,
    ReplayCx,
};

use super::super::h2::{H2HydrationRequest, hydrate_h2};
use super::super::h3::{H3HydrationRequest, hydrate_h3};
use super::super::{
    CAP_AGENT_HYDRATE_H2, CAP_AGENT_HYDRATE_H3, CapabilityGrantContext, DEFAULT_H3_JPEG_QUALITY,
    H3Limits, MAX_HYDRATION_READ_BYTES, MAX_HYDRATION_READ_OBJECTS, build_readonly_cx,
    open_readonly_source,
};
use super::*;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SITE: &str = "site:hydration-descriptor-guard";
const SOURCE: &[u8] = b"PRIVATE_PROVENANCE_MUST_NOT_BYPASS_DESCRIPTOR_ADMISSION";

fn authority(principal: &PrincipalId, capabilities: Vec<String>) -> Test<ContextAuthority> {
    Ok(ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:hydration-descriptor-guard".into(),
        operation_id: OperationId::parse("operation:hydration-descriptor-guard")?,
        principal: principal.as_str().into(),
        capabilities,
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(MAX_HYDRATION_READ_BYTES as u64)
            .storage_operations(MAX_HYDRATION_READ_OBJECTS as u64)
            .build()?,
        privacy_scope: "private:property".into(),
        retention_scope: "retention:current-deletion-restrictions".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?)
}

struct Fixture {
    directory: PathBuf,
    root: PathBuf,
    cx: ReplayCx,
    native_request: EvidenceHydrationRequest,
    h0: EvidenceHydrationAnswer,
    opening_root: ContentDigest,
}

impl Fixture {
    fn new(label: &str) -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = loop {
            let path = std::env::temp_dir().join(format!(
                "fss-hydration-descriptor-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        };
        let root = directory.join("deployment");
        let principal = PrincipalId::parse("principal:hydration-descriptor-guard")?;
        let grant = authority(&principal, vec![ADP_REPLAY_ROW_ID.into()])?;
        let cx = ReplayCx::from_context_authority(&grant, root.clone())?;
        let mut deployment = ReferenceDeployment::open(&root, SITE, &cx)?;
        let event = EventHypothesis {
            schema: EventHypothesis::SCHEMA.into(),
            event_id: EventId::parse("event:descriptor-guard")?,
            revision: 1,
            supersedes: None,
            state: EventState::Hypothesized,
            kind: EventKind::UnknownPresence,
            interval: CaptureInterval::new(TimestampNs(10), TimestampNs(20))?,
            uncertainty_reason: Some("Synthetic retained metadata, not a physical finding".into()),
            zone_ids: vec!["front-door".into()],
            track_ids: Vec::new(),
            probability: ProbabilityInterval::new(0.0, 1.0)?,
            evidence: vec![EventEvidence {
                digest: ContentDigest::sha256(SOURCE),
                class: EvidenceClass::Assertion,
                failure_domain: "sensor:descriptor-fixture".into(),
                supports: false,
                relation: EvidenceEdgeRelation::DerivedFrom,
                capsule_digest: None,
                identity_digest: None,
            }],
            model_receipts: Vec::new(),
            decision_path: DecisionPath {
                policy_generation: ContentDigest::sha256(b"descriptor-policy"),
                fingerprint: ContentDigest::sha256(b"descriptor-decision"),
                abstained: true,
                abstention_reason: Some("Metadata cannot determine physical presence".into()),
            },
        };
        deployment.stage_payload(SOURCE)?;
        deployment.publish_event(
            &ReferencePolicyDecision {
                event: event.clone(),
                action: ReferencePolicyAction::Hold,
            },
            &cx,
        )?;
        drop(deployment);
        // A real deterministic session and actual native H0 delivery establish the pin.
        // The test never substitutes an event digest or a made-up retention horizon.
        let opened = open_session(
            &root,
            &OpenSessionRequest {
                mission: "Verify exact retained hydration descriptors".into(),
                objective: "Bind metadata projection to the native session and H0 descriptor"
                    .into(),
                principal: principal.clone(),
                view: AgentView::Brief,
                token_budget: 100_000,
            },
        )?;
        let opening_root = opened.journal_root;
        let native_request = EvidenceHydrationRequest {
            session_id: opened.session.session_id,
            principal,
            generation: opened.session.symbol_table_generation,
            event_id: event.event_id.clone(),
            expected_revision: event.revision_digest(),
            expected_anchor: AnchorToken::parse(&opened.orientation.anchor_token)
                .ok_or("invalid fixture anchor")?,
            expected_descriptor: None,
            level: HydrationLevel::H0,
            budget_tokens: 5_000,
            continuation: None,
        };
        let h0 = hydrate_event_evidence(&root, &native_request, &|| false)?;
        Ok(Self {
            directory,
            root,
            cx,
            native_request,
            h0,
            opening_root,
        })
    }

    fn h2(&self) -> H2HydrationRequest {
        H2HydrationRequest {
            root: self.root.clone(),
            principal: self.native_request.principal.clone(),
            target: HydrationTarget::Event {
                event_id: self.native_request.event_id.clone(),
                revision_digest: self.native_request.expected_revision,
            },
            expected_anchor: Some(self.native_request.expected_anchor.clone()),
            expected_descriptor: Some(self.h0.descriptor.descriptor_digest),
            session_id: Some(self.native_request.session_id.clone()),
            session_generation: Some(self.native_request.generation),
            capabilities: CapabilityGrantContext {
                granted_capabilities: BTreeSet::from([CAP_AGENT_HYDRATE_H2.into()]),
                allow_visual_hydration: false,
            },
            budget_tokens: None,
        }
    }

    fn h3(&self) -> H3HydrationRequest {
        let request = self.h2();
        H3HydrationRequest {
            root: request.root,
            principal: request.principal,
            target: request.target,
            segment_indices: vec![0],
            limits: H3Limits::default(),
            crop_box: None,
            jpeg_quality: DEFAULT_H3_JPEG_QUALITY,
            expected_anchor: request.expected_anchor,
            expected_descriptor: request.expected_descriptor,
            session_id: request.session_id,
            session_generation: request.session_generation,
            capabilities: CapabilityGrantContext {
                granted_capabilities: BTreeSet::from([CAP_AGENT_HYDRATE_H3.into()]),
                allow_visual_hydration: true,
            },
            budget_tokens: None,
        }
    }

    fn next_h1(&self) -> Test<EvidenceHydrationRequest> {
        let mut request = self.native_request.clone();
        request.level = HydrationLevel::H1;
        request.budget_tokens = 16_000;
        request.expected_descriptor = Some(self.h0.descriptor.descriptor_digest);
        request.continuation = Some(
            self.h0
                .response
                .receipt
                .continuation
                .clone()
                .ok_or("missing native H0 cursor")?,
        );
        Ok(request)
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE)
    }

    fn pin_path(&self) -> PathBuf {
        self.root.join(SESSIONS_RELPATH).join(SESSION_ROOT_PIN_FILE)
    }

    fn session_bytes(&self) -> Test<(Vec<u8>, Vec<u8>)> {
        Ok((fs::read(self.journal_path())?, fs::read(self.pin_path())?))
    }

    fn open_store(&self) -> Test<DurableSessionStore> {
        let pin = ContentDigest::parse(fs::read_to_string(self.pin_path())?.trim())?;
        Ok(DurableSessionStore::open_existing_with_coordination(
            self.journal_path(),
            pin,
            DurableSessionLimits::default(),
            WorkClaimLimits::default(),
        )?)
    }

    fn pin_store(&self, store: &DurableSessionStore) -> Test {
        fs::write(
            self.pin_path(),
            format!("{}\n", store.committed_root().to_text()),
        )?;
        Ok(())
    }

    fn remove_provenance(&self) -> Test {
        let name = ContentDigest::sha256(SOURCE)
            .bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        fs::remove_file(
            self.root
                .join("objects")
                .join(fss_publication::LOCAL_SPOOL_DIR)
                .join(fss_object::SPOOL_OBJECTS_DIR)
                .join(name),
        )?;
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn scope(request: &H2HydrationRequest) -> DescriptorScope<'_> {
    DescriptorScope {
        pins: None,
        principal: &request.principal,
        target: &request.target,
        expected_descriptor: request.expected_descriptor,
        session_id: request.session_id.as_ref(),
        session_generation: request.session_generation,
        required_capability: CAP_AGENT_HYDRATE_H2,
        explicit_capabilities: &request.capabilities.granted_capabilities,
    }
}

fn limits(bytes: usize, objects: usize) -> ImmutableRetainedReadLimits {
    ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: bytes,
        max_read_objects: objects,
    }
}

fn assert_session_refusal(error: HydrationError) {
    assert!(
        matches!(error, HydrationError::CustodyFailure(ref detail)
            if detail.contains("existing session could not be admitted")),
        "expected native session refusal, got {error:?}"
    );
}

#[test]
fn actual_h0_descriptor_admits_h2_without_mutating_its_session() -> Test {
    let fixture = Fixture::new("actual-h0")?;
    let before = fixture.session_bytes()?;
    let answer = hydrate_h2(&fixture.h2(), &|| false)?;
    assert_eq!(
        answer.anchor_token,
        fixture.native_request.expected_anchor.as_str()
    );
    assert!(answer.graph_neighborhood.is_some());
    assert!(!answer.to_json().contains(std::str::from_utf8(SOURCE)?));
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

#[test]
fn wrong_pin_refuses_h2_and_h3_before_missing_selected_provenance() -> Test {
    let fixture = Fixture::new("wrong-pin")?;
    fixture.remove_provenance()?;
    let before = fixture.session_bytes()?;
    let mut h2 = fixture.h2();
    h2.expected_descriptor = Some(ContentDigest::sha256(b"wrong-h0-descriptor"));
    assert!(matches!(
        hydrate_h2(&h2, &|| false),
        Err(HydrationError::AnchorMismatch(_))
    ));
    let mut h3 = fixture.h3();
    h3.expected_descriptor = h2.expected_descriptor;
    assert!(matches!(
        hydrate_h3(&h3, &|| false),
        Err(HydrationError::AnchorMismatch(_))
    ));
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

#[test]
fn supplied_pin_requires_existing_session_and_exact_generation() -> Test {
    let fixture = Fixture::new("scope")?;
    fixture.remove_provenance()?;
    let mut request = fixture.h2();
    request.session_id = None;
    request.session_generation = None;
    assert!(matches!(
        hydrate_h2(&request, &|| false),
        Err(HydrationError::InvalidRequest(_))
    ));

    let mut request = fixture.h2();
    request.session_generation = Some(fixture.native_request.generation + 1);
    assert!(matches!(
        hydrate_h2(&request, &|| false),
        Err(HydrationError::AnchorMismatch(_))
    ));

    let mut request = fixture.h2();
    request.principal = PrincipalId::parse("principal:foreign-descriptor-reader")?;
    assert_session_refusal(hydrate_h2(&request, &|| false).expect_err("foreign session"));
    Ok(())
}

#[test]
fn incomplete_session_scope_and_import_descriptor_are_explicitly_refused() -> Test {
    let fixture = Fixture::new("invalid-scope")?;
    let mut h2 = fixture.h2();
    h2.expected_descriptor = None;
    h2.session_id = None;
    assert!(matches!(
        hydrate_h2(&h2, &|| false),
        Err(HydrationError::InvalidRequest(_))
    ));

    let mut h2 = fixture.h2();
    h2.target = HydrationTarget::Import {
        import_id: ContentDigest::sha256(b"import-id"),
    };
    assert!(matches!(
        hydrate_h2(&h2, &|| false),
        Err(HydrationError::InvalidRequest(_))
    ));
    let mut h3 = fixture.h3();
    h3.target = h2.target;
    assert!(matches!(
        hydrate_h3(&h3, &|| false),
        Err(HydrationError::InvalidRequest(_))
    ));
    Ok(())
}

#[test]
fn session_presence_cannot_replace_the_required_h2_or_h3_grant() -> Test {
    let fixture = Fixture::new("missing-grant")?;
    fixture.remove_provenance()?;
    let mut h2 = fixture.h2();
    h2.expected_descriptor = None;
    h2.capabilities.granted_capabilities.clear();
    assert!(matches!(
        hydrate_h2(&h2, &|| false),
        Err(HydrationError::CapabilityDenied(_))
    ));
    let mut h3 = fixture.h3();
    h3.expected_descriptor = None;
    h3.capabilities.granted_capabilities.clear();
    assert!(matches!(
        hydrate_h3(&h3, &|| false),
        Err(HydrationError::CapabilityDenied(_))
    ));
    Ok(())
}

#[test]
fn journal_root_and_complete_tail_are_required_even_without_a_descriptor_pin() -> Test {
    for damage in 0..3 {
        let fixture = Fixture::new("journal-custody")?;
        match damage {
            0 => fs::remove_file(fixture.pin_path())?,
            1 => fs::write(
                fixture.pin_path(),
                format!(
                    "{}\n",
                    ContentDigest::sha256(b"foreign-session-root").to_text()
                ),
            )?,
            _ => fs::OpenOptions::new()
                .append(true)
                .open(fixture.journal_path())?
                .write_all(&[0xff])?,
        }
        let journal = fs::read(fixture.journal_path())?;
        let pin = fs::read(fixture.pin_path()).ok();
        let mut h2 = fixture.h2();
        h2.expected_descriptor = None;
        assert_session_refusal(hydrate_h2(&h2, &|| false).expect_err("unverified session"));
        let mut h3 = fixture.h3();
        h3.expected_descriptor = None;
        assert_session_refusal(hydrate_h3(&h3, &|| false).expect_err("unverified session"));
        assert_eq!(fs::read(fixture.journal_path())?, journal);
        assert_eq!(fs::read(fixture.pin_path()).ok(), pin);
    }
    Ok(())
}

#[test]
fn revoked_session_is_refused_with_explicit_grants_and_no_descriptor_pin() -> Test {
    let fixture = Fixture::new("revoked")?;
    let grant = authority(
        &fixture.native_request.principal,
        vec![CAP_SESSION_CANCEL.into()],
    )?;
    let proposal = cancel_session(
        &fixture.root,
        &fixture.native_request.session_id,
        &grant,
        None,
    )?;
    cancel_session(
        &fixture.root,
        &fixture.native_request.session_id,
        &grant,
        Some(proposal.plan.approval_digest()?),
    )?;
    let before = fixture.session_bytes()?;
    let mut h2 = fixture.h2();
    h2.expected_descriptor = None;
    assert_session_refusal(hydrate_h2(&h2, &|| false).expect_err("revoked session"));
    let mut h3 = fixture.h3();
    h3.expected_descriptor = None;
    assert_session_refusal(hydrate_h3(&h3, &|| false).expect_err("revoked session"));
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

#[test]
fn native_expiry_tombstone_cannot_be_resurrected_by_read_only_hydration() -> Test {
    let fixture = Fixture::new("expired")?;
    let mut store = fixture.open_store()?;
    assert!(
        store
            .session(
                &fixture.native_request.principal,
                &fixture.native_request.session_id,
                TimestampNs(fixture.h0.session.expires_at_ns),
            )
            .is_err()
    );
    fixture.pin_store(&store)?;
    drop(store);
    let before = fixture.session_bytes()?;
    let retained = inspect_session_bytes(
        &before.0,
        DurableSessionLimits::default(),
        WorkClaimLimits::default(),
    )?;
    assert!(
        retained
            .sessions
            .iter()
            .any(
                |entry| entry.session.session_id == fixture.native_request.session_id
                    && entry.closed
            )
    );
    let mut request = fixture.h2();
    request.expected_descriptor = None;
    assert_session_refusal(hydrate_h2(&request, &|| false).expect_err("expired session"));
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

#[test]
fn revoked_native_read_grant_is_not_rescued_by_explicit_hydration_capability() -> Test {
    let fixture = Fixture::new("narrowed-read-grant")?;
    let mut store = fixture.open_store()?;
    let session = store.session(
        &fixture.native_request.principal,
        &fixture.native_request.session_id,
        TimestampNs(20),
    )?;
    let mut capabilities = session.capabilities.clone();
    capabilities.remove("CAP-AGENT-SESSION-READ-001");
    store.refresh(
        &fixture.native_request.principal,
        &fixture.native_request.session_id,
        SessionRefresh {
            expected_session_digest: session.session_digest(),
            current_anchor: session.current_anchor,
            capabilities,
            privacy_scope: session.privacy_scope,
        },
        TimestampNs(20),
    )?;
    fixture.pin_store(&store)?;
    drop(store);
    let before = fixture.session_bytes()?;
    let mut request = fixture.h2();
    request.expected_descriptor = None;
    request.session_generation = None;
    assert_session_refusal(hydrate_h2(&request, &|| false).expect_err("native read grant revoked"));
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

struct FixedRuntimeTime(TimestampNs);
impl SessionTimeAuthority for FixedRuntimeTime {
    fn observe(
        &self,
        _root: &Path,
        _principal: &PrincipalId,
    ) -> Result<TimestampNs, SessionTimeError> {
        Ok(self.0)
    }
}

#[test]
fn runtime_only_session_is_explicitly_refused_without_writing_a_watermark() -> Test {
    let fixture = Fixture::new("runtime-clock")?;
    let time = FixedRuntimeTime(TimestampNs(1_000_000));
    let opened = open_session(
        SessionContext::runtime(&fixture.root, &time),
        &OpenSessionRequest {
            mission: "A real runtime clock is newer than retained evidence".into(),
            objective: "Readonly hydration must not replace its clock authority".into(),
            principal: fixture.native_request.principal.clone(),
            view: AgentView::Brief,
            token_budget: 100_000,
        },
    )?;
    let before = fixture.session_bytes()?;
    let mut request = fixture.h2();
    request.session_id = Some(opened.session.session_id);
    request.session_generation = Some(opened.session.symbol_table_generation);
    request.expected_descriptor = None;
    let error = hydrate_h2(&request, &|| false).expect_err("runtime session needs native owner");
    assert!(matches!(error, HydrationError::CustodyFailure(ref detail)
        if detail.contains("runtime-only sessions require their native runtime admission")));
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

#[test]
fn all_session_reads_share_owner_budget_and_final_observation_has_no_caller_callback() -> Test {
    let fixture = Fixture::new("metering")?;
    let request = fixture.h2();
    let cx = build_readonly_cx(
        &fixture.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let probes = AtomicU64::new(0);
    let probe = || {
        probes.fetch_add(1, Ordering::Relaxed);
        false
    };
    let owner = open_readonly_source(&fixture.root, &cx, &probe)?;
    let initial_usage = owner.usage();
    let before = fixture.session_bytes()?;
    let initial_probes = probes.load(Ordering::Relaxed);
    let guard = admit(&owner, scope(&request))?;
    assert_eq!(probes.load(Ordering::Relaxed), initial_probes);
    let admitted = guard.session.as_ref().ok_or("missing admitted session")?;
    assert_eq!(admitted.observed.journal_read_usage.read_objects, 4);
    assert!(owner.usage().read_objects >= initial_usage.read_objects + 4);
    assert!(
        owner.usage().read_bytes
            >= initial_usage.read_bytes + admitted.observed.journal_read_usage.read_bytes
    );
    owner.revalidate()?;
    let closed_probes = probes.load(Ordering::Relaxed);
    let closed_usage = owner.usage();
    guard.revalidate(&owner)?;
    assert_eq!(probes.load(Ordering::Relaxed), closed_probes);
    assert!(owner.usage().read_objects >= closed_usage.read_objects + 4);
    assert!(owner.usage().read_bytes > closed_usage.read_bytes);
    assert_eq!(fixture.session_bytes()?, before);
    Ok(())
}

#[test]
fn session_read_limits_are_enforced_before_io_and_failed_allowance_cannot_reopen() -> Test {
    let fixture = Fixture::new("bounded-session")?;
    let request = fixture.h2();
    let cx = build_readonly_cx(
        &fixture.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let baseline = open_readonly_source(&fixture.root, &cx, &|| false)?.usage();
    let object_limit = usize::try_from(baseline.read_objects)? + 1;
    let owner = ImmutableRetainedSource::open(
        &fixture.root,
        limits(MAX_HYDRATION_READ_BYTES, object_limit),
        &cx,
    )?;
    assert!(admit(&owner, scope(&request)).is_err());
    assert_eq!(owner.usage().read_objects, object_limit as u64);
    assert!(owner.revalidate().is_err());
    let poisoned_usage = owner.usage();
    assert!(
        owner
            .observe_session_metadata(
                &request.principal,
                request.session_id.as_ref().ok_or("session missing")?,
            )
            .is_err()
    );
    assert_eq!(owner.usage(), poisoned_usage);

    // One byte less than the first ROOT payload is enough to refuse before reading it.
    let byte_limit =
        usize::try_from(baseline.read_bytes)? + fs::read(fixture.pin_path())?.len() - 1;
    let owner = ImmutableRetainedSource::open(
        &fixture.root,
        limits(byte_limit, MAX_HYDRATION_READ_OBJECTS),
        &cx,
    )?;
    assert!(admit(&owner, scope(&request)).is_err());
    assert!(owner.usage().read_bytes <= byte_limit as u64);
    assert_eq!(owner.usage().read_objects, baseline.read_objects + 1);
    assert!(owner.revalidate().is_err());
    Ok(())
}

#[test]
fn legitimate_native_disclosure_between_admission_and_release_invalidates_the_guard() -> Test {
    let fixture = Fixture::new("journal-drift")?;
    let request = fixture.h2();
    let cx = build_readonly_cx(
        &fixture.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let owner = open_readonly_source(&fixture.root, &cx, &|| false)?;
    let guard = admit(&owner, scope(&request))?;
    hydrate_event_evidence(&fixture.root, &fixture.next_h1()?, &|| false)?;
    owner.revalidate()?;
    assert!(matches!(
        guard.revalidate(&owner),
        Err(HydrationError::AnchorMismatch(_))
    ));
    Ok(())
}

#[test]
fn final_h2_guard_rejects_session_mutation_from_the_last_source_callback() -> Test {
    let fixture = Fixture::new("final-callback")?;
    let request = fixture.h2();
    let baseline_calls = AtomicU64::new(0);
    hydrate_h2(&request, &|| {
        baseline_calls.fetch_add(1, Ordering::Relaxed);
        false
    })?;
    let last_call = baseline_calls.load(Ordering::Relaxed);
    assert!(last_call > 0);
    let h1 = fixture.next_h1()?;
    let calls = AtomicU64::new(0);
    let changed = AtomicBool::new(false);
    let answer = hydrate_h2(&request, &|| {
        if calls.fetch_add(1, Ordering::Relaxed) + 1 == last_call {
            changed.store(
                hydrate_event_evidence(&fixture.root, &h1, &|| false).is_ok(),
                Ordering::Relaxed,
            );
        }
        false
    });
    assert!(
        changed.load(Ordering::Relaxed),
        "fixture native journal mutation must commit"
    );
    assert!(matches!(answer, Err(HydrationError::AnchorMismatch(_))));
    Ok(())
}

#[test]
fn supplied_session_requires_current_workspace_anchor_even_without_a_descriptor() -> Test {
    let fixture = Fixture::new("stale-session")?;
    let mut event = fixture.h0.explanation.event.event.clone();
    event.event_id = EventId::parse("event:new-head-after-session")?;
    let mut deployment = ReferenceDeployment::open(&fixture.root, SITE, &fixture.cx)?;
    deployment.publish_event(
        &ReferencePolicyDecision {
            event,
            action: ReferencePolicyAction::Hold,
        },
        &fixture.cx,
    )?;
    drop(deployment);
    let mut request = fixture.h2();
    request.expected_descriptor = None;
    request.expected_anchor = None;
    assert!(matches!(
        hydrate_h2(&request, &|| false),
        Err(HydrationError::AnchorMismatch(_))
    ));
    Ok(())
}

#[test]
fn final_session_observation_rejects_new_uncommitted_authority_or_effect_tail() -> Test {
    for relative in [RELATIVE_PATH_LEDGER, RELATIVE_PATH_EFFECTS] {
        let fixture = Fixture::new("final-tail")?;
        let request = fixture.h2();
        let cx = build_readonly_cx(
            &fixture.root,
            &request.principal,
            &request.capabilities.granted_capabilities,
        )?;
        let owner = open_readonly_source(&fixture.root, &cx, &|| false)?;
        let guard = admit(&owner, scope(&request))?;
        owner.revalidate()?;

        let path = fixture.root.join(relative);
        fs::create_dir_all(path.parent().ok_or("missing journal parent")?)?;
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)?
            .write_all(&[0xff])?;
        // Ordinary orientation can still describe the last committed prefix with uncertainty.
        let observed = read_deployment(&fixture.root, &OrientLimits::default())?;
        assert!(observed.ledger_tail_uncommitted || observed.effect_tail_uncommitted);
        // The final hydration guard cannot discard that fresh tail and release its old snapshot.
        assert_session_refusal(guard.revalidate(&owner).expect_err("new uncertain tail"));
    }
    Ok(())
}

#[test]
fn valid_ancestor_root_pin_change_is_not_hidden_by_an_unchanged_journal_tip() -> Test {
    let fixture = Fixture::new("pin-drift")?;
    let request = fixture.h2();
    let cx = build_readonly_cx(
        &fixture.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let owner = open_readonly_source(&fixture.root, &cx, &|| false)?;
    let guard = admit(&owner, scope(&request))?;
    let original = &guard
        .session
        .as_ref()
        .ok_or("missing guard session")?
        .observed;
    assert_ne!(original.pinned_root, fixture.opening_root);

    // A retained ancestor pin is legal native crash-recovery input, but is still an exact
    // dependency of this already admitted request and cannot change silently across passes.
    fs::write(
        fixture.pin_path(),
        format!("{}\n", fixture.opening_root.to_text()),
    )?;
    let current = owner.observe_session_metadata(
        &request.principal,
        request.session_id.as_ref().ok_or("session missing")?,
    )?;
    assert_eq!(current.journal_root, original.journal_root);
    assert_eq!(current.pinned_root, fixture.opening_root);
    owner.revalidate()?;
    assert!(matches!(
        guard.revalidate(&owner),
        Err(HydrationError::AnchorMismatch(_))
    ));
    Ok(())
}
