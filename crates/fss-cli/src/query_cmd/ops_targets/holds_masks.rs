#![forbid(unsafe_code)]
//! `AOP-005 query --target holds` and `query --target privacy-masks` — read-only inspection of
//! active legal holds, retention policies, and per-sensor privacy mask bindings.
//!
//! Both inspect retained evidence without changing it. A session-bound mask read can
//! settle the existing session's clock. No query grants effect authority.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use fss_core::{
    AgentView, CanonicalEncode, CanonicalEncoder, CaptureInterval, Completeness, ContentDigest,
    ExecutionBoundary, KnowledgeState, PrincipalId, ResponseSafeRetry, SensorId, SessionId,
    TimestampNs,
};
use fss_reference::ReplayCx;
use fss_reference::agent_follow::snapshot_anchor_token;
use fss_reference::agent_orient::{DeploymentHistory, MetadataReadBudget, OrientLimits};
use fss_reference::deletion::holds::{HoldRecord, HoldState};
use fss_reference::deletion::inspection::{InventoryError, inspect_inventory};
use fss_reference::deletion::retention::policy::RetentionPolicyRecord;
use fss_reference::ingest::FileIngestError;
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError, current_mask_policies};
use fss_reference::retained_source::ImmutableRetainedSource;

use super::session::OperationalAdmission;
use super::{
    CAP_AGENT_QUERY, CAP_RETENTION_PREPARE, OpsEnvelopeParams, OpsError, build_readonly_context,
    ensure_deployment_root, open_source_with_budget, readonly_source_limits, render_ok_envelope,
    render_refusal_envelope, require_capabilities,
};
use crate::agent_json::evidence_anchor;
use crate::error::ExitIdentity;
use crate::json_output::{array, object, string};
use crate::query_cmd::MAX_QUERY_OUTPUT_BYTES;

/// Registered payload schema for `query --target holds`.
pub const HOLDS_PAYLOAD_SCHEMA: &str = "fss.agent_ops_holds.v1";

/// Operational metadata domains disclosed by this target.
pub(crate) const HOLDS_DISCLOSED_DOMAINS: &[&str] =
    &["retained-evidence-holds", "retained-retention-policies"];
/// Canonical digest domain for `query --target holds`.
pub const HOLDS_DIGEST_DOMAIN: &str = "fss.ops_targets.holds.v1";
/// Registered payload schema for `query --target privacy-masks`.
pub const PRIVACY_MASKS_PAYLOAD_SCHEMA: &str = "fss.agent_ops_privacy_masks.v1";

/// Operational metadata domains disclosed by this target.
pub(crate) const PRIVACY_MASKS_DISCLOSED_DOMAINS: &[&str] = &["retained-privacy-mask-policies"];
/// Canonical digest domain for `query --target privacy-masks`.
pub const PRIVACY_MASKS_DIGEST_DOMAIN: &str = "fss.ops_targets.privacy_masks.v1";

/// Request parameters for read-only inspection of legal holds and retention policies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HoldsQueryRequest {
    /// Existing deployment root directory.
    pub root: PathBuf,
    /// Audit principal label.
    pub principal: PrincipalId,
    /// Optional owning session identity for capability resolution.
    pub session_id: Option<SessionId>,
    /// Optional sensor filter for retention policies.
    pub sensor: Option<SensorId>,
    /// Optional explicit owner time assertion `(earliest_ns, latest_ns)` for expiry readiness.
    pub attested_now_ns: Option<(i128, i128)>,
    /// Explicit launcher/CLI capability grants.
    pub granted_capabilities: BTreeSet<String>,
}

/// Request parameters for read-only inspection of per-sensor privacy mask policies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivacyMasksQueryRequest {
    /// Existing deployment root directory.
    pub root: PathBuf,
    /// Audit principal label.
    pub principal: PrincipalId,
    /// Optional owning session identity for capability resolution.
    pub session_id: Option<SessionId>,
    /// Optional sensor filter.
    pub sensor: Option<SensorId>,
    /// Explicit launcher/CLI capability grants.
    pub granted_capabilities: BTreeSet<String>,
}

/// Executes `query --target holds` and renders a registered `AgentResponseEnvelope`.
pub(crate) fn execute_holds(
    req: &HoldsQueryRequest,
    admission: OperationalAdmission<'_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> (String, ExitIdentity) {
    super::session::Request {
        root: &req.root,
        principal: &req.principal,
        session: req.session_id.as_ref(),
        grants: &req.granted_capabilities,
        operation: fss_core::AgentOperation::Query,
        schema: HOLDS_PAYLOAD_SCHEMA,
    }
    .execute(
        &[CAP_AGENT_QUERY, CAP_RETENTION_PREPARE],
        "query --target holds",
        admission,
        cancelled,
        || run_holds(req, cancelled),
    )
}

/// Executes `query --target privacy-masks` and renders a registered `AgentResponseEnvelope`.
pub(crate) fn execute_privacy_masks(
    req: &PrivacyMasksQueryRequest,
    admission: OperationalAdmission<'_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> (String, ExitIdentity) {
    // A transport can signal cancellation just once. Never call it again during
    // failure classification or after the owner's final authority observation.
    let stopped = AtomicBool::new(false);
    let probe = || {
        if stopped.load(Ordering::Relaxed) || cancelled() {
            stopped.store(true, Ordering::Relaxed);
            return true;
        }
        false
    };
    let result = run_privacy_masks(req, admission, &probe);
    let result = if stopped.load(Ordering::Relaxed) {
        Err(OpsError::Cancelled)
    } else {
        result
    };
    match result {
        Ok(params) => render_ok_envelope(&req.root, params),
        Err(err) => render_refusal_envelope(
            &req.root,
            "query",
            &req.principal,
            req.session_id.as_ref(),
            PRIVACY_MASKS_PAYLOAD_SCHEMA,
            &err,
        ),
    }
}

fn run_holds<'a>(
    req: &'a HoldsQueryRequest,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<OpsEnvelopeParams<'a>, OpsError> {
    if cancelled() {
        return Err(OpsError::Cancelled);
    }

    ensure_deployment_root(&req.root)?;
    let limits = readonly_source_limits();
    let budget = limits.metadata_budget();
    let basis = DeploymentHistory::read_metadata_cancellable(
        &req.root,
        &limits.snapshot,
        &budget,
        cancelled,
    )
    .map_err(|_| {
        if cancelled() {
            OpsError::Cancelled
        } else {
            OpsError::OperationFailed("retention authority metadata cannot be verified".to_owned())
        }
    })?;
    let attested_now = match req.attested_now_ns {
        Some((earliest, latest)) => Some(
            CaptureInterval::new(TimestampNs(earliest), TimestampNs(latest)).map_err(|_| {
                OpsError::InvalidRequest("attested_now_ns requires earliest <= latest".into())
            })?,
        ),
        None => None,
    };

    let (authority, cx) = build_readonly_context(
        &req.root,
        basis.site_lineage(),
        &req.principal,
        &[CAP_RETENTION_PREPARE],
    )?;
    let inspected = inspect_inventory(cx.root_dir(), &authority, limits, &cx, cancelled, budget);
    cx.drain_and_finalize();
    let inventory = inspected.map_err(|error| match error {
        InventoryError::Cancelled => OpsError::Cancelled,
        InventoryError::Limit => OpsError::BoundsExceeded(error.to_string()),
        _ => OpsError::OperationFailed(error.to_string()),
    })?;

    let active_holds = inventory
        .holds
        .iter()
        .filter(|r| r.request().state.is_active())
        .count();
    let mut hold_rows = Vec::with_capacity(inventory.holds.len());
    for rec in &inventory.holds {
        hold_rows.push(render_hold_record(rec, attested_now)?);
    }
    let filtered_policies: Vec<&RetentionPolicyRecord> = inventory
        .policies
        .iter()
        .filter(|rec| {
            req.sensor
                .as_ref()
                .is_none_or(|sensor| &rec.request().sensor == sensor)
        })
        .collect();
    let policy_rows: Vec<String> = filtered_policies
        .iter()
        .map(|rec| render_policy_record(rec))
        .collect();

    let mut fp_enc = CanonicalEncoder::new();
    fp_enc.text(HOLDS_DIGEST_DOMAIN);
    inventory.anchor.encode_canonical(&mut fp_enc);
    fp_enc.u64(inventory.holds.len() as u64);
    for rec in &inventory.holds {
        fp_enc.digest(rec.digest());
    }
    fp_enc.u64(filtered_policies.len() as u64);
    for rec in &filtered_policies {
        fp_enc.digest(rec.digest());
    }
    let fingerprint = ContentDigest::sha256(&fp_enc.finish());

    let mut proof_pointers = vec![inventory.anchor.state_root.to_text()];
    proof_pointers.extend(
        inventory
            .holds
            .iter()
            .take(16)
            .map(|r| r.digest().to_text()),
    );
    proof_pointers.extend(
        filtered_policies
            .iter()
            .take(16)
            .map(|r| r.digest().to_text()),
    );

    let payload_json = object(&[
        ("schema", string(HOLDS_PAYLOAD_SCHEMA)),
        ("siteLineage", string(basis.site_lineage())),
        ("activeHoldCount", active_holds.to_string()),
        ("totalHoldCount", inventory.holds.len().to_string()),
        ("holds", array(&hold_rows)),
        ("retentionPolicyCount", filtered_policies.len().to_string()),
        ("retentionPolicies", array(&policy_rows)),
        ("deletionPerformed", "false".to_owned()),
        ("effectsAuthorized", "false".to_owned()),
    ]);

    Ok(OpsEnvelopeParams {
        operation: "query",
        principal: &req.principal,
        session_id: req.session_id.as_ref(),
        anchor: inventory.anchor,
        view: AgentView::Case,
        capabilities: vec![CAP_AGENT_QUERY.to_owned(), CAP_RETENTION_PREPARE.to_owned()],
        privacy_purpose: "read-only inspection of legal holds and per-sensor retention policies",
        allowed_domains: HOLDS_DISCLOSED_DOMAINS,
        redacted_domains: &["media-payloads", "raw-credentials"],
        payload_schema: HOLDS_PAYLOAD_SCHEMA,
        payload_json,
        epistemic_state: KnowledgeState::Known,
        completeness: Completeness::Bounded,
        warnings: vec![
            "Read-only hold and retention policy inspection; never releases holds or deletes evidence."
                .to_owned(),
        ],
        proof_pointers,
        decision_fingerprint: fingerprint,
        idempotency_key: None,
        safe_retry: ResponseSafeRetry::YesSameRequest,
        recovery_class: "safe_read_retry",
        boundary: ExecutionBoundary {
            completed: vec![format!(
                "Verified {} hold record(s) and {} retention policy record(s) read-only.",
                inventory.holds.len(),
                filtered_policies.len()
            )],
            not_started: vec![
                "No hold was placed/released and no evidence was deleted.".to_owned(),
            ],
            possibly_occurred: Vec::new(),
            preserved_truth: vec![
                "Terminal hold records remain visible; eligibility never releases a hold."
                    .to_owned(),
            ],
            invalidated: Vec::new(),
        },
        created_at_ns: inventory.latest_evidence_time.0,
    })
}

fn run_privacy_masks<'a>(
    req: &'a PrivacyMasksQueryRequest,
    admission: OperationalAdmission<'_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<OpsEnvelopeParams<'a>, OpsError> {
    if cancelled() {
        return Err(OpsError::Cancelled);
    }
    require_capabilities(
        &req.granted_capabilities,
        &[CAP_AGENT_QUERY],
        "query --target privacy-masks",
    )?;
    ensure_deployment_root(&req.root)?;
    // Start charging before the first authority read. The live session, its
    // clock writer and the final custody check inherit the remaining allowance.
    let budget = readonly_source_limits().metadata_budget();
    let basis = DeploymentHistory::read_metadata_cancellable(
        &req.root,
        &OrientLimits::default(),
        &budget,
        cancelled,
    )
    .map_err(|_| mask_read_refusal(false))?;
    let (_, cx) = build_readonly_context(&req.root, basis.site_lineage(), &req.principal, &[])?;
    let result = inspect_privacy_masks(req, &basis, &cx, budget, admission, cancelled);
    cx.drain_and_finalize();
    result
}

fn mask_read_refusal(cancelled: bool) -> OpsError {
    if cancelled {
        OpsError::Cancelled
    } else {
        OpsError::OperationFailed(
            "privacy mask inventory could not be verified at one authority head".into(),
        )
    }
}

fn mask_inventory_too_large() -> OpsError {
    OpsError::BoundsExceeded("privacy mask inventory exceeds the output budget".into())
}

fn collect_mask_bindings(
    source: &ImmutableRetainedSource<'_>,
    selected: Option<&SensorId>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<BTreeMap<SensorId, MaskBinding>, OpsError> {
    let snapshot = source.snapshot();
    let policy_error = |err| mask_read_refusal(matches!(err, PrivacyMaskError::Cancelled));
    let policies = current_mask_policies(source, selected, cancelled).map_err(policy_error)?;
    // Even the binding digest alone requires 64 hex digits in every row.
    const ROW_LIMIT: usize = MAX_QUERY_OUTPUT_BYTES / 64;
    if policies.len() > ROW_LIMIT {
        return Err(mask_inventory_too_large());
    }
    let mut sensors = BTreeMap::new();
    for policy in policies {
        let retained = policy.map_err(policy_error)?;
        let sensor = retained.policy.sensor_id().clone();
        if selected.is_some_and(|selected| *selected != sensor)
            || sensors
                .insert(sensor, MaskBinding::Policy(Box::new(retained)))
                .is_some()
        {
            return Err(mask_read_refusal(false));
        }
    }
    let observed = snapshot
        .coverage
        .iter()
        .map(|c| c.record.sensor_id.as_str())
        .chain(
            snapshot
                .native_coverage
                .iter()
                .map(|c| c.record.sensor_id.as_str()),
        )
        .chain(
            snapshot
                .sensor_liveness
                .iter()
                .map(|l| l.record.enrollment().sensor().as_str()),
        );
    for name in observed {
        if cancelled() {
            return Err(OpsError::Cancelled);
        }
        if selected.is_some_and(|selected| selected.as_str() != name) {
            continue;
        }
        let sensor = SensorId::parse(name.to_owned()).map_err(|_| mask_read_refusal(false))?;
        sensors.entry(sensor).or_insert(MaskBinding::NoPolicy);
        if sensors.len() > ROW_LIMIT {
            return Err(mask_inventory_too_large());
        }
    }
    if selected.is_some() && sensors.is_empty() {
        return Err(OpsError::OperationFailed(
            "The selected mask binding is unknown. The inventory requires a current policy, \
             retained coverage or a liveness observation. A missing row gives no policy verdict."
                .into(),
        ));
    }
    Ok(sensors)
}

fn inspect_privacy_masks<'a>(
    req: &'a PrivacyMasksQueryRequest,
    basis: &DeploymentHistory,
    cx: &ReplayCx,
    budget: MetadataReadBudget,
    admission: OperationalAdmission<'_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<OpsEnvelopeParams<'a>, OpsError> {
    let source = open_source_with_budget(&req.root, cx, cancelled, budget)
        .map_err(|err| mask_read_refusal(matches!(err, OpsError::Cancelled)))?;
    let snapshot = source.snapshot();
    let roots = basis
        .roots_at(basis.head())
        .ok_or_else(|| mask_read_refusal(false))?;
    if basis.site_lineage() != snapshot.site_lineage
        || basis.head() != snapshot.position
        || source.history().roots_at(snapshot.position).as_ref() != Some(&roots)
    {
        return Err(mask_read_refusal(false));
    }
    // A session cannot add to the launcher grants. Pin its owner, expiry, workspace
    // and journal through final disclosure, including when the journal is missing.
    let session_refusal = || {
        OpsError::CapabilityDenied(
            "privacy query requires an unchanged, verified session owned by this principal".into(),
        )
    };
    if admission.workspace.is_some() && (req.session_id.is_none() || admission.clock.is_none()) {
        return Err(session_refusal());
    }
    if let (Some(id), Some(_)) = (&req.session_id, admission.clock) {
        use fss_reference::deployment_session::orient::with_operational_session;
        use fss_reference::deployment_session::{DeploymentSessionError, SessionTimeError};

        let result = with_operational_session(
            &source,
            &req.principal,
            id,
            admission,
            fss_core::AgentOperation::Query,
            || compile_mask_inventory(req, &source, cancelled),
            std::convert::identity,
        );
        let mut answer = result.map_err(|error| match error {
            DeploymentSessionError::Time(SessionTimeError::Cancelled) => OpsError::Cancelled,
            DeploymentSessionError::SessionStale(_) if admission.workspace.is_some() => {
                OpsError::session_admission(error)
            }
            DeploymentSessionError::SessionUnknown | DeploymentSessionError::SessionStale(_) => {
                session_refusal()
            }
            other => OpsError::session_admission(other),
        })??;
        answer.boundary.preserved_truth.push(
            "Live session clock admitted. Lease, grants, workspace and token balance unchanged."
                .to_owned(),
        );
        return Ok(answer);
    }
    let observe = || {
        req.session_id
            .as_ref()
            .map(|id| {
                let observed = source
                    .observe_session_metadata(&req.principal, id)
                    .map_err(|_| session_refusal())?;
                if observed.anchor_moved
                    || !observed.session.capabilities.contains(CAP_AGENT_QUERY)
                    || observed.session.current_anchor != snapshot.anchor
                    || observed.orientation.anchor_token != snapshot_anchor_token(snapshot)
                {
                    return Err(session_refusal());
                }
                Ok((
                    observed.session,
                    observed.workspace_revision,
                    observed.journal_root,
                    observed.pinned_root,
                ))
            })
            .transpose()
    };
    let session = observe()?;
    let answer = compile_mask_inventory(req, &source, cancelled)?;
    let refuse =
        |err| mask_read_refusal(matches!(err, FileIngestError::CancellationRequested { .. }));
    source.revalidate_snapshot_metadata().map_err(refuse)?;
    source.revalidate().map_err(refuse)?;
    if observe()? != session {
        return Err(session_refusal());
    }
    Ok(answer)
}

fn compile_mask_inventory<'a>(
    req: &'a PrivacyMasksQueryRequest,
    source: &ImmutableRetainedSource<'_>,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<OpsEnvelopeParams<'a>, OpsError> {
    let snapshot = source.snapshot();
    let sensors = collect_mask_bindings(source, req.sensor.as_ref(), cancelled)?;

    let mut rows = Vec::with_capacity(sensors.len());
    let mut fp_enc = CanonicalEncoder::new();
    fp_enc.text(PRIVACY_MASKS_DIGEST_DOMAIN);
    snapshot.anchor.encode_canonical(&mut fp_enc);
    fp_enc.u64(sensors.len() as u64);
    let mut proof_pointers = vec![snapshot.anchor.state_root.to_text()];

    let mut remaining = MAX_QUERY_OUTPUT_BYTES;
    for (sensor, binding) in &sensors {
        if cancelled() {
            return Err(OpsError::Cancelled);
        }
        fp_enc.text(sensor.as_str());
        fp_enc.digest(binding.digest());
        if let Some(digest) = binding.policy_digest() {
            proof_pointers.push(digest.to_text());
        }
        let row = render_mask_entry(sensor, binding);
        remaining = remaining
            .checked_sub(row.len())
            .ok_or_else(mask_inventory_too_large)?;
        rows.push(row);
    }

    let fingerprint = ContentDigest::sha256(&fp_enc.finish());
    let payload_json = object(&[
        ("schema", string(PRIVACY_MASKS_PAYLOAD_SCHEMA)),
        ("siteLineage", string(&snapshot.site_lineage)),
        ("sensorCount", sensors.len().to_string()),
        ("masks", array(&rows)),
        ("effectsAuthorized", "false".to_owned()),
    ]);

    Ok(OpsEnvelopeParams {
        operation: "query",
        principal: &req.principal,
        session_id: req.session_id.as_ref(),
        anchor: snapshot.anchor.clone(),
        view: AgentView::Case,
        capabilities: vec![CAP_AGENT_QUERY.to_owned()],
        privacy_purpose: "read-only inspection of active per-sensor privacy mask bindings",
        allowed_domains: PRIVACY_MASKS_DISCLOSED_DOMAINS,
        redacted_domains: &["media-payloads", "unmasked-pixels"],
        payload_schema: PRIVACY_MASKS_PAYLOAD_SCHEMA,
        payload_json,
        epistemic_state: KnowledgeState::Known,
        completeness: Completeness::Bounded,
        warnings: vec![
            "Rows cover sensors named by current policies, retained coverage or liveness observations. \
             Capsules and events alone do not add a row. Treat missing rows as unknown."
                .to_owned(),
            "Masked pixels are not observable. A zone touching a mask cannot support absence. Pixels outside a mask and sensors without a declared policy have no coverage guarantee.".to_owned(),
        ],
        proof_pointers,
        decision_fingerprint: fingerprint,
        idempotency_key: None,
        safe_retry: ResponseSafeRetry::YesSameRequest,
        recovery_class: "safe_read_retry",
        boundary: ExecutionBoundary {
            completed: vec![format!(
                "Verified {} sensor bindings without changing any mask policy.",
                sensors.len()
            )],
            not_started: vec![
                "No pixels were decoded and no privacy mask policy was modified.".to_owned(),
            ],
            possibly_occurred: Vec::new(),
            preserved_truth: vec![
                "Privacy mask policies are immutable generations; damaged custody fails closed."
                    .to_owned(),
            ],
            invalidated: Vec::new(),
        },
        created_at_ns: snapshot.latest_evidence_time.0,
    })
}

fn render_hold_record(
    record: &HoldRecord,
    attested_now: Option<CaptureInterval>,
) -> Result<String, OpsError> {
    let state = record.request().state;
    let mut fields = vec![
        ("holdId", string(&record.request().hold_id)),
        (
            "importIdentity",
            string(&record.request().import_identity.to_text()),
        ),
        ("state", string(state.as_str())),
        ("active", state.is_active().to_string()),
        ("reason", string(&record.request().reason)),
        ("principal", string(record.principal())),
        ("site", string(record.site())),
        ("basis", evidence_anchor(record.basis())),
        ("recordDigest", string(&record.digest().to_text())),
    ];
    if let Some(not_before) = state.not_before() {
        fields.push(("notBeforeNs", string(&not_before.0.to_string())));
    }
    if let Some(now) = attested_now {
        let readiness = state.readiness(now).map_err(|err| {
            OpsError::InvalidRequest(format!("hold readiness evaluation failed: {err}"))
        })?;
        fields.push(("timeReadiness", string(readiness.as_str())));
    }
    if matches!(state, HoldState::Expired { .. }) {
        fields.push(("expired", "true".to_owned()));
    }
    Ok(object(&fields))
}

fn render_policy_record(record: &RetentionPolicyRecord) -> String {
    let req = record.request();
    object(&[
        ("sensor", string(req.sensor.as_str())),
        ("enabled", req.enabled.to_string()),
        ("generation", record.generation().to_string()),
        ("retainForNs", string(&req.retain_for_ns.to_string())),
        (
            "maxRetainedSourceBytes",
            req.max_retained_source_bytes
                .map_or_else(|| "null".to_owned(), |b| string(&b.to_string())),
        ),
        ("reason", string(&req.reason)),
        ("principal", string(record.principal())),
        ("basis", evidence_anchor(record.basis())),
        ("recordDigest", string(&record.digest().to_text())),
    ])
}

fn render_mask_entry(sensor: &SensorId, binding: &MaskBinding) -> String {
    let impact = match binding.policy() {
        Some(policy) => {
            let [width, height] = policy.resolution();
            let frame = width * height;
            let masked = policy.masked_pixels();
            object(&[
                ("framePixels", frame.to_string()),
                ("maskedPixels", masked.to_string()),
                ("outsideMaskPixels", (frame - masked).to_string()),
                (
                    "maskedZoneState",
                    string(KnowledgeState::NotObservable.as_str()),
                ),
                (
                    "outsideMaskCoverage",
                    string(KnowledgeState::Unknown.as_str()),
                ),
                ("absenceAuthorized", "false".to_owned()),
            ])
        }
        None => object(&[
            ("coverageState", string(KnowledgeState::Unknown.as_str())),
            ("reason", string(binding.label())),
            ("absenceAuthorized", "false".to_owned()),
        ]),
    };
    object(&[
        ("sensorId", string(sensor.as_str())),
        ("mask", binding.to_json()),
        ("coverageImpact", impact),
    ])
}
