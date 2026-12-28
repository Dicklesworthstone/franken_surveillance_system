#![forbid(unsafe_code)]
//! Registered `AgentResponseEnvelope` rendering for H2 analytic and H3 visual hydration.

use std::path::Path;

use fss_core::{
    AgentResponseEnvelope, AgentView, CanonicalEncoder, Completeness, ContentDigest,
    ExecutionBoundary, KnowledgeState, LedgerAnchor, PrincipalId, ResponseOutcome,
    ResponseSafeRetry, ResponseTaskState, SessionId,
};

use super::budget::Meter;
use super::h2::{H2HydrationAnswer, H2HydrationRequest};
use super::h3::{H3HydrationAnswer, H3HydrationRequest};
use super::{
    CAP_AGENT_HYDRATE_H2, CAP_AGENT_HYDRATE_H3, H3_PAYLOAD_SCHEMA, H3_RECEIPT_DOMAIN,
    HydrationError, MAX_H2_OUTPUT_BYTES, MAX_H3_OUTPUT_BYTES,
};
use crate::agent_json;
use crate::error::ExitIdentity;
use crate::query_cmd::{privacy_projection_json, with_audit_requirement};
use fss_core::contract_basis::media_hydration::MediaRoute;

pub(super) fn render_h2_envelope(
    req: &H2HydrationRequest,
    answer: &H2HydrationAnswer,
    meter: &Meter,
) -> (String, ExitIdentity) {
    let payload_json = answer.to_json();
    if payload_json.len() != answer.budget.serialized_bytes
        || payload_json.len() > MAX_H2_OUTPUT_BYTES
    {
        let error = HydrationError::BoundsExceeded(
            "H2 projection violates the measured size or 256 KiB output bound".into(),
        );
        return render_refusal_envelope(
            &req.root,
            &req.principal,
            req.session_id.as_ref(),
            answer.payload_schema(),
            answer.receipt.domain(),
            meter,
            &error,
        );
    }
    let route = if answer.native_explanation.is_some() {
        MediaRoute::NativeH2
    } else {
        MediaRoute::RecordedH2
    };
    let privacy = privacy_projection_json(
        &answer.anchor,
        "capability-gated H2 structured analytic hydration",
        route.allowed(),
        route.redacted(),
    );
    let rendered = build_envelope(EnvelopeParams {
        pins:meter.pins.as_ref(),
        principal: &req.principal,
        session_id: req.session_id.as_ref(),
        anchor: answer.anchor.clone(),
        view: AgentView::Forensic,
        capabilities: vec![CAP_AGENT_HYDRATE_H2.to_owned()],
        privacy_json: privacy,
        outcome: ResponseOutcome::Ok,
        error_id: None,
        payload_schema: answer.payload_schema(),
        payload_json,
        completeness: Completeness::Bounded,
        warnings: answer.warnings.clone(),
        budgets_json: meter.summary(Some(&answer.budget)),
        proof_pointers: answer.proof_pointers.clone(),
        decision_fingerprint: answer.receipt.receipt_digest,
        boundary: ExecutionBoundary {
            completed: vec![
                "Verified CAP-AGENT-HYDRATE-H2-001 and compiled anchor-pinned H2 analytic projection."
                    .to_owned(),
            ],
            not_started: vec![
                "No raw pixels were decoded, no deployment authority was modified, and no effect was executed."
                    .to_owned(),
            ],
            possibly_occurred: Vec::new(),
            preserved_truth: vec![
                "Uncalibrated scores remain explicitly uncalibrated; structural proximity never proves physical truth."
                    .to_owned(),
            ],
            invalidated: Vec::new(),
        },
        created_at_ns: answer.observed_at_ns,
    });
    match rendered {
        Ok(out) if out.len() <= MAX_H2_OUTPUT_BYTES => (out, ExitIdentity::SUCCESS),
        Ok(_) => render_refusal_envelope(
            &req.root,
            &req.principal,
            req.session_id.as_ref(),
            answer.payload_schema(),
            answer.receipt.domain(),
            meter,
            &HydrationError::BoundsExceeded("H2 envelope exceeds 256 KiB ceiling".into()),
        ),
        Err(err) => render_refusal_envelope(
            &req.root,
            &req.principal,
            req.session_id.as_ref(),
            answer.payload_schema(),
            answer.receipt.domain(),
            meter,
            &err,
        ),
    }
}

pub(super) fn render_h3_envelope(
    req: &H3HydrationRequest,
    answer: &H3HydrationAnswer,
    meter: &Meter,
) -> (String, ExitIdentity) {
    let payload_json = answer.to_json();
    if payload_json.len() != answer.budget.serialized_bytes
        || payload_json.len() > MAX_H3_OUTPUT_BYTES
    {
        let error = HydrationError::BoundsExceeded(
            "H3 visual response violates the measured size or 1 MiB output ceiling".into(),
        );
        return render_refusal_envelope(
            &req.root,
            &req.principal,
            req.session_id.as_ref(),
            H3_PAYLOAD_SCHEMA,
            H3_RECEIPT_DOMAIN,
            meter,
            &error,
        );
    }
    let privacy = privacy_projection_json(
        &answer.anchor,
        "dual-gated privacy-checked H3 visual keyframe hydration",
        MediaRoute::VisualH3.allowed(),
        MediaRoute::VisualH3.redacted(),
    );
    let rendered = build_envelope(EnvelopeParams {
        pins:meter.pins.as_ref(),
        principal: &req.principal,
        session_id: req.session_id.as_ref(),
        anchor: answer.anchor.clone(),
        view: AgentView::Forensic,
        capabilities: vec![CAP_AGENT_HYDRATE_H3.to_owned()],
        privacy_json: privacy,
        outcome: ResponseOutcome::Ok,
        error_id: None,
        payload_schema: H3_PAYLOAD_SCHEMA,
        payload_json,
        completeness: Completeness::Bounded,
        warnings: answer.warnings.clone(),
        budgets_json: meter.summary(Some(&answer.budget)),
        proof_pointers: answer.proof_pointers.clone(),
        decision_fingerprint: answer.receipt_digest,
        boundary: ExecutionBoundary {
            completed: vec![
                "Verified dual H3 gates, enforced active sensor privacy masks BEFORE crop/downscale/encode, and produced bounded JPEG derivatives."
                    .to_owned(),
            ],
            not_started: vec![
                "No raw source bytes were released, no deployment state was modified, and no external effect was executed."
                    .to_owned(),
            ],
            possibly_occurred: Vec::new(),
            preserved_truth: vec![
                "The frame receipt identifies any applied mask. A lossy JPEG alone does not imply redaction."
                    .to_owned(),
            ],
            invalidated: Vec::new(),
        },
        created_at_ns: answer.observed_at_ns,
    });
    match rendered {
        Ok(out) if out.len() <= MAX_H3_OUTPUT_BYTES => (out, ExitIdentity::SUCCESS),
        Ok(_) => render_refusal_envelope(
            &req.root,
            &req.principal,
            req.session_id.as_ref(),
            H3_PAYLOAD_SCHEMA,
            H3_RECEIPT_DOMAIN,
            meter,
            &HydrationError::BoundsExceeded("H3 envelope exceeds 1 MiB ceiling".into()),
        ),
        Err(err) => render_refusal_envelope(
            &req.root,
            &req.principal,
            req.session_id.as_ref(),
            H3_PAYLOAD_SCHEMA,
            H3_RECEIPT_DOMAIN,
            meter,
            &err,
        ),
    }
}

pub(super) fn render_refusal_envelope(
    root: &Path,
    principal: &PrincipalId,
    session_id: Option<&SessionId>,
    payload_schema: &'static str,
    domain: &'static str,
    meter: &Meter,
    error: &HydrationError,
) -> (String, ExitIdentity) {
    let mut enc = CanonicalEncoder::new();
    enc.text(domain);
    enc.text("refusal");
    enc.text(principal.as_str());
    enc.text(error.error_id());
    enc.text(&error.to_string());
    let fingerprint = ContentDigest::sha256(&enc.finish());
    let anchor = LedgerAnchor::genesis("site:hydration-refusal");
    let privacy = privacy_projection_json(
        &anchor,
        "payload-free fail-closed hydration refusal",
        &[],
        &["all-requested-hydration-data"],
    );
    let rendered = build_envelope(EnvelopeParams {
        pins: None,
        principal,
        session_id,
        anchor,
        view: AgentView::Forensic,
        capabilities: Vec::new(),
        privacy_json: privacy,
        outcome: ResponseOutcome::Refused,
        error_id: Some(error.error_id()),
        payload_schema,
        payload_json: "null".to_owned(),
        completeness: Completeness::Partial,
        warnings: vec![error.to_string()],
        budgets_json: meter.summary(None),
        proof_pointers: Vec::new(),
        decision_fingerprint: fingerprint,
        boundary: ExecutionBoundary {
            completed: vec![format!(
                "Hydration refused fail-closed ({}).",
                error.error_id()
            )],
            not_started: vec!["No unmasked or unauthorized data was disclosed.".to_owned()],
            possibly_occurred: Vec::new(),
            preserved_truth: vec!["Deployment root remained strictly read-only.".to_owned()],
            invalidated: Vec::new(),
        },
        created_at_ns: 0,
    });
    match rendered {
        Ok(out) => (out, ExitIdentity::AGENT_REFUSED),
        Err(_) => (
            crate::orient_cmd::execution_diagnostic(
                "query",
                root,
                error.error_id(),
                ExitIdentity::AGENT_REFUSED,
            ),
            ExitIdentity::AGENT_REFUSED,
        ),
    }
}

struct EnvelopeParams<'a> {
    pins: Option<&'a super::ReadPins>,
    principal: &'a PrincipalId,
    session_id: Option<&'a SessionId>,
    anchor: LedgerAnchor,
    view: AgentView,
    capabilities: Vec<String>,
    privacy_json: String,
    outcome: ResponseOutcome,
    error_id: Option<&'static str>,
    payload_schema: &'static str,
    payload_json: String,
    completeness: Completeness,
    warnings: Vec<String>,
    budgets_json: Result<String, HydrationError>,
    proof_pointers: Vec<String>,
    decision_fingerprint: ContentDigest,
    boundary: ExecutionBoundary,
    created_at_ns: i128,
}

fn build_envelope(params: EnvelopeParams<'_>) -> Result<String, HydrationError> {
    let route = MediaRoute::for_payload(params.payload_schema)
        .ok_or_else(|| HydrationError::CustodyFailure("unregistered media projection".into()))?;
    let payload = fss_core::json_input::parse_mcp_reply(&params.payload_json)
        .map_err(|_| HydrationError::CustodyFailure("malformed media projection".into()))?;
    let canonical = crate::json_output::render_canonical_json_value(&payload);
    if canonical.len() != params.payload_json.len() {
        return Err(HydrationError::CustodyFailure(
            "canonical media size disagrees with the quote".into(),
        ));
    }
    let payload_digest = ContentDigest::sha256(canonical.as_bytes());
    let short = params.decision_fingerprint.to_text();
    let hex = short.strip_prefix("sha256:").unwrap_or(&short);
    let envelope = AgentResponseEnvelope::new(
        route.basis(),
        "query",
        format!("request:query:{hex}"),
        1,
        params.principal.as_str(),
        params.session_id.map(|id| id.as_str().to_owned()),
        params.pins.and_then(|p|p.mission.as_ref()).map(|m|m.as_str().to_owned()),
        format!("trace:query:{hex}"),
        params.anchor,
        None,
        params.pins.and_then(|p|p.workspace_revision),
        params.view,
        params.capabilities,
        params.privacy_json,
        params.outcome,
        None,
        Some(ResponseTaskState::None),
        params.error_id.map(ToOwned::to_owned),
        params.payload_schema,
        canonical,
        payload_digest,
        KnowledgeState::Unknown,
        params.completeness,
        params.warnings,
        Vec::new(),
        vec![if params.outcome == ResponseOutcome::Ok {
            "Tokens cover the complete payload at four bytes per token, rounded up. Bytes cover that payload and debited retained reads. Codec units are separate. CPU time and energy are unmeasured.".to_owned()
        } else {
            "No payload delivered. Retained reads remain charged. Refusal counters exclude unfinished codec work, CPU time and energy.".to_owned()
        }],
        params.budgets_json?,
        params.proof_pointers,
        Vec::new(),
        params.decision_fingerprint,
        None,
        None,
        None,
        None,
        if params.outcome == ResponseOutcome::Ok {
            "safe_read_retry"
        } else {
            "operator_action_required"
        },
        if params.outcome == ResponseOutcome::Ok {
            ResponseSafeRetry::YesSameRequest
        } else {
            ResponseSafeRetry::No
        },
        false,
        with_audit_requirement(params.boundary),
        params.created_at_ns,
    )
    .map_err(|_| HydrationError::CustodyFailure("failed to construct response envelope".into()))?;
    envelope.validate().map_err(|_| {
        HydrationError::CustodyFailure("response envelope failed validation".into())
    })?;
    agent_json::response_envelope(&envelope, &[])
        .ok_or_else(|| HydrationError::CustodyFailure("failed to render response envelope".into()))
}
