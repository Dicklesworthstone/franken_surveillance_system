#![forbid(unsafe_code)]
//! Authorized DJI Flip live capture route evaluation & negative-evidence qualification engine
//! (`FSS-095` / `fss-x4a.22.2`; `NEG-001`, `INV-003`, `INV-009`, `INV-019`, `INV-032`).
//!
//! ## Architectural & security contract
//!
//! - **No prohibited shortcuts (`AGENTS.md`, `NEG-001`):** Mobile screen capture, app UI
//!   automation, and undocumented RF/OcuSync wireless interception are ALWAYS classified as
//!   explicit negative evidence (`RejectedProhibitedShortcut` / `RejectedSecurityBoundary`) and
//!   can NEVER be admitted as stable native integrations.
//! - **Recorded baseline (`FSS-094`):** Manual owner flight + bounded post-flight media & SRT
//!   import (`dji_importer.rs`) remains the verified primary baseline (`SupportedBaseline`).
//! - **Authorized controller HDMI-to-UVC capture bridge:** Conditionally admissible ONLY when
//!   paired with a verified hardware UVC capture device (`audio_off_verified == true`, bounded
//!   frame/bandwidth ceilings) AND explicitly marked `telemetry_sidecar_absent = true` (since
//!   clean HDMI out strips SRT GPS/gimbal metadata unless later correlated with `FSS-094`).
//! - **Owner-enabled local RTMP relay:** Strictly scoped to private RFC1918 LAN endpoints with
//!   explicit owner opt-in (`live_sdk_supported = false`); public internet / third-party cloud
//!   relay targets are refused fail-closed (`RejectedOutOfScopeDestination`).
//! - **Zero flight-control or effect authority (`INV-032`):** Every evaluation receipt seals
//!   `live_sdk_supported = false`, `grants_flight_control_authority = false`, and
//!   `grants_effect_authority = false`.

use std::collections::BTreeSet;
use std::fmt;

use fss_core::effect::EffectAuthority;
use fss_core::network_zones::Ipv4AddrPure;
use fss_core::{
    CanonicalEncoder, ContentDigest, KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs,
};

/// Registered digest domain for DJI Flip live capture route evaluation receipts
/// (`SCHEMA-DOMAIN-DJI-LIVE-ROUTE-EVAL-001`).
pub const DJI_LIVE_ROUTE_EVAL_RECEIPT_DOMAIN: &str = "fss.twin.dji_live_route_eval_receipt.v1";

/// Exact capability required to evaluate authorized DJI Flip capture routes.
pub const CAP_DJI_ROUTE_EVAL: &str = "CAP-DJI-ROUTE-EVAL-001";

/// Registered adapter row bound by this evaluation (`ADP-DJI-FLIP-LAB-001`).
pub const ADP_DJI_FLIP_ROW_ID: &str = "ADP-DJI-FLIP-LAB-001";

/// Maximum candidate routes evaluated in a single sealed campaign.
pub const MAX_DJI_ROUTE_CANDIDATES: usize = 32;

/// Maximum latency ceiling (ms) admissible for a live capture route candidate.
pub const MAX_LIVE_ROUTE_LATENCY_MS: u32 = 5_000;

/// Pinned hardware/firmware/controller tuple under evaluation (never `"latest"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DjiFlipHardwareTuple {
    /// Exact aircraft model string (e.g., `"DJI Flip"`).
    pub aircraft_model: String,
    /// Pinned aircraft firmware version string (must not be empty or `"latest"`).
    pub aircraft_firmware: String,
    /// Exact controller model (e.g., `"DJI RC 2"` or `"DJI RC-N3"`).
    pub controller_model: String,
    /// Pinned controller firmware version string.
    pub controller_firmware: String,
    /// Owner-authorized host OS/platform descriptor.
    pub host_platform: String,
}

impl DjiFlipHardwareTuple {
    /// Validate pinned tuple identifiers (refuses empty strings or `"latest"`).
    pub fn validate(&self) -> Result<(), DjiRouteEvalError> {
        for (field, val) in [
            ("aircraft_model", self.aircraft_model.as_str()),
            ("aircraft_firmware", self.aircraft_firmware.as_str()),
            ("controller_model", self.controller_model.as_str()),
            ("controller_firmware", self.controller_firmware.as_str()),
            ("host_platform", self.host_platform.as_str()),
        ] {
            if val.is_empty() || val.len() > 128 {
                return Err(DjiRouteEvalError::InvalidInput(field));
            }
            if val.eq_ignore_ascii_case("latest") {
                return Err(DjiRouteEvalError::UnpinnedVersion);
            }
        }
        Ok(())
    }
}

/// Classification of a candidate DJI Flip capture route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DjiCaptureRouteKind {
    /// Manual flight + SD/storage recorded MP4 & SRT import (`FSS-094` verified baseline).
    RecordedMediaAndSrtImport,
    /// Controller physical HDMI clean-out into a hardware UVC capture dongle (`FSS-038`/`039`).
    ControllerHdmiToUvcBridge {
        /// SHA-256 digest of the verified `FSS-039` UVC negotiation receipt (if bound).
        uvc_negotiation_digest: Option<ContentDigest>,
        /// Whether `INV-008` hard audio-off is verified on the UVC capture bridge.
        audio_off_verified: bool,
        /// Measured end-to-end glass-to-host latency in milliseconds.
        measured_latency_ms: u32,
        /// Whether owner explicitly acknowledged HDMI strips per-frame SRT GPS/gimbal sidecar.
        hdmi_telemetry_absence_acknowledged: bool,
    },
    /// Owner-enabled local RTMP live push to an isolated RFC1918 receiver on the owner's LAN.
    OwnerLocalRtmpRelay {
        /// Target IPv4 receiver address (MUST be private RFC1918 or loopback; public refused!).
        receiver_ipv4: Ipv4AddrPure,
        /// Target TCP port (1..=65535).
        receiver_port: u16,
        /// Whether raw source byte custody (`INV-003`) is retained prior to decode.
        retains_raw_source_bytes: bool,
        /// Measured end-to-end latency in milliseconds.
        measured_latency_ms: u32,
    },
    /// PROHIBITED SHORTCUT (`AGENTS.md`): mobile screen capture / ADB scrcpy / app UI automation.
    MobileScreenCaptureOrAppAutomation,
    /// SECURITY BOUNDARY VIOLATION: undocumented RF/OcuSync interception or proprietary firmware bypass.
    UndocumentedWirelessInterception,
}

impl DjiCaptureRouteKind {
    /// Canonical stable wire tag.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::RecordedMediaAndSrtImport => 1,
            Self::ControllerHdmiToUvcBridge { .. } => 2,
            Self::OwnerLocalRtmpRelay { .. } => 3,
            Self::MobileScreenCaptureOrAppAutomation => 4,
            Self::UndocumentedWirelessInterception => 5,
        }
    }
}

/// One candidate route submitted for bounded evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DjiRouteCandidate {
    /// Stable candidate identifier (e.g., `"route:dji-flip-hdmi-uvc-01"`).
    pub route_id: String,
    /// Candidate capture route specification.
    pub kind: DjiCaptureRouteKind,
    /// Whether the operator explicitly owns and authorizes testing this route.
    pub owner_authorized: bool,
}

/// Typed admission verdict for a single DJI Flip capture route (`INV-009`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DjiRouteVerdict {
    /// Verified primary baseline backed by `FSS-094` recorded media/SRT custody.
    SupportedBaseline,
    /// Conditionally admissible via hardware UVC bridge (explicitly lacks live SRT telemetry).
    ConditionallyAdmissibleViaUvc,
    /// Experimental owner-LAN RTMP path requiring explicit isolated lab qualification (`GATE-100`).
    ExperimentalLocalLanOnly,
    /// Refused fail-closed: prohibited shortcut per `AGENTS.md` / `NEG-001`.
    RejectedProhibitedShortcut,
    /// Refused fail-closed: security boundary violation (interception / unauthorized access).
    RejectedSecurityBoundary,
    /// Refused fail-closed: missing prerequisite (UVC receipt, audio-off, raw custody, private LAN, or owner auth).
    RejectedPrerequisiteUnmet,
}

impl DjiRouteVerdict {
    /// Canonical stable wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SupportedBaseline => 1,
            Self::ConditionallyAdmissibleViaUvc => 2,
            Self::ExperimentalLocalLanOnly => 3,
            Self::RejectedProhibitedShortcut => 4,
            Self::RejectedSecurityBoundary => 5,
            Self::RejectedPrerequisiteUnmet => 6,
        }
    }
}

/// Explicit negative-evidence record for any rejected or degraded route (`NEG-001`, `INV-009`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteNegativeEvidence {
    /// Candidate route identifier.
    pub route_id: String,
    /// Machine-readable reason code.
    pub reason_code: String,
    /// Explicit revival condition (or `"never_revivable_prohibited_by_constitution"`).
    pub revival_condition: String,
}

/// Evaluated result for one candidate capture route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluatedDjiRoute {
    /// Stable candidate identifier.
    pub route_id: String,
    /// Route kind tag.
    pub route_kind_tag: u8,
    /// Explicit typed verdict.
    pub verdict: DjiRouteVerdict,
    /// Orthogonal epistemic status (`Known` for verified baseline/constitutional refusals,
    /// `Estimated` for conditional/experimental routes pending `GATE-100` hardware bench soak).
    pub knowledge_state: KnowledgeState,
    /// Whether live per-frame GPS/gimbal telemetry sidecar is absent on this route.
    pub telemetry_sidecar_absent: bool,
    /// Human-readable bounded finding & safe guidance.
    pub guidance: String,
    /// Optional durable negative-evidence entry when rejected or degraded.
    pub negative_evidence: Option<RouteNegativeEvidence>,
}

/// Tamper-evident sealed receipt for a DJI Flip live capture route evaluation campaign (`FSS-095`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DjiLiveRouteEvaluationReceipt {
    /// Registered schema domain (`fss.twin.dji_live_route_eval_receipt.v1`).
    pub domain: String,
    /// Registered adapter row (`ADP-DJI-FLIP-LAB-001`).
    pub adapter_row_id: String,
    /// Governing policy generation.
    pub policy_generation: u64,
    /// Principal who executed the evaluation.
    pub principal: String,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Pinned DJI Flip + controller + host tuple.
    pub hardware_tuple: DjiFlipHardwareTuple,
    /// Whether evaluation was cooperatively cancelled prior to completion.
    pub cancelled: bool,
    /// Canonically sorted per-route verdicts.
    pub routes: Vec<EvaluatedDjiRoute>,
    /// Durable negative-evidence records extracted from rejected/unsupported candidates.
    pub negative_evidence: Vec<RouteNegativeEvidence>,
    /// Always `ProvenanceClass::Derived`.
    pub provenance: ProvenanceClass,
    /// Always `false` (`NEG-001`: no DJI official Flip live SDK is claimed).
    pub live_sdk_supported: bool,
    /// Always `false` (`INV-032`: FSS never claims flight control authority).
    pub grants_flight_control_authority: bool,
    /// Always `false` (evaluation never grants effect or live-activation authority).
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 receipt digest.
    pub receipt_digest: ContentDigest,
}

impl DjiLiveRouteEvaluationReceipt {
    /// Independently re-compute canonical digest and check non-negotiable invariants.
    pub fn verify(&self) -> Result<(), DjiRouteEvalError> {
        if self.domain != DJI_LIVE_ROUTE_EVAL_RECEIPT_DOMAIN
            || self.adapter_row_id != ADP_DJI_FLIP_ROW_ID
            || self.live_sdk_supported
            || self.grants_flight_control_authority
            || self.grants_effect_authority
            || self.provenance != ProvenanceClass::Derived
        {
            return Err(DjiRouteEvalError::ReceiptTampered);
        }
        let expected = compute_eval_receipt_digest(self);
        if expected != self.receipt_digest {
            return Err(DjiRouteEvalError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Fail-closed errors raised by DJI Flip live route evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DjiRouteEvalError {
    /// Caller lacked exact `CAP-DJI-ROUTE-EVAL-001` capability.
    Unauthorized(&'static str),
    /// Stale or zero policy generation refused fail-closed.
    StaleGeneration,
    /// Hardware/firmware version used forbidden `"latest"` placeholder.
    UnpinnedVersion,
    /// Invalid or duplicate caller input.
    InvalidInput(&'static str),
    /// Candidate ceiling exceeded.
    LimitExceeded,
    /// Critical host resource pressure refused evaluation.
    ResourcePressureRefused,
    /// Receipt verification detected tampering or invariant violation.
    ReceiptTampered,
}

impl fmt::Display for DjiRouteEvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(m) => write!(f, "unauthorized DJI route evaluation: {m}"),
            Self::StaleGeneration => write!(f, "stale or zero policy generation"),
            Self::UnpinnedVersion => {
                write!(f, "unpinned 'latest' hardware/firmware version refused")
            }
            Self::InvalidInput(m) => write!(f, "invalid DJI route input: {m}"),
            Self::LimitExceeded => write!(f, "DJI route candidate ceiling exceeded"),
            Self::ResourcePressureRefused => {
                write!(f, "critical resource pressure refused evaluation")
            }
            Self::ReceiptTampered => write!(f, "DJI live route evaluation receipt tampered"),
        }
    }
}

impl std::error::Error for DjiRouteEvalError {}

fn is_private_lan_or_loopback(ip: Ipv4AddrPure) -> bool {
    let [a, b, _, _] = ip.0;
    a == 10 || a == 127 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Evaluate a bounded set of candidate DJI Flip live/recorded capture routes under explicit
/// capability authority, pinned hardware/firmware tuple, and `NEG-001`/`INV-009` discipline.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_dji_flip_capture_routes(
    tuple: &DjiFlipHardwareTuple,
    candidates: &[DjiRouteCandidate],
    active_policy_generation: u64,
    authority: &EffectAuthority,
    evaluated_at: TimestampNs,
    pressure: ResourcePressure,
    cancelled: bool,
) -> Result<DjiLiveRouteEvaluationReceipt, DjiRouteEvalError> {
    if active_policy_generation == 0 {
        return Err(DjiRouteEvalError::StaleGeneration);
    }
    if authority.capability != CAP_DJI_ROUTE_EVAL {
        return Err(DjiRouteEvalError::Unauthorized(
            "requires CAP-DJI-ROUTE-EVAL-001",
        ));
    }
    if authority.lease_fence != Some(active_policy_generation) {
        return Err(DjiRouteEvalError::StaleGeneration);
    }
    if pressure == ResourcePressure::Critical {
        return Err(DjiRouteEvalError::ResourcePressureRefused);
    }
    tuple.validate()?;
    if candidates.is_empty() {
        return Err(DjiRouteEvalError::InvalidInput(
            "candidates cannot be empty",
        ));
    }
    if candidates.len() > MAX_DJI_ROUTE_CANDIDATES {
        return Err(DjiRouteEvalError::LimitExceeded);
    }

    let mut sorted: Vec<&DjiRouteCandidate> = candidates.iter().collect();
    sorted.sort_by(|a, b| a.route_id.cmp(&b.route_id));
    let mut seen = BTreeSet::new();
    for c in &sorted {
        if c.route_id.is_empty() || c.route_id.len() > 128 || !seen.insert(c.route_id.as_str()) {
            return Err(DjiRouteEvalError::InvalidInput(
                "empty or duplicate route_id",
            ));
        }
    }

    let mut evaluated = Vec::with_capacity(sorted.len());
    let mut neg_entries = Vec::new();

    if !cancelled {
        for c in &sorted {
            let ev = evaluate_one_candidate(c);
            if let Some(neg) = &ev.negative_evidence {
                neg_entries.push(neg.clone());
            }
            evaluated.push(ev);
        }
    }

    let mut receipt = DjiLiveRouteEvaluationReceipt {
        domain: DJI_LIVE_ROUTE_EVAL_RECEIPT_DOMAIN.to_owned(),
        adapter_row_id: ADP_DJI_FLIP_ROW_ID.to_owned(),
        policy_generation: active_policy_generation,
        principal: authority.principal.clone(),
        evaluated_at,
        hardware_tuple: tuple.clone(),
        cancelled,
        routes: evaluated,
        negative_evidence: neg_entries,
        provenance: ProvenanceClass::Derived,
        live_sdk_supported: false,
        grants_flight_control_authority: false,
        grants_effect_authority: false,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_eval_receipt_digest(&receipt);
    Ok(receipt)
}

fn evaluate_one_candidate(c: &DjiRouteCandidate) -> EvaluatedDjiRoute {
    if !c.owner_authorized {
        let neg = RouteNegativeEvidence {
            route_id: c.route_id.clone(),
            reason_code: "ERR-OWNER-AUTHORIZATION-MISSING".to_owned(),
            revival_condition: "Obtain explicit owner authorization for the exact device tuple."
                .to_owned(),
        };
        return EvaluatedDjiRoute {
            route_id: c.route_id.clone(),
            route_kind_tag: c.kind.tag(),
            verdict: DjiRouteVerdict::RejectedSecurityBoundary,
            knowledge_state: KnowledgeState::Known,
            telemetry_sidecar_absent: true,
            guidance: "Refused fail-closed: route lacks explicit owner authorization.".to_owned(),
            negative_evidence: Some(neg),
        };
    }

    match &c.kind {
        DjiCaptureRouteKind::RecordedMediaAndSrtImport => EvaluatedDjiRoute {
            route_id: c.route_id.clone(),
            route_kind_tag: c.kind.tag(),
            verdict: DjiRouteVerdict::SupportedBaseline,
            knowledge_state: KnowledgeState::Known,
            telemetry_sidecar_absent: false,
            guidance: "Verified primary baseline via FSS-094 recorded media & SRT importer; offline custody only, no live SDK claim.".to_owned(),
            negative_evidence: None,
        },
        DjiCaptureRouteKind::MobileScreenCaptureOrAppAutomation => {
            let neg = RouteNegativeEvidence {
                route_id: c.route_id.clone(),
                reason_code: "NEG-001-PROHIBITED-MOBILE-SCREEN-AUTOMATION".to_owned(),
                revival_condition: "never_revivable_prohibited_by_constitution".to_owned(),
            };
            EvaluatedDjiRoute {
                route_id: c.route_id.clone(),
                route_kind_tag: c.kind.tag(),
                verdict: DjiRouteVerdict::RejectedProhibitedShortcut,
                knowledge_state: KnowledgeState::Known,
                telemetry_sidecar_absent: true,
                guidance: "Refused fail-closed: AGENTS.md prohibits presenting mobile screen capture or app automation as a native integration.".to_owned(),
                negative_evidence: Some(neg),
            }
        }
        DjiCaptureRouteKind::UndocumentedWirelessInterception => {
            let neg = RouteNegativeEvidence {
                route_id: c.route_id.clone(),
                reason_code: "NEG-001-SECURITY-BOUNDARY-RF-INTERCEPTION".to_owned(),
                revival_condition: "never_revivable_prohibited_by_security_boundary".to_owned(),
            };
            EvaluatedDjiRoute {
                route_id: c.route_id.clone(),
                route_kind_tag: c.kind.tag(),
                verdict: DjiRouteVerdict::RejectedSecurityBoundary,
                knowledge_state: KnowledgeState::Known,
                telemetry_sidecar_absent: true,
                guidance: "Refused fail-closed: undocumented wireless interception or firmware evasion violates the security boundary.".to_owned(),
                negative_evidence: Some(neg),
            }
        }
        DjiCaptureRouteKind::ControllerHdmiToUvcBridge {
            uvc_negotiation_digest,
            audio_off_verified,
            measured_latency_ms,
            hdmi_telemetry_absence_acknowledged,
        } => {
            let mut missing = Vec::new();
            if uvc_negotiation_digest.is_none() {
                missing.push("verified_fss039_uvc_negotiation_receipt");
            }
            if !*audio_off_verified {
                missing.push("inv008_audio_off_verified");
            }
            if !*hdmi_telemetry_absence_acknowledged {
                missing.push("explicit_hdmi_telemetry_absence_acknowledgement");
            }
            if *measured_latency_ms == 0 || *measured_latency_ms > MAX_LIVE_ROUTE_LATENCY_MS {
                missing.push("bounded_latency_measurement");
            }
            if !missing.is_empty() {
                let neg = RouteNegativeEvidence {
                    route_id: c.route_id.clone(),
                    reason_code: format!("ERR-HDMI-UVC-PREREQUISITE:{}", missing.join("+")),
                    revival_condition:
                        "Bind verified FSS-039 UVC receipt, INV-008 audio_off=true, bounded latency, and explicit HDMI SRT-absence acknowledgement."
                            .to_owned(),
                };
                return EvaluatedDjiRoute {
                    route_id: c.route_id.clone(),
                    route_kind_tag: c.kind.tag(),
                    verdict: DjiRouteVerdict::RejectedPrerequisiteUnmet,
                    knowledge_state: KnowledgeState::Known,
                    telemetry_sidecar_absent: true,
                    guidance: format!(
                        "HDMI-to-UVC route refused pending prerequisites: {}.",
                        missing.join(", ")
                    ),
                    negative_evidence: Some(neg),
                };
            }
            EvaluatedDjiRoute {
                route_id: c.route_id.clone(),
                route_kind_tag: c.kind.tag(),
                verdict: DjiRouteVerdict::ConditionallyAdmissibleViaUvc,
                knowledge_state: KnowledgeState::Estimated,
                telemetry_sidecar_absent: true,
                guidance: "Conditionally admissible via verified hardware UVC bridge (INV-008 audio off); HDMI clean feed carries NO SRT telemetry—correlate post-flight with FSS-094 before metric twin promotion.".to_owned(),
                negative_evidence: None,
            }
        }
        DjiCaptureRouteKind::OwnerLocalRtmpRelay {
            receiver_ipv4,
            receiver_port,
            retains_raw_source_bytes,
            measured_latency_ms,
        } => {
            if !is_private_lan_or_loopback(*receiver_ipv4) {
                let neg = RouteNegativeEvidence {
                    route_id: c.route_id.clone(),
                    reason_code: "ERR-RTMP-PUBLIC-DESTINATION-FORBIDDEN".to_owned(),
                    revival_condition:
                        "Restrict owner RTMP push target strictly to private RFC1918 LAN or loopback receiver."
                            .to_owned(),
                };
                return EvaluatedDjiRoute {
                    route_id: c.route_id.clone(),
                    route_kind_tag: c.kind.tag(),
                    verdict: DjiRouteVerdict::RejectedSecurityBoundary,
                    knowledge_state: KnowledgeState::Known,
                    telemetry_sidecar_absent: true,
                    guidance: "Refused fail-closed: public/cloud RTMP destination outside owner LAN is forbidden.".to_owned(),
                    negative_evidence: Some(neg),
                };
            }
            if *receiver_port == 0
                || !*retains_raw_source_bytes
                || *measured_latency_ms == 0
                || *measured_latency_ms > MAX_LIVE_ROUTE_LATENCY_MS
            {
                let neg = RouteNegativeEvidence {
                    route_id: c.route_id.clone(),
                    reason_code: "ERR-RTMP-CUSTODY-OR-LATENCY-UNMET".to_owned(),
                    revival_condition:
                        "Enable pre-decode raw source retention (INV-003), nonzero local port, and bounded latency <= 5000ms."
                            .to_owned(),
                };
                return EvaluatedDjiRoute {
                    route_id: c.route_id.clone(),
                    route_kind_tag: c.kind.tag(),
                    verdict: DjiRouteVerdict::RejectedPrerequisiteUnmet,
                    knowledge_state: KnowledgeState::Known,
                    telemetry_sidecar_absent: true,
                    guidance: "Local RTMP relay refused: requires INV-003 raw byte retention and bounded latency.".to_owned(),
                    negative_evidence: Some(neg),
                };
            }
            EvaluatedDjiRoute {
                route_id: c.route_id.clone(),
                route_kind_tag: c.kind.tag(),
                verdict: DjiRouteVerdict::ExperimentalLocalLanOnly,
                knowledge_state: KnowledgeState::Estimated,
                telemetry_sidecar_absent: true,
                guidance: "Experimental owner-LAN RTMP relay admitted for isolated lab evaluation only (GATE-100 required before promotion; no live SDK or telemetry sidecar claimed).".to_owned(),
                negative_evidence: None,
            }
        }
    }
}

fn compute_eval_receipt_digest(r: &DjiLiveRouteEvaluationReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(DJI_LIVE_ROUTE_EVAL_RECEIPT_DOMAIN);
    e.text(&r.adapter_row_id);
    e.u64(r.policy_generation);
    e.text(&r.principal);
    e.i128(r.evaluated_at.0);
    e.text(&r.hardware_tuple.aircraft_model);
    e.text(&r.hardware_tuple.aircraft_firmware);
    e.text(&r.hardware_tuple.controller_model);
    e.text(&r.hardware_tuple.controller_firmware);
    e.text(&r.hardware_tuple.host_platform);
    e.bool(r.cancelled);
    e.u64(r.routes.len() as u64);
    for rt in &r.routes {
        e.text(&rt.route_id);
        e.u8(rt.route_kind_tag);
        e.u8(rt.verdict.tag());
        e.bool(rt.telemetry_sidecar_absent);
        e.text(&rt.guidance);
    }
    e.u64(r.negative_evidence.len() as u64);
    for neg in &r.negative_evidence {
        e.text(&neg.route_id);
        e.text(&neg.reason_code);
        e.text(&neg.revival_condition);
    }
    e.bool(r.live_sdk_supported);
    e.bool(r.grants_flight_control_authority);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}
