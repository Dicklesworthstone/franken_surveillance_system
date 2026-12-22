#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Scenario-level qualification contract for `PRIVACY-FAMILIARITY-001` (`fss-x4a.16.11`):
//! anonymous household familiarity without mandatory biometric identity.
//!
//! Exercises resident-trash vs crawling-person vs raccoon/uncorroborated-presence separation,
//! guest/worker bounded TTL expiry, unusual resident route (device-only insufficient),
//! lost/stolen trusted-device contradiction, forced-entry threat override, expired short-TTL
//! appearance association, and cross-property isolation.

use std::error::Error;

use fss_core::familiarity::{
    AssertedCoverage, AssertedRisk, FamiliarityBasis, FamiliarityContext, FamiliarityDisposition,
    FamiliarityError, FamiliaritySignal, MAX_APPEARANCE_LIFETIME_NS, SignalKind, SignalValidity,
    assess_familiarity,
};
use fss_core::{
    CaptureInterval, ContentDigest, DecisionPath, EventEvidence, EventHypothesis, EventId,
    EventKind, EventState, EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval, TimestampNs,
};

type TestResult = Result<(), Box<dyn Error>>;

fn digest(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn base_event(id: &str, kind: EventKind) -> Result<EventHypothesis, Box<dyn Error>> {
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.into(),
        event_id: EventId::parse(id)?,
        revision: 1,
        supersedes: None,
        state: EventState::Indeterminate,
        kind,
        interval: CaptureInterval::new(TimestampNs(1_000), TimestampNs(2_000))?,
        uncertainty_reason: Some("activity and identity unresolved".into()),
        zone_ids: vec!["zone:driveway".into()],
        track_ids: vec!["track:anon-1".into()],
        probability: ProbabilityInterval::with_calibration(0.15, 0.85, digest("cal:v1"))?,
        evidence: vec![EventEvidence {
            digest: digest("ev:frame-sequence"),
            class: EvidenceClass::Derived,
            failure_domain: "camera:driveway".into(),
            supports: false,
            relation: EvidenceEdgeRelation::DerivedFrom,
            capsule_digest: Some(digest("cap:driveway-1")),
            identity_digest: Some(digest("sensor:driveway")),
        }],
        model_receipts: vec![digest("model:reid-ephemeral-v1")],
        decision_path: DecisionPath {
            policy_generation: digest("policy:home-v1"),
            fingerprint: digest("decision:native-v1"),
            abstained: true,
            abstention_reason: Some("unverified_actor".into()),
        },
    };
    event.validate()?;
    Ok(event)
}

fn make_signal(
    label: &str,
    kind: SignalKind,
    domains: &[&str],
    valid_from_ns: i128,
    expires_at_ns: i128,
) -> FamiliaritySignal {
    FamiliaritySignal {
        evidence_digest: digest(label),
        source_generation: digest("gen:signal-v1"),
        kind,
        supports: true,
        failure_domains: domains.iter().map(|d| (*d).to_owned()).collect(),
        valid_from_ns: TimestampNs(valid_from_ns),
        expires_at_ns: TimestampNs(expires_at_ns),
        revoked: false,
        opted_in: matches!(kind, SignalKind::TrustedDevice | SignalKind::Appearance),
        model_receipt: (kind == SignalKind::Appearance)
            .then(|| digest("model:reid-ephemeral-v1")),
    }
}

fn base_context(event: &EventHypothesis, signals: Vec<FamiliaritySignal>) -> FamiliarityContext {
    FamiliarityContext {
        site_lineage: "site:maple-residence".into(),
        authority_root: digest("authority:maple-head"),
        privacy_scope: "privacy:household-local".into(),
        event_id: event.event_id.clone(),
        event_revision_digest: event.revision_digest(),
        event_policy_generation: event.decision_path.policy_generation,
        coverage: AssertedCoverage::Complete,
        threat_actions: AssertedRisk::Clear,
        sensor_integrity: AssertedRisk::Clear,
        high_consequence: false,
        signals,
    }
}

fn base_basis(at_ns: i128) -> FamiliarityBasis<'static> {
    FamiliarityBasis {
        site_lineage: "site:maple-residence",
        authority_root: digest("authority:maple-head"),
        privacy_scope: "privacy:household-local",
        at_ns: TimestampNs(at_ns),
    }
}

#[test]
fn resident_trash_versus_crawling_person_and_raccoon_preserves_identity_unresolved() -> TestResult {
    // 1. Benign resident taking out trash: authorized door exit + driveway path continuity +
    //    evening routine -> PossibleFamiliarActivity with identity explicitly unresolved and
    //    original event/alert policy untouched.
    let trash_event = base_event("event:resident-trash", EventKind::Unclassified)?;
    let trash_before = trash_event.revision_digest();
    let trash_ctx = base_context(
        &trash_event,
        vec![
            make_signal(
                "sig:side-door-unlock",
                SignalKind::AuthorizedDoor,
                &["door:side"],
                0,
                10_000,
            ),
            make_signal(
                "sig:driveway-path",
                SignalKind::PathContinuity,
                &["camera:driveway"],
                0,
                10_000,
            ),
            make_signal(
                "sig:trash-night-routine",
                SignalKind::Routine,
                &["routine:tuesday-bin"],
                0,
                10_000,
            ),
        ],
    );
    let trash_advice = assess_familiarity(&trash_event, &trash_ctx, base_basis(2_000))?;
    assert_eq!(
        trash_advice.disposition,
        FamiliarityDisposition::PossibleFamiliarActivity
    );
    assert!(trash_advice.unknowns.contains(&"identity_unresolved"));
    assert!(trash_advice.unknowns.contains(&"coverage_not_certified"));
    assert_eq!(trash_event.revision_digest(), trash_before);

    // 2. Crawling person (`CovertApproach`) with the exact same benign signals -> ThreatOverride!
    let crawl_event = base_event("event:crawling-person", EventKind::CovertApproach)?;
    let crawl_ctx = base_context(&crawl_event, trash_ctx.signals.clone());
    let crawl_advice = assess_familiarity(&crawl_event, &crawl_ctx, base_basis(2_000))?;
    assert_eq!(
        crawl_advice.disposition,
        FamiliarityDisposition::ThreatOverride
    );
    assert!(
        crawl_advice
            .blockers
            .contains(&"threat_or_high_consequence_evidence")
    );
    assert!(crawl_advice.unknowns.contains(&"identity_unresolved"));

    // 3. Raccoon / wildlife / uncorroborated yard movement: routine-time signal + short
    //    appearance similarity ONLY (no authorized door / path continuity) -> InsufficientContext!
    let raccoon_event = base_event("event:raccoon-driveway", EventKind::Unclassified)?;
    let raccoon_ctx = base_context(
        &raccoon_event,
        vec![
            make_signal(
                "sig:night-routine",
                SignalKind::Routine,
                &["routine:night"],
                0,
                10_000,
            ),
            make_signal(
                "sig:short-appearance",
                SignalKind::Appearance,
                &["camera:driveway"],
                0,
                10_000,
            ),
        ],
    );
    let raccoon_advice = assess_familiarity(&raccoon_event, &raccoon_ctx, base_basis(2_000))?;
    assert_eq!(
        raccoon_advice.disposition,
        FamiliarityDisposition::InsufficientContext
    );
    assert!(raccoon_advice.unknowns.contains(&"identity_unresolved"));
    Ok(())
}

#[test]
fn guest_worker_mode_expires_cleanly_and_never_forms_permanent_whitelist() -> TestResult {
    let event = base_event("event:plumber-visit", EventKind::Unclassified)?;
    let ctx = base_context(
        &event,
        vec![
            make_signal(
                "sig:guest-confirmation",
                SignalKind::OperatorConfirmation,
                &["operator:guest-window"],
                0,
                5_000,
            ),
            make_signal(
                "sig:front-path",
                SignalKind::PathContinuity,
                &["camera:front"],
                0,
                20_000,
            ),
        ],
    );

    // During bounded guest window: PossibleFamiliarActivity with finite valid_until_ns.
    let active = assess_familiarity(&event, &ctx, base_basis(2_000))?;
    assert_eq!(
        active.disposition,
        FamiliarityDisposition::PossibleFamiliarActivity
    );
    assert_eq!(active.valid_until_ns, Some(TimestampNs(5_000)));
    assert!(active.unknowns.contains(&"identity_unresolved"));

    // After guest confirmation expires: operator confirmation becomes Expired -> InsufficientContext!
    let expired = assess_familiarity(&event, &ctx, base_basis(5_000))?;
    assert_eq!(
        expired.disposition,
        FamiliarityDisposition::InsufficientContext
    );
    assert!(expired.signals.iter().any(|row| {
        row.signal.kind == SignalKind::OperatorConfirmation
            && row.validity == SignalValidity::Expired
    }));
    Ok(())
}

#[test]
fn unusual_resident_route_stolen_device_forced_entry_expired_appearance_and_cross_property_fail_safe()
-> TestResult {
    let event = base_event("event:side-fence-entry", EventKind::Unclassified)?;

    // 1. Unusual resident route: opted-in trusted device + routine, but NO authorized door or
    //    path continuity -> InsufficientContext (never auto-whitelisted by phone presence).
    let unusual_ctx = base_context(
        &event,
        vec![
            make_signal(
                "sig:resident-phone",
                SignalKind::TrustedDevice,
                &["ble:phone-1"],
                0,
                10_000,
            ),
            make_signal(
                "sig:evening-routine",
                SignalKind::Routine,
                &["routine:evening"],
                0,
                10_000,
            ),
        ],
    );
    assert_eq!(
        assess_familiarity(&event, &unusual_ctx, base_basis(2_000))?.disposition,
        FamiliarityDisposition::InsufficientContext
    );

    // 2. Lost/stolen trusted device reported as contrary signal overrides door + path continuity!
    let mut stolen = make_signal(
        "sig:stolen-phone-alert",
        SignalKind::TrustedDevice,
        &["operator:lost-device"],
        0,
        10_000,
    );
    stolen.supports = false;
    let stolen_ctx = base_context(
        &event,
        vec![
            make_signal(
                "sig:door-unlock",
                SignalKind::AuthorizedDoor,
                &["door:front"],
                0,
                10_000,
            ),
            make_signal(
                "sig:front-path",
                SignalKind::PathContinuity,
                &["camera:front"],
                0,
                10_000,
            ),
            stolen,
        ],
    );
    let stolen_advice = assess_familiarity(&event, &stolen_ctx, base_basis(2_000))?;
    assert_eq!(
        stolen_advice.disposition,
        FamiliarityDisposition::Conflicted
    );
    assert!(stolen_advice.blockers.contains(&"unresolved_contradiction"));

    // 3. Forced-entry / threat-action cues override all benign signals -> ThreatOverride.
    let mut forced_ctx = base_context(
        &event,
        vec![
            make_signal(
                "sig:door-unlock",
                SignalKind::AuthorizedDoor,
                &["door:front"],
                0,
                10_000,
            ),
            make_signal(
                "sig:front-path",
                SignalKind::PathContinuity,
                &["camera:front"],
                0,
                10_000,
            ),
        ],
    );
    forced_ctx.threat_actions = AssertedRisk::Present;
    assert_eq!(
        assess_familiarity(&event, &forced_ctx, base_basis(2_000))?.disposition,
        FamiliarityDisposition::ThreatOverride
    );

    // 4. Short-lived appearance embedding exceeding MAX_APPEARANCE_LIFETIME_NS is refused fail-closed.
    let mut long_appearance = make_signal(
        "sig:long-appearance",
        SignalKind::Appearance,
        &["camera:front"],
        0,
        MAX_APPEARANCE_LIFETIME_NS + 1,
    );
    long_appearance.opted_in = true;
    let appearance_ctx = base_context(&event, vec![long_appearance]);
    assert!(matches!(
        assess_familiarity(&event, &appearance_ctx, base_basis(2_000)),
        Err(FamiliarityError::Malformed(_))
    ));

    // 5. Cross-property context query is refused with ScopeMismatch (zero cross-property linkage).
    let mut other_property = base_basis(2_000);
    other_property.site_lineage = "site:neighbor-residence";
    assert_eq!(
        assess_familiarity(&event, &unusual_ctx, other_property),
        Err(FamiliarityError::ScopeMismatch)
    );
    Ok(())
}
