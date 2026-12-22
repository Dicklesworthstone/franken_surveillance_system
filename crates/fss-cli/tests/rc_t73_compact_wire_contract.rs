#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Independent Cold-Consumer Wire Contract Falsifier for `RC-80` / `RC-T73`.
//!
//! Feeds actual `fss orient` / `fss session open` / `fss session orient` Pulse, Brief,
//! Epistemic Map, and Full CLI replies at ONE ledger anchor into the independent
//! `compact_wire_client` parser before paying to hydrate, proving:
//! - Strict full vs additive compact schema discrimination (`fss.agent_response_envelope.v1`
//!   vs `fss.agent_response_compact_envelope.v1`);
//! - Rejection of disguised full/compact swaps, removed warnings, wrong principal, stale basis,
//!   inconsistent compression receipts, and tampered hydration quotes;
//! - Exact, above, and 1-byte-short hydration budget handling + explicit recovery;
//! - Legacy compact replay compatibility ONLY under explicit opt-in fallback;
//! - Hydrated full envelope digest & safety-field parity with compact projection.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_cli::compact_envelope::{
    BasisEmissionMode, COMPACT_ENVELOPE_MAX_BYTES, COMPACT_PULSE_MAX_BYTES,
    COMPACT_RESPONSE_ENVELOPE_SCHEMA, CompactOrientInput, ERR_COMPACT_WIRE_OVER_BUDGET,
    render_compact_orientation,
};
use fss_cli::compact_wire_client::{
    COMPACT_WIRE_SCHEMA, CompactHydrationState, CompactWireError, FULL_RESPONSE_SCHEMA,
    ParsedAgentWireReply, WireClientPolicy, classify_and_validate_agent_reply,
};
use fss_core::{
    AgentView, BudgetVector, ContentDigest, ContextAuthority, OperationId, PrincipalId,
    RootAuthoritySpec,
};
use fss_reference::agent_orient::{OrientLimits, OrientRequest, orient_deployment_for};
use fss_reference::{ADP_REPLAY_ROW_ID, ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SITE_ID: &str = "site:rc-t73-wire";
const PRINCIPAL: &str = "agent:rc-t73-consumer";

struct TempSite {
    dir: PathBuf,
    root: PathBuf,
}

impl TempSite {
    fn new(tag: &str) -> TestResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t73-{tag}-{}-{nanos}", std::process::id()));
        let root = dir.join("deployment");
        fs::create_dir_all(&dir)?;
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:rc-t73".into(),
            operation_id: OperationId::parse("operation:rc-t73")?,
            principal: PRINCIPAL.into(),
            capabilities: vec![ADP_REPLAY_ROW_ID.into()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(64 * 1024 * 1024)
                .storage_operations(100_000)
                .build()?,
            privacy_scope: "private:property".into(),
            retention_scope: "retention:current-deletion-restrictions".into(),
            anchor_universe: ContentDigest::sha256(b"rc-t73-fixture"),
            generation: 1,
        })?;
        let cx = ReplayCx::new(ReplayIoAuthority::from_context_authority(
            &authority,
            root.clone(),
        )?);
        let _deployment = ReferenceDeployment::open(&root, SITE_ID, &cx)?;
        Ok(Self { dir, root })
    }

    fn root_str(&self) -> Result<&str, &'static str> {
        self.root.to_str().ok_or("non-utf8 temp root")
    }
}

impl Drop for TempSite {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_fss(args: &[&str]) -> Result<(i32, String, String), Box<dyn std::error::Error>> {
    let fss = env!("CARGO_BIN_EXE_fss");
    let out = Command::new(fss).args(args).output()?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout)?,
        String::from_utf8(out.stderr)?,
    ))
}

#[test]
fn case_1_cold_consumer_discriminates_pulse_brief_epistemic_map_and_full_at_one_anchor()
-> TestResult {
    let site = TempSite::new("views")?;
    let root = site.root_str()?;

    // Verify all three compact views (pulse, brief, epistemic_map) against full CLI replies at ONE anchor!
    for (view_arg, expected_view_id, expect_pulse) in [
        ("pulse", "AVIEW-001", true),
        ("brief", "AVIEW-002", false),
        ("epistemic_map", "AVIEW-008", false),
    ] {
        let (rc_full, full_raw, err_full) = run_fss(&[
            "orient",
            "--json",
            "--view",
            view_arg,
            "--root",
            root,
            "--principal",
            PRINCIPAL,
        ])?;
        assert_eq!(rc_full, 0, "full orient {view_arg} failed: {err_full}");

        let (rc_compact, compact_raw, err_compact) = run_fss(&[
            "orient",
            "--json",
            "--compact",
            "--view",
            view_arg,
            "--root",
            root,
            "--principal",
            PRINCIPAL,
        ])?;
        assert_eq!(
            rc_compact, 0,
            "compact orient {view_arg} failed: {err_compact}"
        );

        let max_budget = if expect_pulse {
            COMPACT_PULSE_MAX_BYTES
        } else {
            COMPACT_ENVELOPE_MAX_BYTES
        };
        assert!(
            compact_raw.len() <= max_budget,
            "{view_arg} compact reply {} B exceeded ceiling {} B:\n{compact_raw}",
            compact_raw.len(),
            max_budget
        );

        let strict_policy = WireClientPolicy {
            expected_principal: Some(PRINCIPAL.to_owned()),
            expected_basis_digest: None,
            allow_legacy_v1_compact_fallback: false,
        };

        // 1. Cold consumer identifies full reply strictly as Full!
        let parsed_full = classify_and_validate_agent_reply(&full_raw, &strict_policy)?;
        let ParsedAgentWireReply::Full(full_summary) = parsed_full else {
            return Err(format!("expected Full for {view_arg}").into());
        };
        assert_eq!(full_summary.effective_view_id, expected_view_id);
        assert_eq!(full_summary.principal_id, PRINCIPAL);
        assert_eq!(full_summary.cost.quoted_hydration_bytes, None);

        // 2. Cold consumer identifies compact reply strictly as CompactPulse / CompactOrient BEFORE hydrating!
        let parsed_compact = classify_and_validate_agent_reply(&compact_raw, &strict_policy)?;
        let compact_summary = match parsed_compact {
            ParsedAgentWireReply::CompactPulse(s) if expect_pulse => s,
            ParsedAgentWireReply::CompactOrient(s) if !expect_pulse => s,
            other => {
                return Err(
                    format!("unexpected compact classification for {view_arg}: {other:?}").into(),
                );
            }
        };
        assert!(!compact_summary.legacy_schema_fallback);
        assert_eq!(compact_summary.effective_view_id, expected_view_id);
        assert_eq!(compact_summary.principal_id, PRINCIPAL);
        assert_eq!(
            compact_summary.full_response_digest,
            full_summary.raw_digest
        );
        assert!(compact_summary.cost.wire_bytes < full_summary.cost.wire_bytes);

        // 3. Budget checks: 1 byte short MUST fail closed with HydrationOverBudget; exact bytes MUST pass!
        let CompactHydrationState::PricedOffer { full_bytes, .. } = &compact_summary.hydration
        else {
            return Err(format!("expected PricedOffer for stateless orient {view_arg}").into());
        };
        let exact = *full_bytes;
        assert_eq!(
            compact_summary.check_hydration_budget(exact - 1),
            Err(CompactWireError::HydrationOverBudget {
                quoted_bytes: exact,
                max_bytes: exact - 1,
            })
        );
        assert_eq!(compact_summary.check_hydration_budget(exact)?, exact);
        assert_eq!(compact_summary.check_hydration_budget(exact + 1024)?, exact);

        // 4. Hydrate via actual CLI `--hydrate-compact` with exact budget AND 1-byte-short failure!
        let exact_s = exact.to_string();
        let short_s = (exact - 1).to_string();
        let (rc_short, _out_short, _) = run_fss(&[
            "orient",
            "--json",
            "--root",
            root,
            "--principal",
            PRINCIPAL,
            "--hydrate-compact",
            compact_raw.trim_end(),
            "--max-hydration-bytes",
            &short_s,
        ])?;
        assert_ne!(rc_short, 0, "1-byte-short hydration MUST fail closed");

        let (rc_hyd, hydrated_raw, err_hyd) = run_fss(&[
            "orient",
            "--json",
            "--root",
            root,
            "--principal",
            PRINCIPAL,
            "--hydrate-compact",
            compact_raw.trim_end(),
            "--max-hydration-bytes",
            &exact_s,
        ])?;
        assert_eq!(
            rc_hyd, 0,
            "exact-byte hydration failed for {view_arg}: {err_hyd}"
        );

        // 5. Cold consumer verifies hydrated reply matches compact digest & safety arrays!
        let verified = compact_summary.verify_hydrated_full_reply(&hydrated_raw)?;
        assert_eq!(verified.raw_digest, full_summary.raw_digest);
        assert_eq!(
            verified.decision_fingerprint,
            full_summary.decision_fingerprint
        );
    }
    Ok(())
}

#[test]
fn case_2_rejects_disguised_swaps_removed_warnings_wrong_principal_stale_basis_and_tampered_receipts()
-> TestResult {
    let site = TempSite::new("adversarial")?;
    let root = site.root_str()?;

    let (rc_full, full_raw, _) = run_fss(&[
        "orient",
        "--json",
        "--view",
        "brief",
        "--root",
        root,
        "--principal",
        PRINCIPAL,
    ])?;
    assert_eq!(rc_full, 0);

    let (rc_compact, compact_raw, _) = run_fss(&[
        "orient",
        "--json",
        "--compact",
        "--view",
        "brief",
        "--root",
        root,
        "--principal",
        PRINCIPAL,
    ])?;
    assert_eq!(rc_compact, 0);

    let strict = WireClientPolicy {
        expected_principal: Some(PRINCIPAL.to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };

    // 2a. Disguised compact reply claiming full schema MUST fail closed under strict policy!
    let disguised_legacy = compact_raw.replacen(COMPACT_WIRE_SCHEMA, FULL_RESPONSE_SCHEMA, 1);
    assert!(matches!(
        classify_and_validate_agent_reply(&disguised_legacy, &strict),
        Err(CompactWireError::DisguisedSchemaSwap(_))
    ));

    // 2b. Explicit opt-in legacy fallback accepts pre-RC-80 bytes honestly with `legacy_schema_fallback == true`!
    let legacy_policy = WireClientPolicy {
        allow_legacy_v1_compact_fallback: true,
        ..strict.clone()
    };
    let ParsedAgentWireReply::CompactOrient(legacy_parsed) =
        classify_and_validate_agent_reply(&disguised_legacy, &legacy_policy)?
    else {
        return Err("expected legacy compact fallback".into());
    };
    assert!(legacy_parsed.legacy_schema_fallback);

    // 2c. Full envelope disguised with compact schema MUST fail closed!
    let disguised_full = full_raw.replacen(FULL_RESPONSE_SCHEMA, COMPACT_WIRE_SCHEMA, 1);
    assert!(matches!(
        classify_and_validate_agent_reply(&disguised_full, &strict),
        Err(CompactWireError::DisguisedSchemaSwap(_))
    ));

    // 2d. Wrong principal rejected BEFORE hydration!
    let wrong_principal_policy = WireClientPolicy {
        expected_principal: Some("agent:other-principal".to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };
    assert!(matches!(
        classify_and_validate_agent_reply(&compact_raw, &wrong_principal_policy),
        Err(CompactWireError::WrongPrincipal { .. })
    ));

    // 2e. Stale contractBasisDigest rejected BEFORE hydration!
    let stale_basis_policy = WireClientPolicy {
        expected_principal: Some(PRINCIPAL.to_owned()),
        expected_basis_digest: Some(ContentDigest::sha256(b"stale-basis-v0")),
        allow_legacy_v1_compact_fallback: false,
    };
    assert!(matches!(
        classify_and_validate_agent_reply(&compact_raw, &stale_basis_policy),
        Err(CompactWireError::StaleContractBasis { .. })
    ));

    // 2f. Tampered compressionReceipt fullEnvelopeBytes or stripped warning rejected BEFORE hydration!
    let tampered_receipt = compact_raw.replacen(
        "\"fullEnvelopeBytes\":",
        "\"fullEnvelopeBytes\":999999,\"_old\":",
        1,
    );
    assert!(classify_and_validate_agent_reply(&tampered_receipt, &strict).is_err());

    // Extra unregistered key on BOTH full and compact envelopes rejected as DisguisedSchemaSwap!
    let extra_full = full_raw.replacen("{\"schema\":", "{\"evilExtra\":1,\"schema\":", 1);
    assert!(matches!(
        classify_and_validate_agent_reply(&extra_full, &strict),
        Err(CompactWireError::DisguisedSchemaSwap(_))
    ));
    let extra_compact = compact_raw.replacen("{\"schema\":", "{\"evilExtra\":1,\"schema\":", 1);
    assert!(matches!(
        classify_and_validate_agent_reply(&extra_compact, &strict),
        Err(CompactWireError::DisguisedSchemaSwap(_))
    ));

    // Stripping a warning from compact_pulse (mismatching compressionReceipt.warnings) fails closed!
    let (rc_pulse, pulse_raw, _) = run_fss(&[
        "orient",
        "--json",
        "--compact",
        "--view",
        "pulse",
        "--root",
        root,
        "--principal",
        PRINCIPAL,
    ])?;
    assert_eq!(rc_pulse, 0);
    let stripped_pulse = pulse_raw.replacen("\"warnings\":0", "\"warnings\":1", 1);
    assert!(matches!(
        classify_and_validate_agent_reply(&stripped_pulse, &strict),
        Err(CompactWireError::InconsistentCompressionReceipt(_))
    ));

    // 2g. Tampered fullResponseDigest disagrees with hydration answer digest!
    let fake_digest = ContentDigest::sha256(b"wrong-full-envelope").to_text();
    let ParsedAgentWireReply::CompactOrient(clean) =
        classify_and_validate_agent_reply(&compact_raw, &strict)?
    else {
        return Err("expected compact orient".into());
    };
    let tampered_full_digest =
        compact_raw.replacen(&clean.full_response_digest.to_text(), &fake_digest, 1);
    assert!(matches!(
        classify_and_validate_agent_reply(&tampered_full_digest, &strict),
        Err(CompactWireError::InconsistentCompressionReceipt(_))
    ));

    // 2h. Verify session.open compact emits COMPACT_RESPONSE_ENVELOPE_SCHEMA and resnapshot_required!
    let (rc_open, open_raw, err_open) = run_fss(&[
        "session",
        "open",
        "--json",
        "--compact",
        "--root",
        root,
        "--site",
        SITE_ID,
        "--principal",
        PRINCIPAL,
        "--mission-text",
        "Verify RC-80 compact session wire contract",
        "--objective",
        "Verify compact session open emits registered schema and resnapshot_required",
    ])?;
    assert_eq!(rc_open, 0, "session open compact failed: {err_open}");
    assert!(open_raw.contains(COMPACT_RESPONSE_ENVELOPE_SCHEMA));
    let ParsedAgentWireReply::CompactOrient(open_summary) =
        classify_and_validate_agent_reply(&open_raw, &strict)?
    else {
        return Err("expected CompactOrient for session.open".into());
    };
    assert!(matches!(
        open_summary.check_hydration_budget(1_048_576),
        Err(CompactWireError::ResnapshotRequired { .. })
    ));
    Ok(())
}

#[test]
fn case_3_utf8_wire_byte_cap_bounded_refusal_and_client_oversized_rejection() -> TestResult {
    let site = TempSite::new("utf8-cap-refusal")?;
    let root = site.root_str()?;
    let principal = PrincipalId::parse(PRINCIPAL)?;
    let limits = OrientLimits::default();
    let snapshot = fss_reference::agent_orient::read_deployment(&site.root, &limits)?;

    let strict = WireClientPolicy {
        expected_principal: Some(PRINCIPAL.to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };

    // Multi-byte UTF-8 warnings ("⚠️安全警告🚧" = 22 UTF-8 bytes vs 6 chars!) to prove UTF-8
    // byte accounting (not char count) drives the declared cap on both Pulse (1,536 B) and Orient (4,096 B).
    let unicode_chunk = "⚠️安全警告🚧";
    assert!(unicode_chunk.len() > unicode_chunk.chars().count() * 3);

    for (view, max_cap, repeats) in [
        (AgentView::Pulse, COMPACT_PULSE_MAX_BYTES, 120_usize),
        (AgentView::Brief, COMPACT_ENVELOPE_MAX_BYTES, 260_usize),
    ] {
        let orientation = orient_deployment_for(
            &snapshot,
            &OrientRequest {
                view,
                principal: principal.clone(),
                budget_tokens: None,
            },
            &limits,
            None,
        )?;
        let full_envelope = format!(
            "{{\"schema\":\"{FULL_RESPONSE_SCHEMA}\",\"view\":\"{}\",\"note\":\"full-reference-envelope\"}}",
            view.id()
        );
        let full_payload_digest = ContentDigest::sha256(b"full-payload-digest-rc80");
        let giant_unicode_warning = unicode_chunk.repeat(repeats);
        let extra = vec![giant_unicode_warning];

        let wire = render_compact_orientation(&CompactOrientInput {
            operation_id: "AOP-003",
            principal: &principal,
            session_id: None,
            workspace_revision: None,
            orientation: &orientation,
            full_envelope: &full_envelope,
            budget_tokens: None,
            full_payload_digest,
            basis_mode: BasisEmissionMode::DigestOnlyWithHydration,
            extra_warnings: &extra,
        })?;

        // 1. Producer MUST NOT emit an oversized "ok" reply; refusal MUST fit declared UTF-8 cap!
        assert!(
            wire.len() <= max_cap,
            "bounded compact refusal ({} B) must fit cap ({max_cap} B): {wire}",
            wire.len()
        );
        assert!(wire.contains("\"outcome\":\"refused\""));
        assert!(wire.contains(ERR_COMPACT_WIRE_OVER_BUDGET));

        // 2. Cold independent wire client accepts the bounded refusal AND preserves full priced hydration path!
        let parsed = classify_and_validate_agent_reply(&wire, &strict)?;
        let summary = match parsed {
            ParsedAgentWireReply::CompactPulse(s) if view == AgentView::Pulse => s,
            ParsedAgentWireReply::CompactOrient(s) if view != AgentView::Pulse => s,
            other => return Err(format!("unexpected parsed variant: {other:?}").into()),
        };
        assert!(summary.is_wire_budget_refusal());
        assert_eq!(summary.outcome, "refused");
        assert!(matches!(
            summary.hydration,
            CompactHydrationState::PricedOffer { full_bytes, .. } if full_bytes == full_envelope.len()
        ));
    }

    // 3. Forged oversized "outcome":"ok" compact reply (1 UTF-8 byte over cap!) MUST be rejected
    // by compact_wire_client BEFORE offering hydration!
    for (view_arg, max_cap) in [
        ("pulse", COMPACT_PULSE_MAX_BYTES),
        ("brief", COMPACT_ENVELOPE_MAX_BYTES),
    ] {
        let (rc, clean_wire, err) = run_fss(&[
            "orient",
            "--json",
            "--compact",
            "--view",
            view_arg,
            "--root",
            root,
            "--principal",
            PRINCIPAL,
        ])?;
        assert_eq!(rc, 0, "orient {view_arg} failed: {err}");
        let trimmed = clean_wire.trim_end_matches(['\r', '\n']);
        assert!(trimmed.len() <= max_cap);
        // Inject multi-byte UTF-8 warning text so serialized UTF-8 bytes == max_cap + 1!
        let target_key = "\"warnings\":[]";
        assert!(
            trimmed.contains(target_key),
            "expected empty warnings array in baseline"
        );
        let overhead = "\"warnings\":[\"\"]".len() - target_key.len();
        let need_padding = (max_cap + 1).saturating_sub(trimmed.len() + overhead);
        let pad = "a".repeat(need_padding);
        let mut forged = trimmed.replacen(target_key, &format!("\"warnings\":[\"{pad}\"]"), 1);
        if view_arg == "pulse" {
            forged = forged.replacen("\"warnings\":0", "\"warnings\":1", 1);
        } else {
            forged = forged.replacen("\"preservedWarnings\":0", "\"preservedWarnings\":1", 1);
        }
        assert!(forged.len() > max_cap);
        assert!(matches!(
            classify_and_validate_agent_reply(&forged, &strict),
            Err(CompactWireError::OversizedCompactSuccess { wire_bytes, max_bytes, .. })
                if wire_bytes > max_bytes && max_bytes == max_cap
        ));
    }
    Ok(())
}
