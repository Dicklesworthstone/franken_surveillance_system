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
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
use fss_cli::json_output::{object, string, strings};
use fss_core::json_input::{Value, parse_mcp_reply};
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
    fn empty(tag: &str) -> TestResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t73-{tag}-{}-{nanos}", std::process::id()));
        let root = dir.join("deployment");
        fs::create_dir(&dir)?;
        Ok(Self { dir, root })
    }

    fn new(tag: &str) -> TestResult<Self> {
        let site = Self::empty(tag)?;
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
            site.root.clone(),
        )?);
        let _deployment = ReferenceDeployment::open(&site.root, SITE_ID, &cx)?;
        Ok(site)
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
        // Cold comparison must work without a trusted server replay. Each of these
        // statements can disagree while the exact original full answer stays fixed.
        let other = ContentDigest::sha256(b"other projection");
        let mut missed = Vec::new();
        for field in [
            "basis",
            "site",
            "epoch",
            "sequence",
            "root",
            "receipt",
            "obligation",
            "world",
            "price",
        ] {
            let mut different = compact_summary.clone();
            match field {
                "basis" => different.contract_basis_digest = other,
                "site" => different.anchor_site = "site:stale".to_owned(),
                "epoch" => different.anchor_epoch += 1,
                "sequence" => different.anchor_seq += 1,
                "root" => different.anchor_root = other,
                "receipt" => different.compression_receipt_digest = other,
                "obligation" => different.obligation_ids.push("ob:unrelated".to_owned()),
                "world" => different
                    .protected_world_ids
                    .push("world:unrelated".to_owned()),
                "price" => different.receipt_full_bytes += 1,
                _ => return Err("unexpected comparison case".into()),
            }
            if different.verify_hydrated_full_reply(&hydrated_raw).is_ok() {
                missed.push(field);
            }
        }
        assert!(
            missed.is_empty(),
            "{view_arg} accepted inconsistent fields {missed:?}"
        );
        // Reject a malformed projection even before comparing the full digest.
        let damaged = hydrated_raw.replacen(
            r#""effectivePrivacyProjection":{"#,
            r#""effectivePrivacyProjection":{"auditRequired":true,"#,
            1,
        );
        assert_ne!(damaged, hydrated_raw);
        for result in [
            classify_and_validate_agent_reply(&damaged, &strict_policy).map(|_| ()),
            compact_summary
                .verify_hydrated_full_reply(&damaged)
                .map(|_| ()),
        ] {
            assert!(matches!(
                result,
                Err(CompactWireError::MissingOrInvalidField(
                    "effectivePrivacyProjection"
                ))
            ));
        }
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

        // A warning or contradiction in the full answer is different from a
        // supplemental diagnostic. Never quote a replay the reader must reject.
        let mut with_safety = orientation;
        for contradiction in [false, true] {
            with_safety.warnings.clear();
            with_safety.contradictions.clear();
            if contradiction {
                with_safety
                    .contradictions
                    .push(unicode_chunk.repeat(repeats));
            } else {
                with_safety.warnings.push(unicode_chunk.repeat(repeats));
            }
            let safety_answer = object(&[
                ("warnings", strings(&with_safety.warnings)),
                ("contradictions", strings(&with_safety.contradictions)),
            ]);
            let refused = render_compact_orientation(&CompactOrientInput {
                operation_id: "AOP-003",
                principal: &principal,
                session_id: None,
                workspace_revision: None,
                orientation: &with_safety,
                full_envelope: &safety_answer,
                budget_tokens: None,
                full_payload_digest,
                basis_mode: BasisEmissionMode::DigestOnlyWithHydration,
                extra_warnings: &[],
            })?;
            assert!(refused.len() <= max_cap);
            let stopped = match classify_and_validate_agent_reply(&refused, &strict)? {
                ParsedAgentWireReply::CompactPulse(s) if view == AgentView::Pulse => s,
                ParsedAgentWireReply::CompactOrient(s) if view != AgentView::Pulse => s,
                _ => return Err("wrong refusal profile".into()),
            };
            assert!(stopped.is_wire_budget_refusal());
            assert_eq!(stopped.cost.quoted_hydration_bytes, None);
            assert!(matches!(
                stopped.check_hydration_budget(usize::MAX),
                Err(CompactWireError::ResnapshotRequired { reason, operation })
                    if reason == "safety_context_requires_full_view" && operation == "session.orient"
            ));
        }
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
        let pad = format!(
            "{}{}",
            "é".repeat(need_padding / 2),
            "a".repeat(need_padding % 2)
        );
        assert!(pad.len() > pad.chars().count());
        let mut forged = trimmed.replacen(target_key, &format!("\"warnings\":[\"{pad}\"]"), 1);
        if view_arg == "pulse" {
            forged = forged.replacen("\"warnings\":0", "\"warnings\":1", 1);
        } else {
            forged = forged.replacen("\"preservedWarnings\":0", "\"preservedWarnings\":1", 1);
        }
        assert_eq!(forged.len(), max_cap + 1);
        assert!(forged.chars().count() <= max_cap);
        assert!(matches!(
            classify_and_validate_agent_reply(&forged, &strict),
            Err(CompactWireError::OversizedCompactSuccess { wire_bytes, max_bytes, .. })
                if wire_bytes > max_bytes && max_bytes == max_cap
        ));
    }
    Ok(())
}

fn altered(raw: &str, path: &str, replacement: Option<Value>) -> TestResult<String> {
    let mut value = fss_core::json_input::parse(raw)?;
    let mut cursor = &mut value;
    let mut parts = path.split('.').peekable();
    while let Some(key) = parts.next() {
        if parts.peek().is_none() {
            let Value::Object(map) = cursor else {
                return Err("expected object".into());
            };
            if let Some(new) = replacement {
                assert_ne!(map.get(key), Some(&new), "fixture already had {path}");
                map.insert(key.to_string(), new);
            } else {
                assert!(map.remove(key).is_some(), "fixture lacks {path}");
            }
            break;
        }
        cursor = match cursor {
            Value::Object(map) => map.get_mut(key),
            Value::Array(items) => items.get_mut(key.parse::<usize>()?),
            _ => None,
        }
        .ok_or_else(|| format!("missing fixture parent at {path}"))?;
    }
    Ok(fss_cli::json_output::render_canonical_json_value(&value))
}

#[test]
fn case_6_nested_schema_and_pricing_are_checked_before_hydration() -> TestResult {
    let site = TempSite::new("closed")?;
    let policy = WireClientPolicy::default();
    let mut accepted = Vec::new();
    for view in ["pulse", "brief"] {
        let (exit, raw, err) = run_fss(&[
            "orient",
            "--json",
            "--compact",
            "--view",
            view,
            "--root",
            site.root_str()?,
            "--principal",
            PRINCIPAL,
        ])?;
        assert_eq!(exit, 0, "{err}");
        classify_and_validate_agent_reply(&raw, &policy)?;
        let pulse = view == "pulse";
        let mut cases = vec![
            ("epistemicState", None),
            ("completeness", Some(Value::Bool(false))),
            ("outcome", Some(Value::Text("completed".into()))),
            ("principalId", Some(Value::Text(String::new()))),
            ("anchor.site", Some(Value::Text(String::new()))),
            ("anchor.extra", Some(Value::Null)),
            (
                "compressionReceipt.omittedClasses",
                Some(Value::Number("-1".into())),
            ),
            ("compressionReceipt.extra", Some(Value::Null)),
            ("sessionId", Some(Value::Number("2".into()))),
        ];
        let extra = Some(Value::Bool(true));
        if pulse {
            cases.extend([
                ("op", Some(Value::Text("AOP-008".into()))),
                ("view", Some(Value::Text("AVIEW-002".into()))),
                ("compressionReceipt.stop", None),
                ("hydration.extra", extra),
                ("hydration.requires", Some(Value::Text(String::new()))),
                ("hydration.estimatedTokens", Some(Value::Number("1".into()))),
                (
                    "hydration.budgetTokens",
                    Some(Value::Number("999999".into())),
                ),
                ("absenceCertified", Some(Value::Bool(true))),
                (
                    "hydration.status",
                    Some(Value::Text("resnapshot_required".into())),
                ),
            ]);
        } else {
            cases.extend([
                ("operationId", Some(Value::Text("AOP-008".into()))),
                ("effectiveViewId", Some(Value::Text("AVIEW-001".into()))),
                ("sessionId", None),
                ("workspaceRevision", Some(Value::Number("-1".into()))),
                ("missionId", None),
                (
                    "payloadSchema",
                    Some(Value::Text("fss.unrelated.v1".into())),
                ),
                ("compressionReceipt.stopReason", None),
                ("compressionReceipt.schema", None),
                ("compressionReceipt.receiptId", None),
                ("payload.capsuleId", None),
                ("payload.revision", None),
                ("payload.extra", extra.clone()),
                ("payload.protectedWorlds.0.protected", None),
                ("payload.protectedWorlds.0.extra", extra.clone()),
                ("payload.affordances.0.class", None),
                ("payload.affordances.0.extra", extra.clone()),
                (
                    "payload.salientEvents",
                    Some(Value::Array(vec![Value::Null])),
                ),
                ("payload.absenceClaimsCertified", Some(Value::Bool(true))),
                ("hydrationHandles.fullCapsule.extra", extra.clone()),
                ("hydrationHandles.extra", extra),
                (
                    "hydrationHandles.contractBasis.pointer",
                    Some(Value::Text("/wrong".into())),
                ),
                (
                    "hydrationHandles.fullCapsule.requires",
                    Some(Value::Text("--other".into())),
                ),
            ]);
        }
        for (path, value) in cases {
            let corrupt = altered(&raw, path, value)?;
            if classify_and_validate_agent_reply(&corrupt, &policy).is_ok() {
                accepted.push((view, path));
            }
        }
    }
    assert!(accepted.is_empty(), "priced invalid replies {accepted:?}");
    Ok(())
}

#[test]
fn case_7_paid_replay_detects_relabelled_context_and_actions() -> TestResult {
    let site = TempSite::new("projection")?;
    let policy = WireClientPolicy::default();
    let mut accepted = Vec::new();
    for view in ["pulse", "brief"] {
        let mut args = vec![
            "orient",
            "--json",
            "--view",
            view,
            "--root",
            site.root_str()?,
            "--principal",
            PRINCIPAL,
        ];
        let (exit, full, err) = run_fss(&args)?;
        assert_eq!(exit, 0, "{err}");
        args.push("--compact");
        let (exit, raw, err) = run_fss(&args)?;
        assert_eq!(exit, 0, "{err}");
        let mut cases = vec![
            ("epistemicState", Value::Text("known".into())),
            ("completeness", Value::Text("complete".into())),
            (
                if view == "pulse" {
                    "hydration.budgetTokens"
                } else {
                    "hydrationHandles.fullCapsule.budgetTokens"
                },
                Value::Number("1".into()),
            ),
            (
                "compressionReceipt.omittedClasses",
                Value::Number("99".into()),
            ),
        ];
        if view == "pulse" {
            cases.push((
                "affordances",
                Value::Array(vec![Value::Text("affordance:other".into())]),
            ));
            cases.push(("compressionReceipt.stop", Value::Text("other".into())));
        } else {
            cases.extend([
                ("missionId", Value::Text("mission:other".into())),
                ("workspaceRevision", Value::Number("42".into())),
                (
                    "compressionReceipt.receiptId",
                    Value::Text("compression:other".into()),
                ),
                ("compressionReceipt.stopReason", Value::Text("other".into())),
                ("payload.capsuleId", Value::Text("situation:other".into())),
                ("payload.revision", Value::Number("99".into())),
                ("payload.protectedWorlds.0.protected", Value::Bool(false)),
                ("payload.affordances.0.class", Value::Text("robust".into())),
                ("payload.affordances.0.op", Value::Text("plan".into())),
                (
                    "payload.affordances.0.id",
                    Value::Text("affordance:other".into()),
                ),
                ("payload.affordances", Value::Array(Vec::new())),
            ]);
        }
        for (key, value) in cases {
            let modified = altered(&raw, key, Some(value))?;
            match classify_and_validate_agent_reply(&modified, &policy) {
                Ok(
                    ParsedAgentWireReply::CompactOrient(summary)
                    | ParsedAgentWireReply::CompactPulse(summary),
                ) => {
                    if summary.verify_hydrated_full_reply(&full).is_ok() {
                        accepted.push((view, key));
                    }
                }
                Ok(_) => return Err("compact reply changed family".into()),
                Err(_) => {}
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted relabelled context {accepted:?}"
    );
    Ok(())
}

#[test]
fn case_8_full_recovery_uses_the_quoted_output_limit_without_relaxing_intents() -> TestResult {
    use fss_core::json_input::{MAX_MCP_TOOL_OUTPUT_BYTES, parse};
    let site = TempSite::new("large-recovery")?;
    let mut args = vec![
        "orient",
        "--json",
        "--view",
        "pulse",
        "--root",
        site.root_str()?,
        "--principal",
        PRINCIPAL,
    ];
    let (exit, full, err) = run_fss(&args)?;
    assert_eq!(exit, 0, "{err}");
    args.push("--compact");
    let (exit, raw, err) = run_fss(&args)?;
    assert_eq!(exit, 0, "{err}");

    // Transport framing is excluded. Spaces within the native document are
    // part of its price and digest, even when they add no semantic content.
    let limit = MAX_MCP_TOOL_OUTPUT_BYTES;
    let mut document = full.trim_end().to_owned();
    document.push_str(&" ".repeat(limit - document.len()));
    assert!(parse(&document).is_err());
    let mut priced = raw;
    for (path, value) in [
        (
            "compressionReceipt.fullBytes",
            Value::Number(limit.to_string()),
        ),
        ("hydration.fullBytes", Value::Number(limit.to_string())),
        (
            "hydration.estimatedTokens",
            Value::Number(limit.div_ceil(4).to_string()),
        ),
        (
            "hydration.answer",
            Value::Text(ContentDigest::sha256(document.as_bytes()).to_text()),
        ),
    ] {
        priced = altered(&priced, path, Some(value))?;
    }
    let policy = WireClientPolicy::default();
    let ParsedAgentWireReply::CompactPulse(summary) =
        classify_and_validate_agent_reply(&priced, &policy)?
    else {
        return Err("expected priced pulse".into());
    };
    assert!(summary.check_hydration_budget(limit - 1).is_err());
    assert_eq!(summary.check_hydration_budget(limit)?, limit);
    for framing in ["", "\n", "\r\n"] {
        let framed = format!("{document}{framing}");
        assert_eq!(
            summary.verify_hydrated_full_reply(&framed)?.cost.wire_bytes,
            limit
        );
        assert!(matches!(
            classify_and_validate_agent_reply(&framed, &policy)?,
            ParsedAgentWireReply::Full(_)
        ));
    }
    for suffix in [" ", "\r", "\n\n"] {
        let over = format!("{document}{suffix}");
        assert!(summary.verify_hydrated_full_reply(&over).is_err());
        assert!(classify_and_validate_agent_reply(&over, &policy).is_err());
    }
    Ok(())
}

fn field<'a>(value: &'a Value, key: &str) -> TestResult<&'a Value> {
    value
        .object()
        .and_then(|obj| obj.get(key))
        .ok_or_else(|| format!("missing field {key}").into())
}

// Use the same sources, order and recording decisions as website/scripts/night-digest.py.
// Do not substitute the published summaries for a new deployment.
fn record_night(root: &str) -> TestResult {
    let watch = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../website/public/watch");
    for (name, file, zone, seconds) in [
        ("after-hours", "after-hours.mp4", "porch", 100_u64),
        ("delivery-dropout", "dropout.mkv", "porch", 200),
        ("wildlife", "wildlife.mp4", "garden", 300),
    ] {
        let gap = name == "delivery-dropout";
        let dir = watch.join(if gap { name } else { "night-digest" });
        let call = |tool: &str, action: &str, args: &[&str]| -> TestResult<String> {
            let out = Command::new(env!("CARGO_BIN_EXE_fss"))
                .current_dir(&dir)
                .env("FSS_MULTICALL_ARGV0", tool)
                .args([action, "--root", root, "--site", "site:juniper-house"])
                .args(args)
                .output()?;
            assert!(
                out.status.success(),
                "{name} {action} failed {:?} {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(String::from_utf8(out.stdout)?)
        };
        let receipt = call(
            "fss-file",
            "import",
            &[
                "--input",
                file,
                "--sensor",
                &format!("sensor:{zone}"),
                "--stream",
                &format!("stream:{name}"),
                "--media-format",
                if gap { "mkvavc" } else { "mp4avc" },
                "--receive-time-ns",
                &format!("{}000000000", seconds + 10),
                "--capture-start-ns",
                &format!("{seconds}000000000"),
                "--capture-uncertainty-ns",
                "1000000",
                "--assumed-fps",
                "8",
            ],
        )?;
        let value = |key: &str| receipt.lines().find_map(|line| line.strip_prefix(key));
        let import = value("import_identity=").ok_or("missing import id")?;
        let count = value("segment_count=").ok_or("missing segment count")?;
        let input = ContentDigest::sha256(&fs::read(dir.join(file))?).to_text();
        assert_eq!(value("input_sha256="), Some(input.as_str()));
        if gap {
            call(
                "fss-file",
                "select-movie",
                &[
                    "--import-id",
                    import,
                    "--start-movie-tick",
                    "0",
                    "--end-movie-tick",
                    "8000000000",
                ],
            )?;
        }
        let bounds = format!("{zone}:0,0,640,360");
        let mut args = vec![
            "--import-id",
            import,
            "--interpretation",
            "ycbcr",
            "--zone",
            &bounds,
        ];
        if !gap {
            args.extend([
                "--pixel-threshold",
                "12",
                "--threshold-sigma",
                "2",
                "--min-region-pixels",
                "100",
                "--confirmation-hits",
                "2",
            ]);
        }
        args.extend([
            "--first-segment",
            "0",
            "--segment-count",
            if gap { count } else { "64" },
        ]);
        let preview = parse_mcp_reply(&call("fss-event", "watch", &args)?)?;
        if gap {
            let id = field(field(&preview, "coverage")?, "approval_digest")?;
            args.extend(["--retain-coverage", id.text().ok_or("coverage id")?]);
        } else {
            let first = field(&preview, "candidates")?
                .array()
                .and_then(|items| items.first())
                .ok_or("missing motion candidate")?;
            let id = field(first, "proposal_digest")?;
            args.extend(["--approve", id.text().ok_or("candidate id")?]);
        }
        let result = parse_mcp_reply(&call("fss-event", "watch", &args)?)?;
        assert_eq!(
            field(&result, "published_count")?.integer(),
            Some(if gap { 0 } else { 1 })
        );
        for key in [
            "alert_authorized",
            "effects_authorized",
            "absence_certifiable",
        ] {
            assert_eq!(field(&result, key)?, &Value::Bool(false));
        }
    }
    Ok(())
}

fn mcp_orient(root: &str, principal: &str, args: &str, expect_refusal: bool) -> TestResult<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .args(["--root", root, "--principal", principal])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t73","version":"1"}}}"#;
    let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let request = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"session_orient","arguments":{args}}}}}"#
    );
    let mut stdin = child.stdin.take().ok_or("MCP stdin")?;
    let written = writeln!(stdin, "{init}\n{ready}\n{request}");
    drop(stdin);
    let out = child.wait_with_output()?;
    written?;
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout)?;
    let rpc = parse_mcp_reply(stdout.lines().last().ok_or("missing MCP response")?)?;
    assert_eq!(field(&rpc, "id")?.integer(), Some(7));
    let reply = field(&rpc, "result")?;
    assert_eq!(field(reply, "isError")?.boolean(), Some(expect_refusal));
    let [part] = field(reply, "content")?.array().ok_or("MCP content")? else {
        return Err("expected one response envelope".into());
    };
    Ok(field(part, "text")?.text().ok_or("MCP text")?.to_owned())
}

#[test]
fn case_4_recorded_gaps_replay_the_exact_full_answer_through_both_transports() -> TestResult {
    let site = TempSite::empty("night")?;
    let root = site.root_str()?;
    record_night(root)?;
    let longest = format!("principal:{}", "p".repeat(118));
    for principal in ["principal:local-operator", longest.as_str()] {
        let strict = WireClientPolicy {
            expected_principal: Some(principal.to_owned()),
            expected_basis_digest: None,
            allow_legacy_v1_compact_fallback: false,
        };
        let orient = |args: &[&str], exit: i32| -> TestResult<String> {
            let mut cmd = vec!["orient", "--root", root, "--principal", principal, "--json"];
            cmd.extend_from_slice(args);
            let (status, body, err) = run_fss(&cmd)?;
            assert_eq!(status, exit, "{err}");
            Ok(body.trim_end_matches(['\r', '\n']).to_owned())
        };
        for view in ["pulse", "brief", "epistemic_map"] {
            let wire = orient(&["--compact", "--view", view], 0)?;
            let compact = match classify_and_validate_agent_reply(&wire, &strict)? {
                ParsedAgentWireReply::CompactPulse(s) if view == "pulse" => s,
                ParsedAgentWireReply::CompactOrient(s) if view != "pulse" => s,
                _ => return Err("wrong compact profile".into()),
            };
            assert!(compact.is_wire_budget_refusal());
            assert_eq!(compact.anchor_site, "site:juniper-house");
            assert_eq!(compact.anchor_seq, 14);
            let cap = if view == "pulse" {
                COMPACT_PULSE_MAX_BYTES
            } else {
                COMPACT_ENVELOPE_MAX_BYTES
            };
            assert!(wire.len() <= cap);
            assert_eq!(compact.cost.wire_bytes, wire.len());
            let issued = format!(r#"{{"view":"{view}","compact":true}}"#);
            assert_eq!(mcp_orient(root, principal, &issued, false)?, wire);
            let price = compact.receipt_full_bytes;
            assert!(matches!(
                compact.check_hydration_budget(price - 1),
                Err(CompactWireError::HydrationOverBudget { .. })
            ));
            assert_eq!(compact.check_hydration_budget(price)?, price);
            assert_eq!(compact.check_hydration_budget(price + 1)?, price);
            let quoted = string(&wire);
            for limit in [price - 1, price, price + 1] {
                let short = limit < price;
                let replay = orient(
                    &[
                        "--hydrate-compact",
                        &wire,
                        "--max-hydration-bytes",
                        &limit.to_string(),
                    ],
                    if short { 5 } else { 0 },
                )?;
                let request =
                    format!(r#"{{"hydrate_compact":{quoted},"max_hydration_bytes":{limit}}}"#);
                assert_eq!(mcp_orient(root, principal, &request, short)?, replay);
                if short {
                    let refusal = parse_mcp_reply(&replay)?;
                    assert_eq!(
                        field(&refusal, "errorId")?.text(),
                        Some("ERR-AGENT-CONTEXT-INCOMPLETE-001")
                    );
                    assert_eq!(field(&refusal, "payload")?, &Value::Null);
                    let consumed = field(field(&refusal, "budgets")?, "consumed")?;
                    for dimension in ["bytes", "storageOperations"] {
                        assert!(
                            field(consumed, dimension)?.integer().is_some_and(|n| n > 0),
                            "unaccounted {dimension} in {view} short read"
                        );
                    }
                    assert_eq!(field(consumed, "tokens")?.integer(), Some(0));
                    continue;
                }
                assert_eq!(replay.len(), price);
                assert_eq!(replay, orient(&["--full", "--view", view], 0)?);
                let full = compact.verify_hydrated_full_reply(&replay)?;
                assert!(
                    full.warnings
                        .iter()
                        .any(|w| w.contains("2 published events are single-sensor"))
                );
                let recovered = parse_mcp_reply(&replay)?;
                let frame = field(field(&recovered, "payload")?, "situationFrame")?;
                let coverage = field(frame, "coverage")?;
                assert_eq!(field(coverage, "status")?.text(), Some("not_observable"));
                assert_eq!(field(coverage, "gaps")?.array().ok_or("gaps")?.len(), 27);
            }
        }
    }
    Ok(())
}

#[test]
fn case_5_new_search_warning_invalidates_the_quote_and_survives_compaction() -> TestResult {
    let site = TempSite::new("search")?;
    let root = site.root_str()?;
    let strict = WireClientPolicy {
        expected_principal: Some(PRINCIPAL.to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };
    let read = |args: &[&str], expected| -> TestResult<String> {
        let mut cmd = vec!["orient", "--root", root, "--principal", PRINCIPAL, "--json"];
        cmd.extend_from_slice(args);
        let (exit, body, err) = run_fss(&cmd)?;
        assert_eq!(exit, expected, "{err}");
        Ok(body.trim_end_matches(['\r', '\n']).to_owned())
    };
    let prior = read(&["--view", "brief", "--compact"], 0)?;
    // Change only derived state. The ledger anchor stays fixed.
    let search = site.root.join("state/live_search");
    fs::create_dir_all(&search)?;
    let checkpoint = search.join("search-checkpoint.fssd");
    fs::File::create_new(&checkpoint)?.write_all(b"incomplete")?;
    let stale = read(
        &[
            "--hydrate-compact",
            &prior,
            "--max-hydration-bytes",
            "1048576",
        ],
        5,
    )?;
    assert_eq!(
        field(&parse_mcp_reply(&stale)?, "errorId")?.text(),
        Some("ERR-AGENT-SESSION-STALE-001")
    );
    for view in ["pulse", "brief", "epistemic_map"] {
        let wire = read(&["--view", view, "--compact"], 0)?;
        let compact = match classify_and_validate_agent_reply(&wire, &strict)? {
            ParsedAgentWireReply::CompactPulse(s) if view == "pulse" => s,
            ParsedAgentWireReply::CompactOrient(s) if view != "pulse" => s,
            _ => return Err("wrong compact search profile".into()),
        };
        let issued = format!(r#"{{"view":"{view}","compact":true}}"#);
        assert_eq!(mcp_orient(root, PRINCIPAL, &issued, false)?, wire);
        let price = compact.receipt_full_bytes;
        assert_eq!(compact.check_hydration_budget(price)?, price);
        let request = format!(
            r#"{{"hydrate_compact":{},"max_hydration_bytes":{price}}}"#,
            string(&wire)
        );
        let replay = mcp_orient(root, PRINCIPAL, &request, false)?;
        assert_eq!(read(&["--view", view, "--full"], 0)?, replay);
        let full = compact.verify_hydrated_full_reply(&replay)?;
        assert!(
            full.warnings
                .iter()
                .any(|w| w.contains("search checkpoint corrupt"))
        );
        assert_eq!(
            field(&parse_mcp_reply(&wire)?, "anchor")?,
            field(&parse_mcp_reply(&prior)?, "anchor")?
        );
    }
    assert_eq!(fs::read(checkpoint)?, b"incomplete");
    Ok(())
}
