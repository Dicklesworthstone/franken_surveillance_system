#![forbid(unsafe_code)]
//! Real retained observer pages across the CLI and operator-bound MCP transport.

use super::*;

use fss_core::{BatchId, EvidenceDelta, LedgerAnchor, ObjectId, Plane, TimestampNs};
use fss_projection_store::{HistoryChainMode, ProjectionAnchor};
use fss_reference::ReferenceDeployment;
use fss_reference::observer_cognition::retained::{
    OBSERVER_EVENT_DOMAIN, OBSERVER_EVENT_FAMILY, RetainedObserverEvent, RetainedObserverEventKind,
};

fn retain_history(fixture: &Fixture) -> Test {
    let writer = support::context(&fixture.source.root)?;
    let mut deployment = ReferenceDeployment::open(&fixture.source.root, support::SITE, &writer)?;
    let mode = HistoryChainMode::V2MerkleEpoch;
    let mut basis = ProjectionAnchor::genesis(&LedgerAnchor::genesis(support::SITE), mode)?;
    for batch in deployment.ledger().batches() {
        basis = ProjectionAnchor {
            commit_sequence: batch.new_anchor.commit_sequence,
            authority_root: batch.new_anchor.state_root,
            history_root: mode.successor_root(
                basis.history_root,
                batch.new_anchor.commit_sequence,
                batch.batch_digest,
                &batch.new_anchor,
            )?,
            high_water_digest: batch.batch_digest,
        };
    }
    let mut children = Vec::new();
    let mut deltas = Vec::new();
    for index in 0..3 {
        let record = RetainedObserverEvent {
            site_id: support::SITE.to_owned(),
            daemon_id: "daemon:catalog-window-transport".to_owned(),
            evidence_basis: basis.clone(),
            recorded_at_ns: TimestampNs(1_000_000_000 + index),
            event: RetainedObserverEventKind::Gap {
                sensor_id: None,
                reason: "process_start_continuity_unknown".to_owned(),
                dropped_count: index as u64,
            },
        };
        let digest = deployment.stage_payload(&record.encode()?)?;
        children.push(digest);
        deltas.push(EvidenceDelta {
            delta_id: format!("delta:observer-event:{}", digest.to_text()),
            family: OBSERVER_EVENT_FAMILY.to_owned(),
            object_id: ObjectId::parse(format!("obj:observer-event:{}", digest.to_text()))?,
            prior_generation: None,
            new_generation: 1,
            validity: record.validity(),
            plane: Plane::Cognition,
            payload_digest: digest,
            witness_digest: Some(digest),
            operation_id: None,
        });
    }
    deployment.append_batch(
        BatchId::parse("batch:catalog-window-transport")?,
        deltas,
        children,
        &writer,
    )?;
    drop(deployment);
    writer.drain_and_finalize();
    Ok(())
}

#[test]
fn observer_window_pages_match_both_transports_without_widening_legacy_capacity() -> Test {
    let fixture = Fixture::new("catalog-observer-window-transports")?;
    retain_history(&fixture)?;
    let before = tree(&fixture.source.root)?;
    let legacy = cli(
        &fixture,
        &[
            ("--family", "observer_event"),
            ("--max-entries", "1"),
            ("--max-query-results", "1"),
        ],
    )?;
    assert_eq!(legacy.1, ExitIdentity::AGENT_REFUSED);
    same_mcp(
        &fixture,
        r#", "family":"observer_event", "max_entries":1, "max_query_results":"1""#,
        &legacy,
    )?;

    let mut continuation = None::<String>;
    let mut seen = std::collections::BTreeSet::new();
    for page_index in 0..3 {
        let mut extra = vec![
            ("--family", "observer_event"),
            ("--observer-history", "windowed"),
            ("--max-entries", "1"),
            ("--max-query-results", "1"),
        ];
        if let Some(token) = &continuation {
            extra.push(("--continuation", token.as_str()));
        }
        let response = cli(&fixture, &extra)?;
        assert_eq!(response.1, ExitIdentity::SUCCESS, "{}", response.0);
        let mut wire = r#", "family":"observer_event", "observer_history":"windowed", "max_entries":1, "max_query_results":"1""#.to_owned();
        if let Some(token) = &continuation {
            // Native cursor spelling is restricted to lower-case ASCII identifier bytes.
            wire.push_str(&format!(r#", "continuation":"{token}""#));
        }
        same_mcp(&fixture, &wire, &response)?;
        let envelope = parse(&response.0)?;
        let rows = projected_reports(&envelope)?;
        assert_eq!(rows.len(), 1);
        let ((family, digest), _) = rows.into_iter().next().ok_or("observer row")?;
        assert_eq!(family, OBSERVER_EVENT_FAMILY);
        assert!(seen.insert(digest), "a page repeated a retained record");
        let handles = field(field(&envelope, "payload")?, "evidenceHandles")?
            .array()
            .ok_or("evidence handles")?;
        assert_eq!(handles.len(), 1);
        assert_eq!(
            field(&handles[0], "kind")?.text(),
            Some(OBSERVER_EVENT_DOMAIN)
        );
        for state in ["prepared", "committed", "indeterminate"] {
            assert!(response.0.contains(&format!("obligation:qsr-read:{state}")));
        }
        continuation = field(&envelope, "continuation")?.text().map(str::to_owned);
        assert_eq!(continuation.is_some(), page_index < 2);
    }
    assert_eq!(seen.len(), 3);
    assert_eq!(tree(&fixture.source.root)?, before);
    Ok(())
}

#[test]
fn observer_window_cursors_cannot_be_rebound_to_complete_history_or_another_filter() -> Test {
    let fixture = Fixture::new("catalog-observer-window-cursor")?;
    retain_history(&fixture)?;
    let complete = cli(
        &fixture,
        &[("--family", "observer_event"), ("--max-entries", "1")],
    )?;
    assert_eq!(complete.1, ExitIdentity::SUCCESS);
    let complete_value = parse(&complete.0)?;
    let old_token = field(&complete_value, "continuation")?
        .text()
        .ok_or("complete token")?;
    let isolated = cli(
        &fixture,
        &[
            ("--family", "observer_event"),
            ("--max-entries", "1"),
            ("--observer-history", "windowed"),
            ("--continuation", old_token),
        ],
    )?;
    assert_eq!(isolated.1, ExitIdentity::AGENT_REFUSED);
    assert!(!isolated.0.contains("Retained report metadata:"));
    let first = cli(
        &fixture,
        &[
            ("--family", "observer_event"),
            ("--max-entries", "1"),
            ("--observer-history", "windowed"),
        ],
    )?;
    assert_eq!(first.1, ExitIdentity::SUCCESS);
    let first_value = parse(&first.0)?;
    let token = field(&first_value, "continuation")?
        .text()
        .ok_or("window token")?;
    for changed in [
        vec![
            ("--family", "observer_event"),
            ("--max-entries", "1"),
            ("--continuation", token),
        ],
        vec![
            ("--family", "observer_event"),
            ("--max-entries", "1"),
            ("--observer-history", "windowed"),
            ("--continuation", token),
            ("--from-ns", "1"),
        ],
    ] {
        let refused = cli(&fixture, &changed)?;
        assert_eq!(refused.1, ExitIdentity::AGENT_REFUSED);
        assert!(!refused.0.contains("Retained report metadata:"));
    }
    Ok(())
}

#[test]
fn outer_query_dispatch_accepts_windowed_history_only_for_observer_reports() -> Test {
    // Exercise the shared CLI/MCP option collection before target-specific parsing.
    for target in ["reports", "events", "footage", "recordings", "sources"] {
        let mut options = vec![
            "query",
            "--observer-history",
            "windowed",
            "--target",
            target,
            "--root",
            env!("CARGO_MANIFEST_DIR"),
            "--principal",
            PRINCIPAL,
            "--json",
        ];
        if target == "reports" {
            options.extend(["--family", "observer_event"]);
        }
        let parsed = parse_fss_args(options.into_iter().map(OsString::from));
        if target == "reports" {
            let FssCommand::ReportCatalogQuery(args) = parsed? else {
                return Err("expected a report catalog query".into());
            };
            assert!(args.observer_history_windowed);
        } else {
            assert!(parsed.is_err(), "unexpected acceptance for {target}");
        }
    }
    Ok(())
}

#[test]
fn window_selection_and_row_budget_are_closed_before_metadata_access() -> Test {
    let fixture = Fixture::new("catalog-observer-window-grammar")?;
    for extra in [
        vec![("--observer-history", "windowed")],
        vec![
            ("--family", "package_zone_report"),
            ("--observer-history", "windowed"),
        ],
        vec![
            ("--family", "observer_event"),
            ("--observer-history", "complete"),
        ],
        vec![
            ("--family", "observer_event"),
            ("--observer-history", "windowed"),
            ("--max-entries", "2"),
            ("--max-query-results", "1"),
        ],
    ] {
        assert!(parse_fss_args(args(&fixture, &extra)).is_err());
    }
    for extra in [
        r#", "observer_history":"windowed""#,
        r#", "family":"package_zone_report", "observer_history":"windowed""#,
        r#", "family":"observer_event", "observer_history":true"#,
        r#", "family":"observer_event", "observer_history":"complete""#,
        r#", "family":"observer_event", "observer_history":"windowed", "max_entries":2, "max_query_results":"1""#,
    ] {
        assert!(field(&mcp(&fixture, extra)?, "error").is_ok(), "{extra}");
    }
    Ok(())
}
