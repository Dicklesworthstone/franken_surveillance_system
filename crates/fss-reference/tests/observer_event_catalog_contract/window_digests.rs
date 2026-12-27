#![forbid(unsafe_code)]
//! Independent preimages for the native observer window. No production encoder is used.

use super::*;

fn text(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend((value.len() as u64).to_be_bytes());
    bytes.extend(value.as_bytes());
}

fn digest(bytes: &mut Vec<u8>, value: ContentDigest) {
    bytes.push(1); // SHA-256 discriminator, no length prefix
    bytes.extend(value.bytes());
}

fn hash(domain: &str, fields: impl FnOnce(&mut Vec<u8>)) -> ContentDigest {
    let mut bytes = Vec::new();
    text(
        &mut bytes,
        &format!("fss.agent_report_catalog.observer_window.{domain}.v1"),
    );
    fields(&mut bytes);
    ContentDigest::sha256(&bytes)
}

#[test]
fn hidden_lifecycle_and_all_eight_preimages_bind_the_returned_page() -> TestResult {
    let root = directory("observer-window-digest-vectors")?;
    let writer = cx("observer-window-digest-vectors")?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &writer)?;
    // Three distinct batches. The sensor and site gaps must both survive the time filter.
    let mut events = Vec::new();
    for (at, sensor_id) in [(11, Some(sensor()?)), (52, Some(sensor()?)), (83, None)] {
        let record = record(
            &deployment,
            RetainedObserverEventKind::Gap {
                sensor_id,
                reason: "process_start_continuity_unknown".to_owned(),
                dropped_count: 0,
            },
            at,
        )?;
        let ids = retain(&mut deployment, &[record], &writer)?;
        let batch = deployment
            .ledger()
            .batches()
            .last()
            .ok_or("missing batch")?;
        events.push((
            ids[0],
            batch.batch_digest,
            batch.new_anchor.commit_sequence,
            at,
        ));
    }
    drop(deployment);
    writer.drain_and_finalize();
    let before = snapshot(&root)?;
    let mut request = request()?;
    request.max_entries = 1;
    request.filter.from_ns = Some(-12);
    request.filter.through_ns = Some(30);
    let reader = reader(&root, &request)?;
    let limits = ReportCatalogLimits {
        max_reports: 7,
        max_objects: 103,
        ..ReportCatalogLimits::default()
    };
    let page = query_observer_catalog_window(&root, &request, limits, &reader, &|| false)?;
    assert_eq!((page.scanned_reports, page.matched_reports), (3, 1));
    assert_eq!(page.rows[0].report_digest, events[0].0);

    let mut index = hash("index", |b| b.extend(3_u64.to_be_bytes()));
    let sensor_seq = events[1].2;
    let site_seq = events[2].2;
    events.sort_by_key(|event| event.0);
    for (event, batch, sequence, at) in events {
        index = hash("index-entry", |b| {
            digest(b, index);
            digest(b, event);
            digest(b, batch);
            b.extend(sequence.to_be_bytes());
            b.extend(at.to_be_bytes());
            b.extend(at.to_be_bytes());
        });
    }
    let verified = hash("lifecycle", |b| {
        digest(b, index);
        b.push(1);
        b.extend(site_seq.to_be_bytes());
        b.extend(1_u64.to_be_bytes());
        text(b, "sensor:front");
        b.extend(sensor_seq.to_be_bytes());
    });
    let scope = hash("scope", |b| {
        let basis = fss_core::reference_contract_basis();
        text(b, &basis.semantic_protocol);
        digest(b, basis.schema_catalog_digest);
        text(b, &basis.ontology_generation_id);
        digest(b, basis.operation_registry_digest);
        digest(b, basis.view_registry_digest);
        digest(b, basis.capability_registry_digest);
        digest(b, basis.error_registry_digest);
        digest(b, basis.cost_registry_digest);
        text(b, &basis.producer_release_id);
        assert!(basis.accepted_nightly.is_none());
        b.push(0);
        text(b, &page.anchor_token);
        text(b, "principal:observer-catalog");
        b.push(1);
        text(b, "observer_event");
        b.push(1);
        b.extend((-12_i128).to_be_bytes());
        b.push(1);
        b.extend(30_i128.to_be_bytes());
        b.extend(1_u32.to_be_bytes());
        let snapshot = limits.read.snapshot;
        for limit in [
            7,
            103,
            limits.read.max_read_bytes,
            limits.read.max_read_objects,
            snapshot.max_layout_bytes,
            snapshot.max_journal_bytes,
            snapshot.max_object_bytes,
            snapshot.max_events,
            snapshot.max_revisions_per_event,
        ] {
            b.extend((limit as u64).to_be_bytes());
        }
    });
    assert_eq!(page.plan.original_text_digest(), scope);
    let selection = hash("selection", |b| {
        digest(b, scope);
        digest(b, page.plan.plan_digest());
        digest(b, verified);
        b.extend(3_u64.to_be_bytes());
        b.extend(1_u64.to_be_bytes());
    });
    assert_eq!(page.selection_witness, selection);
    let stream = hash("stream", |b| {
        digest(b, selection);
        digest(b, verified);
    });
    assert_eq!(page.cursor.source_digest, stream);
    let consumed = page.cursor.cursor_digest;
    let request_digest = hash("request", |b| {
        digest(b, scope);
        digest(b, consumed);
    });
    assert_eq!(page.request_digest, request_digest);
    let decision = hash("decision", |b| {
        digest(b, request_digest);
        digest(b, selection);
        digest(b, page.admission.receipt_digest());
        digest(b, page.page.page_digest);
    });
    assert_eq!(page.decision_digest, decision);

    let mut exchanged = page.cursor.clone();
    std::mem::swap(
        &mut exchanged.source_digest,
        &mut exchanged.selection_witness,
    );
    assert_eq!(
        exchanged.validate_at(exchanged.issued_at),
        Err(fss_core::ContractError::DigestMismatch.into())
    );
    let reversed = hash("request", |b| {
        digest(b, consumed);
        digest(b, scope);
    });
    assert_ne!(reversed, request_digest);
    for foreign in [reversed, exchanged.computed_digest()] {
        request.continuation = Some(format!("continuation:{foreign}"));
        assert!(matches!(
            query_observer_catalog_window(&root, &request, limits, &reader, &|| false),
            Err(ReportCatalogError::Continuation(
                fss_core::ContinuationError::WrongStream
            ))
        ));
    }
    reader.drain_and_finalize();
    assert_eq!(snapshot(&root)?, before);
    Ok(())
}
