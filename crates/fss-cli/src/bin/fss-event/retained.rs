#![forbid(unsafe_code)]
//! Native event inspection and preparation through immutable custody, without a publisher or recovery.

use std::collections::BTreeSet;

use fss_reference::ingest::analysis::{AnalysisPlan, AnalysisReport};
use fss_reference::ingest::package_event::{PackageEvent, PackageEventError};
use fss_reference::ingest::recorded_event::RecordedEvent;
use fss_reference::retained_source::{ImmutableRetainedSource, RetainedSource};

use super::*;

pub(super) fn run(mut options: Options, destination: &mut impl Write) -> RunResult<()> {
    options.root = fs::canonicalize(&options.root)?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:event-cli".into(),
        operation_id: OperationId::parse("operation:event-cli")?,
        principal: options.principal.clone(),
        capabilities: vec!["ADP-REPLAY-001".into(), "CAP-READ-MEDIA-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(options.read_limits.max_read_bytes as u64)
            .storage_operations(options.read_limits.max_read_objects as u64)
            .build()?,
        privacy_scope: familiarity::PRIVACY_SCOPE.into(),
        retention_scope: "retention:existing-deployment-policy".into(),
        anchor_universe: ContentDigest::sha256(options.site.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    let cx = ReplayCx::from_context_authority_read_only(&authority, options.root.clone())?;
    let deadline = retained_read::ReadDeadline::start(retained_read::DEADLINE);
    let cancelled = || deadline.stopped();
    let result = (|| -> RunResult<()> {
        let deployment = ImmutableRetainedSource::open_cancellable(
            &options.root,
            options.read_limits,
            &cx,
            &cancelled,
        )?;
        if deployment.site_lineage() != options.site {
            return Err(io::Error::other("retained deployment site lineage mismatch").into());
        }
        let mut budget = AnalysisBudget::new(options.detection_units, options.association_units);
        let mut exports = Vec::new();
        let mut buffer = Vec::new();
        let out = &mut buffer;
        match &options.action {
            Action::Prepare {
                report,
                digest,
                track,
            } => {
                prepare_event(
                    &options,
                    &deployment,
                    report,
                    *digest,
                    *track,
                    &mut budget,
                    &cx,
                    out,
                    &mut exports,
                )?;
            }
            Action::Report {
                import,
                interpretation,
                detector,
                tracking,
                runs,
                output,
            } => {
                let plan = AnalysisPlan::new(
                    *import,
                    *interpretation,
                    detector.clone(),
                    *tracking,
                    read_runs(runs, &cx)?,
                )?;
                let report =
                    AnalysisReport::read(&deployment, &plan, &options.limits, &mut budget, &cx)?;
                exports.push((output.clone(), report.encoded().to_vec()));
                let tracks: BTreeSet<_> = report
                    .observations()
                    .iter()
                    .flat_map(|o| &o.tracking().tracks)
                    .filter(|t| t.observed_row.is_some())
                    .map(|t| t.id)
                    .collect();
                writeln!(
                    out,
                    "operation=report_verified\nreport_digest={}\nplan_digest={}\nframes={}\ntrack_count={}",
                    report.digest(),
                    plan.digest(),
                    report.observations().len(),
                    tracks.len()
                )?;
                for track in tracks {
                    writeln!(out, "track={track}")?;
                }
                writeln!(
                    out,
                    "detection_work_units={}\nassociation_work_units={}\nabsence_certifiable=false\neffects_authorized=false",
                    budget.detection.used(),
                    budget.association.used()
                )?;
            }
            Action::PackageReport {
                report,
                label,
                tracking,
                output,
            } => {
                let analysis =
                    PackageAnalysisReport::read(&deployment, *report, label, *tracking, &cx)?;
                if analysis.encoded().len() > options.limits.maximum_report_bytes {
                    return Err(PackageEventError::Limit.into());
                }
                exports.push((output.clone(), analysis.encoded().to_vec()));
                let retained = analysis.retained();
                let record = retained.record();
                let confirmed: Vec<_> = analysis.tracks().iter().filter(|t| t.confirmed).collect();
                writeln!(
                    out,
                    "operation=package_report_verified\nreport_digest={}\npackage_report={}\npackage_detection_root={}\npackage_digest={}\nmodel_id={}\ngeneration={}\nlabel={}\nframes={}\ntrack_count={}",
                    analysis.digest(),
                    record.report_digest,
                    retained.root(),
                    record.package_digest,
                    record.model_id,
                    record.generation,
                    analysis.label(),
                    record.frames.len(),
                    confirmed.len()
                )?;
                for track in confirmed {
                    writeln!(out, "track={}", track.identity)?;
                }
                writeln!(
                    out,
                    "scores=uncalibrated\nabsence_certifiable=false\neffects_authorized=false"
                )?;
            }
            Action::Read(id) if id.as_str().starts_with("event:package:") => {
                read_package_event(&options, &deployment, id, &cx, out, &mut exports)?;
            }
            Action::Read(id) if is_watch_family_event(id) => {
                read_watch_family_event(&options, &deployment, id, &cx, out, &mut exports)?;
            }
            Action::Read(id) => {
                let record =
                    RecordedEvent::open(&deployment, id, &options.limits, &mut budget, &cx)?;
                let event = record.event();
                if let Some(path) = &options.event_out {
                    exports.push((path.clone(), event.to_canonical_json().into_bytes()));
                }
                if let Some(path) = &options.report_out {
                    exports.push((path.clone(), record.report().encoded().to_vec()));
                }
                writeln!(
                    out,
                    "event_root={}\nauthority_sequence={}\nreport_digest={}\ntrack={}",
                    record.root(),
                    record.authority_anchor().commit_sequence,
                    record.report().digest(),
                    record.track()
                )?;
                writeln!(
                    out,
                    "operation=read_verified\nevent_id={}\nrevision={}\nevent_revision_digest={}\nprovenance_root={}",
                    event.event_id,
                    event.revision,
                    event.revision_digest(),
                    event.decision_path.fingerprint
                )?;
                writeln!(
                    out,
                    "event_state={}\nevent_kind={}\nmodel_receipts={}\nevidence_items={}\ndetection_work_units={}\nassociation_work_units={}",
                    event.state.as_str(),
                    event.kind.as_str(),
                    event.model_receipts.len(),
                    event.evidence.len(),
                    budget.detection.used(),
                    budget.association.used()
                )?;
                writeln!(out, "absence_certifiable=false\neffects_authorized=false")?;
                familiarity::append(&options, &deployment, event, &cx, out)?;
            }
            _ => {
                return Err(io::Error::other(
                    "immutable event inspection requires read, report or prepare",
                )
                .into());
            }
        }
        if buffer.len() > options.limits.maximum_report_bytes {
            return Err(io::Error::other("event inspection output bound exceeded").into());
        }
        // Re-read the opening metadata, every selected payload, custody and publication under
        // the same nonrenewing allowance. No report or export escapes a failed final check.
        deployment.revalidate_snapshot_metadata()?;
        deployment.revalidate()?;
        deadline.admit_delivery()?;
        for (path, bytes) in exports {
            export(&path, &bytes, &options.root, &cx)?;
        }
        destination.write_all(&buffer)?;
        Ok(())
    })();
    cx.drain_and_finalize();
    deadline.finish(result)
}

#[allow(clippy::too_many_arguments)]
fn prepare_event(
    options: &Options,
    deployment: &dyn RetainedSource,
    path: &Path,
    digest: ContentDigest,
    track: ContentDigest,
    budget: &mut AnalysisBudget,
    cx: &ReplayCx,
    out: &mut impl Write,
    exports: &mut Vec<(PathBuf, Vec<u8>)>,
) -> RunResult<()> {
    let bytes = load(path, options.limits.maximum_report_bytes, digest, cx)?;
    let event = if PackageAnalysisReport::is_package_report(&bytes) {
        let proposal = PackageEventProposal::prepare(deployment, &bytes, digest, track, cx)?;
        writeln!(out, "proposal_digest={}", proposal.digest())?;
        let operation = if proposal.status() == PackageEventStatus::AlreadyPublished {
            "already_published"
        } else {
            "prepared"
        };
        print_package_event(proposal.event(), operation, out)?;
        proposal.event().clone()
    } else {
        let proposal = RecordedEventProposal::prepare(
            deployment,
            &bytes,
            digest,
            track,
            &options.limits,
            budget,
            cx,
        )?;
        let event = proposal.event();
        writeln!(out, "proposal_digest={}", proposal.digest())?;
        writeln!(
            out,
            "operation=prepared\nevent_id={}\nrevision={}\nevent_revision_digest={}\nprovenance_root={}",
            event.event_id,
            event.revision,
            event.revision_digest(),
            event.decision_path.fingerprint
        )?;
        writeln!(
            out,
            "event_state={}\nevent_kind={}\nmodel_receipts={}\nevidence_items={}\ndetection_work_units={}\nassociation_work_units={}",
            event.state.as_str(),
            event.kind.as_str(),
            event.model_receipts.len(),
            event.evidence.len(),
            budget.detection.used(),
            budget.association.used()
        )?;
        writeln!(out, "absence_certifiable=false\neffects_authorized=false")?;
        event.clone()
    };
    if let Some(path) = &options.event_out {
        exports.push((path.clone(), event.to_canonical_json().into_bytes()));
    }
    Ok(())
}

fn read_package_event(
    options: &Options,
    deployment: &dyn RetainedSource,
    id: &EventId,
    cx: &ReplayCx,
    out: &mut impl Write,
    exports: &mut Vec<(PathBuf, Vec<u8>)>,
) -> RunResult<()> {
    use fss_cli::agent_json::{array, object, string};

    let record = PackageEvent::open(deployment, id, cx)?;
    if record.report().encoded().len() > options.limits.maximum_report_bytes {
        return Err(PackageEventError::Limit.into());
    }
    // Project only exact rows assigned by the verified analysis. No adjacent detections,
    // supplied scores or additional source reads can enter this inventory.
    let report = record.report();
    let native = report.retained().record();
    let track = report
        .tracks()
        .iter()
        .find(|track| track.identity == record.track())
        .ok_or(PackageEventError::Mismatch)?;
    let mut observations = Vec::with_capacity(track.observations.len());
    for observation in &track.observations {
        cx.checkpoint("package_event:selector_inventory")?;
        let (row, score_bits, bounds, _) =
            observation.detection.ok_or(PackageEventError::Mismatch)?;
        let frame = native
            .frames
            .iter()
            .find(|frame| {
                frame.segment == observation.segment
                    && frame.capsule_digest == observation.capsule_digest
            })
            .ok_or(PackageEventError::Mismatch)?;
        let detection = frame
            .detections
            .iter()
            .find(|detection| detection.row == row && detection.class_index == report.class_index())
            .ok_or(PackageEventError::Mismatch)?;
        if detection.score_bits != score_bits || detection.bounds != bounds {
            return Err(PackageEventError::Mismatch.into());
        }
        observations.push(object(&[
            ("sensor_id", string(&frame.sensor_id)),
            (
                "capture_ns",
                array(&[
                    string(&frame.capture.earliest.0.to_string()),
                    string(&frame.capture.latest.0.to_string()),
                ]),
            ),
            ("score_f32_bits", score_bits.to_string()),
            (
                "selector",
                object(&[
                    ("event_id", string(id.as_str())),
                    (
                        "capsule_digest",
                        string(&observation.capsule_digest.to_text()),
                    ),
                    ("segment", observation.segment.to_string()),
                    ("detection_row", row.to_string()),
                ]),
            ),
        ]));
    }
    let selectors = object(&[
        ("site_lineage", string(deployment.site_lineage())),
        (
            "current_authority_sequence",
            string(&deployment.current_anchor().commit_sequence.to_string()),
        ),
        (
            "expected_authority_root",
            string(&deployment.current_anchor().state_root.to_text()),
        ),
        ("event_id", string(id.as_str())),
        ("expected_event_root", string(&record.root().to_text())),
        ("report_digest", string(&report.digest().to_text())),
        ("track", string(&record.track().to_text())),
        ("package_digest", string(&native.package_digest.to_text())),
        ("model_digest", string(&native.model_digest.to_text())),
        ("contract_digest", string(&native.contract_digest.to_text())),
        ("class_index", report.class_index().to_string()),
        ("label", string(report.label())),
        ("source_custody_verified", "true".to_owned()),
        ("effects_authorized", "false".to_owned()),
        ("observations", array(&observations)),
    ]);
    if selectors.len() > options.limits.maximum_report_bytes {
        return Err(PackageEventError::Limit.into());
    }
    if let Some(path) = &options.event_out {
        exports.push((
            path.clone(),
            record.event().to_canonical_json().into_bytes(),
        ));
    }
    if let Some(path) = &options.report_out {
        exports.push((path.clone(), record.report().encoded().to_vec()));
    }
    writeln!(
        out,
        "event_root={}\nauthority_sequence={}\nreport_digest={}\ntrack={}\nretained_supervisor_sources={}",
        record.root(),
        record.authority_anchor().commit_sequence,
        record.report().digest(),
        record.track(),
        selectors
    )?;
    print_package_event(record.event(), "read_verified", out)?;
    familiarity::append(options, deployment, record.event(), cx, out)
}

fn is_watch_family_event(id: &EventId) -> bool {
    let raw = id.as_str();
    raw.starts_with("event:watch:")
        || raw.starts_with("event:dwell:")
        || raw.starts_with("event:corroborated:")
}

/// Reads and cryptographically verifies a short-window `event:watch:`, `event:dwell:`, or
/// `event:corroborated:` event directly from immutable retained custody without requiring a
/// `recorded-luma` `AnalysisReport`. Explicitly distinguishes a later privacy-mask generation
/// update (`historical_mask_generation_changed=true`) from event/history corruption.
fn read_watch_family_event(
    options: &Options,
    deployment: &dyn RetainedSource,
    id: &EventId,
    cx: &ReplayCx,
    out: &mut impl Write,
    exports: &mut Vec<(PathBuf, Vec<u8>)>,
) -> RunResult<()> {
    use fss_core::{CanonicalDecode, EventHypothesis, ObjectId};
    use fss_object::ObjectManifest;
    use fss_reference::reference_deployment::{FAMILY_EVENT_REVISION, FAMILY_PRIVACY_MASK_POLICY};

    cx.checkpoint("watch_event:read_start")?;
    let object_id = ObjectId::parse(format!("object:event:{}", id.as_str()))?;
    let current = deployment
        .ledger()
        .current()
        .objects
        .get(&object_id)
        .ok_or_else(|| {
            io::Error::other(format!("event not found in deployment: {}", id.as_str()))
        })?;
    let mut committed_sequence = None;
    let mut expected_revision_digest = None;
    for batch in deployment.ledger().batches() {
        for delta in &batch.deltas {
            if delta.object_id == object_id
                && delta.family == FAMILY_EVENT_REVISION
                && delta.new_generation == current.generation
                && delta.payload_digest == current.payload_digest
            {
                committed_sequence = Some(batch.new_anchor.commit_sequence);
                expected_revision_digest = delta.witness_digest;
            }
        }
    }
    let committed_sequence = committed_sequence.ok_or_else(|| {
        io::Error::other(format!(
            "committed event_revision delta missing for {}",
            id.as_str()
        ))
    })?;

    let event_root = current.payload_digest;
    let root_bytes = deployment.read_object(event_root)?;
    if ContentDigest::sha256(&root_bytes) != event_root {
        return Err(io::Error::other("event root digest mismatch").into());
    }
    let manifest = ObjectManifest::from_canonical_bytes(&root_bytes)?;
    let event_payload_digest = manifest
        .metadata_digest()
        .or_else(|| manifest.children().first().copied())
        .ok_or_else(|| io::Error::other("event manifest carries no revision payload"))?;
    let event_bytes = deployment.read_object(event_payload_digest)?;
    if ContentDigest::sha256(&event_bytes) != event_payload_digest {
        return Err(io::Error::other("event revision payload digest mismatch").into());
    }
    let event = EventHypothesis::from_canonical_bytes(&event_bytes)?;
    event.verify()?;
    if event.event_id != *id {
        return Err(io::Error::other("event identity mismatch in committed payload").into());
    }
    let actual_revision_digest = event.revision_digest();
    if let Some(expected) = expected_revision_digest
        && expected != actual_revision_digest
    {
        return Err(
            io::Error::other("event revision digest mismatch against ledger witness").into(),
        );
    }

    // Verify retained provenance root and child metadata integrity.
    let provenance_root = event.decision_path.fingerprint;
    let provenance_bytes = deployment.read_object(provenance_root)?;
    if ContentDigest::sha256(&provenance_bytes) != provenance_root {
        return Err(io::Error::other("event provenance manifest digest mismatch").into());
    }
    let provenance_manifest = ObjectManifest::from_canonical_bytes(&provenance_bytes)?;
    if let Some(meta_digest) = provenance_manifest.metadata_digest() {
        let meta_bytes = deployment.read_object(meta_digest)?;
        if ContentDigest::sha256(&meta_bytes) != meta_digest {
            return Err(io::Error::other("event provenance metadata digest mismatch").into());
        }
    }
    let mut verified_evidence_objects = 0_usize;
    for evidence in &event.evidence {
        cx.checkpoint("watch_event:verify_evidence")?;
        let bytes = deployment.read_object(evidence.digest)?;
        if ContentDigest::sha256(&bytes) != evidence.digest {
            return Err(io::Error::other(format!(
                "evidence object digest mismatch: {}",
                evidence.digest
            ))
            .into());
        }
        verified_evidence_objects += 1;
    }

    // Explicitly check whether any privacy-mask policy for the event's sensors changed AFTER
    // this event was committed, distinguishing mask evolution from history corruption.
    let event_sensors: BTreeSet<&str> = event
        .evidence
        .iter()
        .map(|item| item.failure_domain.as_str())
        .filter(|domain| !domain.is_empty())
        .collect();
    let event_mask_object_ids: BTreeSet<String> = event_sensors
        .iter()
        .flat_map(|domain| {
            let mut ids = Vec::new();
            if let Some(sensor_hex) = domain.strip_prefix("recorded-sensor:") {
                ids.push(format!("object:privacy-mask:{sensor_hex}"));
            }
            if let Ok(sensor) = fss_core::SensorId::parse(*domain)
                && let Ok(mask_id) = fss_reference::ingest::privacy_mask::mask_object_id(&sensor)
            {
                ids.push(mask_id.as_str().to_owned());
            }
            ids
        })
        .collect();
    let mut historical_mask_generation_changed = false;
    for batch in deployment.ledger().batches() {
        if batch.new_anchor.commit_sequence <= committed_sequence {
            continue;
        }
        for delta in &batch.deltas {
            if delta.family == FAMILY_PRIVACY_MASK_POLICY {
                let target = delta.object_id.as_str();
                if event_sensors.is_empty()
                    || event_mask_object_ids.contains(target)
                    || event_sensors.iter().any(|sensor| target.contains(sensor))
                {
                    historical_mask_generation_changed = true;
                }
            }
        }
    }

    if let Some(path) = &options.event_out {
        exports.push((path.clone(), event.to_canonical_json().into_bytes()));
    }
    writeln!(
        out,
        "event_root={}\nauthority_sequence={}\noperation=read_verified\nevent_id={}\nrevision={}\nevent_revision_digest={}\nprovenance_root={}",
        event_root,
        committed_sequence,
        event.event_id,
        event.revision,
        actual_revision_digest,
        provenance_root
    )?;
    writeln!(
        out,
        "event_state={}\nevent_kind={}\nmodel_receipts={}\nevidence_items={}\nverified_evidence_objects={}\nhistorical_mask_generation_changed={}",
        event.state.as_str(),
        event.kind.as_str(),
        event.model_receipts.len(),
        event.evidence.len(),
        verified_evidence_objects,
        historical_mask_generation_changed
    )?;
    writeln!(out, "absence_certifiable=false\neffects_authorized=false")?;
    familiarity::append(options, deployment, &event, cx, out)
}
