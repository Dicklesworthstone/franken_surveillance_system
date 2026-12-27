#![forbid(unsafe_code)]
//! Independent native hold publisher. Every variant has a newly committed,
//! internally consistent ledger and verified pack records.

use super::*;
use fss_core::{
    ClockBasis, DecisionPath, EventEvidence, EventHypothesis, EventId, EventKind, EventState,
    EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval, SensorId, StreamId,
};
use fss_pack::{MEDIA_FRAME_FLAG_KEYFRAME, MediaChunkBuilder, MediaCodec, PACK_KIND_MEDIA_CHUNK};
use fss_projection_store::{
    EventRevisionPayload, EvidenceHoldPayload, FAMILY_EVENT_REVISION, FAMILY_EVIDENCE_HOLD,
    FAMILY_FOOTAGE_IMPORT, FootageAdapterKind, FootageImportPayload,
    ProjectionRecordPayload as Row,
};
use fss_reference::retained_source::native::native_sensor_component;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Event,
    Manual,
    RepeatedSource,
    ChangedSource,
    NonNativeAlias,
    SupersededSource,
    WrongWitness,
    ShadowedSource,
    UnrelatedSensor,
    OtherSensorRoot,
    WrongKind,
    MisnamedRoot,
    UnpublishedEvent,
    InvalidOperatorTime,
    InvalidGeneration,
    ReleasedBeforeTerminal,
}

fn event(at: TimestampNs) -> TestResult<EventHypothesis> {
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.into(),
        event_id: EventId::parse("event:gate")?,
        revision: 1,
        supersedes: None,
        state: EventState::Corroborated,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::point(at),
        uncertainty_reason: None,
        zone_ids: vec!["gate".into()],
        track_ids: vec![],
        probability: ProbabilityInterval::with_calibration(
            0.91,
            0.97,
            ContentDigest::sha256(b"cal"),
        )?,
        evidence: ["power:a", "power:b"]
            .into_iter()
            .map(|domain| EventEvidence {
                digest: ContentDigest::sha256(domain.as_bytes()),
                class: EvidenceClass::Observed,
                failure_domain: domain.into(),
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                capsule_digest: None,
                identity_digest: Some(ContentDigest::sha256(domain.as_bytes())),
            })
            .collect(),
        model_receipts: vec![],
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"policy"),
            fingerprint: ContentDigest::sha256(b"fingerprint"),
            abstained: false,
            abstention_reason: None,
        },
    };
    event.verify()?;
    Ok(event)
}

fn publish(root: &Path, case: Case) -> TestResult {
    create_v2_site(root, false)?;
    let store = PackStore::open(root, PackConfig::default())?;
    let mut ledger = MerkleEpochLedger::open(
        root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let put = |kind, bytes: &[u8]| -> TestResult<ContentDigest> {
        let digest = ContentDigest::sha256(bytes);
        store.append_batch(&[PackObjectInput {
            expected_digest: Some(digest),
            object_kind: kind,
            flags: 0,
            payload: bytes,
        }])?;
        Ok(digest)
    };
    let at = TimestampNs(100);
    let sensor = SensorId::parse("sensor:gate")?;
    let other = SensorId::parse("sensor:kitchen")?;
    let stream = StreamId::parse("stream:gate")?;
    let mut builder =
        MediaChunkBuilder::new(stream.as_str(), MediaCodec::H264, ClockBasis::HostMonotonic)?;
    builder.push_frame(1, at, MEDIA_FRAME_FLAG_KEYFRAME, b"gate")?;
    let chunk = builder.build()?;
    let target = put(
        if case == Case::WrongKind {
            PACK_KIND_RAW_PAYLOAD
        } else {
            PACK_KIND_MEDIA_CHUNK
        },
        &chunk.bytes,
    )?;
    let descriptor = Row::FootageImport(FootageImportPayload {
        import_id: target,
        adapter_kind: FootageAdapterKind::Rtsp,
        sensor_id: sensor.clone(),
        stream_id: stream,
        capture_interval: CaptureInterval::point(at),
        manifest_digest: target,
        capsule_count: 1,
        total_bytes: chunk.bytes.len() as u64,
        adapter_id: "adapter:rtsp".into(),
        adapter_generation: if case == Case::InvalidGeneration {
            "gen:01"
        } else {
            "gen:1"
        }
        .into(),
        completed: true,
    })
    .encode_bytes()?;
    let descriptor_root = put(PACK_KIND_METADATA, &descriptor)?;
    let component = native_sensor_component(if case == Case::OtherSensorRoot {
        &other
    } else {
        &sensor
    });
    let name = format!("gop:{component}:1:1");
    store.publish_root(VirtualRootRecord::new(
        name.clone(),
        target,
        if matches!(case, Case::MisnamedRoot | Case::ShadowedSource) {
            "clip"
        } else {
            "media-gop-v2"
        },
        1,
        (chunk.bytes.len() + descriptor.len()) as u64,
        1,
        at,
        Some(descriptor_root),
    )?)?;
    let source = EvidenceDelta {
        delta_id: "delta:footage:1".into(),
        family: FAMILY_FOOTAGE_IMPORT.into(),
        object_id: ObjectId::parse(format!("obj:footage:{name}"))?,
        prior_generation: None,
        new_generation: 1,
        plane: Plane::Authority,
        validity: CaptureInterval::point(at),
        payload_digest: descriptor_root,
        witness_digest: Some(target),
        operation_id: None,
    };
    let batch = ledger.prepare_batch(
        BatchId::parse("batch:source:1")?,
        vec![source.clone()],
        [target, descriptor_root],
    )?;
    ledger.append_batch(batch)?;

    let mut deltas = vec![];
    let mut roots = vec![];
    let (scope, hold_id) = if matches!(case, Case::Manual | Case::InvalidOperatorTime) {
        ("daemon:media-gop".to_owned(), "hold:owner".to_owned())
    } else {
        let event = event(at)?;
        let event_root = if case == Case::UnpublishedEvent {
            descriptor_root
        } else {
            put(PACK_KIND_METADATA, &event.to_revision_bytes()?)?
        };
        let summary = Row::EventRevision(EventRevisionPayload {
            event_id: event.event_id.clone(),
            revision: event.revision,
            state: event.state,
            kind: event.kind,
            zones: event.zone_ids,
            sensor_ids: if case == Case::UnrelatedSensor {
                vec![other]
            } else {
                vec![sensor, other]
            },
            interval: event.interval,
            event_root,
            supersedes: None,
            corroborated: true,
            tamper_open: false,
        })
        .encode_bytes()?;
        let payload = put(PACK_KIND_METADATA, &summary)?;
        deltas.push(EvidenceDelta {
            delta_id: "delta:event:2".into(),
            family: FAMILY_EVENT_REVISION.into(),
            object_id: ObjectId::parse("obj:event:event_gate")?,
            prior_generation: None,
            new_generation: 1,
            plane: Plane::Cognition,
            validity: event.interval,
            payload_digest: payload,
            witness_digest: Some(event_root),
            operation_id: None,
        });
        roots.extend([event_root, payload]);
        let id = event.event_id.as_str();
        let key = ContentDigest::sha256(format!("{id}\0{}", target.to_text()).as_bytes());
        (
            format!("daemon:event:{id}"),
            format!("hold:event-gop:{}", key.to_text()),
        )
    };
    let identity = ContentDigest::sha256(hold_id.as_bytes()).to_text();
    let row = Row::EvidenceHold(EvidenceHoldPayload {
        hold_id,
        scope,
        target_digest: target,
        active: case != Case::ReleasedBeforeTerminal,
    })
    .encode_bytes()?;
    let payload = put(PACK_KIND_METADATA, &row)?;
    deltas.push(EvidenceDelta {
        delta_id: format!("delta:retention-hold:{identity}:1"),
        family: FAMILY_EVIDENCE_HOLD.into(),
        object_id: ObjectId::parse(format!("obj:retention-hold:{identity}"))?,
        prior_generation: None,
        new_generation: 1,
        plane: Plane::Authority,
        validity: CaptureInterval::point(if case == Case::InvalidOperatorTime {
            TimestampNs(99)
        } else {
            at
        }),
        payload_digest: payload,
        witness_digest: Some(target),
        operation_id: None,
    });
    roots.push(payload);
    let batch = ledger.prepare_batch(BatchId::parse("batch:hold:2")?, deltas, roots)?;
    ledger.append_batch(batch)?;
    if matches!(
        case,
        Case::RepeatedSource
            | Case::ChangedSource
            | Case::NonNativeAlias
            | Case::SupersededSource
            | Case::WrongWitness
            | Case::ShadowedSource
    ) {
        // The ordered index selects the latest declaration for the chunk. A
        // byte-identical new root is legal. No new camera or clock may inherit a pin.
        let Row::FootageImport(mut import) = Row::decode_bytes(&descriptor)? else {
            return Err("unreadable original descriptor".into());
        };
        if case == Case::ChangedSource {
            import.sensor_id = SensorId::parse("sensor:kitchen")?;
        }
        let alias_name = format!("gop:{}:1:2", native_sensor_component(&import.sensor_id));
        let raw = Row::FootageImport(import).encode_bytes()?;
        let digest = put(PACK_KIND_METADATA, &raw)?;
        let mut alias = source;
        alias.delta_id = "delta:footage:2".into();
        if case == Case::SupersededSource {
            alias.family = "annotation".to_owned();
            alias.prior_generation = Some(1);
            alias.new_generation = 2;
        } else if case == Case::NonNativeAlias {
            alias.object_id = ObjectId::parse("obj:other:source")?;
        } else {
            store.publish_root(VirtualRootRecord::new(
                alias_name.clone(),
                target,
                "media-gop-v2",
                1,
                (chunk.bytes.len() + raw.len()) as u64,
                1,
                at,
                Some(digest),
            )?)?;
            alias.object_id = ObjectId::parse(format!("obj:footage:{alias_name}"))?;
        }
        alias.payload_digest = digest;
        if case == Case::WrongWitness {
            // The reducer keys by payload, independently of the claimed witness.
            alias.witness_digest = Some(digest);
        }
        let batch = ledger.prepare_batch(
            BatchId::parse("batch:second-source:3")?,
            vec![alias],
            [target, digest],
        )?;
        ledger.append_batch(batch)?;
    }
    Ok(())
}

#[test]
fn only_the_committed_source_can_satisfy_an_event_or_operator_hold() -> TestResult {
    let mut missed = vec![];
    for case in [
        Case::Event,
        Case::Manual,
        Case::RepeatedSource,
        Case::ChangedSource,
        Case::NonNativeAlias,
        Case::SupersededSource,
        Case::WrongWitness,
        Case::ShadowedSource,
        Case::UnrelatedSensor,
        Case::OtherSensorRoot,
        Case::WrongKind,
        Case::MisnamedRoot,
        Case::UnpublishedEvent,
        Case::InvalidOperatorTime,
        Case::InvalidGeneration,
        Case::ReleasedBeforeTerminal,
    ] {
        let tmp = TempRoot::new("holds")?;
        let root = tmp.path().join("site");
        publish(&root, case)?;
        let cx = make_cx(tmp.path())?;
        let plan = prepare_backup(
            &root,
            DeploymentLimits::standard(),
            BackupLimits::default(),
            &AllowAll,
            &cx,
        );
        match case {
            Case::Event | Case::Manual | Case::RepeatedSource => {
                if let Err(BackupError::Corrupt("hold_authority")) = plan {
                    missed.push(case);
                } else {
                    plan?;
                }
            }
            _ => match plan {
                Err(BackupError::Corrupt("hold_authority")) => {}
                Err(other) => return Err(format!("{case:?}: {other:?}").into()),
                Ok(_) => missed.push(case),
            },
        }
    }
    assert!(missed.is_empty(), "wrong hold decisions: {missed:?}");
    Ok(())
}
