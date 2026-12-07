#![forbid(unsafe_code)]
//! Escalation must inherit the exact prepared request without changing its effect owner.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::EffectIntent;
use fss_core::effect::EffectAuthority;
use fss_ledger::IncompleteTailPolicy;

use super::*;
use crate::DurableEffectJournal;
use crate::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use crate::notify::escalation::{
    NOTIFY_EFFECT_CLASS, NOTIFY_TERMINAL_PREDICATE, NotifyEffectStore,
    compute_notification_request_digest,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    payload: NotifyPayload,
    route: ContentDigest,
    policy: EscalationPolicy,
}

impl Fixture {
    fn new() -> Test<Self> {
        let jpeg = encode_jpeg(
            16,
            16,
            &[64; 256],
            &JpegConfig {
                quality: 90,
                subsampling: Subsampling::Grayscale,
                restart_interval: 0,
                custom_markers: Vec::new(),
            },
        )?;
        Ok(Self {
            payload: NotifyPayload {
                operation_id: OperationId::parse("op:notify:bound-parent")?,
                idempotency_key: IdempotencyKey::parse("idempotency:notify:bound-parent")?,
                event_root: ContentDigest::sha256(b"original event root"),
                event_revision_digest: ContentDigest::sha256(b"original revision"),
                channel: "webhook-primary".to_owned(),
                event_metadata: Some(NotifyEventMetadata {
                    event_id: EventId::parse("event:bound-parent")?,
                    revision: 1,
                    kind: "unknown_presence".to_owned(),
                    lifecycle: "corroborated".to_owned(),
                    zone_ids: vec!["entry".to_owned()],
                    summary: "original prepared notification".to_owned(),
                }),
                visual_attachment: Some(H3VisualAttachment::build_redacted(
                    ContentDigest::sha256(b"original import"),
                    ContentDigest::sha256(b"original capsule"),
                    "sensor:entry",
                    ContentDigest::sha256(b"original mask binding"),
                    16,
                    16,
                    jpeg,
                )?),
            },
            route: ContentDigest::sha256(b"original primary route"),
            policy: EscalationPolicy {
                policy_id: "bound-parent-policy".to_owned(),
                primary_channel: "webhook-primary".to_owned(),
                fallback_channels: vec!["ntfy-fallback".to_owned()],
                ack_deadline_ns: 10,
                escalate_on_failed: true,
                escalate_on_unacknowledged: false,
                operator_approval_digest: ContentDigest::sha256(b"explicit escalation approval"),
            },
        })
    }

    fn prepare_failed<S: NotifyEffectStore>(&self, store: &mut S) -> Test {
        let prepared = prepare_notification_effect(
            store,
            &self.payload,
            self.route,
            ContentDigest::sha256(b"original preconditions"),
            ObligationId::parse("obligation:notify:bound-parent")?,
            TimestampNs(1),
        )?;
        fail_parent(store, &prepared.intent)
    }

    fn prepare_child<S: NotifyEffectStore>(
        &self,
        store: &mut S,
        payload: &NotifyPayload,
        route: ContentDigest,
        policy: &EscalationPolicy,
    ) -> Result<crate::notify::escalation::PreparedEscalation, crate::notify::NotifyError> {
        prepare_escalation(
            store,
            policy,
            &self.payload.operation_id,
            payload,
            route,
            0,
            ContentDigest::sha256(b"fallback route"),
            TimestampNs(20),
        )
    }

    fn changed_payloads(&self) -> Vec<(&'static str, NotifyPayload)> {
        let mut cases = Vec::new();
        let mut add = |label, mutate: fn(&mut NotifyPayload)| {
            let mut payload = self.payload.clone();
            mutate(&mut payload);
            cases.push((label, payload));
        };
        add("operation", |p| {
            p.operation_id = OperationId::parse("op:notify:unrelated").expect("test identity");
        });
        add("idempotency", |p| {
            p.idempotency_key = IdempotencyKey::parse("idempotency:unrelated").expect("test key");
        });
        add("event root", |p| {
            p.event_root = ContentDigest::sha256(b"other event")
        });
        add("revision digest", |p| {
            p.event_revision_digest = ContentDigest::sha256(b"other revision");
        });
        add("channel", |p| p.channel = "another-primary".to_owned());
        add("metadata omitted", |p| p.event_metadata = None);
        add("event identity", |p| {
            p.event_metadata.as_mut().expect("metadata").event_id =
                EventId::parse("event:unrelated").expect("test event");
        });
        add("metadata revision", |p| {
            p.event_metadata.as_mut().expect("metadata").revision += 1
        });
        add("kind", |p| {
            p.event_metadata.as_mut().expect("metadata").kind = "other".to_owned()
        });
        add("lifecycle", |p| {
            p.event_metadata.as_mut().expect("metadata").lifecycle = "resolved".to_owned()
        });
        add("zones", |p| {
            p.event_metadata
                .as_mut()
                .expect("metadata")
                .zone_ids
                .push("private".to_owned())
        });
        add("summary", |p| {
            p.event_metadata.as_mut().expect("metadata").summary = "substituted message".to_owned()
        });
        add("visual omitted", |p| p.visual_attachment = None);
        add("visual receipt", |p| {
            p.visual_attachment.as_mut().expect("visual").receipt_digest =
                ContentDigest::sha256(b"other visual");
        });
        add("visual bytes with original receipt", |p| {
            p.visual_attachment.as_mut().expect("visual").jpeg_bytes[4] ^= 1;
        });
        cases
    }
}

fn fail_parent<S: NotifyEffectStore>(store: &mut S, intent: &EffectIntent) -> Test {
    store.commit_effect(&intent.operation_id, TimestampNs(2))?;
    store.fail_effect(
        &intent.operation_id,
        TimestampNs(3),
        intent.failure_proof("ERR-NOTIFY-TRANSPORT-001"),
        "ERR-NOTIFY-TRANSPORT-001".to_owned(),
    )?;
    Ok(())
}

#[test]
fn fallback_refuses_substituted_parent_content_and_preserves_valid_payload() -> Test {
    let fixture = Fixture::new()?;
    let mut journal = EffectJournal::new();
    fixture.prepare_failed(&mut journal)?;
    let before = journal.clone();
    for (label, payload) in fixture.changed_payloads() {
        let error = fixture
            .prepare_child(&mut journal, &payload, fixture.route, &fixture.policy)
            .expect_err(label);
        assert_eq!(error.code, ERR_NOTIFY_ESCALATION_001, "{label}");
        assert_eq!(journal, before, "{label} changed the effect journal");
    }
    let prepared = fixture.prepare_child(
        &mut journal,
        &fixture.payload,
        fixture.route,
        &fixture.policy,
    )?;
    let mut expected = fixture.payload.clone();
    expected.operation_id = prepared.lineage.child_operation_id.clone();
    expected.idempotency_key = prepared.lineage.child_idempotency_key.clone();
    expected.channel = fixture.policy.fallback_channels[0].clone();
    assert_eq!(prepared.child_payload, expected);
    assert_ne!(
        prepared.child_payload.operation_id,
        fixture.payload.operation_id
    );
    assert_ne!(
        prepared.child_payload.idempotency_key,
        fixture.payload.idempotency_key
    );
    assert_eq!(prepared.child_receipt.state, EffectState::Prepared);
    assert_eq!(
        prepared.child_receipt.authority,
        EffectAuthority::system_default()
    );
    assert_eq!(
        journal.operation(&fixture.payload.operation_id),
        before.operation(&fixture.payload.operation_id)
    );
    Ok(())
}

#[test]
fn fallback_refuses_wrong_primary_route_policy_effect_class_and_authority() -> Test {
    let fixture = Fixture::new()?;
    let mut journal = EffectJournal::new();
    fixture.prepare_failed(&mut journal)?;
    let before = journal.clone();
    let mut other_policy = fixture.policy.clone();
    other_policy.primary_channel = "different-primary".to_owned();
    for (route, policy) in [
        (
            ContentDigest::sha256(b"substituted primary route"),
            &fixture.policy,
        ),
        (fixture.route, &other_policy),
    ] {
        let error = fixture
            .prepare_child(&mut journal, &fixture.payload, route, policy)
            .expect_err("unbound primary");
        assert_eq!(error.code, ERR_NOTIFY_ESCALATION_001);
        assert_eq!(journal, before);
    }
    for (label, effect_class, authority) in [
        (
            "another effect class",
            "other.effect",
            EffectAuthority::system_default(),
        ),
        (
            "another principal",
            NOTIFY_EFFECT_CLASS,
            EffectAuthority::new("principal:explicit-owner", "effect:execute", None)?,
        ),
        (
            "scoped capability",
            NOTIFY_EFFECT_CLASS,
            EffectAuthority::new("system:operator", "effect:notify:restricted", None)?,
        ),
        (
            "lease fence",
            NOTIFY_EFFECT_CLASS,
            EffectAuthority::new("system:operator", "effect:execute", Some(7))?,
        ),
    ] {
        let mut journal = EffectJournal::new();
        let intent = EffectIntent::new(
            fixture.payload.operation_id.clone(),
            fixture.payload.idempotency_key.clone(),
            effect_class,
            compute_notification_request_digest(&fixture.payload, fixture.route),
            ContentDigest::sha256(b"original preconditions"),
        )?;
        journal.prepare_with_authority(
            intent.clone(),
            ObligationId::parse("obligation:notify:bound-parent")?,
            NOTIFY_TERMINAL_PREDICATE,
            authority,
            TimestampNs(1),
        )?;
        fail_parent(&mut journal, &intent)?;
        let before = journal.clone();
        let error = fixture
            .prepare_child(
                &mut journal,
                &fixture.payload,
                fixture.route,
                &fixture.policy,
            )
            .expect_err(label);
        assert_eq!(error.code, ERR_NOTIFY_ESCALATION_001, "{label}");
        assert_eq!(journal, before, "{label} changed the effect journal");
    }
    Ok(())
}

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fss-escalation-binding-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn reopened_durable_parent_refuses_substitution_without_appending_and_retries_exact_child() -> Test
{
    let fixture = Fixture::new()?;
    let directory = TestDirectory::new()?;
    let path = directory.0.join("effects.fssj");
    let mut journal = DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    fixture.prepare_failed(&mut journal)?;
    drop(journal);
    let before = fs::read(&path)?;
    let mut journal = DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    let parent = journal.operation(&fixture.payload.operation_id).cloned();
    for (label, payload) in fixture.changed_payloads() {
        let error = fixture
            .prepare_child(&mut journal, &payload, fixture.route, &fixture.policy)
            .expect_err(label);
        assert_eq!(error.code, ERR_NOTIFY_ESCALATION_001, "{label}");
        assert_eq!(fs::read(&path)?, before, "{label} appended journal bytes");
        assert_eq!(journal.operations().count(), 1);
        assert_eq!(journal.obligations().count(), 1);
    }
    let prepared = fixture.prepare_child(
        &mut journal,
        &fixture.payload,
        fixture.route,
        &fixture.policy,
    )?;
    assert_eq!(
        journal.operation(&fixture.payload.operation_id),
        parent.as_ref()
    );
    assert_eq!(journal.operations().count(), 2);
    assert_eq!(journal.obligations().count(), 2);
    drop(journal);
    let after_child = fs::read(&path)?;
    let mut journal = DurableEffectJournal::open(&path, IncompleteTailPolicy::Reject)?;
    let retry = fixture.prepare_child(
        &mut journal,
        &fixture.payload,
        fixture.route,
        &fixture.policy,
    )?;
    assert_eq!(retry, prepared);
    assert_eq!(
        fs::read(&path)?,
        after_child,
        "exact child retry appended bytes"
    );
    Ok(())
}
