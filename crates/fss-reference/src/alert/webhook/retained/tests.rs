#![forbid(unsafe_code)]
//! Retained legacy wire evidence stays verifiable across typed custody metadata.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{IdempotencyKey, ObligationId};
use fss_ledger::{IncompleteTailPolicy, Journal};

use super::*;
use crate::{DurableEffectJournal, EffectJournalCustodyBinding};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fss-webhook-custody-replay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn legacy_webhook_observation_survives_interposed_custody_but_never_unknown_records() -> TestResult
{
    let directory = Directory::new()?;
    let path = directory.0.join("effects.fssj");
    let mut effects = DurableEffectJournal::open_exclusive(&path)?;
    let intent = EffectIntent::new(
        OperationId::parse("op:webhook:custody-replay")?,
        IdempotencyKey::parse("idempotency:webhook:custody-replay")?,
        "alert.dispatch",
        ContentDigest::sha256(b"request"),
        ContentDigest::sha256(b"preconditions"),
    )?;
    effects.prepare(
        intent.clone(),
        ObligationId::parse("obligation:webhook:custody-replay")?,
        "retained webhook acceptance",
        TimestampNs(1),
    )?;
    let prepared = effects
        .effect_journal()
        .prepared_record(&intent.operation_id)?;
    effects.transition(
        &intent.operation_id,
        EffectState::Committed,
        TimestampNs(2),
        None,
        None,
    )?;
    let request = b"POST /fixture HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec();
    // This is a private read-only history fixture, not a live WebhookEvidence or dispatch.
    let observation = codec::Observation {
        intent: intent.clone(),
        route: ContentDigest::sha256(b"fixture route"),
        commitment_root: effects.last_root(),
        sent: request.len(),
        request,
        response: b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n".to_vec(),
        calls: 4,
        committed_ns: 2,
        deadline_ns: 100,
        last_admission_ns: 3,
        outcome: WebhookOutcome::ReceiverAccepted(202),
    };
    effects.bind_custody(EffectJournalCustodyBinding::new(
        ContentDigest::sha256(b"deployment root"),
        effects.store_pin().ok_or("missing Unix owner pin")?,
    )?)?;
    effects.transition(
        &intent.operation_id,
        EffectState::AdapterAccepted,
        TimestampNs(4),
        Some(observation.digest()),
        None,
    )?;
    drop(effects);
    let report = fss_ledger::inspect(&path)?;
    assert!(verify_history_binding(
        report.records(),
        &prepared,
        &observation
    )?);
    // An unknown record after the accepted transition must still be rejected. It cannot be
    // hidden by returning early after finding the observation in an earlier record.
    let mut raw = Journal::open(&path, IncompleteTailPolicy::Reject)?;
    raw.append(u16::MAX, b"unknown semantic effect journal record")?;
    drop(raw);
    let report = fss_ledger::inspect(&path)?;
    assert!(verify_history_binding(report.records(), &prepared, &observation).is_err());
    Ok(())
}
