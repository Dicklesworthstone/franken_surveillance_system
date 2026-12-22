#![forbid(unsafe_code)]
//! Native standing sends have no ordering relative to the ledger or primary effects.
//! Pin their complete observed file and require a fresh orientation when it changes.

use std::collections::BTreeMap;
use std::path::Path;

use fss_core::{CanonicalEncoder, ContentDigest, EffectJournal, Obligation, OperationReceipt};

use super::reader::Reader;
use super::types::{DeploymentReadError, corrupt};
use crate::deployment_status::{StatusError, verified_standing_journal};

/// Coverage of the separate notification history in the agent's effect projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StandingCoverage {
    /// Legacy layout or a status inventory that reports standing effects separately.
    Separate,
    /// No file was observed. Prior sends cannot be ruled out.
    Unavailable,
    /// Complete validated journal, including the explicitly empty case.
    Verified(ContentDigest),
}

#[derive(Clone, Debug)]
pub(super) enum Standing {
    Separate,
    Unavailable,
    Verified {
        digest: ContentDigest,
        length: u64,
        journal: Box<EffectJournal>,
    },
}

fn read_bytes(
    root: &Path,
    reader: &mut Reader<'_>,
    limit: usize,
) -> Result<Option<Vec<u8>>, DeploymentReadError> {
    reader
        .admit()
        .map_err(|_| corrupt("standing read cancelled"))?;
    let dir = root.join("effects");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(corrupt("invalid standing journal directory")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(DeploymentReadError::Unreadable {
                reason: "standing journal directory unavailable".to_owned(),
            });
        }
    }
    reader
        .read_file(&dir.join("standing_alerts.fssj"), limit)
        .map_err(|_| DeploymentReadError::Unreadable {
            reason: "standing journal unavailable or over budget".to_owned(),
        })
}

impl Standing {
    pub(super) fn read(
        root: &Path,
        reader: &mut Reader<'_>,
        limit: usize,
    ) -> Result<Self, DeploymentReadError> {
        let Some(bytes) = read_bytes(root, reader, limit)? else {
            return Ok(Self::Unavailable);
        };
        let journal =
            verified_standing_journal(&bytes, limit, 1024).map_err(|error| match error {
                StatusError::OverBudget => DeploymentReadError::Unreadable {
                    reason: "standing operation inventory exceeds its bound".to_owned(),
                },
                _ => corrupt("standing notification journal failed verification"),
            })?;
        // Status hashes operation IDs. Agent views expose IDs for reconciliation,
        // so only admit the daemon's opaque IDs, including its bounded retry form.
        for obligation in journal.obligations() {
            let operation = obligation.operation_id.as_str();
            let suffix = operation.strip_prefix("op:standing:").unwrap_or_default();
            let digest = match suffix.split_once(':') {
                None => suffix,
                Some((retry, digest))
                    if retry
                        .strip_prefix('r')
                        .and_then(|value| value.parse::<u8>().ok())
                        .is_some_and(|n| retry == format!("r{n}")) =>
                {
                    digest
                }
                _ => return Err(corrupt("invalid standing retry identity")),
            };
            let binding = ContentDigest::sha256(operation.as_bytes()).to_text();
            if digest.len() != 32
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || obligation.obligation_id.as_str() != format!("ob:standing:{}", &binding[7..39])
            {
                return Err(corrupt("invalid standing notification identity"));
            }
        }
        Ok(Self::Verified {
            digest: ContentDigest::sha256(&bytes),
            length: bytes.len() as u64,
            journal: Box::new(journal),
        })
    }

    /// A raw digest comparison also catches same-length replacement, removal and
    /// creation. Charge both reads, including the initial read by the history.
    pub(super) fn recheck(
        &self,
        root: &Path,
        reader: &mut Reader<'_>,
        limit: usize,
    ) -> Result<StandingCoverage, DeploymentReadError> {
        let expected = match self {
            Self::Separate => return Ok(StandingCoverage::Separate),
            Self::Unavailable => None,
            Self::Verified { digest, length, .. } => {
                reader.files_read += 1;
                reader.bytes_read += length;
                Some(*digest)
            }
        };
        let observed = read_bytes(root, reader, limit)?
            .as_deref()
            .map(ContentDigest::sha256);
        if observed != expected {
            return Err(DeploymentReadError::NotCommitted {
                reason: "standing notifications changed, reopen the deployment history".to_owned(),
            });
        }
        Ok(expected.map_or(StandingCoverage::Unavailable, StandingCoverage::Verified))
    }

    /// Preserve existing bindings when there is no standing prefix. For native
    /// journals bind both independent commitments without inventing a record count.
    pub(super) fn bind(&self, primary: ContentDigest) -> ContentDigest {
        let Self::Verified { digest, .. } = self else {
            return primary;
        };
        let mut encoded = CanonicalEncoder::new();
        encoded.text("fss.agent_standing_effects.v1");
        encoded.digest(primary);
        encoded.digest(*digest);
        ContentDigest::sha256(&encoded.finish())
    }

    pub(super) fn merge(
        &self,
        operations: &mut Vec<OperationReceipt>,
        obligations: &mut Vec<Obligation>,
    ) -> Result<(), DeploymentReadError> {
        let Self::Verified { journal, .. } = self else {
            return Ok(());
        };
        let primary: BTreeMap<_, _> = operations
            .iter()
            .map(|op| (&op.intent.operation_id, op))
            .collect();
        let keys: BTreeMap<_, _> = operations
            .iter()
            .map(|op| (&op.intent.idempotency_key, op))
            .collect();
        let mut additions = Vec::new();
        for op in journal.operations() {
            match (
                primary.get(&op.intent.operation_id),
                keys.get(&op.intent.idempotency_key),
            ) {
                (None, None) => additions.push(op.clone()),
                (Some(existing), Some(same_key)) if *existing == op && *same_key == op => {}
                _ => {
                    return Err(corrupt(
                        "conflicting standing effect histories require reconciliation",
                    ));
                }
            }
        }
        operations.extend(additions);
        // The canonical obligation merger checks identities and lifecycle conflicts.
        obligations.extend(journal.obligations().cloned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::reader::MetadataReadBudget;
    use super::*;
    use crate::durable_effect::EFFECT_TRANSITION_V3_RECORD_KIND;
    use crate::notify::escalation::{NOTIFY_EFFECT_CLASS, NOTIFY_TERMINAL_PREDICATE};
    use fss_core::{
        CanonicalEncode, EffectIntent, EffectJournalTransition, EffectState, IdempotencyKey,
        ObligationId, ObligationState, OperationId, TimestampNs,
    };
    use fss_ledger::{IncompleteTailPolicy, Journal};
    use std::fs;
    use std::path::PathBuf;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const LIMIT: usize = 8192;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(case: &str) -> std::io::Result<Scratch> {
        let root = std::env::temp_dir().join(format!("fss-standing-{case}-{}", std::process::id()));
        fs::create_dir(&root)?;
        let scratch = Scratch(root);
        fs::create_dir(scratch.0.join("effects"))?;
        Ok(scratch)
    }

    fn reader_with(budget: Option<MetadataReadBudget>) -> Reader<'static> {
        Reader {
            files_read: 0,
            bytes_read: 0,
            budget,
            cancelled: None,
            pack_catalog: None,
        }
    }

    fn prepare(key: &str, predicate: &str) -> TestResult<EffectJournalTransition> {
        let id = OperationId::parse(format!("op:standing:{key}"))?;
        let binding = ContentDigest::sha256(id.as_str().as_bytes()).to_text();
        Ok(EffectJournalTransition::Prepare {
            intent: EffectIntent {
                operation_id: id,
                idempotency_key: IdempotencyKey::parse(format!("idem:standing:{key}"))?,
                effect_class: NOTIFY_EFFECT_CLASS.to_owned(),
                request_digest: ContentDigest::sha256(b"fixture"),
                precondition_digest: ContentDigest::sha256(b"permit"),
            },
            obligation_id: ObligationId::parse(format!("ob:standing:{}", &binding[7..39]))?,
            terminal_predicate: predicate.to_owned(),
            now: TimestampNs(1),
        })
    }

    fn append(path: &Path, step: &EffectJournalTransition) -> TestResult {
        let mut writer = Journal::open(path, IncompleteTailPolicy::Reject)?;
        writer.append(
            EFFECT_TRANSITION_V3_RECORD_KIND,
            &step.try_canonical_bytes()?,
        )?;
        Ok(())
    }

    #[test]
    fn arbitrary_standing_predicates_cannot_reach_the_agent() -> TestResult {
        let site = scratch("predicate")?;
        let path = site.0.join("effects/standing_alerts.fssj");
        append(&path, &prepare(KEY, "accepted_at_adapter")?)?;
        let result = Standing::read(&site.0, &mut reader_with(None), LIMIT);
        assert!(matches!(result, Err(DeploymentReadError::Corrupt { .. })));
        Ok(())
    }

    #[test]
    fn current_standing_read_pins_validated_bytes() -> TestResult {
        let site = scratch("read")?;
        let root = site.0.as_path();
        let path = root.join("effects/standing_alerts.fssj");
        let mut reader = reader_with(None);
        let limit = LIMIT;
        let missing = Standing::read(root, &mut reader, limit)?;
        assert!(matches!(missing, Standing::Unavailable));
        drop(Journal::open(&path, IncompleteTailPolicy::Reject)?);
        let empty = Standing::read(root, &mut reader, limit)?;
        assert!(missing.recheck(root, &mut reader, limit).is_err());
        append(&path, &prepare(KEY, NOTIFY_TERMINAL_PREDICATE)?)?;
        assert!(empty.recheck(root, &mut reader, limit).is_err());
        let first = Standing::read(root, &mut reader, limit)?;
        let bytes = fs::read(&path)?;
        assert!(Standing::read(root, &mut reader, bytes.len() - 1).is_err());
        assert!(matches!(
            verified_standing_journal(&bytes, limit, 0),
            Err(StatusError::OverBudget)
        ));
        assert_eq!(
            first.recheck(root, &mut reader, limit)?,
            StandingCoverage::Verified(ContentDigest::sha256(&bytes))
        );
        let mut replaced = bytes.clone();
        replaced[0] ^= 1;
        fs::write(&path, &replaced)?;
        assert!(first.recheck(root, &mut reader, limit).is_err());
        assert!(Standing::read(root, &mut reader, limit).is_err());
        fs::write(&path, &bytes[..bytes.len() - 1])?;
        assert!(Standing::read(root, &mut reader, limit).is_err());
        Ok(())
    }

    #[test]
    fn recheck_charges_the_same_budget_as_the_initial_read() -> TestResult {
        let site = scratch("budget")?;
        let path = site.0.join("effects/standing_alerts.fssj");
        append(&path, &prepare(KEY, NOTIFY_TERMINAL_PREDICATE)?)?;
        let length = fs::read(&path)?.len();
        for (bytes, objects) in [(2 * length, 2), (2 * length - 1, 2), (2 * length, 1)] {
            let budget = MetadataReadBudget::new(bytes, objects);
            let history = Standing::read(&site.0, &mut reader_with(Some(budget.clone())), LIMIT)?;
            let mut snapshot = reader_with(Some(budget.clone()));
            let check = history.recheck(&site.0, &mut snapshot, LIMIT);
            if bytes == 2 * length && objects == 2 {
                assert!(matches!(check?, StandingCoverage::Verified(_)));
                assert_eq!(budget.consumed(), (2 * length as u64, 2));
                assert_eq!(
                    (snapshot.bytes_read, snapshot.files_read),
                    budget.consumed()
                );
            } else {
                assert!(matches!(check, Err(DeploymentReadError::Unreadable { .. })));
                assert!(budget.exhausted());
                assert!(history.recheck(&site.0, &mut snapshot, LIMIT).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn reopened_standing_journal_requires_an_independent_observation() -> TestResult {
        use EffectJournalTransition::{ReconcileVerified, Transition};
        use EffectState::{
            AdapterAccepted, Committed, Indeterminate, Observed, Prepared, Verified,
        };
        use ObligationState::{Indeterminate as Uncertain, Pending, Verified as Resolved};
        let primary = ContentDigest::sha256(b"unchanged primary");
        let proof = ContentDigest::sha256(b"independent observation");
        for lost in [false, true] {
            let site = scratch(if lost { "lost" } else { "accepted" })?;
            let root = site.0.as_path();
            let path = root.join("effects/standing_alerts.fssj");
            let key = if lost {
                format!("r1:{KEY}")
            } else {
                KEY.to_owned()
            };
            let id = OperationId::parse(format!("op:standing:{key}"))?;
            let transition = |next, time, result_digest, error_code| Transition {
                operation_id: id.clone(),
                next,
                now: TimestampNs(time),
                result_digest,
                error_code,
            };
            let reconcile = ReconcileVerified {
                operation_id: id.clone(),
                now: TimestampNs(5),
                proof_digest: proof,
            };
            let outcome = if lost {
                (
                    transition(Indeterminate, 3, None, Some("lost_ack".into())),
                    Indeterminate,
                    Uncertain,
                )
            } else {
                (
                    transition(
                        AdapterAccepted,
                        3,
                        Some(ContentDigest::sha256(b"local ack")),
                        None,
                    ),
                    AdapterAccepted,
                    Pending,
                )
            };
            let mut previous = Standing::read(root, &mut reader_with(None), LIMIT)?;
            for (step, expected, debt) in [
                (prepare(&key, NOTIFY_TERMINAL_PREDICATE)?, Prepared, Pending),
                (transition(Committed, 2, None, None), Committed, Pending),
                outcome,
                (
                    transition(Observed, 4, Some(proof), None),
                    Observed,
                    if lost { Uncertain } else { Pending },
                ),
                (reconcile.clone(), Verified, Resolved),
            ] {
                append(&path, &step)?;
                let bytes = fs::read(&path)?;
                assert!(matches!(
                    previous.recheck(root, &mut reader_with(None), LIMIT),
                    Err(DeploymentReadError::NotCommitted { .. })
                ));
                let current = Standing::read(root, &mut reader_with(None), LIMIT)?;
                assert_ne!(current.bind(primary), previous.bind(primary));
                let (mut operations, mut obligations) = (Vec::new(), Vec::new());
                current.merge(&mut operations, &mut obligations)?;
                assert_eq!((operations.len(), obligations.len()), (1, 1));
                assert_eq!(operations[0].state, expected);
                assert_eq!(obligations[0].operation_id, id);
                assert_eq!(obligations[0].state, debt);
                if matches!(expected, AdapterAccepted | Indeterminate) {
                    let invalid = root.join("skipped-observation.fssj");
                    fs::write(&invalid, &bytes)?;
                    append(&invalid, &reconcile)?;
                    assert!(matches!(
                        verified_standing_journal(&fs::read(invalid)?, LIMIT, 1),
                        Err(StatusError::Corrupt)
                    ));
                }
                current.recheck(root, &mut reader_with(None), LIMIT)?;
                assert_eq!(fs::read(&path)?, bytes);
                previous = current;
            }
        }
        Ok(())
    }

    #[test]
    fn standing_commitments_bind_both_inputs_and_separate_empty_from_missing() {
        let primary = ContentDigest::sha256(b"primary");
        let empty = Standing::Verified {
            digest: ContentDigest::sha256(&[]),
            length: 0,
            journal: Box::default(),
        };
        assert_eq!(Standing::Separate.bind(primary), primary);
        assert_eq!(Standing::Unavailable.bind(primary), primary);
        assert_ne!(empty.bind(primary), primary);
        assert_ne!(
            empty.bind(primary),
            empty.bind(ContentDigest::sha256(b"other"))
        );
    }

    #[test]
    fn accepted_send_deduplicates_only_exact_mirrors() -> Result<(), Box<dyn std::error::Error>> {
        let mut journal = EffectJournal::default();
        let id = OperationId::parse("op:standing:fixture")?;
        let prepared = journal
            .prepare(
                EffectIntent {
                    operation_id: id.clone(),
                    idempotency_key: IdempotencyKey::parse("idem:standing:fixture")?,
                    effect_class: crate::notify::escalation::NOTIFY_EFFECT_CLASS.to_owned(),
                    request_digest: ContentDigest::sha256(b"request"),
                    precondition_digest: ContentDigest::sha256(b"approval"),
                },
                ObligationId::parse("obl:standing:fixture")?,
                NOTIFY_TERMINAL_PREDICATE,
                TimestampNs(1),
            )?
            .clone();
        journal.transition(&id, EffectState::Committed, TimestampNs(2), None, None)?;
        let accepted = journal
            .transition(
                &id,
                EffectState::AdapterAccepted,
                TimestampNs(3),
                Some(ContentDigest::sha256(b"exchange")),
                None,
            )?
            .clone();
        let standing = Standing::Verified {
            digest: accepted.receipt_digest(),
            length: 0,
            journal: Box::new(journal),
        };
        let mut operations = Vec::new();
        let mut obligations = Vec::new();
        standing.merge(&mut operations, &mut obligations)?;
        assert_eq!(operations, vec![accepted.clone()]);
        assert_eq!(obligations.len(), 1);
        assert_eq!(obligations[0].state, fss_core::ObligationState::Pending);
        standing.merge(&mut operations, &mut Vec::new())?;
        assert_eq!(operations.len(), 1);
        assert!(
            standing
                .merge(&mut vec![prepared], &mut Vec::new())
                .is_err()
        );
        let mut reused = accepted;
        reused.intent.operation_id = OperationId::parse("op:standing:other")?;
        assert!(standing.merge(&mut vec![reused], &mut Vec::new()).is_err());
        Ok(())
    }
}
