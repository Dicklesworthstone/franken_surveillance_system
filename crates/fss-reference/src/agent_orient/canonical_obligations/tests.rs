#![forbid(unsafe_code)]
//! Real committed histories: canonical repair debt reaches cold, historical and oriented views.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    AgentView, BatchId, BudgetVector, CanonicalEncode, CaptureInterval, ContentDigest,
    ContextAuthority, EffectIntent, EvidenceDelta, IdempotencyKey, KnowledgeState, ObjectId,
    Obligation, ObligationId, ObligationState, OperationId, Plane, PrincipalId, RootAuthoritySpec,
    TimestampNs,
};
use fss_projection_store::{FAMILY_OBLIGATION, ObligationPayload, ProjectionRecordPayload};

use super::read_and_merge;
use crate::agent_orient::{
    CLAIM_EFFECT_JOURNAL, DeploymentHistory, DeploymentReadError, HistoryPosition, OrientLimits,
    OrientRequest, orient_deployment, read_deployment,
};
use crate::{ReferenceDeployment, ReplayCx};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SITE: &str = "site:canonical-obligation-tests";

struct Fixture {
    directory: PathBuf,
    root: PathBuf,
    cx: ReplayCx,
    next_batch: u64,
}

impl Fixture {
    fn new(label: &str) -> Test<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let directory = std::env::temp_dir().join(format!(
            "fss-canonical-obligations-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&directory)?;
        let root = directory.join("deployment");
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:canonical-obligation-tests".to_owned(),
            operation_id: OperationId::parse("operation:canonical-obligation-tests")?,
            principal: "principal:canonical-obligation-tests".to_owned(),
            capabilities: vec!["ADP-REPLAY-001".to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(64 * 1024 * 1024)
                .storage_operations(65_536)
                .build()?,
            privacy_scope: "privacy:test".to_owned(),
            retention_scope: "retention:test".to_owned(),
            anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
            generation: 1,
        })?;
        let cx = ReplayCx::from_context_authority(&authority, root.clone())?;
        drop(ReferenceDeployment::open(&root, SITE, &cx)?);
        Ok(Self {
            directory,
            root,
            cx,
            next_batch: 1,
        })
    }

    fn retain(
        &mut self,
        object_id: &str,
        generation: u64,
        obligation: &Obligation,
        fspp: bool,
    ) -> Test<ContentDigest> {
        let bytes = if fspp {
            ProjectionRecordPayload::Obligation(ObligationPayload {
                obligation_id: obligation.obligation_id.clone(),
                operation_id: obligation.operation_id.clone(),
                terminal_predicate: obligation.terminal_predicate.clone(),
                state: obligation.state,
                proof_digest: obligation.proof_digest,
            })
            .encode_bytes()?
        } else {
            obligation.try_canonical_bytes()?
        };
        let mut deployment = ReferenceDeployment::open(&self.root, SITE, &self.cx)?;
        let digest = deployment.stage_payload(&bytes)?;
        let sequence = self.next_batch;
        deployment.append_batch(
            BatchId::parse(format!("batch:canonical-obligation:{sequence}"))?,
            vec![EvidenceDelta {
                delta_id: format!("delta:canonical-obligation:{sequence}"),
                family: FAMILY_OBLIGATION.to_owned(),
                object_id: ObjectId::parse(object_id)?,
                prior_generation: (generation > 1).then_some(generation - 1),
                new_generation: generation,
                validity: CaptureInterval::new(
                    TimestampNs(sequence as i128),
                    TimestampNs(sequence as i128),
                )?,
                plane: Plane::Effect,
                payload_digest: digest,
                witness_digest: None,
                operation_id: Some(obligation.operation_id.clone()),
            }],
            vec![digest],
            &self.cx,
        )?;
        self.next_batch += 1;
        Ok(digest)
    }

    fn journal_prepare(&self, obligation: &Obligation) -> Test {
        let mut deployment = ReferenceDeployment::open(&self.root, SITE, &self.cx)?;
        deployment.effects_mut().prepare(
            EffectIntent::new(
                obligation.operation_id.clone(),
                IdempotencyKey::parse("idempotency:canonical-obligation-test")?,
                "fixture:repair",
                ContentDigest::sha256(b"repair-fixture-intent"),
                ContentDigest::sha256(b"repair-fixture-authority"),
            )?,
            obligation.obligation_id.clone(),
            obligation.terminal_predicate.clone(),
            TimestampNs(1),
        )?;
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn pending(label: &str) -> Test<Obligation> {
    Ok(Obligation {
        obligation_id: ObligationId::parse(format!("obligation:repair:{label}"))?,
        operation_id: OperationId::parse(format!("operation:repair:{label}"))?,
        terminal_predicate: "Commit verified repair or an explicit custody-loss disposition"
            .to_owned(),
        state: ObligationState::Pending,
        proof_digest: None,
    })
}

fn request() -> Test<OrientRequest> {
    Ok(OrientRequest {
        view: AgentView::Brief,
        principal: PrincipalId::parse("principal:canonical-obligation-tests")?,
        budget_tokens: None,
    })
}

#[test]
fn canonical_debt_reaches_cold_orient_and_historical_terminal_states_stay_exact() -> Test {
    let mut fixture = Fixture::new("prefix")?;
    let limits = OrientLimits::default();
    let initial = DeploymentHistory::read(&fixture.root, &limits)?.head();
    let obligation = pending("prefix")?;
    fixture.retain("object:repair:prefix", 1, &obligation, true)?;
    let before = read_deployment(&fixture.root, &limits)?;
    assert_eq!(before.obligations, vec![obligation.clone()]);
    assert_eq!(before.open_obligations().len(), 1);
    let oriented = orient_deployment(&before, &request()?, &limits)?;
    assert_eq!(
        oriented.capsule().obligations,
        vec![obligation.obligation_id.clone()]
    );
    let claim = oriented
        .capsule()
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id() == CLAIM_EFFECT_JOURNAL)
        .ok_or("missing history claim")?;
    assert!(claim.evidence_digests().contains(&before.ledger_root));

    let resolved = Obligation {
        state: ObligationState::Verified,
        proof_digest: Some(ContentDigest::sha256(b"fixture-explicit-repair-proof")),
        ..obligation.clone()
    };
    fixture.retain("object:repair:prefix", 2, &resolved, false)?;
    let history = DeploymentHistory::read(&fixture.root, &limits)?;
    assert!(history.snapshot_at(initial)?.obligations.is_empty());
    assert_eq!(
        history.snapshot_at(before.position)?.obligations,
        vec![obligation]
    );
    let current = history.snapshot_at(history.head())?;
    assert_eq!(current.obligations, vec![resolved]);
    assert!(current.open_obligations().is_empty());
    assert!(
        orient_deployment(&current, &request()?, &limits)?
            .capsule()
            .obligations
            .is_empty()
    );
    Ok(())
}

#[test]
fn known_canonical_debt_survives_an_absent_effect_history_without_claiming_completeness() -> Test {
    let mut fixture = Fixture::new("absent-journal")?;
    let obligation = pending("absent-journal")?;
    fixture.retain("object:repair:absent-journal", 1, &obligation, true)?;
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read(&fixture.root, &limits)?;
    let without_effects = history.snapshot_at(HistoryPosition {
        commit_sequence: history.head().commit_sequence,
        effect_records: None,
    })?;
    assert!(!without_effects.effect_journal_present);
    assert_eq!(without_effects.obligations, vec![obligation.clone()]);
    let oriented = orient_deployment(&without_effects, &request()?, &limits)?;
    assert_eq!(
        oriented.capsule().obligations,
        vec![obligation.obligation_id]
    );
    let claim = oriented
        .capsule()
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id() == CLAIM_EFFECT_JOURNAL)
        .ok_or("missing history claim")?;
    assert_eq!(claim.knowledge_state(), KnowledgeState::Unknown);
    assert_eq!(claim.evidence_digests(), vec![without_effects.ledger_root]);
    Ok(())
}

#[test]
fn exact_journal_mirrors_deduplicate_but_conflicting_prefixes_do_not_invent_a_winner() -> Test {
    let mut fixture = Fixture::new("dual-journal")?;
    let obligation = pending("dual-journal")?;
    fixture.journal_prepare(&obligation)?;
    fixture.retain("object:repair:dual-journal", 1, &obligation, true)?;
    let limits = OrientLimits::default();
    let aligned = read_deployment(&fixture.root, &limits)?;
    assert_eq!(aligned.obligations, vec![obligation.clone()]);
    assert_eq!(aligned.operations.len(), 1);
    let terminal = Obligation {
        state: ObligationState::Failed,
        proof_digest: Some(ContentDigest::sha256(b"fixture-terminal-failure")),
        ..obligation.clone()
    };
    fixture.retain("object:repair:dual-journal", 2, &terminal, true)?;
    let history = DeploymentHistory::read(&fixture.root, &limits)?;
    assert!(matches!(
        history.snapshot_at(history.head()),
        Err(DeploymentReadError::Corrupt { .. })
    ));
    assert_eq!(
        history.snapshot_at(aligned.position)?.obligations,
        vec![obligation]
    );
    // A prefix with no effect journal has no contradictory journal record to merge.
    let canonical_only = history.snapshot_at(HistoryPosition {
        commit_sequence: history.head().commit_sequence,
        effect_records: None,
    })?;
    assert_eq!(canonical_only.obligations, vec![terminal]);
    Ok(())
}

#[test]
fn an_object_cannot_replace_an_open_obligation_identity_or_its_terminal_predicate() -> Test {
    for mutation in ["identity", "operation", "predicate"] {
        let mut fixture = Fixture::new(mutation)?;
        let first = pending("owner")?;
        fixture.retain("object:repair:owner", 1, &first, true)?;
        let mut changed = first;
        match mutation {
            "identity" => changed.obligation_id = ObligationId::parse("obligation:repair:other")?,
            "operation" => changed.operation_id = OperationId::parse("operation:repair:other")?,
            _ => changed.terminal_predicate = "A different terminal predicate".to_owned(),
        }
        fixture.retain("object:repair:owner", 2, &changed, true)?;
        assert!(matches!(
            read_deployment(&fixture.root, &OrientLimits::default()),
            Err(DeploymentReadError::Corrupt { .. }),
        ));
    }
    let mut fixture = Fixture::new("duplicate-owner")?;
    let obligation = pending("duplicate-owner")?;
    fixture.retain("object:repair:first", 1, &obligation, true)?;
    fixture.retain("object:repair:second", 1, &obligation, true)?;
    assert!(matches!(
        read_deployment(&fixture.root, &OrientLimits::default()),
        Err(DeploymentReadError::Corrupt { .. }),
    ));
    Ok(())
}

#[test]
fn invalid_terminal_proof_or_corrupt_payload_never_erases_unresolved_debt() -> Test {
    let mut fixture = Fixture::new("proof")?;
    let first = pending("proof")?;
    let first_digest = fixture.retain("object:repair:proof", 1, &first, true)?;
    let first_bytes = ProjectionRecordPayload::Obligation(ObligationPayload {
        obligation_id: first.obligation_id.clone(),
        operation_id: first.operation_id.clone(),
        terminal_predicate: first.terminal_predicate.clone(),
        state: first.state,
        proof_digest: first.proof_digest,
    })
    .encode_bytes()?;
    let history = DeploymentHistory::read(&fixture.root, &OrientLimits::default())?;
    let mut reads = 0;
    let rejected = read_and_merge(&history.batches, Vec::new(), 0, |_, _| {
        reads += 1;
        Ok(first_bytes.clone())
    });
    assert!(matches!(
        rejected,
        Err(DeploymentReadError::Unreadable { .. })
    ));
    assert_eq!(reads, 0);
    let mut corrupt_bytes = first_bytes.clone();
    let last = corrupt_bytes.last_mut().ok_or("empty fixture payload")?;
    *last ^= 1;
    assert!(matches!(
        read_and_merge(&history.batches, Vec::new(), 4096, |_, _| Ok(
            corrupt_bytes.clone()
        )),
        Err(DeploymentReadError::Corrupt { .. }),
    ));
    let payloads = BTreeMap::from([(first_digest, first_bytes)]);
    let exact = read_and_merge(&history.batches, Vec::new(), 4096, |digest, maximum| {
        let bytes = payloads
            .get(&digest)
            .ok_or_else(|| DeploymentReadError::Unreadable {
                reason: "fixture payload missing".to_owned(),
            })?;
        assert!(bytes.len() <= maximum);
        Ok(bytes.clone())
    })?;
    assert_eq!(exact, vec![first.clone()]);
    let invalid_terminal = Obligation {
        state: ObligationState::Verified,
        ..first
    };
    fixture.retain("object:repair:proof", 2, &invalid_terminal, true)?;
    assert!(matches!(
        read_deployment(&fixture.root, &OrientLimits::default()),
        Err(DeploymentReadError::Corrupt { .. }),
    ));
    Ok(())
}

#[test]
fn a_terminal_proof_can_repeat_but_cannot_be_reopened_or_replaced() -> Test {
    for label in ["reopened", "proof-replaced", "terminal-replaced"] {
        let mut fixture = Fixture::new(label)?;
        let initial = pending("terminal-conservation")?;
        fixture.retain("object:repair:terminal-conservation", 1, &initial, true)?;
        let terminal = Obligation {
            state: ObligationState::Verified,
            proof_digest: Some(ContentDigest::sha256(b"first-terminal-proof")),
            ..initial
        };
        fixture.retain("object:repair:terminal-conservation", 2, &terminal, false)?;
        fixture.retain("object:repair:terminal-conservation", 3, &terminal, true)?;
        assert_eq!(
            read_deployment(&fixture.root, &OrientLimits::default())?.obligations,
            vec![terminal.clone()],
        );
        let mut changed = terminal;
        match label {
            "reopened" => {
                changed.state = ObligationState::Pending;
                changed.proof_digest = None;
            }
            "proof-replaced" => {
                changed.proof_digest = Some(ContentDigest::sha256(b"replacement-proof"));
            }
            _ => changed.state = ObligationState::Failed,
        }
        fixture.retain("object:repair:terminal-conservation", 4, &changed, true)?;
        assert!(matches!(
            read_deployment(&fixture.root, &OrientLimits::default()),
            Err(DeploymentReadError::Corrupt { .. }),
        ));
    }
    Ok(())
}
