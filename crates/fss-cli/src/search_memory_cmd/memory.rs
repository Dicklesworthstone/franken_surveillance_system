#![forbid(unsafe_code)]
//! Execute the local advisory commands. Never disclose a prefix when replay,
//! validation, clock admission or output accounting did not complete.

use super::journal::{Fault, History, Mutation, Origin, Receipt, check};
use super::{
    MemoryCommand, OperationalMemoryNote as Note, journal, reconcile_memory_with_observed,
};
use crate::RequestControl;
use crate::error::ExitIdentity;
use crate::json_output::{array, object, string};
use crate::orient_cmd::{ExecutionDiagnostic, Recovery};
use crate::session_time::Clock;
use fss_core::{PrincipalId, ProvenanceClass, json_input::MAX_INPUT_BYTES};
use fss_search::memory::{MAX_MEMORY_QUERY_LIMIT, validate_memory_text};
use std::path::Path;

impl Fault {
    pub(super) fn refusal(self) -> (String, ExitIdentity) {
        let deny = ExitIdentity::AGENT_REFUSED;
        let io = ExitIdentity::RUNTIME_FAILURE;
        let never = Recovery::NeverUnchanged;
        let (id, exit, recovery, detail, hint) = match self {
            Self::Read => (
                "ERR-MEMORY-READ-001",
                io,
                Recovery::Operator,
                "The complete operational memory journal could not be verified.",
                "Preserve the original journal. Check permissions, row identities, ordering and the final newline before restoring a verified copy.",
            ),
            Self::Partial => (
                "ERR-MEMORY-APPEND-001",
                io,
                Recovery::WriteStarted,
                "Could not confirm a durable memory journal update.",
                "Preserve the journal. Verify the complete tail and requested ID before retrying. Do not append past a partial row.",
            ),
            Self::Destination => (
                "ERR-MEMORY-APPEND-001",
                io,
                Recovery::Operator,
                "Could not open the local memory destination for append.",
                "Check the root, directory permissions and journal type before retrying.",
            ),
            Self::Conflict => (
                "ERR-MEMORY-DUPLICATE-CONFLICT-001",
                deny,
                never,
                "An existing ID has different content or a different inversion.",
                "Query the journal. Repeat the exact original operation or choose a new ID for a new note.",
            ),
            Self::Missing => (
                "ERR-MEMORY-NOT-FOUND-001",
                deny,
                never,
                "No existing note matches this inversion.",
                "Check the journal and the original memory ID.",
            ),
            Self::Invalid => (
                "ERR-MEMORY-INVALID-INPUT-001",
                deny,
                never,
                "The advisory request violates the operational memory contract.",
                "Check identifiers, advisory text, numeric bounds and the exclusion of private material.",
            ),
            Self::Limit => (
                "ERR-MEMORY-BUDGET-EXCEEDED-001",
                deny,
                never,
                "The journal, record count or complete response exceeds its bound.",
                "Narrow the subject for a query. Preserve an oversized journal for offline review.",
            ),
            Self::Cancelled => (
                crate::error::ERR_CLI_READ_CANCELLED,
                deny,
                Recovery::SafeReadRetry,
                "Memory processing stopped before any note append.",
                "Retry only after the caller authorizes a fresh read.",
            ),
            Self::Clock => (
                "ERR-MEMORY-CLOCK-001",
                deny,
                Recovery::Operator,
                "No valid observation time was available.",
                "Check the clock authority. For replay, specify --now-ns on store or query.",
            ),
            Self::Locked => (
                "ERR-MEMORY-LOCKED-001",
                deny,
                Recovery::Operator,
                "A different reader or writer holds the memory journal.",
                "Wait for it to finish. Retry the identical request without taking over its lock.",
            ),
            Self::LockedAfterCreation => (
                "ERR-MEMORY-LOCKED-001",
                deny,
                Recovery::WriteStarted,
                "Local memory setup created state before a different process acquired the journal.",
                "Wait for it to finish. Verify the journal and requested ID before retrying.",
            ),
        };
        ExecutionDiagnostic::new("memory", id, exit)
            .recovery(recovery)
            .refusal(detail, hint)
    }
}

fn timestamp(
    root: &Path,
    supplied: Option<i128>,
    clock: Clock<'_>,
    control: &RequestControl<'_>,
) -> Result<(i128, Origin), Fault> {
    check(control)?;
    if let Some(ns) = supplied {
        return Ok((ns, Origin::Supplied));
    }
    let principal = PrincipalId::parse("principal:cli-operator").map_err(|_| Fault::Invalid)?;
    let now = clock.ok_or(Fault::Clock)?.observe(root, &principal);
    check(control)?;
    Ok((now.map_err(|_| Fault::Clock)?.0, Origin::Host))
}

fn confirmation(action: &str, receipt: Receipt) -> String {
    let note = receipt.note;
    object(&[
        ("format", string("fss-operational-memory/v1")),
        ("action", string(action)),
        ("memoryId", string(&note.memory_id)),
        ("provenance", string(note.provenance.as_str())),
        ("authoritative", "false".into()),
        ("grantsEffectAuthority", "false".into()),
        ("digest", string(&note.digest.to_text())),
        ("createdAtNs", string(&note.created_at_ns.to_string())),
        ("clockSource", string(receipt.source)),
        ("invertedAntipattern", note.inverted_antipattern.to_string()),
        ("auditHistoryPreserved", "true".into()),
        ("alreadyRecorded", receipt.already_recorded.to_string()),
        ("journalHead", string(&receipt.head.to_text())),
        ("legacyRows", receipt.legacy_rows.to_string()),
    ])
}

fn project(
    history: History,
    subject: Option<&str>,
    now_ns: i128,
    observed: Option<&str>,
    control: &RequestControl<'_>,
) -> Result<String, Fault> {
    let mut rows = Vec::new();
    let mut size = 0usize;
    let mut outside = 0usize;
    for note in &history.notes {
        check(control)?;
        if subject.is_some_and(|filter| filter != note.subject) {
            continue;
        }
        let row = note
            .to_canonical_memory_row("site:local-cli")
            .map_err(|_| Fault::Read)?;
        if now_ns < note.created_at_ns || now_ns > row.scope.privacy_ttl_until_ns.0 {
            outside += 1;
            continue;
        }
        if rows.len() >= MAX_MEMORY_QUERY_LIMIT {
            return Err(Fault::Limit);
        }
        let mut fields = vec![
            ("memoryId", string(&note.memory_id)),
            ("invertedAntipattern", note.inverted_antipattern.to_string()),
            ("injectionTainted", row.tainted.to_string()),
            ("grantsEffectAuthority", "false".into()),
        ];
        if let Some(claim) = observed {
            let result = reconcile_memory_with_observed(note, claim);
            fields.extend([
                (
                    "winningProvenance",
                    string(result.winning_provenance.as_str()),
                ),
                ("canonicalClaim", string(&result.canonical_claim)),
                (
                    "contradictionDetected",
                    result.contradiction_detected.to_string(),
                ),
                (
                    "rememberedOverrodeObserved",
                    result.remembered_overrode_observed.to_string(),
                ),
                ("advisoryNote", string(&result.advisory_note)),
            ]);
        } else {
            fields.extend([
                ("subject", string(&note.subject)),
                ("claim", string(&note.claim)),
                ("provenance", string(note.provenance.as_str())),
                (
                    "decayedConfidence",
                    format!("{:.6}", note.decayed_confidence(now_ns)),
                ),
                ("createdAtNs", string(&note.created_at_ns.to_string())),
            ]);
        }
        let rendered = object(&fields);
        size = size.saturating_add(rendered.len());
        if size > MAX_INPUT_BYTES {
            return Err(Fault::Limit);
        }
        rows.push(rendered);
    }
    let mut result = vec![
        ("format", string("fss-operational-memory/v1")),
        ("authoritative", "false".into()),
        ("grantsEffectAuthority", "false".into()),
        (
            "journalHead",
            history
                .head
                .map_or_else(|| "null".into(), |d| string(&d.to_text())),
        ),
        ("legacyRows", history.legacy_rows.to_string()),
        ("evaluatedAtNs", string(&now_ns.to_string())),
        ("outsideValidity", outside.to_string()),
        ("absenceCertified", "false".into()),
    ];
    if let Some(claim) = observed {
        result.extend([
            ("action", string("reconcile")),
            ("comparisonBasis", string("caller_supplied_observation")),
            ("observationVerified", "false".into()),
            (
                "canonicalWinner",
                string(ProvenanceClass::Observed.as_str()),
            ),
            ("canonicalClaim", string(claim)),
            ("rememberedOverrodeObserved", "false".into()),
            ("verdicts", array(&rows)),
        ]);
    } else {
        result.extend([("action", string("query")), ("notes", array(&rows))]);
    }
    let out = object(&result);
    if out.len() >= MAX_INPUT_BYTES {
        return Err(Fault::Limit);
    }
    check(control)?;
    Ok(out)
}

fn execute(
    command: &MemoryCommand,
    clock: Clock<'_>,
    control: &RequestControl<'_>,
) -> Result<String, Fault> {
    check(control)?;
    match command {
        MemoryCommand::Store {
            root,
            memory_id,
            subject,
            claim,
            confidence_permille,
            half_life_days,
            now_ns,
            ..
        } => {
            let (created_at_ns, origin) = timestamp(root, *now_ns, clock, control)?;
            let note = Note {
                memory_id: memory_id.clone(),
                subject: subject.clone(),
                claim: claim.clone(),
                provenance: ProvenanceClass::Remembered,
                base_confidence: f64::from(*confidence_permille) / 1000.0,
                half_life_days: f64::from(*half_life_days),
                created_at_ns,
                inverted_antipattern: false,
                inversion_reason: None,
                digest: journal::identity(memory_id, subject, claim, created_at_ns),
            };
            let receipt = journal::apply(root, Mutation::Note(&note, origin), control)?;
            Ok(confirmation("store", receipt))
        }
        MemoryCommand::Invert {
            root,
            memory_id,
            reason,
            ..
        } => {
            let receipt = journal::apply(
                root,
                Mutation::Invert {
                    id: memory_id,
                    reason,
                },
                control,
            )?;
            Ok(confirmation("invert", receipt))
        }
        MemoryCommand::Query {
            root,
            subject,
            now_ns,
            ..
        } => {
            let history = journal::inspect(root, control)?;
            let (at, _) = timestamp(root, *now_ns, clock, control)?;
            project(history, subject.as_deref(), at, None, control)
        }
        MemoryCommand::Reconcile {
            root,
            subject,
            observed_claim,
            ..
        } => {
            validate_memory_text(observed_claim).map_err(|_| Fault::Invalid)?;
            let history = journal::inspect(root, control)?;
            let (at, _) = timestamp(root, None, clock, control)?;
            project(history, Some(subject), at, Some(observed_claim), control)
        }
    }
}

pub(crate) fn execute_memory_with_control(
    command: &MemoryCommand,
    clock: Clock<'_>,
    control: &RequestControl<'_>,
) -> (String, ExitIdentity) {
    match execute(command, clock, control) {
        Ok(doc) => (doc, ExitIdentity::SUCCESS),
        Err(error) => error.refusal(),
    }
}
