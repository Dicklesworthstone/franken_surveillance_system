#![forbid(unsafe_code)]
//! Lossless translation of one selected natural-language read. A narrowed
//! owner must be able to represent every selected predicate at the same time.

use crate::agent_json::{object, string};
use fss_core::{AgentOperation, AgentView, KnowledgeState, QueryCompletenessRequested};
use fss_reference::nl_query_compiler::{CompilationResult, CompiledInterpretation, SymbolKind};

#[derive(Clone, Copy)]
pub(super) enum Refusal {
    Redacted,
    Incomplete,
    Ambiguous,
    Unsupported,
}

pub(super) fn payload(
    compiled: &CompilationResult,
    selected: &CompiledInterpretation,
) -> Result<String, Refusal> {
    let plan = compiled.query_plan.as_ref().ok_or(Refusal::Unsupported)?;
    if compiled.epistemic_state == KnowledgeState::Redacted {
        return Err(Refusal::Redacted);
    }
    if compiled.epistemic_state == KnowledgeState::NotObservable
        || matches!(
            plan.completeness_requested(),
            QueryCompletenessRequested::CertifiedAbsence
                | QueryCompletenessRequested::DecisionComplete
        )
    {
        // A metadata page cannot certify absence or complete coverage.
        return Err(Refusal::Incomplete);
    }
    if !compiled.resolved_uris.is_empty() {
        // The typed URI resolver must witness the named deployment, revision
        // and object. A launcher root and a textual ID alone cannot do that.
        return Err(Refusal::Unsupported);
    }
    if selected.operation != AgentOperation::Query && compiled.time_domain.is_some() {
        return Err(Refusal::Unsupported);
    }
    match selected.operation {
        AgentOperation::Doctor if selected.target_ids.is_empty() => Ok("{}".into()),
        AgentOperation::SessionOrient if selected.target_ids.is_empty() => {
            let name = match selected.output_view {
                AgentView::Pulse => "pulse",
                AgentView::EpistemicMap => "epistemic_map",
                AgentView::Brief => "brief",
                _ => return Err(Refusal::Unsupported),
            };
            Ok(object(&[("view", string(name))]))
        }
        AgentOperation::Query => query(compiled, selected, plan.created_at_ns()),
        AgentOperation::Explain => {
            let [id] = selected.target_ids.as_slice() else {
                return Err(Refusal::Ambiguous);
            };
            if compiled.symbol_kinds.get(id) != Some(&SymbolKind::Event) {
                return Err(Refusal::Unsupported);
            }
            let view = match selected.output_view {
                AgentView::Forensic => "forensic",
                AgentView::DecisionDiff => "decision_diff",
                _ => return Err(Refusal::Unsupported),
            };
            Ok(object(&[
                (
                    "question",
                    string(selected.explain_question.as_deref().unwrap_or("why")),
                ),
                ("event_id", string(id)),
                ("view", string(view)),
            ]))
        }
        _ => Err(Refusal::Unsupported),
    }
}

fn query(
    compiled: &CompilationResult,
    selected: &CompiledInterpretation,
    created_at: i128,
) -> Result<String, Refusal> {
    let target = selected
        .query_target
        .as_deref()
        .ok_or(Refusal::Unsupported)?;
    let mut fields = vec![("target", string(target))];
    for id in &selected.target_ids {
        let kind = compiled.symbol_kinds.get(id).ok_or(Refusal::Unsupported)?;
        let key = match (target, kind) {
            ("events", SymbolKind::Event) => "event_id",
            ("events", SymbolKind::Zone) => "zone",
            ("events", SymbolKind::Sensor) => "evidence_sensor",
            ("cameras", SymbolKind::Sensor) => "camera_id",
            ("footage" | "holds" | "privacy-masks", SymbolKind::Sensor) => "sensor",
            _ => return Err(Refusal::Unsupported),
        };
        if fields.iter().any(|(present, _)| *present == key) {
            return Err(Refusal::Ambiguous);
        }
        fields.push((key, string(id)));
    }
    if let Some(phrase) = compiled.time_domain.as_deref() {
        if !matches!(target, "events" | "footage") {
            return Err(Refusal::Unsupported);
        }
        let from = lower_bound(phrase, created_at).ok_or(Refusal::Ambiguous)?;
        fields.push(("from_ns", string(&from.to_string())));
        fields.push(("through_ns", string(&created_at.to_string())));
    }
    Ok(object(&fields))
}

// The upper endpoint is the caller's pinned plan time. No ambient clock,
// locale, time zone or substitution of the latest evidence timestamp.
fn lower_bound(phrase: &str, upper: i128) -> Option<i128> {
    let mut words = phrase.split_ascii_whitespace();
    if !matches!(words.next()?, "last" | "past") {
        return None;
    }
    let first = words.next()?;
    let (count, unit) = match words.next() {
        None => (1, first),
        Some(unit) if first.bytes().all(|c| c.is_ascii_digit()) => {
            (first.parse::<i128>().ok()?, unit)
        }
        Some(_) => return None,
    };
    if count == 0 || words.next().is_some() {
        return None;
    }
    let seconds = match unit {
        "second" | "seconds" => 1,
        "minute" | "minutes" => 60,
        "hour" | "hours" => 3_600,
        "day" | "days" => 86_400,
        _ => return None,
    };
    upper.checked_sub(count.checked_mul(seconds)?.checked_mul(1_000_000_000)?)
}

#[cfg(test)]
mod tests {
    use super::lower_bound;

    #[test]
    fn reject_unknown_clocks_or_unrepresentable_bounds() {
        for (text, duration) in [
            ("last 2 seconds", 2),
            ("past minute", 60),
            ("last 10 minutes", 600),
            ("past 2 hours", 7200),
            ("last day", 86400),
        ] {
            assert_eq!(lower_bound(text, 25), Some(25 - duration * 1_000_000_000));
        }
        for phrase in [
            "today",
            "since noon",
            "yesterday",
            "last night",
            "last 0 days",
            "last -1 days",
            "last 2 days yesterday",
            "last 170141183460469231731687303715884105727 hours",
        ] {
            assert_eq!(lower_bound(phrase, 25), None);
        }
        assert_eq!(lower_bound("last day", i128::MIN), None);
    }
}
