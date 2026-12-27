#![forbid(unsafe_code)]
//! Lossless structured projection of the retained fusion question and replayed answer.

use fss_fusion::{
    Calibration, Coverage, Decision, FusionOutcome, FusionQuery, LlrInterval, Observability,
};

use crate::json_output::{array, object, string, strings};

pub(super) fn llr_json(interval: LlrInterval) -> String {
    format!("[{},{}]", interval.lo(), interval.hi())
}

pub(super) fn calibration_json(calibration: &Calibration) -> String {
    match calibration {
        Calibration::Calibrated { generation, llr } => object(&[
            ("status", string("calibrated")),
            ("generation", string(generation)),
            ("llrMillibans", llr_json(*llr)),
        ]),
        Calibration::Uncalibrated { reason } => object(&[
            ("status", string("uncalibrated")),
            ("reason", string(reason)),
        ]),
    }
}

fn observability_json(observability: &Observability) -> String {
    match observability {
        Observability::Observed => object(&[("state", string("observed"))]),
        Observability::NotObservable { reason } => object(&[
            ("state", string("not_observable")),
            ("reason", string(reason)),
        ]),
        Observability::Redacted => object(&[("state", string("redacted"))]),
        Observability::Stale => object(&[("state", string("stale"))]),
    }
}

fn coverage_json(coverage: &Coverage) -> String {
    match coverage {
        Coverage::Complete => object(&[("state", string("complete"))]),
        Coverage::Degraded { reason } => {
            object(&[("state", string("degraded")), ("reason", string(reason))])
        }
        Coverage::Gap { reason } => object(&[("state", string("gap")), ("reason", string(reason))]),
    }
}

pub(super) fn query_json(query: &FusionQuery) -> String {
    let evidence = query
        .evidence
        .iter()
        .map(|item| {
            object(&[
                ("id", string(&item.id)),
                ("sensorId", string(&item.sensor)),
                ("failureDomains", strings(item.failure_domains.iter())),
                ("calibration", calibration_json(&item.calibration)),
                ("observability", observability_json(&item.observability)),
            ])
        })
        .collect::<Vec<_>>();
    let opportunities = query
        .opportunities
        .iter()
        .map(|opportunity| {
            object(&[
                ("id", string(&opportunity.id)),
                ("sensorId", string(&opportunity.sensor)),
                (
                    "failureDomains",
                    strings(opportunity.failure_domains.iter()),
                ),
                ("windowStartNs", opportunity.window_start.to_string()),
                ("windowEndNs", opportunity.window_end.to_string()),
                ("positiveLlrMillibans", llr_json(opportunity.positive)),
                ("negativeLlrMillibans", llr_json(opportunity.negative)),
            ])
        })
        .collect::<Vec<_>>();
    let probes = query
        .probes
        .iter()
        .map(|probe| {
            object(&[
                ("id", string(&probe.id)),
                ("kind", string(&probe.kind)),
                ("failureDomains", strings(probe.failure_domains.iter())),
                ("cost", probe.cost.to_string()),
                ("latencyNs", probe.latency_ns.to_string()),
                ("positiveLlrMillibans", llr_json(probe.positive)),
                ("negativeLlrMillibans", llr_json(probe.negative)),
            ])
        })
        .collect::<Vec<_>>();
    let policy = &query.policy;
    let severity = &query.severity;
    object(&[
        ("queryDigest", string(&query.digest().to_text())),
        ("hypothesis", string(&query.hypothesis)),
        ("kind", string(&query.kind)),
        ("priorMillibans", llr_json(query.prior)),
        ("evidence", array(&evidence)),
        ("coverage", coverage_json(&query.coverage)),
        ("opportunities", array(&opportunities)),
        ("probes", array(&probes)),
        ("looks", query.looks.to_string()),
        ("evidenceClockNs", query.now_ns.to_string()),
        (
            "severity",
            object(&[
                ("expectedHarm", severity.expected_harm.to_string()),
                ("falseAlertCost", severity.false_alert_cost.to_string()),
                (
                    "delayCostPerSecond",
                    severity.delay_cost_per_second.to_string(),
                ),
                ("reversible", severity.reversible.to_string()),
            ]),
        ),
        (
            "policy",
            object(&[
                ("generation", string(&policy.generation)),
                (
                    "alertThresholdMillibans",
                    policy.alert_threshold.to_string(),
                ),
                (
                    "retainThresholdMillibans",
                    policy.retain_threshold.to_string(),
                ),
                (
                    "rejectThresholdMillibans",
                    policy.reject_threshold.to_string(),
                ),
                (
                    "minIndependentSupport",
                    policy.min_independent_support.to_string(),
                ),
                (
                    "urgentSingleDomainThresholdMillibans",
                    policy
                        .urgent_single_domain_threshold
                        .map_or_else(|| "null".to_owned(), |value| value.to_string()),
                ),
                ("maxWaitNs", policy.max_wait_ns.to_string()),
                (
                    "lookPenaltyPerDoublingMillibans",
                    policy.look_penalty_per_doubling.to_string(),
                ),
                (
                    "operatorConfirmationAvailable",
                    policy.operator_confirmation_available.to_string(),
                ),
            ]),
        ),
    ])
}

fn decision_json(decision: &Decision) -> String {
    let mut fields = vec![("kind", string(decision.as_str()))];
    match decision {
        Decision::WaitForCorroboration {
            opportunity,
            deadline_ns,
            value_bound,
        } => {
            fields.extend([
                ("opportunity", string(opportunity)),
                ("deadlineNs", deadline_ns.to_string()),
                ("valueBound", value_bound.to_string()),
            ]);
        }
        Decision::RequestObservation { probe, value_bound } => {
            fields.extend([
                ("probe", string(probe)),
                ("valueBound", value_bound.to_string()),
            ]);
        }
        Decision::Alert
        | Decision::AlertDegradedCoverage
        | Decision::AlertSingleDomainUnconfirmed
        | Decision::RequestOperatorConfirmation
        | Decision::RetainSilently
        | Decision::Reject
        | Decision::HoldIndeterminate => {}
    }
    object(&fields)
}

pub(super) fn outcome_json(outcome: &FusionOutcome) -> String {
    let clusters = outcome
        .clusters
        .iter()
        .map(|cluster| {
            object(&[
                ("label", cluster.label.to_string()),
                ("members", strings(cluster.members.iter())),
                ("failureDomains", strings(cluster.failure_domains.iter())),
                ("llrMillibans", llr_json(cluster.llr)),
                ("direction", string(cluster.direction.as_str())),
            ])
        })
        .collect::<Vec<_>>();
    let excluded = outcome
        .excluded
        .iter()
        .map(|(id, reason)| object(&[("id", string(id)), ("reason", string(reason))]))
        .collect::<Vec<_>>();
    let counterfactuals = outcome
        .counterfactuals
        .iter()
        .map(|counterfactual| {
            object(&[
                ("removedCluster", counterfactual.removed_cluster.to_string()),
                ("posteriorMillibans", llr_json(counterfactual.posterior)),
                ("decision", decision_json(&counterfactual.decision)),
            ])
        })
        .collect::<Vec<_>>();
    object(&[
        ("decisionDigest", string(&outcome.decision_digest.to_text())),
        ("queryDigest", string(&outcome.query_digest.to_text())),
        ("policyGeneration", string(&outcome.policy_generation)),
        ("clusters", array(&clusters)),
        ("excluded", array(&excluded)),
        ("uncalibrated", strings(outcome.uncalibrated.iter())),
        ("posteriorMillibans", llr_json(outcome.posterior)),
        (
            "probabilityPpm",
            format!(
                "[{},{}]",
                outcome.probability_ppm.0, outcome.probability_ppm.1
            ),
        ),
        (
            "supportingClusters",
            outcome.supporting_clusters.to_string(),
        ),
        (
            "contradictingClusters",
            outcome.contradicting_clusters.to_string(),
        ),
        ("knowledgeState", string(outcome.knowledge_state)),
        (
            "sequentialAlertThresholdMillibans",
            outcome.sequential_alert_threshold.to_string(),
        ),
        ("decision", decision_json(&outcome.decision)),
        (
            "reasons",
            strings(outcome.reasons.iter().map(|reason| reason.as_str())),
        ),
        (
            "whatWouldChangeDecision",
            object(&[
                (
                    "additionalIndependentSupportToAlertMillibans",
                    outcome
                        .support_to_alert
                        .map_or_else(|| "null".to_owned(), |value| value.to_string()),
                ),
                (
                    "upperBoundReductionToRetainMillibans",
                    outcome
                        .reduction_to_retain
                        .map_or_else(|| "null".to_owned(), |value| value.to_string()),
                ),
                (
                    "conditions",
                    string(
                        "Threshold margins require admissible independent evidence; coverage, calibration, minimum independent support and sequential correction still apply.",
                    ),
                ),
            ]),
        ),
        ("counterfactuals", array(&counterfactuals)),
        (
            "counterfactualBasis",
            string("recomputed_removal_of_each_common_cause_cluster"),
        ),
    ])
}
