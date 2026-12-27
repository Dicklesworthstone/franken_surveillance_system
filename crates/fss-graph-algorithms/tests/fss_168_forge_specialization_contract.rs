#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Comprehensive contract, differential, capability-noninterference, fault, and durable-wire tests
//! for `FSS-168` (`fss-x4a.23.18`): offline Forge-style safe-Rust specialization proof path.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::experiment::{ComparisonOutcome, ExperimentKind};
use fss_core::{ContentDigest, LedgerAnchor};
use fss_graph_algorithms::bridges::{GraphBudget, analyse_bridges};
use fss_graph_algorithms::forge_specialization::{
    FORGE_ARTIFACT_MAGIC, FORGE_SPECIALIZED_IMPLEMENTATION_ID, ForgeAdversarialFamily,
    ForgeArtifactState, ForgeCompiledArtifact, ForgeCsrLayout, ForgeError, ForgeExecutionContext,
    ForgeExecutionPath, ForgeFallbackReason, ForgeMemoryPlan, ForgeRecoveryGuidance,
    ForgeShapeRegion, ForgeSpecializedKernelSpec, emit_specialized_rust_source,
    execute_specialized_csr_bridges, execute_with_reference_fallback, generated_source_digest,
};
use fss_graph_algorithms::graph::{GraphBuilder, GraphError};
use fss_graph_algorithms::registry::{ALGORITHM_ID, TIE_BREAK_POLICY_ID};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BEAD_ID: &str = "fss-x4a.23.18";

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn anchor(seq: u64) -> LedgerAnchor {
    let mut a = LedgerAnchor::genesis("site-fss-168");
    a.commit_sequence = seq;
    a.state_root = d(&format!("fss-168-state-root-{seq}"));
    a
}

fn canonical_spec() -> ForgeSpecializedKernelSpec {
    ForgeSpecializedKernelSpec {
        artifact_id: "forge:alg-bridge-001:sensor-coverage:v1".to_owned(),
        algorithm_id: ALGORITHM_ID.to_owned(),
        projection_id: "SensorCoverageGraph".to_owned(),
        contract_basis_digest: d("contract-basis-fss-168-v1"),
        anchor: anchor(42),
        generation: 1,
        shape_region: ForgeShapeRegion {
            max_nodes: 64,
            max_edges: 256,
            max_scratch_bytes: 16 * 1024,
            allowed_projections: BTreeSet::from([
                "SensorCoverageGraph".to_owned(),
                "PowerNetworkGraph".to_owned(),
            ]),
            required_tie_policy: TIE_BREAK_POLICY_ID.to_owned(),
            require_undirected_simple: true,
        },
        toolchain_identity: "rustc-nightly-2026-08-01-edition-2024".to_owned(),
    }
}

fn exec_ctx(spec: &ForgeSpecializedKernelSpec) -> ForgeExecutionContext {
    ForgeExecutionContext {
        projection_id: spec.projection_id.clone(),
        contract_basis_digest: spec.contract_basis_digest,
        anchor: spec.anchor.clone(),
        expected_generation: spec.generation,
        tie_policy: TIE_BREAK_POLICY_ID.to_owned(),
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    test_name: &str,
    step_id: &str,
    seed: u64,
    latency_ms: u128,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    outcome: &str,
    error_code: Option<&str>,
    detail: &str,
) -> TestResult {
    let Some(dir) = std::env::var_os("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    let dir_path = PathBuf::from(dir);
    fs::create_dir_all(&dir_path)?;
    let log_path = dir_path.join("fss_168_forge_specialization.jsonl");
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_millis());
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    let err_json = match error_code {
        Some(code) => format!("\"{}\"", escape_json(code)),
        None => "null".to_owned(),
    };
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{BEAD_ID}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"{run_id}:{test_name}\",\"plane\":\"cognition\",\"seed\":{seed},\
         \"latency_ms\":{latency_ms},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\
         \"detail\":\"{}\"}}\n",
        escape_json(test_name),
        escape_json(step_id),
        input_digest.to_text(),
        output_digest.to_text(),
        escape_json(outcome),
        escape_json(detail),
    );
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

#[test]
fn fss_168_offline_codegen_lifecycle_aa_ab_parity_and_permutation_invariance() -> TestResult {
    let start = Instant::now();
    let spec = canonical_spec();
    let ctx = exec_ctx(&spec);

    // 1. Offline safe-Rust source emission is deterministic, safe, and pinned.
    let (mut artifact, source_a) = ForgeCompiledArtifact::stage_offline(spec.clone())?;
    let source_b = emit_specialized_rust_source(&spec)?;
    assert_eq!(source_a, source_b);
    assert!(source_a.starts_with("#![forbid(unsafe_code)]\n"));
    assert!(source_a.contains("pub const GRANTS_EFFECT_AUTHORITY: bool = false;"));
    assert!(source_a.contains("pub const fn admits_shape"));
    assert_eq!(
        artifact.generated_source_digest,
        generated_source_digest(&source_a)
    );
    assert_eq!(artifact.state, ForgeArtifactState::Staged);
    assert!(!artifact.grants_effect_authority);
    assert!(!artifact.inspect().parity_certified);
    assert!(
        artifact
            .doctor(spec.contract_basis_digest, &spec.anchor)
            .healthy
    );

    // 2. Default-off enforcement: enabling before qualification fails closed, and execution
    // automatically falls back to generic reference with `NotEnabled`.
    assert_eq!(
        artifact.enable(),
        Err(ForgeError::InvalidLifecycleTransition {
            from: ForgeArtifactState::Staged,
            to: ForgeArtifactState::Enabled,
        })
    );
    let (barbell, barbell_root) = ForgeAdversarialFamily::Barbell.generate()?;
    let budget = GraphBudget::registered(&barbell);
    let staged_exec = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &barbell,
        None,
        barbell_root.as_deref(),
        budget,
        &|| false,
    )?;
    assert_eq!(
        staged_exec.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::NotEnabled,
        }
    );
    assert_eq!(
        staged_exec.recovery_guidance,
        ForgeRecoveryGuidance::FallbackToGenericReference
    );
    assert!(!staged_exec.grants_effect_authority);

    // 3. Offline A/A determinism + A/B oracle parity qualification across all 10 adversarial families.
    let binary_id = d("fss-graph-algorithms-binary-v1");
    let seed = 168_001_u64;
    artifact.qualify_against_reference_oracle(binary_id, seed, &|| false)?;
    assert_eq!(artifact.state, ForgeArtifactState::Qualified);
    assert_eq!(
        artifact.parity_families_passed as usize,
        ForgeAdversarialFamily::ALL.len()
    );
    let aa = artifact
        .aa_receipt
        .as_ref()
        .ok_or("missing A/A receipt after qualification")?;
    let ab = artifact
        .ab_receipt
        .as_ref()
        .ok_or("missing A/B receipt after qualification")?;
    assert_eq!(aa.kind, ExperimentKind::Aa);
    assert_eq!(aa.comparison, ComparisonOutcome::Identical);
    assert!(!aa.is_determinism_alarm());
    assert_eq!(ab.kind, ExperimentKind::Ab);
    assert_eq!(ab.comparison, ComparisonOutcome::Identical);
    assert!(artifact.inspect().parity_certified);

    // Still default-off (`Qualified`, not yet `Enabled`): falls back cleanly until explicitly enabled.
    let qual_exec = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &barbell,
        None,
        barbell_root.as_deref(),
        budget,
        &|| false,
    )?;
    assert_eq!(
        qual_exec.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::NotEnabled,
        }
    );

    // 4. Explicit activation -> SpecializedCsr executes and matches `analyse_bridges` bit-for-bit
    // across all 10 adversarial graph families.
    artifact.enable()?;
    assert_eq!(artifact.state, ForgeArtifactState::Enabled);
    for family in ForgeAdversarialFamily::ALL {
        let (g, root) = family.generate()?;
        let b = GraphBudget::registered(&g);
        let reference = analyse_bridges(&g, root.as_deref(), b)?;
        let specialized = execute_with_reference_fallback(
            &artifact,
            &ctx,
            &g,
            None,
            root.as_deref(),
            b,
            &|| false,
        )?;
        assert_eq!(
            specialized.execution_path,
            ForgeExecutionPath::SpecializedCsr,
            "family {} must run specialized path when enabled inside shape region",
            family.as_str()
        );
        assert_eq!(specialized.output, reference.output);
        assert_eq!(specialized.output_digest, reference.output_digest);
        assert_eq!(
            specialized.witness.implementation_id(),
            FORGE_SPECIALIZED_IMPLEMENTATION_ID
        );
        assert_eq!(
            specialized.witness.decision_path_digest(),
            reference.decision_path_digest
        );
        assert!(!specialized.grants_effect_authority);
        assert_eq!(
            specialized.recovery_guidance,
            ForgeRecoveryGuidance::HealthyNoAction
        );
    }

    // 5. Permutation invariance: opposite insertion orders produce bit-identical specialized output.
    let mut b1 = GraphBuilder::new();
    b1.add_node("cam-a")
        .add_node("cam-b")
        .add_node("cam-c")
        .add_node("cam-d")
        .add_node("cam-e");
    b1.add_edge("cam-a", "cam-b")
        .add_edge("cam-b", "cam-c")
        .add_edge("cam-c", "cam-a")
        .add_edge("cam-c", "cam-d")
        .add_edge("cam-d", "cam-e");
    let g1 = b1.build()?;

    let mut b2 = GraphBuilder::new();
    b2.add_node("cam-e")
        .add_node("cam-d")
        .add_node("cam-c")
        .add_node("cam-b")
        .add_node("cam-a");
    b2.add_edge("cam-e", "cam-d")
        .add_edge("cam-d", "cam-c")
        .add_edge("cam-a", "cam-c")
        .add_edge("cam-c", "cam-b")
        .add_edge("cam-b", "cam-a");
    let g2 = b2.build()?;

    let r1 = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &g1,
        None,
        Some("cam-a"),
        GraphBudget::registered(&g1),
        &|| false,
    )?;
    let r2 = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &g2,
        None,
        Some("cam-a"),
        GraphBudget::registered(&g2),
        &|| false,
    )?;
    assert_eq!(r1.output_digest, r2.output_digest);
    assert_eq!(
        r1.witness.decision_path_digest(),
        r2.witness.decision_path_digest()
    );

    // 6. Instant rollback via `disable()` -> `DefaultOffDisabled` fallback with identical output.
    artifact.disable();
    assert_eq!(artifact.state, ForgeArtifactState::Disabled);
    let disabled_exec = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &barbell,
        None,
        barbell_root.as_deref(),
        budget,
        &|| false,
    )?;
    assert_eq!(
        disabled_exec.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::DefaultOffDisabled,
        }
    );
    assert_eq!(disabled_exec.output, staged_exec.output);
    assert_eq!(disabled_exec.output_digest, staged_exec.output_digest);

    // Re-qualification from Disabled is permitted; quarantine permanently blocks enable().
    artifact.qualify_against_reference_oracle(binary_id, seed + 1, &|| false)?;
    artifact.quarantine("manual safety hold for regression check".to_owned());
    assert_eq!(artifact.state, ForgeArtifactState::Quarantined);
    assert_eq!(
        artifact.enable(),
        Err(ForgeError::InvalidLifecycleTransition {
            from: ForgeArtifactState::Quarantined,
            to: ForgeArtifactState::Enabled,
        })
    );
    let quar_exec = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &barbell,
        None,
        barbell_root.as_deref(),
        budget,
        &|| false,
    )?;
    assert_eq!(
        quar_exec.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::Quarantined,
        }
    );
    let quar_doc = artifact.doctor(spec.contract_basis_digest, &spec.anchor);
    assert!(!quar_doc.healthy);
    assert_eq!(
        quar_doc.recovery_guidance,
        ForgeRecoveryGuidance::RebuildFromCurrentBasis
    );

    emit_jsonl(
        "fss_168_offline_codegen_lifecycle_aa_ab_parity_and_permutation_invariance",
        "qualify_enable_disable_quarantine_10_families",
        seed,
        start.elapsed().as_millis(),
        artifact.generator_input_digest,
        artifact.artifact_digest,
        "pass",
        None,
        "10 adversarial families bit-identical A/A+A/B; default-off, rollback, quarantine verified",
    )?;
    Ok(())
}

#[test]
fn fss_168_all_fallback_reasons_capability_noninterference_and_faults() -> TestResult {
    let start = Instant::now();
    let mut spec = canonical_spec();
    spec.shape_region.max_nodes = 8;
    spec.shape_region.max_edges = 12;
    let ctx = exec_ctx(&spec);

    let (mut artifact, _) = ForgeCompiledArtifact::stage_offline(spec.clone())?;
    artifact.qualify_against_reference_oracle(d("bin-v1"), 168_002, &|| false)?;
    artifact.enable()?;

    let (nested, nested_root) = ForgeAdversarialFamily::NestedRings.generate()?;
    assert_eq!(nested.node_count(), 8);
    assert_eq!(nested.edge_count(), 9);
    let nested_budget = GraphBudget::registered(&nested);

    // 1. ProjectionMismatch fallback
    let mut wrong_proj = ctx.clone();
    wrong_proj.projection_id = "UnregisteredProjection".to_owned();
    let res_proj = execute_with_reference_fallback(
        &artifact,
        &wrong_proj,
        &nested,
        None,
        nested_root.as_deref(),
        nested_budget,
        &|| false,
    )?;
    assert_eq!(
        res_proj.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::ProjectionMismatch,
        }
    );

    // 2. AnchorBasisOrGenerationDrift fallback (generation, basis, and anchor each tested)
    let mut wrong_gen = ctx.clone();
    wrong_gen.expected_generation = 2;
    let res_gen = execute_with_reference_fallback(
        &artifact,
        &wrong_gen,
        &nested,
        None,
        nested_root.as_deref(),
        nested_budget,
        &|| false,
    )?;
    assert_eq!(
        res_gen.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::AnchorBasisOrGenerationDrift,
        }
    );

    let mut wrong_basis = ctx.clone();
    wrong_basis.contract_basis_digest = d("drifted-basis");
    let res_basis = execute_with_reference_fallback(
        &artifact,
        &wrong_basis,
        &nested,
        None,
        nested_root.as_deref(),
        nested_budget,
        &|| false,
    )?;
    assert_eq!(
        res_basis.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::AnchorBasisOrGenerationDrift,
        }
    );

    let mut wrong_anchor = ctx.clone();
    wrong_anchor.anchor = anchor(99);
    let res_anchor = execute_with_reference_fallback(
        &artifact,
        &wrong_anchor,
        &nested,
        None,
        nested_root.as_deref(),
        nested_budget,
        &|| false,
    )?;
    assert_eq!(
        res_anchor.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::AnchorBasisOrGenerationDrift,
        }
    );

    // 3. OutOfShapeRegion fallback (edge count > max_edges=12 via CompleteKn (15 edges) + bad tie policy)
    let (complete, complete_root) = ForgeAdversarialFamily::CompleteKn.generate()?;
    let res_shape = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &complete,
        None,
        complete_root.as_deref(),
        GraphBudget::registered(&complete),
        &|| false,
    )?;
    assert_eq!(
        res_shape.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::OutOfShapeRegion,
        }
    );
    let mut wrong_tie = ctx.clone();
    wrong_tie.tie_policy = "tie:unregistered:v99".to_owned();
    let res_tie = execute_with_reference_fallback(
        &artifact,
        &wrong_tie,
        &nested,
        None,
        nested_root.as_deref(),
        nested_budget,
        &|| false,
    )?;
    assert_eq!(
        res_tie.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::OutOfShapeRegion,
        }
    );

    // 4. DoctorIntegrityFailed fallback when artifact digest or memory_plan is tampered in memory
    let mut tampered = artifact.clone();
    tampered.artifact_digest = d("tampered-digest");
    let doc_tampered = tampered.doctor(spec.contract_basis_digest, &spec.anchor);
    assert!(!doc_tampered.healthy);
    assert!(
        doc_tampered
            .findings
            .iter()
            .any(|f| f.contains("artifact_digest"))
    );
    assert_eq!(
        doc_tampered.recovery_guidance,
        ForgeRecoveryGuidance::RebuildFromCurrentBasis
    );
    let res_doc = execute_with_reference_fallback(
        &tampered,
        &ctx,
        &nested,
        None,
        nested_root.as_deref(),
        nested_budget,
        &|| false,
    )?;
    assert_eq!(
        res_doc.execution_path,
        ForgeExecutionPath::FallbackReference {
            reason: ForgeFallbackReason::DoctorIntegrityFailed,
        }
    );

    let mut tampered_plan = artifact.clone();
    tampered_plan.memory_plan.total_planned_bytes += 1;
    let doc_plan = tampered_plan.doctor(spec.contract_basis_digest, &spec.anchor);
    assert!(!doc_plan.healthy);
    assert!(doc_plan.findings.iter().any(|f| f.contains("memory_plan")));

    // Enabled artifact missing parity receipts triggers RunOfflineQualification guidance
    let mut uncertified = artifact.clone();
    uncertified.reference_oracle_digest = None;
    uncertified.artifact_digest = uncertified.computed_digest();
    let doc_uncert = uncertified.doctor(spec.contract_basis_digest, &spec.anchor);
    assert!(!doc_uncert.healthy);
    assert_eq!(
        doc_uncert.recovery_guidance,
        ForgeRecoveryGuidance::RunOfflineQualification
    );

    // 5. Authority non-escalation: grants_effect_authority=true is ALWAYS refused fail-closed.
    let mut rogue = artifact.clone();
    rogue.grants_effect_authority = true;
    assert_eq!(rogue.enable(), Err(ForgeError::AuthorityForbidden));
    assert_eq!(rogue.to_wire_bytes(), Err(ForgeError::AuthorityForbidden));
    assert_eq!(
        execute_with_reference_fallback(
            &rogue,
            &ctx,
            &nested,
            None,
            nested_root.as_deref(),
            nested_budget,
            &|| false,
        ),
        Err(ForgeError::AuthorityForbidden)
    );

    // 6. Strict capability pre-filtering non-interference:
    // Visible subgraph (a, b, c) with secret hidden nodes/edges (secret_1..secret_4) produces
    // BIT-IDENTICAL CSR layout digest, BridgeOutput, output_digest, and operation counters.
    let mut visible_only = GraphBuilder::new();
    visible_only
        .add_node("cam:a")
        .add_node("cam:b")
        .add_node("cam:c");
    visible_only
        .add_edge("cam:a", "cam:b")
        .add_edge("cam:b", "cam:c");
    let g_vis = visible_only.build()?;

    let mut with_secrets = GraphBuilder::new();
    with_secrets
        .add_node("cam:a")
        .add_node("cam:b")
        .add_node("cam:c")
        .add_node("secret:vault-1")
        .add_node("secret:vault-2")
        .add_node("secret:vault-3");
    with_secrets
        .add_edge("cam:a", "cam:b")
        .add_edge("cam:b", "cam:c")
        // Secret bypass edge that WOULD eliminate bridge if leaked before filtering!
        .add_edge("cam:a", "secret:vault-1")
        .add_edge("secret:vault-1", "cam:c")
        .add_edge("secret:vault-1", "secret:vault-2")
        .add_edge("secret:vault-2", "secret:vault-3");
    let g_sec = with_secrets.build()?;

    let allowed = BTreeSet::from(["cam:a".to_owned(), "cam:b".to_owned(), "cam:c".to_owned()]);
    let (csr_vis, _) =
        ForgeCsrLayout::compile_capability_filtered(&g_vis, Some(&allowed), 16 * 1024)?;
    let (csr_sec, _) =
        ForgeCsrLayout::compile_capability_filtered(&g_sec, Some(&allowed), 16 * 1024)?;
    assert_eq!(
        csr_vis.filtered_graph_digest(),
        csr_sec.filtered_graph_digest()
    );
    assert_eq!(csr_vis.layout_bytes(), csr_sec.layout_bytes());

    let res_vis = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &g_vis,
        Some(&allowed),
        Some("cam:a"),
        GraphBudget::registered(&g_vis),
        &|| false,
    )?;
    let res_sec = execute_with_reference_fallback(
        &artifact,
        &ctx,
        &g_sec,
        Some(&allowed),
        Some("cam:a"),
        GraphBudget::registered(&g_vis),
        &|| false,
    )?;
    assert_eq!(res_vis.execution_path, ForgeExecutionPath::SpecializedCsr);
    assert_eq!(res_sec.execution_path, ForgeExecutionPath::SpecializedCsr);
    assert_eq!(res_vis.output, res_sec.output);
    assert_eq!(res_vis.output_digest, res_sec.output_digest);
    assert_eq!(
        res_vis.witness.dominant_operation_counts(),
        res_sec.witness.dominant_operation_counts()
    );
    // Unauthorized root must fail as UnknownNode (never leaks hidden node existence).
    assert_eq!(
        execute_with_reference_fallback(
            &artifact,
            &ctx,
            &g_sec,
            Some(&allowed),
            Some("secret:vault-1"),
            GraphBudget::registered(&g_sec),
            &|| false,
        ),
        Err(ForgeError::Graph(GraphError::UnknownNode(
            "secret:vault-1".to_owned()
        )))
    );

    // 7. Cooperative cancellation (immediate + mid-traversal) and tight budgets fail closed.
    assert_eq!(
        execute_with_reference_fallback(
            &artifact,
            &ctx,
            &nested,
            None,
            nested_root.as_deref(),
            nested_budget,
            &|| true,
        ),
        Err(ForgeError::Graph(GraphError::Cancelled))
    );
    let ticks = AtomicUsize::new(0);
    let (csr_nested, _) = ForgeCsrLayout::compile_capability_filtered(&nested, None, 16 * 1024)?;
    assert_eq!(
        execute_specialized_csr_bridges(
            &csr_nested,
            nested_root.as_deref(),
            nested_budget,
            &|| { ticks.fetch_add(1, Ordering::Relaxed) >= 4 }
        ),
        Err(GraphError::Cancelled)
    );
    let mut staged_cancel = ForgeCompiledArtifact::stage_offline(spec.clone())?.0;
    assert_eq!(
        staged_cancel.qualify_against_reference_oracle(d("bin-v1"), 168_002, &|| true),
        Err(ForgeError::Graph(GraphError::Cancelled))
    );
    assert_eq!(staged_cancel.state, ForgeArtifactState::Staged);

    let tight_ops = GraphBudget {
        max_operations: 2,
        max_output_entries: 1000,
    };
    assert!(matches!(
        execute_specialized_csr_bridges(&csr_nested, nested_root.as_deref(), tight_ops, &|| false),
        Err(GraphError::BudgetExhausted {
            dimension: "operations",
            limit: 2
        })
    ));
    let tight_out = GraphBudget {
        max_operations: 10_000,
        max_output_entries: 1,
    };
    assert!(matches!(
        execute_specialized_csr_bridges(&csr_nested, nested_root.as_deref(), tight_out, &|| false),
        Err(GraphError::BudgetExhausted {
            dimension: "output_entries",
            limit: 1
        })
    ));

    // 8. Spec validation & scratch memory plan fail-closed bounds.
    let mut bad_quote = spec.clone();
    bad_quote.artifact_id = "bad\"id".to_owned();
    assert_eq!(
        bad_quote.validate(),
        Err(ForgeError::InvalidSpec("artifact_id"))
    );
    let mut tiny_scratch = spec.clone();
    tiny_scratch.shape_region.max_scratch_bytes = 32;
    assert!(matches!(
        ForgeMemoryPlan::compute(&tiny_scratch.shape_region),
        Err(ForgeError::ScratchBudgetExceeded { .. })
    ));

    emit_jsonl(
        "fss_168_all_fallback_reasons_capability_noninterference_and_faults",
        "fallback_noninterference_cancel_budget_doctor",
        168_002,
        start.elapsed().as_millis(),
        g_sec.digest(),
        res_sec.output_digest,
        "pass",
        None,
        "all 7 fallback reasons, capability non-interference, cancellation, budgets, doctor verified",
    )?;
    Ok(())
}

#[test]
fn fss_168_durable_wire_codec_roundtrip_and_tamper_rejection() -> TestResult {
    let start = Instant::now();
    let spec = canonical_spec();
    let (mut artifact, _) = ForgeCompiledArtifact::stage_offline(spec.clone())?;
    artifact.qualify_against_reference_oracle(d("bin-wire-v1"), 168_003, &|| false)?;
    artifact.enable()?;

    let wire = artifact.to_wire_bytes()?;
    assert_eq!(&wire[..8], &FORGE_ARTIFACT_MAGIC);
    let decoded = ForgeCompiledArtifact::from_wire_bytes(&wire)?;
    assert_eq!(decoded, artifact);
    assert!(
        decoded
            .doctor(spec.contract_basis_digest, &spec.anchor)
            .healthy
    );

    // 1. Bit-flip in payload fails checksum fail-closed.
    let mut flipped = wire.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(matches!(
        ForgeCompiledArtifact::from_wire_bytes(&flipped),
        Err(ForgeError::Durable(_))
    ));

    // 2. Truncation fails closed.
    let truncated = &wire[..wire.len() - 5];
    assert!(matches!(
        ForgeCompiledArtifact::from_wire_bytes(truncated),
        Err(ForgeError::Durable(_))
    ));

    // 3. Trailing bytes fail closed.
    let mut trailing = wire.clone();
    trailing.push(0xAA);
    assert!(matches!(
        ForgeCompiledArtifact::from_wire_bytes(&trailing),
        Err(ForgeError::Durable(_))
    ));

    // 4. Bad magic fails closed.
    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        ForgeCompiledArtifact::from_wire_bytes(&bad_magic),
        Err(ForgeError::Durable(_))
    ));

    // 5. Re-encoded tampered artifact_digest (valid FSS-109 frame checksum, invalid commitment digest) fails closed.
    let mut bad_commit = artifact.clone();
    bad_commit.artifact_digest = d("forged-commitment");
    let bad_commit_wire = bad_commit.to_wire_bytes()?;
    assert!(matches!(
        ForgeCompiledArtifact::from_wire_bytes(&bad_commit_wire),
        Err(ForgeError::Durable(_))
    ));

    // 6. Quarantined artifact round-trips faithfully with its quarantine_reason intact.
    let mut quarantined = artifact.clone();
    quarantined.quarantine("parity alarm simulation".to_owned());
    let q_wire = quarantined.to_wire_bytes()?;
    let q_dec = ForgeCompiledArtifact::from_wire_bytes(&q_wire)?;
    assert_eq!(q_dec, quarantined);
    assert_eq!(q_dec.state, ForgeArtifactState::Quarantined);
    assert_eq!(
        q_dec.quarantine_reason.as_deref(),
        Some("parity alarm simulation")
    );

    emit_jsonl(
        "fss_168_durable_wire_codec_roundtrip_and_tamper_rejection",
        "fssfrg01_v1_roundtrip_and_corruption",
        168_003,
        start.elapsed().as_millis(),
        ContentDigest::sha256(&wire),
        decoded.artifact_digest,
        "pass",
        None,
        "FSSFRG01 v1 durable round-trip, bit-flip, truncation, trailing, bad-magic, forged-commit verified",
    )?;
    Ok(())
}
