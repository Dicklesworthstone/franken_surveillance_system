#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Admission contract tests for `IMP-FMCP-COGNITIVE-001` (`fss-x4a.27.43`):
//! one bounded request-owned semantic operation registry projected identically across
//! CLI and MCP with transport-specific qualification and fail-closed omission/narrowing.

use fss_cli::crosswalk::REGISTERED_OPERATION_CROSSWALK;
use fss_cli::mcp_region::{
    CognitiveTransportKind, NarrowerGuarantee, TransportQualificationProfile,
    TransportVerbDisposition, project_registry_for_transport,
};
use fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES;

#[test]
fn cli_rust_api_and_qualified_stdio_mcp_project_identical_14_verb_registry() {
    let rust_proj =
        project_registry_for_transport(TransportQualificationProfile::direct_rust_api());
    let cli_proj = project_registry_for_transport(TransportQualificationProfile::local_cli());
    let stdio_proj =
        project_registry_for_transport(TransportQualificationProfile::mcp_stdio_local());

    for proj in [&rust_proj, &cli_proj, &stdio_proj] {
        assert_eq!(proj.entries.len(), REGISTERED_OPERATION_CROSSWALK.len());
        assert_eq!(proj.admitted_full_count, 14);
        assert_eq!(proj.admitted_narrower_count, 0);
        assert_eq!(proj.omitted_count, 0);
        assert!(proj.full_cli_equivalence_claimed);
        assert!(!proj.grants_effect_authority);
        assert!(proj.omitted_operation_ids().is_empty());
        for entry in &proj.entries {
            assert_eq!(entry.disposition, TransportVerbDisposition::AdmittedFull);
            assert!(entry.equivalence_claimed);
            assert!(!entry.grants_effect_authority);
        }
    }

    assert_eq!(
        cli_proj.admitted_mcp_tool_names(),
        stdio_proj.admitted_mcp_tool_names()
    );
    assert_eq!(
        rust_proj.admitted_mcp_tool_names(),
        stdio_proj.admitted_mcp_tool_names()
    );
    // Distinct transport identities produce distinct canonical projection digests.
    assert_ne!(cli_proj.projection_digest, stdio_proj.projection_digest);
    // Re-running projection is strictly deterministic.
    assert_eq!(
        stdio_proj,
        project_registry_for_transport(TransportQualificationProfile::mcp_stdio_local())
    );
}

#[test]
fn unqualified_remote_transport_omits_every_verb_and_never_claims_equivalence() {
    let remote =
        project_registry_for_transport(TransportQualificationProfile::mcp_remote_unqualified());

    assert_eq!(
        remote.transport,
        CognitiveTransportKind::McpRemoteAuthenticated
    );
    assert_eq!(remote.admitted_full_count, 0);
    assert_eq!(remote.admitted_narrower_count, 0);
    assert_eq!(remote.omitted_count, 14);
    assert!(!remote.full_cli_equivalence_claimed);
    assert!(!remote.grants_effect_authority);
    assert!(remote.admitted_mcp_tool_names().is_empty());
    assert_eq!(remote.omitted_operation_ids().len(), 14);

    for entry in &remote.entries {
        assert!(!entry.equivalence_claimed);
        assert!(!entry.grants_effect_authority);
        assert!(matches!(
            entry.disposition,
            TransportVerbDisposition::Omitted {
                error_id: "ERR-AGENT-PROTOCOL-001",
                ..
            }
        ));
        assert!(remote.lookup_admitted_tool(entry.mcp_tool_name).is_none());
    }
}

#[test]
fn narrow_loopback_http_omits_stateful_and_follow_verbs_and_marks_readonly_narrower() {
    let reduced_ceiling = MAX_MCP_TOOL_OUTPUT_BYTES / 4;
    let narrow = project_registry_for_transport(
        TransportQualificationProfile::mcp_streamable_http_loopback_narrow(reduced_ceiling),
    );

    assert_eq!(narrow.admitted_full_count, 0);
    assert_eq!(narrow.admitted_narrower_count, 4);
    assert_eq!(narrow.omitted_count, 10);
    assert!(!narrow.full_cli_equivalence_claimed);
    assert!(!narrow.grants_effect_authority);

    // Exactly the 4 read-only verbs (session_orient, query, explain, doctor) are admitted
    // with explicit narrower guarantees and equivalence_claimed == false.
    let expected_readonly = ["session_orient", "query", "explain", "doctor"];
    assert_eq!(narrow.admitted_mcp_tool_names(), expected_readonly);
    for tool in expected_readonly {
        let maybe_entry = narrow.lookup_admitted_tool(tool);
        assert!(maybe_entry.is_some(), "expected admitted tool {tool}");
        if let Some(entry) = maybe_entry {
            assert!(!entry.equivalence_claimed);
            assert!(!entry.grants_effect_authority);
            assert_eq!(
                entry.disposition,
                TransportVerbDisposition::AdmittedNarrower {
                    narrower_guarantees: vec![
                        NarrowerGuarantee::NoLiveCooperativeCancellation,
                        NarrowerGuarantee::ReducedOutputCeiling,
                    ],
                }
            );
        }
    }

    // All stateful/effect/follow verbs are strictly omitted with ERR-AGENT-PROTOCOL-001.
    for forbidden in [
        "session_open",
        "session_resume",
        "session_follow",
        "investigate",
        "plan",
        "commit",
        "wait",
        "cancel",
        "handoff",
        "feedback",
    ] {
        assert!(narrow.lookup_admitted_tool(forbidden).is_none());
    }

    // Unknown or ambient-authority escape-hatch tools never resolve on any transport.
    for escape_hatch in [
        "shell_exec",
        "sql_query",
        "run_ffmpeg",
        "vendor_raw_api",
        "fly_drone",
    ] {
        assert!(narrow.lookup_admitted_tool(escape_hatch).is_none());
        assert!(
            project_registry_for_transport(TransportQualificationProfile::mcp_stdio_local())
                .lookup_admitted_tool(escape_hatch)
                .is_none()
        );
    }
}

#[test]
fn zero_output_ceiling_or_missing_live_cancellation_fails_closed() {
    let zero_ceiling = project_registry_for_transport(TransportQualificationProfile {
        max_output_bytes: 0,
        ..TransportQualificationProfile::mcp_stdio_local()
    });
    assert_eq!(zero_ceiling.omitted_count, 14);
    assert!(!zero_ceiling.full_cli_equivalence_claimed);

    // Even if stateful_effect_verbs were requested, lacking live cancellation MUST omit
    // every stateful/effect/follow verb rather than hiding cancellation limits.
    let no_cancel = project_registry_for_transport(TransportQualificationProfile {
        supports_live_cancellation: false,
        ..TransportQualificationProfile::mcp_stdio_local()
    });
    assert_eq!(no_cancel.omitted_count, 10);
    assert_eq!(no_cancel.admitted_narrower_count, 4);
    assert_eq!(no_cancel.admitted_full_count, 0);
    assert!(!no_cancel.full_cli_equivalence_claimed);
}
