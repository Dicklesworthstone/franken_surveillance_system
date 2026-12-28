#![forbid(unsafe_code)]
//! Closed Draft 2020-12 resource lookup for the installed reader. No URI is fetched.
//! The supported reference grammar is deliberately the registry's finite subset.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::json_input::{self, Value};

pub(super) const REGISTRY: &str = include_str!("../../../../registries/SCHEMAS.md");
const DIRECTORY: &str = "https://franken-surveillance-system.invalid/schemas/";
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESOURCES: usize = 512;
const MAX_REFERENCES: usize = 16_384;

pub(super) struct Resource<'a> {
    pub source: &'a str,
    pub base: String,
    pub uris: BTreeSet<String>,
}

type Catalog<'a> = BTreeMap<&'a str, Resource<'a>>;

fn basename(name: &str) -> bool {
    name.len() <= 160
        && name.ends_with(".json")
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && !name.contains("..")
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn base_uri(name: &str, doc: &Value) -> Option<String> {
    let fields = doc.object()?;
    if let Some(dialect) = fields.get("$schema")
        && dialect.text()? != "https://json-schema.org/draft/2020-12/schema"
    {
        return None;
    }
    let id = fields.get("$id")?.text()?;
    if id == format!("schemas/{name}") {
        return Some(format!("{DIRECTORY}{name}"));
    }
    let (directory, leaf) = id.rsplit_once('/')?;
    let known = matches!(
        directory,
        "https://franken-surveillance-system.invalid/schemas"
            | "https://franken-surveillance-system.dev/schemas"
            | "https://franken-surveillance-system.local/schemas"
            | "https://fss.local/schemas"
            | "https://github.com/Dicklesworthstone/franken_surveillance_system/schemas"
    );
    (known && leaf == name).then(|| id.to_owned())
}

// No recursion through target documents. Cycles are legal if each edge resolves.
fn references<'a>(doc: &'a Value, root: bool, refs: &mut Vec<&'a str>) -> Result<(), ()> {
    match doc {
        Value::Object(fields) => {
            for (key, value) in fields {
                match key.as_str() {
                    "$id" if !root => return Err(()),
                    "$anchor" | "$dynamicAnchor" | "$dynamicRef" | "$recursiveRef" => {
                        return Err(());
                    }
                    "$ref" => {
                        let reference = value.text().ok_or(())?;
                        if refs.len() >= MAX_REFERENCES || reference.len() > 1024 {
                            return Err(());
                        }
                        refs.push(reference);
                    }
                    _ => references(value, false, refs)?,
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                references(item, false, refs)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn pointer<'a>(mut node: &'a Value, fragment: &str) -> Option<&'a Value> {
    if !fragment.is_empty() {
        for component in fragment.strip_prefix('/')?.split('/') {
            if component.contains(['%', '#'])
                || component
                    .match_indices('~')
                    .any(|(i, _)| !matches!(component.as_bytes().get(i + 1), Some(b'0' | b'1')))
            {
                return None;
            }
            let key = component.replace("~1", "/").replace("~0", "~");
            node = match node {
                Value::Object(map) => map.get(&key)?,
                Value::Array(items) => {
                    let index = key.parse::<usize>().ok()?;
                    if index.to_string() != key {
                        return None;
                    }
                    items.get(index)?
                }
                _ => return None,
            };
        }
    }
    matches!(node, Value::Object(_) | Value::Bool(_)).then_some(node)
}

fn resolve<'a>(
    files: &[(&'a str, &'a str)],
    cancelled: &dyn Fn() -> bool,
) -> Result<Catalog<'a>, ()> {
    if files.is_empty() || files.len() > MAX_RESOURCES {
        return Err(());
    }
    let mut bytes_left = MAX_BYTES;
    let mut documents = BTreeMap::new();
    let mut resources = BTreeMap::new();
    for &(name, source) in files {
        if cancelled() || !basename(name) || documents.contains_key(name) {
            return Err(());
        }
        bytes_left = bytes_left.checked_sub(source.len()).ok_or(())?;
        let doc = json_input::parse(source).map_err(|_| ())?;
        let base = base_uri(name, &doc).ok_or(())?;
        let uris = BTreeSet::from([base.clone(), format!("{DIRECTORY}{name}")]);
        resources.insert(name, Resource { base, source, uris });
        documents.insert(name, doc);
    }
    let mut remaining = MAX_REFERENCES;
    for (name, doc) in &documents {
        if cancelled() {
            return Err(());
        }
        let mut refs = Vec::new();
        references(doc, true, &mut refs)?;
        remaining = remaining.checked_sub(refs.len()).ok_or(())?;
        let base = resources[name].base.clone();
        let (directory, _) = base.rsplit_once('/').ok_or(())?;
        for reference in refs {
            let (leaf, fragment) = reference.split_once('#').unwrap_or((reference, ""));
            let target = if leaf.is_empty() { *name } else { leaf };
            if !basename(target) {
                return Err(());
            }
            pointer(documents.get(target).ok_or(())?, fragment).ok_or(())?;
            // Every supported URI ends in its unique registered basename.
            resources
                .get_mut(target)
                .ok_or(())?
                .uris
                .insert(format!("{directory}/{target}"));
        }
    }
    Ok(resources)
}

pub(super) fn installed(cancelled: &dyn Fn() -> bool) -> Result<Catalog<'static>, ()> {
    let registered = REGISTRY
        .split('`')
        .filter_map(|s| s.strip_prefix("schemas/"))
        .filter(|s| s.ends_with(".json"))
        .collect::<Vec<_>>();
    let names = registered.iter().copied().collect::<BTreeSet<_>>();
    if registered.len() != names.len() || names.into_iter().ne(FILES.iter().map(|(name, _)| *name))
    {
        return Err(());
    }
    resolve(FILES, cancelled)
}

// Static inclusion keeps the installed reader independent of the checkout and
// prevents runtime directory enumeration or fetching unknown schema resources.
macro_rules! resources {
    ($($name:literal,)*) => {
        &[$(($name, include_str!(concat!("../../../../schemas/", $name))),)*]
    };
}

const FILES: &[(&str, &str)] = resources![
    "acquisition_session_checkpoint.v1.json",
    "activity_knowledge_projection.v1.json",
    "activity_verification.v2.json",
    "adapter_compatibility_certificate.v1.json",
    "adapter_identity.v1.json",
    "agent_affordance.v1.json",
    "agent_cognitive_envelope.v1.json",
    "agent_cognitive_envelope.v2.json",
    "agent_continuation_cursor.v1.json",
    "agent_contract_basis.v1.json",
    "agent_control_plan.v1.json",
    "agent_event_hydration_query.v1.json",
    "agent_evidence_hydration.v1.json",
    "agent_execution_episode.v1.json",
    "agent_feedback_proposal.v1.json",
    "agent_finding.v1.json",
    "agent_handoff_capsule.v1.json",
    "agent_hypothesis_workspace.v1.json",
    "agent_knowledge_cell.v1.json",
    "agent_learning_proposal.v1.json",
    "agent_localizations_query.v1.json",
    "agent_meaningful_delta.v1.json",
    "agent_meaningful_delta.v2.json",
    "agent_media_hydration_payload.v1.json",
    "agent_media_hydration_request.v1.json",
    "agent_mission.v1.json",
    "agent_objective_contract.v1.json",
    "agent_operational_payload.v1.json",
    "agent_operational_request.v1.json",
    "agent_operations.v1.json",
    "agent_qsr_query.v1.json",
    "agent_query_plan.v1.json",
    "agent_recording_replay_query.v1.json",
    "agent_report_catalog_query.v1.json",
    "agent_request_envelope.v1.json",
    "agent_response_compact_envelope.v1.json",
    "agent_response_envelope.v1.json",
    "agent_retained_recording_replay_query.v1.json",
    "agent_session.v1.json",
    "agent_session_capsule.v1.json",
    "agent_situation_frame.v1.json",
    "agent_sources_query.v1.json",
    "agent_tracks_query.v1.json",
    "agent_views.v1.json",
    "agent_work_claim.v1.json",
    "agent_world_envelope.v1.json",
    "archive_export_restoration.v1.json",
    "archive_restore_completion.v1.json",
    "bound_derivation.v1.json",
    "calibration_certificate.v1.json",
    "calibration_coverage_guard.v1.json",
    "calibration_coverage_proposal.v1.json",
    "cancellation_drain_certificate.v1.json",
    "capability_evidence.v1.json",
    "cli_diagnostic.v1.json",
    "clock_alignment_query.v1.json",
    "clock_drift_query.v1.json",
    "clock_validation_query.v1.json",
    "clock_validation_replay_report.v1.json",
    "clock_validation_replay_response.v1.json",
    "clock_validation_report.v1.json",
    "clock_validation_response.v1.json",
    "context_expansion_binding.v1.json",
    "context_expansion_binding_set.v1.json",
    "coverage_resilient_selection.v1.json",
    "coverage_robust_placement.v1.json",
    "coverage_set_selection.v1.json",
    "coverage_shared_failure_placement.v1.json",
    "coverage_witness.v1.json",
    "daemon_control_history.v1.json",
    "daemon_control_outcome.v1.json",
    "daemon_detector_calibration.v1.json",
    "daemon_detector_calibration_basis.v1.json",
    "daemon_error.v1.json",
    "decision_card.v1.json",
    "device_identity.v1.json",
    "effect_intent.v1.json",
    "effect_reconciliation.v1.json",
    "evaluation_detectability_delay_report.v2.json",
    "evaluation_field_exposure_report.v2.json",
    "event_class_fusion_ablation.v1.json",
    "event_counterfactual.v1.json",
    "event_counterfactual_request.v1.json",
    "event_familiarity_context.v1.json",
    "event_hypothesis.v1.json",
    "event_revision_comparison.v1.json",
    "evidence_anchor.v1.json",
    "evidence_bundle.v1.json",
    "evidence_delta_batch.v1.json",
    "evidence_graph.v1.json",
    "experience_capsule.v1.json",
    "experiment_receipt.v1.json",
    "formal_model.v1.json",
    "fusion_ablation.v1.json",
    "fusion_ablation_report.v1.json",
    "fusion_eprocess_transcript.v1.json",
    "fusion_sequence.v1.json",
    "fusion_sequence_report.v1.json",
    "fusion_unique_source_step.v1.json",
    "graph_algorithm_witness.v1.json",
    "hevc_recipe_authoring.v1.json",
    "hevc_recipe_draft.v1.json",
    "http_capture_sentinel.v1.json",
    "http_history_sentinel_operator.v1.json",
    "http_history_sentinel_report.v1.json",
    "http_prefix_capture_sentinel.v1.json",
    "incremental_dwell_progress.v2.json",
    "incremental_dwell_progress.v3.json",
    "investigation_state.v1.json",
    "jpeg_fixture_manifest.v1.json",
    "license_inventory.v1.json",
    "mjpeg_fixture_manifest.v1.json",
    "model_execution_receipt.v1.json",
    "model_manifest.v1.json",
    "model_package_manifest.v1.json",
    "negative_evidence_report.v1.json",
    "onnx_rgb_package_import.v1.json",
    "onnx_rgb_package_recipe.v1.json",
    "onnx_rgb_package_recipe.v2.json",
    "onnx_rgb_package_recipe.v3.json",
    "onnx_rgb_package_recipe.v4.json",
    "onnx_rgb_package_recipe.v5.json",
    "onnx_rgb_package_recipe.v6.json",
    "onvif_analysis_query.v1.json",
    "onvif_vendor_lifecycle_report.v1.json",
    "onvif_vendor_lifecycle_report.v2.json",
    "onvif_vendor_tracklets_report.v1.json",
    "onvif_vendor_tracklets_report.v2.json",
    "onvif_vendor_zone_policy.v1.json",
    "onvif_vendor_zones_report.v1.json",
    "onvif_vendor_zones_report.v2.json",
    "operation_receipt.v1.json",
    "package_proposal_review.v1.json",
    "package_zone_occupancy.v1.json",
    "package_zone_report.v1.json",
    "package_zone_report.v2.json",
    "prepared_effect.v1.json",
    "proof_check_receipt.v1.json",
    "provider_failure_receipt.v1.json",
    "provider_observation_receipt.v1.json",
    "qsr_lane_traversal_report.v1.json",
    "qsr_observation_report.v1.json",
    "reconstruction_atlas_adopted.v1.json",
    "reconstruction_atlas_adopted.v2.json",
    "reconstruction_atlas_adopted_provenance.v1.json",
    "reconstruction_atlas_adopted_provenance.v2.json",
    "reconstruction_atlas_provenance.v1.json",
    "reconstruction_atlas_retained.v1.json",
    "reconstruction_atlas_selection.v1.json",
    "release_build_receipt.v1.json",
    "release_qualification_receipt.v1.json",
    "release_qualification_root.v2.json",
    "release_stage_verification.v1.json",
    "robot_docs.v1.json",
    "rtsp_jpeg_import_operator.v1.json",
    "rtsp_replay_import_operator.v1.json",
    "s3_object_restoration_cli.v1.json",
    "s3_object_verification_cli.v1.json",
    "s3_restoration_cli.v1.json",
    "s3_retrieval_observation_cli.v1.json",
    "s3_retrieval_observation_cli.v2.json",
    "scene_camera_rig_adopted.v1.json",
    "scene_camera_rig_adopted.v2.json",
    "scene_feature_match.v1.json",
    "scene_feature_match_adopted.v1.json",
    "scene_feature_match_adopted.v2.json",
    "scene_feature_match_adopted.v3.json",
    "scene_feature_match_query.v1.json",
    "scene_feature_match_retained.v1.json",
    "scene_feature_match_retained.v2.json",
    "scene_feature_match_retained_query.v1.json",
    "scene_feature_match_retained_query.v2.json",
    "scene_feature_motion_match_retained.v1.json",
    "scene_feature_motion_match_retained.v2.json",
    "scene_feature_motion_match_retained_query.v1.json",
    "scene_feature_motion_match_retained_query.v2.json",
    "scene_feature_motion_match_retained_report.v2.json",
    "scene_feature_multimatch_retained.v1.json",
    "scene_feature_multimatch_retained.v2.json",
    "scene_feature_multimatch_retained_query.v1.json",
    "scene_feature_multimatch_retained_query.v2.json",
    "scene_fusion_retained.v1.json",
    "scene_fusion_retained_query.v1.json",
    "scene_handoffs.v1.json",
    "scene_handoffs_query.v1.json",
    "scene_handoffs_retained.v1.json",
    "scene_handoffs_retained.v2.json",
    "scene_handoffs_retained_query.v1.json",
    "scene_handoffs_retained_query.v2.json",
    "semantic_compression_receipt.v1.json",
    "semantic_context_pack.v1.json",
    "semantic_handle.v1.json",
    "semantic_handle_reference.v1.json",
    "semantic_hydration_artifact.v1.json",
    "semantic_hydration_receipt.v1.json",
    "semantic_hydration_request.v1.json",
    "sensor_capsule.v1.json",
    "sensor_tamper_status.v1.json",
    "site_camera_manifest.v1.json",
    "site_capture_plan.v1.json",
    "site_capture_plan.v2.json",
    "site_clock_observation.v1.json",
    "site_daemon_diagnostic.v1.json",
    "site_diagnostic.v1.json",
    "site_onvif_bindings.v1.json",
    "site_onvif_probe_result.v1.json",
    "site_policy_diagnostic.v1.json",
    "site_probe_diagnostic.v1.json",
    "site_probe_observation.v1.json",
    "site_probe_plan.v1.json",
    "site_probe_preview.v1.json",
    "site_probe_receipt.v1.json",
    "site_probe_session.v1.json",
    "site_unifi_bindings.v1.json",
    "site_unifi_probe_result.v1.json",
    "site_validation.v1.json",
    "site_validation.v2.json",
    "situation_capsule.v1.json",
    "source_identity.v1.json",
    "source_manifest.v1.json",
    "stream_capacity.v1.json",
    "supervisor_transcript_report.v1.json",
    "transfer_manifest.v1.json",
    "transfer_receipt.v1.json",
    "twin_compile.v1.json",
    "unique_source_supervisor_report.v1.json",
    "webhook_event_metadata.v1.json",
];

#[cfg(test)]
mod tests {
    use super::*;

    const SENSOR: &str = r##"{"$id":"https://franken-surveillance-system.dev/schemas/sensor_capsule.v1.json","$defs":{"digest":{"type":"string"}}}"##;
    const RESPONSE: &str = r##"{"$id":"schemas/agent_response_envelope.v1.json","$ref":"sensor_capsule.v1.json#/$defs/digest"}"##;
    const ROOT: &str = "agent_response_envelope.v1.json";
    const CHILD: &str = "sensor_capsule.v1.json";

    #[test]
    fn offline_reader_preserves_ids_and_checks_the_actual_pointer() {
        let files = [(ROOT, RESPONSE), (CHILD, SENSOR)];
        let resources = resolve(&files, &|| false).expect("cross-host reference");
        assert_eq!(resources[ROOT].base, format!("{DIRECTORY}{ROOT}"));
        assert!(
            resources[CHILD]
                .uris
                .contains(&format!("{DIRECTORY}{CHILD}"))
        );
        assert!(
            resources[CHILD]
                .uris
                .contains("https://franken-surveillance-system.dev/schemas/sensor_capsule.v1.json")
        );
        assert_eq!(resources[CHILD].source, SENSOR);
        assert!(resolve(&files[..1], &|| false).is_err());
        assert!(resolve(&[files[0], files[1], files[1]], &|| false).is_err());
        assert!(resolve(&[files[0], (CHILD, RESPONSE)], &|| false).is_err());
        assert!(resolve(&files, &|| true).is_err());
        for replacement in [
            "../sensor_capsule.v1.json#/$defs/digest",
            "other.json",
            "sensor_capsule.v1.json#/$defs/missing",
            "sensor_capsule.v1.json#/$defs/~2",
            "https://example.invalid/sensor_capsule.v1.json",
            "#/%2e",
        ] {
            let bad = RESPONSE.replace("sensor_capsule.v1.json#/$defs/digest", replacement);
            assert!(
                resolve(&[(ROOT, &bad), files[1]], &|| false).is_err(),
                "{replacement}"
            );
        }
    }

    #[test]
    fn recursion_checks_edges_once_and_rejects_unknown_scope() {
        let source = r##"{"$id":"schemas/r.json","$defs":{"x/y~z":{"$ref":"#/$defs/x~1y~0z"}}}"##;
        assert!(resolve(&[("r.json", source)], &|| false).is_ok());
        let nested = source.replace("$ref", "$id");
        assert!(resolve(&[("r.json", &nested)], &|| false).is_err());
        assert!(resolve(&[("r.json", source); MAX_RESOURCES + 1], &|| false).is_err());
    }

    #[test]
    fn closed_ring_at_all_three_limits_rejects_each_overrun_independently() {
        fn ring(count: usize, edges: usize, bytes: usize) -> Vec<(String, String)> {
            (0..count)
                .map(|i| {
                    let name = format!("r{i}.json");
                    let next = (i + 1) % count;
                    let edge = format!(r#"{{"$ref":"r{next}.json"}}"#);
                    let list = vec![edge; edges / count + usize::from(i < edges % count)];
                    let mut source =
                        format!(r#"{{"$id":"schemas/{name}","allOf":[{}]}}"#, list.join(","));
                    let size = bytes / count + usize::from(i < bytes % count);
                    source.push_str(&" ".repeat(size - source.len()));
                    (name, source)
                })
                .collect()
        }
        assert!(resolve(&[], &|| false).is_err());
        for (extra_docs, extra_edges, extra_bytes) in [(0, 0, 0), (1, 0, 0), (0, 1, 0), (0, 0, 1)] {
            let docs = ring(
                MAX_RESOURCES + extra_docs,
                MAX_REFERENCES + extra_edges,
                MAX_BYTES + extra_bytes,
            );
            let mut rows: Vec<_> = docs
                .iter()
                .map(|(name, source)| (name.as_str(), source.as_str()))
                .collect();
            if extra_docs + extra_edges + extra_bytes != 0 {
                assert!(resolve(&rows, &|| false).is_err());
                continue;
            }
            let forward = resolve(&rows, &|| false).expect("at the limits");
            rows.reverse();
            let reversed = resolve(&rows, &|| false).expect("reordered catalog");
            assert_eq!(forward.len(), MAX_RESOURCES);
            for (name, entry) in forward {
                assert_eq!(entry.uris, reversed[name].uris);
                assert_eq!(entry.base, reversed[name].base);
                assert_eq!(entry.source, reversed[name].source);
            }
        }
    }

    #[test]
    fn every_registered_resource_has_a_closed_installed_binding() {
        let catalog = installed(&|| false).expect("installed schema inventory");
        assert!(catalog.contains_key(ROOT));
        assert!(catalog[CHILD].uris.contains(&format!("{DIRECTORY}{CHILD}")));
    }
}
