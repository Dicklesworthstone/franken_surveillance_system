#![forbid(unsafe_code)]
//! Keep the complete, byte-identical parent report, including surplus proposals.
//! A row joins on the parent inference and detector row, never array order alone.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{Error, PackageDetectReport, Reviewer, RgbDetectorPackage, frame_error};
use crate::ingest::package_detect::json_string;
use crate::squeezenet_verifier_package::{
    SQUEEZENET11_COMPANION_YOLOX_DOMAIN, SQUEEZENET11_MODEL_FAMILY_DOMAIN,
};

pub(super) fn report(
    detector: &RgbDetectorPackage,
    parent: &PackageDetectReport,
    reviewer: &Reviewer<'_>,
) -> Result<String, Error> {
    let verifier = reviewer.request.verifier;
    let manifest = verifier.manifest();
    let receipt = reviewer.plan.receipt();
    let first = parent.first_segment;
    let mut out = String::new();
    let considered = reviewer.rows.len();
    let skipped = reviewer.proposals - considered;
    let disposition = if reviewer.proposals == 0 {
        "no_proposals"
    } else if skipped > 0 {
        "crop_budget_exhausted"
    } else {
        "all_proposals_reviewed"
    };
    write!(
        out,
        concat!(
            r#"{{"schema":"fss.package_proposal_review.v1","detector_digest":"{}","#,
            r#""import_root":"{}","detector_calibration":{},"detector_license":"{}","#,
            r#""detector_kernel":"{}","detector_family":"{}","verifier":{{"#,
            r#""model_id":{},"generation":{},"archive_digest":"{}","manifest_digest":"{}","#,
            r#""graph_digest":"{}","weights_digest":"{}","license_decision":"{}","#,
            r#""family":"{}","calibration":{},"input_schema":{},"output_schema":{},"#,
            r#""backend":{},"kernel_generation":"{}","dispatch_digest":"{}","#,
            r#""decision_path_digest":"{}","memory_plan_digest":"{}","scratch_plan_digest":"{}","#,
            r#""prepared_plan_digest":"{}","policy_digest":"{}","planned_macs":{},"#,
            r#""arena_bytes":{},"nodes":{},"fallback_nodes":{},"dispatch_state":{},"operators":["#,
        ),
        parent.digest,
        parent.import_root,
        json_string(detector.manifest().calibration_generation().as_str()),
        detector.license_decision().decision_digest(),
        detector.model().kernel_generation(),
        SQUEEZENET11_COMPANION_YOLOX_DOMAIN,
        json_string(manifest.model_id().as_str()),
        json_string(manifest.generation().as_str()),
        verifier.archive_digest(),
        manifest.manifest_digest().map_err(frame_error(first))?,
        verifier.graph_digest(),
        manifest.weights_digest(),
        verifier.license().decision_digest(),
        SQUEEZENET11_MODEL_FAMILY_DOMAIN,
        json_string(manifest.calibration_generation().as_str()),
        json_string(manifest.input_schema().as_str()),
        json_string(manifest.output_schema().as_str()),
        json_string(&receipt.kernel_backend_id),
        receipt.kernel_generation,
        receipt.receipt_digest,
        receipt.decision_path_digest,
        receipt.memory_plan_digest,
        receipt.scratch_plan_digest,
        receipt.prepared_plan_digest,
        receipt.policy_digest,
        receipt.total_macs,
        receipt.total_arena_bytes,
        receipt.decisions.len(),
        receipt.fallback_node_count,
        json_string(receipt.outcome_state.as_str()),
    )
    .map_err(frame_error(first))?;
    let mut operators = BTreeMap::new();
    for node in &receipt.decisions {
        let key = (
            node.op_stable_id.as_str(),
            node.kernel_label.as_str(),
            node.fallback_reason
                .map(|reason| reason.as_str())
                .unwrap_or("none"),
        );
        *operators.entry(key).or_insert(0usize) += 1;
    }
    for (index, ((op, kernel, fallback), count)) in operators.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write!(
            out,
            r#"{{"op":{},"kernel":{},"fallback":{},"steps":{count}}}"#,
            json_string(op),
            json_string(kernel),
            json_string(fallback)
        )
        .map_err(frame_error(first))?;
    }
    out.push_str(concat!(
        r#"]},"#,
        r#""crop_recipe":"xyxy256_half_open_center_nearest_rgb224_imagenet_v1","#,
        r#""order":"display_then_detector_survivor","label_mapping":"coco80_to_imagenet1k_unadmitted","#,
        r#""shared_domains":["source","optics","illumination","obstruction","codec","privacy_mask","proposal_selection"],"#,
        r#""decision":"abstain","reason":"uncalibrated_shared_source","quality_claim":"none","#,
        r#""corroborated":false,"absence_certifiable":false,"effects_authorized":false,"#,
    ));
    write!(
        out,
        r#""review_scope":"{disposition}","max_crops":{},"proposals":{},"reviewed":{considered},"unreviewed":{skipped},"reviews":["#,
        reviewer.request.max_crops, reviewer.proposals
    ).map_err(frame_error(first))?;
    for (index, row) in reviewer.rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let [x0, y0, x1, y1] = row.bounds;
        write!(
            out,
            concat!(
                r#"{{"segment":{},"row":{},"class_index":{},"bounds_subpixel":[{},{},{},{}],"#,
                r#""inference_identity":"{}","masked_rgb_digest":"{}","crop_digest":"{}","#,
                r#""input_digest":"{}","output_digest":"{}","imagenet_index":{},"logit_f32_bits":"{:08x}","#,
                r#""executed_macs":{},"allocated_tensor_bytes":{},"decision":"abstain"}}"#,
            ),
            row.segment, row.row, row.class, x0, y0, x1, y1,
            row.inference, row.source_rgb, row.crop, row.input, row.output,
            row.top_class, row.top_logit, row.executed_macs, row.allocated_bytes
        ).map_err(frame_error(row.segment))?;
    }
    out.push_str(r#"],"detector":"#);
    out.push_str(&parent.json);
    out.push_str("}\n");
    Ok(out)
}
