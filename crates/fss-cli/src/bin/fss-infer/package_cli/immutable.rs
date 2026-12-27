#![forbid(unsafe_code)]
//! Fresh detector and sentinel previews from sealed source custody, without a publisher.

use fss_reference::ingest::package_detect::review::{
    ProposalReview, ReviewRequest, run_proposal_review,
};
use fss_reference::retained_source::{ImmutableRetainedSource, RetainedReadUsage, RetainedSource};
use fss_reference::squeezenet_verifier_package::{
    MAX_SQUEEZENET11_PACKAGE_BYTES, VerifiedSqueezeNet11Package, squeezenet11_license_policy,
};

use super::*;

fn telemetry(result: &ProposalReview) -> String {
    let crop_ns = result
        .crop_times()
        .iter()
        .map(|time| time.as_nanos())
        .collect::<Vec<_>>();
    let first = match result.first_review_elapsed() {
        Some((proposal, review)) => format!(
            "review_first_proposal_ns={}\nreview_first_crop_ns={}",
            proposal.as_nanos(),
            review.as_nanos()
        ),
        None => "review_first_proposal=censored_no_proposals".to_owned(),
    };
    let runs = result.optimized_runs();
    let maximum = |metric: fn(&fss_reference::OptimizedRunReport) -> usize| {
        runs.iter().map(metric).max().unwrap_or(0)
    };
    format!(
        concat!(
            "review_analysis_ns={}\nreview_crops_ns={:?}\n{}\n",
            "review_optimized_runs={}\nreview_max_peak_live_bytes={}\n",
            "review_max_scratch_bytes={}\nreview_resident_bytes={}\n",
            "review_threads_requested={}\nreview_max_threads_used={}"
        ),
        result.analysis_elapsed().as_nanos(),
        crop_ns,
        first,
        runs.len(),
        maximum(|r| r.peak_live_bytes),
        maximum(|r| r.scratch_bytes),
        maximum(|r| r.resident_bytes),
        maximum(|r| r.threads_requested),
        maximum(|r| r.threads_used)
    )
}

const MAX_PREVIEW_REPORT_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn run(
    options: &Options,
    package: &RgbDetectorPackage,
    cx: &ReplayCx,
    scalar: &ScalarExecCx,
    deadline: &retained_read::ReadDeadline,
    cancelled: &(dyn Fn() -> bool + Sync),
    out: &mut impl Write,
) -> RunResult<RetainedReadUsage> {
    if options.retain {
        return Err(io::Error::other("immutable package analysis cannot retain reports").into());
    }
    // Observe both cancellation owners at every read, including the final authority read.
    // Invoke the caller first: it can request scalar cancellation at that same boundary.
    let stopped = || cancelled() || scalar.is_cancelled();
    let source = ImmutableRetainedSource::open_cancellable(
        &options.root,
        options.read_limits,
        cx,
        &stopped,
    )?;
    if source.site_lineage() != options.site {
        return Err(io::Error::other("retained package source site lineage mismatch").into());
    }
    let mut timing = None;
    let json = if let Some(review) = &options.review {
        if options.stream_sentinel.is_some() || options.sentinel.is_some() {
            return Err(io::Error::other("review cannot sample sentinel bursts").into());
        }
        cx.checkpoint("package_preview:verifier_read")?;
        deadline.admit_delivery()?;
        scalar.checkpoint("package_preview:verifier_read")?;
        let verifier = VerifiedSqueezeNet11Package::load(
            &read_package(&review.path, MAX_SQUEEZENET11_PACKAGE_BYTES)?,
            review.digest,
            &squeezenet11_license_policy()?,
            scalar,
        )?;
        let result = run_proposal_review(
            &source,
            package,
            &options.request,
            &options.limits,
            ReviewRequest {
                verifier: &verifier,
                max_crops: review.max_crops,
                stopped: &stopped,
                elapsed: &|| deadline.elapsed(),
            },
            cx,
            scalar,
        )?;
        // A caller may have replaced either package while analysis ran.
        // Refuse before exporting even though the loaded weights are immutable.
        for (path, maximum, pin) in [
            (
                &options.package,
                MAX_RGB_PACKAGE_BYTES,
                options.package_digest,
            ),
            (&review.path, MAX_SQUEEZENET11_PACKAGE_BYTES, review.digest),
        ] {
            cx.checkpoint("package_preview:recheck_package")?;
            deadline.admit_delivery()?;
            scalar.checkpoint("package_preview:recheck_package")?;
            if ContentDigest::sha256(&read_package(path, maximum)?) != pin {
                return Err(io::Error::other("a review package changed during analysis").into());
            }
        }
        timing = Some(telemetry(&result));
        result.into_json()
    } else if let Some(stream) = &options.stream_sentinel {
        let report = fss_reference::ingest::long_sentinel::run_long_sentinel_detection(
            &source,
            package,
            &stream.request(&options.request),
            stream.config,
            &stream.limits,
            cx,
            scalar,
        )?;
        report.json().to_owned()
    } else if let Some(config) = options.sentinel {
        let report = run_sentinel_detection(
            &source,
            package,
            &options.request,
            config,
            &options.limits,
            cx,
            scalar,
        )?;
        report.json().to_owned()
    } else {
        run_package_detection(
            &source,
            package,
            &options.request,
            &options.limits,
            cx,
            scalar,
        )?
        .json
    };
    if json.len() > MAX_PREVIEW_REPORT_BYTES {
        return Err(io::Error::other("preview report exceeds 16777216 bytes").into());
    }
    cx.checkpoint("package_preview:delivery")?;
    scalar.checkpoint("package_preview:delivery")?;
    // The owner remembers every payload used by native decoding/inference, including original
    // source provenance, capsules and privacy bindings. Rehash them and check the original
    // publication/journal basis under the same budget before any stdout or export is released.
    source.revalidate_snapshot_metadata()?;
    source.revalidate()?;
    // Keep the original start, including the package load before this call.
    deadline.admit_delivery()?;
    if let Some(path) = &options.report {
        export(path, json.as_bytes(), &options.root, cx)?;
    }
    out.write_all(json.as_bytes())?;
    if let Some(observed) = timing {
        eprintln!(
            "review_report_digest={}\n{observed}\nreview_delivery_ns={}",
            ContentDigest::sha256(json.as_bytes()),
            deadline.elapsed().as_nanos(),
        );
    }
    Ok(source.usage())
}

#[cfg(test)]
#[path = "immutable_tests.rs"]
mod tests;
