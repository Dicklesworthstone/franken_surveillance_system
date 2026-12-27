#![forbid(unsafe_code)]
//! Offline native event lifecycle review under an exact operator-approved statement.

mod args;
mod context;
mod render;

use std::process::ExitCode;
use std::sync::Arc;

use fss_core::{ContentDigest, EventId};
use fss_daemon::storage::{
    NativeEventReviewError, NativeEventReviewInspection, NativeEventReviewPreview,
    NativeEventReviewReport,
};
use fss_daemon::{DaemonError, SiteManifest, StorageEngine};
use fss_ledger::CommitReceipt;
use fss_projection_store::CombinerError;
use fss_reference::event_review::{ReviewError, ReviewRequest};

use args::{Action, Options};

pub(crate) const HELP: &str = "Native event lifecycle review (daemon stopped):\n  fss-daemon event-review show --manifest <site.json> [--root <deploy>] --event-id <id> [--json]\n  fss-daemon event-review preview --manifest <site.json> [--root <deploy>] --event-id <id> --expected-revision <sha256:digest> --disposition <investigate|resolve|reject> --reason-file <0600-file> [--json]\n  fss-daemon event-review commit <same review options> --approve <sha256:digest> [--json]";

#[allow(clippy::large_enum_variant)]
enum Outcome {
    Show(NativeEventReviewInspection),
    Preview(NativeEventReviewPreview),
    Commit(NativeEventReviewReport),
    CommittedProjectionFailure(CommittedReview),
}

struct CommittedReview {
    event: EventId,
    approval: ContentDigest,
    receipt: Arc<CommitReceipt>,
    checkpoint_failure: Option<Arc<str>>,
    projection_failure: String,
}

impl Outcome {
    fn requires_recovery(&self) -> bool {
        match self {
            Self::CommittedProjectionFailure(_) => true,
            Self::Commit(report) => {
                report.retention_refresh_failure.is_some()
                    || report.receipt.checkpoint_failure.is_some()
                    || report.receipt.projection_snapshot_failure.is_some()
            }
            _ => false,
        }
    }
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let json = args.iter().any(|argument| argument == "--json");
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(reason) => return crate::fail_json(json, "ERR-EVENT-REVIEW-REQUEST-001", reason),
    };
    match execute(&options) {
        Ok((outcome, cleanup)) => {
            if options.json {
                println!("{}", render::json(&outcome, cleanup.as_deref()));
            } else {
                print!("{}", render::text(&outcome, cleanup.as_deref()));
            }
            if outcome.requires_recovery() || cleanup.is_some() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(NativeEventReviewError::Storage(error)) => crate::fail_daemon(
            options.json,
            &error,
            "Review storage failed. Inspect the site and verify the current revision before retrying.",
        ),
        Err(error) => {
            let reason = match &error {
                NativeEventReviewError::Review(ReviewError::InvalidRequest(reason)) => *reason,
                NativeEventReviewError::Review(ReviewError::StaleRevision) => {
                    "The event revision is stale. Review the current revision."
                }
                NativeEventReviewError::Review(ReviewError::StaleApproval) => {
                    "Review approval is stale or mismatched. Preview this exact request."
                }
                NativeEventReviewError::Review(ReviewError::OpenEffects) => {
                    "Reconcile outstanding deployment effects through their owning effect API."
                }
                NativeEventReviewError::Review(ReviewError::Unauthorized) => {
                    "Event review authority denied or mismatched."
                }
                NativeEventReviewError::Review(ReviewError::CustodyMismatch) => {
                    "Review provenance or event history does not match retained authority."
                }
                NativeEventReviewError::Review(ReviewError::Limit) => {
                    "Complete event review history or record exceeds its bound."
                }
                NativeEventReviewError::Review(ReviewError::Cancelled) => {
                    "Event review cancelled before successor publication."
                }
                NativeEventReviewError::Effects(_) => {
                    "Event review effect custody could not be verified."
                }
                _ => {
                    "Cannot verify event review. Check authority, custody and the current revision."
                }
            };
            crate::fail_json(options.json, error.error_id(), reason)
        }
    }
}

fn execute(options: &Options) -> Result<(Outcome, Option<String>), NativeEventReviewError> {
    let manifest = SiteManifest::from_file(&options.manifest)?;
    let root = options.root.as_deref().unwrap_or(&manifest.deployment_root);
    let request = if options.action == Action::Show {
        None
    } else {
        let request = ReviewRequest {
            event_id: options.event.clone(),
            expected_revision: options
                .expected
                .ok_or(ReviewError::InvalidRequest("expected revision is required"))?,
            disposition: options
                .disposition
                .ok_or(ReviewError::InvalidRequest("disposition is required"))?,
            reason: context::read_reason(
                options
                    .reason_file
                    .as_deref()
                    .ok_or(ReviewError::InvalidRequest("reason file is required"))?,
            )?,
        };
        request.validate()?;
        Some(request)
    };
    let started = context::now()?;
    let scope = context::OperatorScope::new(
        manifest.digest(),
        &options.event,
        options.action == Action::Commit,
        started,
    )?;
    let mut storage = match StorageEngine::open_for_event_review(&manifest, Some(root)) {
        Ok(storage) => storage,
        Err(error) => {
            let _ = scope.finish(started);
            return Err(error.into());
        }
    };
    let outcome = (|| {
        // Opening and replaying storage consumes the scope's lifetime too. The native
        // method's monotonic clock starts here, so sample wall time again after the open.
        let observed = context::now()?;
        match options.action {
            Action::Show => storage
                .inspect_event_review(&options.event, &scope.authority, &scope.tree, observed)
                .map(Outcome::Show),
            Action::Preview => match request.as_ref() {
                Some(request) => storage
                    .preview_event_review(request, &scope.authority, &scope.tree, observed)
                    .map(Outcome::Preview),
                None => Err(ReviewError::InvalidRequest("preview request is incomplete").into()),
            },
            Action::Commit => match (request.as_ref(), options.approval) {
                (Some(request), Some(approval)) => commit_outcome(
                    storage.commit_event_review(
                        request,
                        approval,
                        &scope.authority,
                        &scope.tree,
                        observed,
                    ),
                    &options.event,
                    approval,
                ),
                _ => Err(
                    ReviewError::InvalidRequest("commit request or approval is incomplete").into(),
                ),
            },
        }
    })();
    // Preserve canonical success even if later housekeeping refuses; a retry must not resend
    // or append an already-published review because a terminal display was lost.
    let storage_cleanup = storage
        .shutdown_and_flush()
        .err()
        .map(|error| error.error_id().to_owned());
    let finished = context::now().unwrap_or(started);
    let region_cleanup = scope
        .finish(finished)
        .err()
        .map(|error| error.error_id().to_owned());
    outcome.map(|outcome| (outcome, storage_cleanup.or(region_cleanup)))
}

fn commit_outcome(
    result: Result<NativeEventReviewReport, NativeEventReviewError>,
    event: &EventId,
    approval: ContentDigest,
) -> Result<Outcome, NativeEventReviewError> {
    match result {
        Ok(report) => Ok(Outcome::Commit(report)),
        Err(NativeEventReviewError::Storage(error)) => match *error {
            DaemonError::Combiner(CombinerError::CommittedProjectionFailed {
                receipt,
                checkpoint_failure,
                source,
            }) => Ok(Outcome::CommittedProjectionFailure(CommittedReview {
                event: event.clone(),
                approval,
                receipt,
                checkpoint_failure,
                projection_failure: source.to_string(),
            })),
            other => Err(NativeEventReviewError::Storage(Box::new(other))),
        },
        Err(error) => Err(error),
    }
}
