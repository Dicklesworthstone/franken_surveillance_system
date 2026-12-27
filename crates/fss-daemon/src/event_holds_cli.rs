#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
//! Offline terminal-incident hold release under exact operator approval.

mod args;
mod render;

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, EventId, TimestampNs};
use fss_daemon::storage::{EventHoldReleasePreview, EventHoldReleaseReport};
use fss_daemon::{DaemonError, DaemonRegionTree, SiteManifest, StorageEngine};
use fss_ledger::CommitReceipt;
use fss_projection_store::CombinerError;

use args::{Action, Options};

#[allow(clippy::large_enum_variant)]
enum Outcome {
    Preview(EventHoldReleasePreview),
    Release(EventHoldReleaseReport),
    CommittedProjectionFailure(CommittedRelease),
}

struct CommittedRelease {
    event_id: EventId,
    approval_digest: ContentDigest,
    receipt: Arc<CommitReceipt>,
    checkpoint_failure: Option<Arc<str>>,
    projection_failure: String,
}

impl Outcome {
    fn requires_recovery(&self) -> bool {
        match self {
            Self::Preview(_) => false,
            Self::Release(report) => report.retention_refresh_failure.is_some(),
            Self::CommittedProjectionFailure(_) => true,
        }
    }
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(reason) => return crate::fail_json(json, "ERR-DAEMON-MANIFEST-INVALID-001", reason),
    };
    match execute(&options) {
        Ok((outcome, cleanup_refusal)) => {
            if options.json {
                println!("{}", render::json(&outcome, cleanup_refusal.as_deref()));
            } else {
                print!("{}", render::text(&outcome, cleanup_refusal.as_deref()));
            }
            if outcome.requires_recovery() || cleanup_refusal.is_some() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => crate::fail_daemon(
            options.json,
            &error,
            "Cannot verify hold release. Inspect the selected site and current holds before approving a new preview.",
        ),
    }
}

fn execute(options: &Options) -> Result<(Outcome, Option<String>), DaemonError> {
    let manifest = SiteManifest::from_file(&options.manifest)?;
    let root = options.root.as_deref().unwrap_or(&manifest.deployment_root);
    let now =
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DaemonError::InvalidConfig {
                detail: "operator clock is before the Unix epoch".to_owned(),
            })?;
    let now =
        TimestampNs(
            i128::try_from(now.as_nanos()).map_err(|_| DaemonError::InvalidConfig {
                detail: "operator clock exceeds the timestamp range".to_owned(),
            })?,
        );
    // Check the action invariant before acquiring either storage or runtime ownership.
    if options.action == Action::Release && options.approval.is_none() {
        return Err(DaemonError::InvalidConfig {
            detail: "release requires an exact approval digest".to_owned(),
        });
    }
    let regions = DaemonRegionTree::initialize(&manifest, "principal:local-operator", now)?;
    // PackStore and epoch-ledger ownership locks refuse a concurrent daemon or another writer.
    let mut storage = match StorageEngine::open_for_event_hold_management(&manifest, Some(root)) {
        Ok(storage) => storage,
        Err(error) => {
            let _ = regions.drain_and_finalize(now);
            return Err(error);
        }
    };
    let outcome = match (options.action, options.approval) {
        (Action::Preview, _) => storage
            .preview_event_hold_release(
                &options.event_id,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )
            .map(Outcome::Preview),
        (Action::Release, Some(approval)) => release_outcome(
            storage.release_event_holds(
                &options.event_id,
                approval,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            ),
            &options.event_id,
            approval,
        ),
        (Action::Release, None) => Err(DaemonError::InvalidConfig {
            detail: "release requires an exact approval digest".to_owned(),
        }),
    };
    // A housekeeping failure after canonical publication must not erase the release receipt.
    let storage_cleanup = storage
        .shutdown_and_flush()
        .err()
        .map(|error| error.error_id().to_owned());
    let region_cleanup = regions
        .drain_and_finalize(now)
        .err()
        .map(|error| error.error_id().to_owned());
    outcome.map(|outcome| (outcome, storage_cleanup.or(region_cleanup)))
}

fn release_outcome(
    result: Result<EventHoldReleaseReport, DaemonError>,
    event_id: &EventId,
    approval_digest: ContentDigest,
) -> Result<Outcome, DaemonError> {
    match result {
        Ok(report) => Ok(Outcome::Release(report)),
        Err(DaemonError::Combiner(CombinerError::CommittedProjectionFailed {
            receipt,
            checkpoint_failure,
            source,
        })) => Ok(Outcome::CommittedProjectionFailure(CommittedRelease {
            event_id: event_id.clone(),
            approval_digest,
            receipt,
            checkpoint_failure,
            projection_failure: source.to_string(),
        })),
        Err(error) => Err(error),
    }
}
