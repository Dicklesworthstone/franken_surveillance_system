#![forbid(unsafe_code)]
//! Private spool, retained journal and response witness for synthetic loopback tests.
//! Preserves the fixture format from the retired trial_http_checkpoint oracle.
//! The active tests call the reference media owners directly.

use std::{
    fs::{self, DirBuilder, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use asupersync::Cx;
use fss_core::{BudgetVector, CanonicalEncoder, ContentDigest, RuntimeGrant};
use fss_object::{
    HostSpoolIo, SpoolLimits, StagingSpool,
    effect_journal::{EffectJournalLimits, FileEffectJournal, FileTrustedRootPinRetainer},
};
use fss_reference::unifi_direct::{
    camera_api::{HandoffResponseObservation, VideoSerializers},
    http_stream::{
        Plan,
        checkpoint::{Action, Anchored, Authority, Scope, Stored, keyfile::KeyLease},
        media,
    },
    metered::MeteredClock,
};
use fss_runtime::{
    drained_blocking::{self, WorkOutcome},
    effect::{CommittedEffect, EffectCoordinator},
    effect_journal::PinRetainedEffectJournal,
    execution::TaskCx,
};

pub(super) fn response_receipt(
    domain: &str,
    prepared: ContentDigest,
    observation: HandoffResponseObservation,
) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(domain);
    encoder.digest(prepared);
    match observation {
        HandoffResponseObservation::Empty => encoder.u8(0),
        HandoffResponseObservation::Other => encoder.u8(1),
        HandoffResponseObservation::Object {
            success,
            status_code,
        } => {
            encoder.u8(2);
            match success {
                None => encoder.u8(0),
                Some(false) => encoder.u8(1),
                Some(true) => encoder.u8(2),
            }
            match status_code {
                None => encoder.u8(0),
                Some(value) => {
                    encoder.u8(1);
                    encoder.i128(i128::from(value));
                }
            }
        }
    }
    ContentDigest::sha256(&encoder.finish())
}

pub(super) fn retain_start_response<'scope, 'task>(
    task: &'scope TaskCx<'task>,
    cx: &'scope Cx,
    clock: MeteredClock<'scope, 'task>,
    effects: &mut EffectCoordinator,
    resource: &str,
    permit: &mut CommittedEffect,
    response: HandoffResponseObservation,
) -> Result<(), media::ResponseCustodyError> {
    cx.checkpoint()
        .map_err(|_| media::ResponseCustodyError::Cancelled)?;
    let now = clock
        .now()
        .map_err(|_| media::ResponseCustodyError::Cancelled)?;
    let mut cost = BudgetVector::ZERO;
    cost.storage_operations = 1;
    task.checkpoint_for(RuntimeGrant::ObjectStage, resource, now, &cost)
        .map_err(|_| media::ResponseCustodyError::Authority)?;
    let receipt = response_receipt(
        "fss.unifi-direct.http-start-response.v1",
        permit.prepared().digest(),
        response,
    );
    effects
        .adapter_accepted(permit, Some(receipt), now)
        .map_err(|_| media::ResponseCustodyError::Storage)?;
    println!("trial_http_start_response=journaled response=peer_claim effect=unsettled");
    Ok(())
}

/// Owners needed by a later start, kept together with the anchored checkpoint.
#[must_use]
pub struct Prepared {
    pub plan: Plan,
    pub baseline: VideoSerializers,
    pub anchored: Anchored,
    pub owners: (KeyLease, StagingSpool, PinRetainedEffectJournal),
}

struct Policy(Scope);
impl Authority for Policy {
    fn permits(&self, cx: &Cx, scope: &Scope, action: Action) -> bool {
        *scope == self.0
            && cx.checkpoint().is_ok()
            && (action != Action::Entropy || cx.entropy().source_id() == "os")
    }
}

fn create(
    cx: Cx,
    root: &Path,
    plan: Plan,
    baseline: VideoSerializers,
    certificate: ContentDigest,
) -> Result<Prepared, &'static str> {
    let parent = root.parent().ok_or("checkpoint parent missing")?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| "checkpoint parent unavailable")?;
    if !root.is_absolute() || !metadata.file_type().is_dir() || metadata.mode() & 0o077 != 0 {
        return Err("checkpoint parent must be an existing private directory");
    }
    cx.checkpoint().map_err(|_| "checkpoint cancelled")?;
    DirBuilder::new()
        .mode(0o700)
        .create(root)
        .map_err(|_| "checkpoint directory creation refused")?;
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| "checkpoint parent sync failed")?;
    let scope = Scope::from_plan(&plan, certificate).map_err(|_| "checkpoint scope refused")?;
    let policy = Policy(scope);
    let key = KeyLease::create(&cx, &policy, scope, &root.join("key"))
        .map_err(|_| "checkpoint key creation refused")?;
    let mut spool = StagingSpool::open(
        root.join("spool"),
        SpoolLimits::new(4, 1_000_000, 100_000, 8),
    )
    .map_err(|_| "checkpoint spool creation refused")?;
    let stored =
        Stored::capture_with_keyfile(&cx, &policy, scope, &key, &plan, &baseline, &mut spool)
            .map_err(|_| "checkpoint capture refused")?;
    let limits = EffectJournalLimits::default();
    let journal = FileEffectJournal::create(root.join("journal"), limits, Arc::new(HostSpoolIo))
        .map_err(|_| "checkpoint journal creation refused")?;
    let retainer = FileTrustedRootPinRetainer::create(
        root.join("pin"),
        limits,
        Arc::new(HostSpoolIo),
        ContentDigest::sha256(b"unifi-http-trial-checkpoint"),
    )
    .map_err(|_| "checkpoint pin creation refused")?;
    let mut journal = PinRetainedEffectJournal::new(Box::new(journal), Box::new(retainer))
        .map_err(|_| "checkpoint journal binding refused")?;
    let anchored = stored
        .anchor_with_keyfile(&cx, &policy, &key, &mut spool, &mut journal)
        .map_err(|_| "checkpoint anchor refused")?;
    let retained = journal
        .verify_retained_head()
        .map_err(|_| "checkpoint pin unreadable")?;
    if retained != anchored.pin() {
        return Err("checkpoint pin changed");
    }
    Ok(Prepared {
        plan,
        baseline,
        anchored,
        owners: (key, spool, journal),
    })
}

/// Create and verify private checkpoint custody on a drained blocking worker.
/// A failure can leave partial create-only artifacts; inspect before retrying.
/// The parent and its ancestors are explicitly trusted by the caller.
pub async fn prepare<'scope, 'task>(
    task: &'scope TaskCx<'task>,
    cx: &'scope Cx,
    clock: MeteredClock<'scope, 'task>,
    root: PathBuf,
    plan: Plan,
    baseline: VideoSerializers,
    certificate: ContentDigest,
) -> Result<Prepared, &'static str> {
    let resource = root.to_str().ok_or("checkpoint path must be UTF-8")?;
    let mut cost = BudgetVector::ZERO;
    cost.storage_operations = 32;
    task.checkpoint_for(
        RuntimeGrant::ObjectStage,
        resource,
        clock.now().map_err(|_| "checkpoint clock unavailable")?,
        &cost,
    )
    .map_err(|_| "checkpoint authority refused")?;
    let work = move |child: Cx| create(child, &root, plan, baseline, certificate);
    let mut worker = drained_blocking::start(cx, work).map_err(|_| "checkpoint worker refused")?;
    let receipt =
        match asupersync::time::timeout(cx.now(), Duration::from_secs(15), worker.join()).await {
            Ok(receipt) => receipt.ok_or("checkpoint worker already joined")?,
            Err(_) => {
                worker.abort();
                let _drained = worker.join().await;
                return Err("checkpoint worker timed out; inspect artifacts");
            }
        };
    if receipt.runtime.is_err() {
        return Err("checkpoint worker runtime failed; inspect artifacts");
    }
    match receipt.work {
        WorkOutcome::Finished(result) => result,
        WorkOutcome::NotStarted(_) => Err("checkpoint worker did not start"),
        WorkOutcome::Panicked | WorkOutcome::Indeterminate => {
            Err("checkpoint worker outcome indeterminate; inspect artifacts")
        }
    }
}
