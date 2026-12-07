#![forbid(unsafe_code)]
//! Offline delivery of one fixed reviewed page through the existing native effect owner.

mod report;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fss_core::{ContentDigest, EffectState, TimestampNs};
use fss_daemon::notification_delivery::{
    NativeNotificationBatchPlan, NativeNotificationDelivery, NativeNotificationDispatchCx,
    NativeNotificationError,
};
use fss_daemon::notification_outbox::DurableNotificationOutbox;
use fss_daemon::{DaemonError, SiteManifest, StorageEngine};
use fss_vault::{LocalEncryptedVault, OsEntropy};

use super::Outcome;
use super::args::{Command, OutboxOptions};
use super::context::{self, OperatorScope};
use report::{EntryProgress, Refusal};

pub(super) use report::OutboxOutcome;

/// Preparation/status work receives a separate finite window; each selected incident adds
/// only its approved route timeout. Runtime checks are cooperative, not hard OS interrupts.
const PREPARATION_WINDOW: Duration = Duration::from_secs(120);

struct BatchClock {
    started: TimestampNs,
    began: Instant,
    window: Duration,
}

impl BatchClock {
    fn new(request: &OutboxOptions) -> Result<Self, NativeNotificationError> {
        let transport = request
            .route
            .timeout()
            .checked_mul(request.maximum as u32)
            .ok_or(NativeNotificationError::Invalid(
                "native outbox duration exceeds its bound",
            ))?;
        Ok(Self {
            started: context::now()?,
            began: Instant::now(),
            window: PREPARATION_WINDOW.checked_add(transport).ok_or(
                NativeNotificationError::Invalid("native outbox duration exceeds its bound"),
            )?,
        })
    }

    fn deadline(&self) -> Result<TimestampNs, NativeNotificationError> {
        self.add(self.window)
    }

    fn add(&self, elapsed: Duration) -> Result<TimestampNs, NativeNotificationError> {
        let nanos = i128::try_from(elapsed.as_nanos()).map_err(|_| {
            NativeNotificationError::Invalid("native outbox clock exceeds its bound")
        })?;
        self.started
            .0
            .checked_add(nanos)
            .map(TimestampNs)
            .ok_or(NativeNotificationError::Invalid(
                "native outbox clock exceeds its bound",
            ))
    }

    fn now(&self, scope: &OperatorScope) -> Result<TimestampNs, NativeNotificationError> {
        let elapsed = self.began.elapsed();
        if elapsed >= self.window {
            return Err(NativeNotificationError::Invalid(
                "native outbox batch deadline expired",
            ));
        }
        if scope
            .authority
            .is_cancel_requested(&scope.tree)
            .map_err(DaemonError::from)?
        {
            return Err(NativeNotificationError::Invalid(
                "native outbox owner is cancelled or draining",
            ));
        }
        let now = self.add(elapsed)?;
        let owner = scope
            .tree
            .get(scope.authority.region())
            .map_err(DaemonError::from)?;
        if owner
            .authority
            .deadline
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(NativeNotificationError::Invalid(
                "native outbox authority deadline expired",
            ));
        }
        Ok(now)
    }
}

pub(super) fn execute(
    command: &Command,
    manifest: &SiteManifest,
    root: &Path,
) -> Result<(Outcome, Option<String>), NativeNotificationError> {
    let request = command.outbox().ok_or(NativeNotificationError::Invalid(
        "native outbox options are absent",
    ))?;
    let clock = BatchClock::new(request)?;
    // Selecting retained membership needs observation authority only. Keep the exclusive
    // existing outbox owner until the entire batch ends; no replacement page is selected.
    let observation = OperatorScope::new(manifest.digest(), None, None, clock.started)?;
    let selected = (|| {
        NativeNotificationDelivery::preflight(root, &observation.authority, &observation.tree)?;
        let owner = DurableNotificationOutbox::open_existing(
            root,
            &manifest.site_id,
            Arc::new(fss_object::HostSpoolIo),
        )
        .map_err(DaemonError::NotificationHistory)?;
        let selection = owner
            .select(
                request.maximum,
                request.after_event_id.as_ref(),
                request.expected_head,
            )
            .map_err(DaemonError::NotificationHistory)?;
        Ok::<_, NativeNotificationError>((owner, selection))
    })();
    let observation_cleanup =
        observation.finish(clock.add(clock.began.elapsed()).unwrap_or(clock.started));
    let (outbox, selection) = selected?;
    observation_cleanup?;
    let events = selection
        .entries()
        .iter()
        .map(|entry| entry.latest.event_id.clone())
        .collect::<Vec<_>>();
    let dispatch = matches!(command, Command::OutboxDispatch { .. });
    let target = (dispatch && !events.is_empty()).then(|| request.route.scope_resource());
    let scope = OperatorScope::for_events(
        manifest.digest(),
        &events,
        target,
        Some(clock.deadline()?),
        clock.started,
    )?;
    let result = (|| {
        clock.now(&scope)?;
        NativeNotificationDelivery::preflight(root, &scope.authority, &scope.tree)?;
        let storage = StorageEngine::open_for_native_notification(manifest, Some(root))?;
        let outcome = (|| {
            let mut delivery =
                NativeNotificationDelivery::open(root, &scope.authority, &scope.tree)?;
            let plan = NativeNotificationBatchPlan::new(
                &storage,
                &delivery,
                selection,
                request.route.clone(),
                &scope.authority,
                &scope.tree,
            )?;
            let mut outcome = OutboxOutcome::new(plan, dispatch);
            execute_owned(
                command,
                &storage,
                &mut delivery,
                &scope,
                &clock,
                &mut outcome,
            );
            Ok::<_, NativeNotificationError>(Outcome::Outbox(outcome))
        })();
        let cleanup = storage
            .shutdown_and_flush()
            .err()
            .map(|error| error.error_id().to_owned());
        outcome.map(|outcome| (outcome, cleanup))
    })();
    drop(outbox);
    let cleanup = scope
        .finish(clock.add(clock.began.elapsed()).unwrap_or(clock.started))
        .err()
        .map(|error| error.error_id().to_owned());
    result.map(|(outcome, storage_cleanup)| (outcome, storage_cleanup.or(cleanup)))
}

/// Once a plan exists, every error is retained in the response. In particular, no `?`
/// propagates a later failure past outcomes of earlier irreversible attempts.
fn execute_owned(
    command: &Command,
    storage: &StorageEngine,
    delivery: &mut NativeNotificationDelivery<'_>,
    scope: &OperatorScope,
    clock: &BatchClock,
    outcome: &mut OutboxOutcome,
) {
    let dispatch = match command {
        Command::OutboxDispatch {
            approval,
            vault_dir,
            passphrase_file,
            ..
        } => Some((*approval, vault_dir.as_path(), passphrase_file.as_path())),
        _ => None,
    };
    let approval = dispatch.map_or_else(|| outcome.plan.approval_digest(), |request| request.0);
    if let Err(error) = guard(
        storage,
        delivery,
        scope,
        clock,
        &outcome.plan,
        approval,
        false,
    ) {
        outcome.refusal = Some(error.into());
        return;
    }

    // Status is deliberately outside the approval digest: completing an earlier operation
    // changes no selected membership and must not invalidate resumption of the same page.
    for (entry, progress) in outcome.plan.entries().iter().zip(&mut outcome.entries) {
        let Some(plan) = entry.plan() else { continue };
        if let Err(error) = clock.now(scope) {
            outcome.refusal = Some(error.into());
            return;
        }
        let retained = match delivery.status_with_storage(storage, plan.operation_id()) {
            Ok(status) => status,
            Err(error) => {
                let refusal = Refusal::from(error);
                outcome.refusal = Some(Refusal {
                    error_id: refusal.error_id.clone(),
                    detail: refusal.detail.clone(),
                });
                *progress = EntryProgress::Refused {
                    refusal,
                    retained: None,
                    status_refusal: None,
                };
                return;
            }
        };
        // Root-last cancellation publication can survive a crash before the journal leaves
        // Prepared. The retained owner request still forbids dispatch and credential access;
        // it must never become ready merely because the terminal transition is incomplete.
        if retained
            .as_ref()
            .is_some_and(|status| status.cancellation.is_some())
        {
            *progress = EntryProgress::Refused {
                refusal: NativeNotificationError::Invalid(
                    "native alert has a canonical cancellation request; dispatch is refused",
                )
                .into(),
                retained,
                status_refusal: None,
            };
            continue;
        }
        if let Some(status) = retained.as_ref()
            && status.operation.state != EffectState::Prepared
        {
            if let Some(status) = retained {
                *progress = EntryProgress::AlreadyAttempted(status);
            }
            continue;
        }
        // This is read-only compatibility checking. An incompatible Prepared record is a
        // local refusal, while an ambiguous append later poisons and aborts the shared owner.
        match delivery.validate_batch_prepared(plan) {
            Ok(()) => *progress = EntryProgress::Ready(retained),
            Err(error) => {
                *progress = EntryProgress::Refused {
                    refusal: error.into(),
                    retained,
                    status_refusal: None,
                }
            }
        }
    }
    let Some((approval, vault_dir, passphrase_file)) = dispatch else {
        return;
    };
    if !outcome
        .entries
        .iter()
        .any(|entry| matches!(entry, EntryProgress::Ready(_)))
    {
        return;
    }
    // All-skipped pages return above without opening either credential file or vault.
    if let Err(error) = guard(
        storage,
        delivery,
        scope,
        clock,
        &outcome.plan,
        approval,
        true,
    ) {
        outcome.refusal = Some(error.into());
        return;
    }
    let mut vault = LocalEncryptedVault::open(vault_dir);
    let unlocked = (|| {
        let passphrase = context::read_passphrase(passphrase_file)?;
        vault.unlock(&passphrase).map_err(DaemonError::from)?;
        drop(passphrase);
        Ok::<_, NativeNotificationError>(())
    })();
    if let Err(error) = unlocked {
        vault.lock();
        outcome.refusal = Some(error.into());
        return;
    }
    dispatch_remaining(storage, delivery, scope, clock, outcome, approval, &vault);
    vault.lock();
}

fn guard(
    storage: &StorageEngine,
    delivery: &NativeNotificationDelivery<'_>,
    scope: &OperatorScope,
    clock: &BatchClock,
    plan: &NativeNotificationBatchPlan,
    approval: ContentDigest,
    dispatch: bool,
) -> Result<TimestampNs, NativeNotificationError> {
    let now = clock.now(scope)?;
    plan.validate_current(storage, delivery, approval, &scope.authority, &scope.tree)?;
    if dispatch {
        delivery.require_dispatch_custody()?;
    }
    Ok(now)
}

fn dispatch_remaining(
    storage: &StorageEngine,
    delivery: &mut NativeNotificationDelivery<'_>,
    scope: &OperatorScope,
    clock: &BatchClock,
    outcome: &mut OutboxOutcome,
    approval: ContentDigest,
    vault: &LocalEncryptedVault,
) {
    let mut entropy = OsEntropy::new();
    for index in 0..outcome.entries.len() {
        if !matches!(outcome.entries[index], EntryProgress::Ready(_)) {
            continue;
        }
        let now = match guard(
            storage,
            delivery,
            scope,
            clock,
            &outcome.plan,
            approval,
            true,
        ) {
            Ok(now) => now,
            Err(error) => {
                outcome.refusal = Some(error.into());
                break;
            }
        };
        let Some(plan) = outcome.plan.entries()[index].plan() else {
            continue;
        };
        let secret_cx = match context::secret_context(
            plan.operation_id(),
            plan.route().target().secret_scope.clone(),
            now,
        ) {
            Ok(secret_cx) => secret_cx,
            Err(error) => {
                outcome.refusal = Some(NativeNotificationError::from(error).into());
                break;
            }
        };
        let attempted = delivery.dispatch(
            storage,
            plan,
            plan.approval_digest(),
            NativeNotificationDispatchCx {
                authority: &scope.authority,
                regions: &scope.tree,
                vault,
                secret_cx: &secret_cx,
                now,
                entropy: &mut entropy,
            },
        );
        match attempted {
            Ok(report) => outcome.entries[index] = EntryProgress::Dispatched(report),
            Err(error) => {
                // Some shared refusals (for example exhausted append capacity) leave a
                // readable, unpoisoned journal. Identity checks alone cannot classify them
                // as candidate-local; an actual custody/append failure stops the batch.
                let shared_failure = matches!(
                    &error,
                    NativeNotificationError::Custody(_) | NativeNotificationError::Journal(_)
                );
                let refusal = Refusal::from(error);
                if shared_failure {
                    outcome.refusal = Some(Refusal {
                        error_id: refusal.error_id.clone(),
                        detail: refusal.detail.clone(),
                    });
                }
                let (retained, status_refusal) =
                    match delivery.status_with_storage(storage, plan.operation_id()) {
                        Ok(status) => (status, None),
                        Err(status_error) => (None, Some(status_error.error_id().to_owned())),
                    };
                let status_failed = status_refusal.is_some();
                outcome.entries[index] = EntryProgress::Refused {
                    refusal,
                    retained,
                    status_refusal,
                };
                if shared_failure {
                    break;
                }
                if status_failed {
                    outcome.refusal = Some(NativeNotificationError::Custody("native outbox retained outcome cannot be verified; remaining attempts stopped").into());
                    break;
                }
            }
        }
        // Candidate-local source/policy failures allow other already-selected work. Shared
        // custody loss, poisoning, cancellation, head movement or expiry stops the batch.
        if let Err(error) = guard(
            storage,
            delivery,
            scope,
            clock,
            &outcome.plan,
            approval,
            true,
        ) {
            outcome.refusal = Some(error.into());
            break;
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
