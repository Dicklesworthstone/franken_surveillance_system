#![forbid(unsafe_code)]
//! Owner-side verification of inert histories in a local recovery bundle.

use fss_object::effect_journal::ArchivedEffectJournal;
use fss_reference::deployment_backup::{
    BackupError, DaemonHistoryReader, DaemonHistorySummary, DaemonOrigin, Result,
};

/// Replays both histories without opening a daemon, driver, store or effect adapter.
pub struct StoppedDaemonReader;

impl DaemonHistoryReader for StoppedDaemonReader {
    fn verify(
        &self,
        origin: DaemonOrigin<'_>,
        site: &str,
        control: &ArchivedEffectJournal,
        outbox: &ArchivedEffectJournal,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<DaemonHistorySummary> {
        check()?;
        let origin = match origin {
            DaemonOrigin::Source(root) => fss_ipc::deployment_root_digest(root),
            DaemonOrigin::Historical(digest) => digest,
        };
        check()?;
        let (controls, controls_without_outcome) =
            crate::control::journal::archived_counts(site, origin, control)
                .map_err(|_| BackupError::Corrupt("control_history"))?;
        check()?;
        let (notifications, review_required) =
            crate::notification_outbox::archived_counts(site, origin, outbox)
                .map_err(|_| BackupError::Corrupt("notification_history"))?;
        check()?;
        Ok(DaemonHistorySummary {
            origin,
            controls,
            controls_without_outcome,
            notifications,
            review_required,
        })
    }
}
