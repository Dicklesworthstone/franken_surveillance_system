#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
//! Short-lived, event-scoped owner authority and bounded local rationale input.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_core::{
    BudgetVector, ContentDigest, EventId, OperationId, RegionId, RegionKind, RegionTree,
    RootAuthoritySpec, RuntimeGrant, TimestampNs,
};
use fss_daemon::DaemonError;
use fss_runtime::authority::{AuthorityCx, AuthorityError};

pub(super) struct OperatorScope {
    pub(super) authority: AuthorityCx,
    pub(super) tree: RegionTree,
}

impl OperatorScope {
    pub(super) fn new(
        basis: ContentDigest,
        event: &EventId,
        commit: bool,
        now: TimestampNs,
    ) -> Result<Self, DaemonError> {
        let mut grants = vec![RuntimeGrant::EventReviewPrepare];
        if commit {
            grants.extend([
                RuntimeGrant::EventReviewCommit,
                RuntimeGrant::LedgerAppend,
                RuntimeGrant::ObjectStage,
                RuntimeGrant::ObjectPublish,
            ]);
        }
        let budget = BudgetVector::builder()
            .bytes(512 * 1024 * 1024)
            .storage_operations(524_288)
            .cpu_millis(120_000)
            .build()
            .map_err(|_| invalid("native event review budget is invalid"))?;
        let deadline = now
            .0
            .checked_add(120_000_000_000)
            .ok_or_else(|| invalid("review deadline exceeds timestamp range"))?;
        let (mut authority, tree) = AuthorityCx::root(
            RootAuthoritySpec {
                trace_id: "trace:daemon:native-event-review".to_owned(),
                operation_id: OperationId::parse("op:daemon:native-event-review")?,
                principal: "principal:local-operator".to_owned(),
                capabilities: grants
                    .iter()
                    .map(|grant| grant.as_str().to_owned())
                    .collect(),
                deadline: Some(TimestampNs(deadline)),
                priority: 1,
                budgets: budget,
                privacy_scope: "privacy:operator-event-review".to_owned(),
                retention_scope: "retention:preserve-source".to_owned(),
                anchor_universe: basis,
                generation: 1,
            },
            RegionId::new("region:native-event-review")?,
            RegionKind::Process,
            budget,
            now,
        )?;
        let resources = BTreeSet::from([event.as_str().to_owned()]);
        let mut narrowed = authority.grants().clone();
        for grant in grants {
            narrowed = narrowed.with_scope(grant, resources.clone());
        }
        authority
            .narrow_grants(narrowed)
            .map_err(AuthorityError::Grant)?;
        Ok(Self { authority, tree })
    }

    pub(super) fn finish(mut self, now: TimestampNs) -> Result<(), DaemonError> {
        self.authority.request_cancellation(&mut self.tree, now)?;
        self.authority.begin_drain(&mut self.tree, now)?;
        let _ = self.authority.finalize(&mut self.tree, now)?;
        Ok(())
    }
}

pub(super) fn now() -> Result<TimestampNs, DaemonError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("operator clock is before Unix epoch"))?;
    Ok(TimestampNs(i128::try_from(now.as_nanos()).map_err(
        |_| invalid("operator clock exceeds timestamp range"),
    )?))
}

pub(super) fn read_reason(path: &Path) -> Result<String, DaemonError> {
    let file = fss_vault::fs_guard::open_existing_secure_file(path, false)?;
    let ceiling = 514_u64; // 512 UTF-8 bytes and one optional final CRLF.
    if file
        .metadata()
        .map_err(|error| DaemonError::io("stat_event_review_reason", error))?
        .len()
        > ceiling
    {
        return Err(invalid("review reason exceeds 512 bytes"));
    }
    let mut bytes = Vec::new();
    file.take(ceiling + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| DaemonError::io("read_event_review_reason", error))?;
    if bytes.len() as u64 > ceiling {
        return Err(invalid("review reason exceeds 512 bytes"));
    }
    let mut reason =
        String::from_utf8(bytes).map_err(|_| invalid("review reason must be UTF-8"))?;
    if reason.ends_with("\r\n") {
        reason.truncate(reason.len() - 2);
    } else if reason.ends_with('\n') {
        reason.truncate(reason.len() - 1);
    }
    if reason.trim().is_empty() || reason.len() > 512 || reason.chars().any(char::is_control) {
        return Err(invalid(
            "review requires a nonempty reason of at most 512 bytes without control characters",
        ));
    }
    Ok(reason)
}

fn invalid(detail: &'static str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_scope_cannot_dispatch_release_or_review_another_event()
    -> Result<(), Box<dyn std::error::Error>> {
        let event = EventId::parse("event:scope")?;
        for commit in [false, true] {
            let scope = OperatorScope::new(
                ContentDigest::sha256(b"site manifest"),
                &event,
                commit,
                TimestampNs(0),
            )?;
            assert!(
                scope
                    .authority
                    .require_grant_for(RuntimeGrant::EventReviewPrepare, event.as_str())
                    .is_ok()
            );
            assert_eq!(
                scope
                    .authority
                    .require_grant_for(RuntimeGrant::EventReviewCommit, event.as_str())
                    .is_ok(),
                commit
            );
            assert!(
                scope
                    .authority
                    .require_grant_for(RuntimeGrant::EventReviewPrepare, "event:other")
                    .is_err()
            );
            for grant in [
                RuntimeGrant::AlertPrepare,
                RuntimeGrant::AlertCommit,
                RuntimeGrant::AdapterNet,
                RuntimeGrant::AdapterAuth,
                RuntimeGrant::RetentionCommit,
                RuntimeGrant::ReadMedia,
            ] {
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, event.as_str())
                        .is_err()
                );
            }
            scope.finish(TimestampNs(1))?;
        }
        Ok(())
    }
}
