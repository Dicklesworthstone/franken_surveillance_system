#![forbid(unsafe_code)]
//! Explicit, short-lived operator authority; ordinary daemon regions gain no alert grants.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, EventId, OperationId, RegionId, RegionKind,
    RegionTree, RootAuthoritySpec, RuntimeGrant, TimestampNs,
};
use fss_daemon::DaemonError;
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_vault::{
    CAP_SECRET_READ_001, MAX_SECRET_BYTES, SecretAccessCx, SecretBytes, SecretError, SecretScope,
};

pub(super) const PRINCIPAL: &str = "principal:local-operator";

pub(super) struct OperatorScope {
    pub(super) authority: AuthorityCx,
    pub(super) tree: RegionTree,
}

impl OperatorScope {
    pub(super) fn new(
        basis: ContentDigest,
        event: Option<&EventId>,
        dispatch_target: Option<&str>,
        now: TimestampNs,
    ) -> Result<Self, DaemonError> {
        let mut grants = vec![RuntimeGrant::ObserveStatus];
        if event.is_some() {
            grants.extend([
                RuntimeGrant::ObserveEvent,
                RuntimeGrant::ReadMedia,
                RuntimeGrant::AlertPrepare,
            ]);
        }
        if dispatch_target.is_some() {
            if event.is_none() {
                return Err(invalid(
                    "notification dispatch requires an exact event scope",
                ));
            }
            grants.extend([
                RuntimeGrant::AlertCommit,
                RuntimeGrant::AdapterAuth,
                RuntimeGrant::AdapterNet,
            ]);
        }
        let budget = BudgetVector::builder()
            .bytes(512 * 1024 * 1024)
            .storage_operations(524_288)
            .cpu_millis(120_000)
            .build()?;
        let (mut authority, tree) = AuthorityCx::root(
            RootAuthoritySpec {
                trace_id: "trace:daemon:native-alert-operator".to_owned(),
                operation_id: OperationId::parse("op:daemon:native-alert-operator")?,
                principal: PRINCIPAL.to_owned(),
                capabilities: grants
                    .iter()
                    .map(|grant| grant.as_str().to_owned())
                    .collect(),
                deadline: None,
                priority: 1,
                budgets: budget,
                privacy_scope: "privacy:native-alert-references-v1".to_owned(),
                retention_scope: "retention:preserve-source".to_owned(),
                anchor_universe: basis,
                generation: 1,
            },
            RegionId::new("region:native-alert-operator")?,
            RegionKind::Process,
            budget,
            now,
        )?;
        let mut narrowed = authority.grants().clone();
        if let Some(event) = event {
            let resources = BTreeSet::from([event.as_str().to_owned()]);
            narrowed = narrowed.with_scope(RuntimeGrant::AlertPrepare, resources.clone());
            if dispatch_target.is_some() {
                narrowed = narrowed.with_scope(RuntimeGrant::AlertCommit, resources);
            }
        }
        if let Some(target) = dispatch_target {
            let resources = BTreeSet::from([target.to_owned()]);
            narrowed = narrowed
                .with_scope(RuntimeGrant::AdapterAuth, resources.clone())
                .with_scope(RuntimeGrant::AdapterNet, resources);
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
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("operator clock is before the Unix epoch"))?;
    Ok(TimestampNs(i128::try_from(elapsed.as_nanos()).map_err(
        |_| invalid("operator clock exceeds the timestamp range"),
    )?))
}

pub(super) fn secret_context(
    operation: &OperationId,
    scope: SecretScope,
    now: TimestampNs,
) -> Result<SecretAccessCx, DaemonError> {
    let budget = BudgetVector::builder()
        .bytes(MAX_SECRET_BYTES as u64)
        .build()?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:daemon:native-alert-vault".to_owned(),
        operation_id: operation.clone(),
        principal: PRINCIPAL.to_owned(),
        capabilities: vec![CAP_SECRET_READ_001.to_owned()],
        deadline: None,
        priority: 1,
        budgets: budget,
        privacy_scope: "privacy:native-alert-vault".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: scope.scope_digest(),
        generation: 1,
    })?;
    Ok(SecretAccessCx::new(authority, scope, now)?)
}

pub(super) fn read_passphrase(path: &Path) -> Result<SecretBytes, DaemonError> {
    // Reuse the vault's safe no-follow and descriptor-identity checks, including owner-only
    // permissions and hardlink refusal. No credential or path is included in diagnostics.
    let file = fss_vault::fs_guard::open_existing_secure_file(path, false)?;
    let length = file
        .metadata()
        .map_err(|error| DaemonError::io("stat_native_alert_passphrase", error))?
        .len();
    if length > MAX_SECRET_BYTES as u64 {
        return Err(SecretError::InvalidInput {
            detail: "notification passphrase exceeds the secret byte bound".to_owned(),
        }
        .into());
    }
    let mut bytes = Vec::new();
    if let Err(error) = file
        .take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
    {
        bytes.fill(0);
        return Err(DaemonError::io("read_native_alert_passphrase", error));
    }
    if bytes.len() > MAX_SECRET_BYTES {
        bytes.fill(0);
        return Err(SecretError::InvalidInput {
            detail: "notification passphrase exceeds the secret byte bound".to_owned(),
        }
        .into());
    }
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len().saturating_sub(2));
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len().saturating_sub(1));
    }
    Ok(SecretBytes::new(bytes)?)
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
    fn preview_and_status_cannot_dispatch_and_dispatch_is_event_and_route_scoped()
    -> Result<(), Box<dyn std::error::Error>> {
        let basis = ContentDigest::sha256(b"native operator scope");
        let event = EventId::parse("event:gate")?;
        let preview = OperatorScope::new(basis, Some(&event), None, TimestampNs(0))?;
        assert!(
            preview
                .authority
                .require_grant_for(RuntimeGrant::AlertPrepare, event.as_str())
                .is_ok()
        );
        assert!(
            preview
                .authority
                .require_grant(RuntimeGrant::AlertCommit)
                .is_err()
        );
        assert!(
            preview
                .authority
                .require_grant(RuntimeGrant::AdapterNet)
                .is_err()
        );
        preview.finish(TimestampNs(1))?;

        let status = OperatorScope::new(basis, None, None, TimestampNs(0))?;
        assert!(
            status
                .authority
                .require_grant(RuntimeGrant::ObserveStatus)
                .is_ok()
        );
        assert!(
            status
                .authority
                .require_grant(RuntimeGrant::AlertPrepare)
                .is_err()
        );
        status.finish(TimestampNs(1))?;

        let dispatch =
            OperatorScope::new(basis, Some(&event), Some("route:approved"), TimestampNs(0))?;
        assert!(
            dispatch
                .authority
                .require_grant_for(RuntimeGrant::AlertCommit, event.as_str())
                .is_ok()
        );
        assert!(
            dispatch
                .authority
                .require_grant_for(RuntimeGrant::AlertCommit, "event:other")
                .is_err()
        );
        assert!(
            dispatch
                .authority
                .require_grant_for(RuntimeGrant::AdapterNet, "route:approved")
                .is_ok()
        );
        assert!(
            dispatch
                .authority
                .require_grant_for(RuntimeGrant::AdapterNet, "route:other")
                .is_err()
        );
        assert!(
            dispatch
                .authority
                .require_grant(RuntimeGrant::RetentionCommit)
                .is_err()
        );
        dispatch.finish(TimestampNs(1))?;
        Ok(())
    }
}
