#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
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
    pub(super) fn for_reconciliation(
        basis: ContentDigest,
        operation: &OperationId,
        root_digest: ContentDigest,
        commit: bool,
        now: TimestampNs,
    ) -> Result<Self, DaemonError> {
        let mut grants = vec![RuntimeGrant::ObserveStatus, RuntimeGrant::AgentPlanPrepare];
        if commit {
            grants.extend([
                RuntimeGrant::AgentPlanCommit,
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
            .map_err(|_| invalid("native alert reconciliation budget is invalid"))?;
        let (mut authority, tree) = AuthorityCx::root(
            RootAuthoritySpec {
                trace_id: "trace:daemon:native-alert-reconcile".to_owned(),
                operation_id: OperationId::parse("op:daemon:native-alert-reconcile")?,
                principal: PRINCIPAL.to_owned(),
                capabilities: grants
                    .iter()
                    .map(|grant| grant.as_str().to_owned())
                    .collect(),
                deadline: None,
                priority: 1,
                budgets: budget,
                privacy_scope: "privacy:native-alert-owner-attestation".to_owned(),
                retention_scope: "retention:preserve-source".to_owned(),
                anchor_universe: basis,
                generation: 1,
            },
            RegionId::new("region:native-alert-reconcile")?,
            RegionKind::Process,
            budget,
            now,
        )?;
        let resources = BTreeSet::from([operation.as_str().to_owned()]);
        let mut narrowed = authority.grants().clone();
        for grant in grants {
            if grant == RuntimeGrant::ObserveStatus {
                narrowed = narrowed.with_scope(
                    grant,
                    BTreeSet::from([operation.as_str().to_owned(), root_digest.to_text()]),
                );
            } else {
                narrowed = narrowed.with_scope(grant, resources.clone());
            }
        }
        authority
            .narrow_grants(narrowed)
            .map_err(AuthorityError::Grant)?;
        Ok(Self { authority, tree })
    }

    pub(super) fn for_cancellation(
        basis: ContentDigest,
        operation: &OperationId,
        root_digest: ContentDigest,
        commit: bool,
        now: TimestampNs,
    ) -> Result<Self, DaemonError> {
        let mut grants = vec![RuntimeGrant::ObserveStatus, RuntimeGrant::AgentCancel];
        if commit {
            grants.extend([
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
            .map_err(|_| invalid("native alert cancellation budget is invalid"))?;
        let (mut authority, tree) = AuthorityCx::root(
            RootAuthoritySpec {
                trace_id: "trace:daemon:native-alert-cancel".to_owned(),
                operation_id: OperationId::parse("op:daemon:native-alert-cancel")?,
                principal: PRINCIPAL.to_owned(),
                capabilities: grants
                    .iter()
                    .map(|grant| grant.as_str().to_owned())
                    .collect(),
                deadline: None,
                priority: 1,
                budgets: budget,
                privacy_scope: "privacy:native-alert-cancellation".to_owned(),
                retention_scope: "retention:preserve-source".to_owned(),
                anchor_universe: basis,
                generation: 1,
            },
            RegionId::new("region:native-alert-cancel")?,
            RegionKind::Process,
            budget,
            now,
        )?;
        let resources = BTreeSet::from([operation.as_str().to_owned()]);
        let mut narrowed = authority.grants().clone();
        for grant in grants {
            let scope = if grant == RuntimeGrant::ObserveStatus {
                BTreeSet::from([operation.as_str().to_owned(), root_digest.to_text()])
            } else {
                resources.clone()
            };
            narrowed = narrowed.with_scope(grant, scope);
        }
        authority
            .narrow_grants(narrowed)
            .map_err(AuthorityError::Grant)?;
        Ok(Self { authority, tree })
    }

    pub(super) fn new(
        basis: ContentDigest,
        event: Option<&EventId>,
        dispatch_target: Option<&str>,
        now: TimestampNs,
    ) -> Result<Self, DaemonError> {
        Self::for_events(
            basis,
            &event.cloned().into_iter().collect::<Vec<_>>(),
            dispatch_target,
            None,
            now,
        )
    }

    /// One short-lived operator region for a fixed reviewed page. Selecting a retained
    /// reference does not grant an effect; only these exact events and destination receive
    /// prepare/commit capabilities. Media reads retain their separate sensor-resource domain.
    pub(super) fn for_events(
        basis: ContentDigest,
        events: &[EventId],
        dispatch_target: Option<&str>,
        deadline: Option<TimestampNs>,
        now: TimestampNs,
    ) -> Result<Self, DaemonError> {
        let mut grants = vec![RuntimeGrant::ObserveStatus];
        if !events.is_empty() {
            grants.extend([
                RuntimeGrant::ObserveEvent,
                RuntimeGrant::ReadMedia,
                RuntimeGrant::AlertPrepare,
            ]);
        }
        if dispatch_target.is_some() {
            if events.is_empty() {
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
            .build()
            .map_err(|_| invalid("native alert operator budget is invalid"))?;
        let (mut authority, tree) = AuthorityCx::root(
            RootAuthoritySpec {
                trace_id: "trace:daemon:native-alert-operator".to_owned(),
                operation_id: OperationId::parse("op:daemon:native-alert-operator")?,
                principal: PRINCIPAL.to_owned(),
                capabilities: grants
                    .iter()
                    .map(|grant| grant.as_str().to_owned())
                    .collect(),
                deadline,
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
        if !events.is_empty() {
            let resources = events
                .iter()
                .map(|event| event.as_str().to_owned())
                .collect::<BTreeSet<_>>();
            narrowed = narrowed.with_scope(RuntimeGrant::ObserveEvent, resources.clone());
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
        .build()
        .map_err(|_| invalid("native alert secret budget is invalid"))?;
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

pub(super) fn read_statement(path: &Path) -> Result<String, DaemonError> {
    use fss_reference::alert_reconcile::MAX_RECONCILE_STATEMENT_BYTES;

    // The reviewed text comes from one owner-controlled descriptor, with the same no-follow,
    // identity and owner-only permission checks used for other operator input files.
    let file = fss_vault::fs_guard::open_existing_secure_file(path, false)?;
    let ceiling = MAX_RECONCILE_STATEMENT_BYTES as u64 + 2;
    if file
        .metadata()
        .map_err(|error| DaemonError::io("stat_alert_attestation", error))?
        .len()
        > ceiling
    {
        return Err(invalid("attestation statement exceeds its byte bound"));
    }
    let mut bytes = Vec::new();
    file.take(ceiling + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| DaemonError::io("read_alert_attestation", error))?;
    if bytes.len() as u64 > ceiling {
        return Err(invalid("attestation statement exceeds its byte bound"));
    }
    let mut statement = String::from_utf8(bytes)
        .map_err(|_| invalid("attestation statement must be UTF-8 text"))?;
    if statement.ends_with("\r\n") {
        statement.truncate(statement.len() - 2);
    } else if statement.ends_with('\n') {
        statement.truncate(statement.len() - 1);
    }
    if statement.trim().is_empty()
        || statement.len() > MAX_RECONCILE_STATEMENT_BYTES
        || statement.chars().any(char::is_control)
    {
        return Err(invalid(
            "attestation requires a nonempty bounded statement without control characters",
        ));
    }
    Ok(statement)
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
    fn cancellation_authority_cannot_dispatch_or_mutate_another_operation()
    -> Result<(), Box<dyn std::error::Error>> {
        let operation = OperationId::parse("op:native-alert:retained")?;
        let basis = ContentDigest::sha256(b"native cancellation scope");
        let root = ContentDigest::sha256(b"canonical deployment path");
        for commit in [false, true] {
            let scope =
                OperatorScope::for_cancellation(basis, &operation, root, commit, TimestampNs(0))?;
            for grant in [RuntimeGrant::ObserveStatus, RuntimeGrant::AgentCancel] {
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, operation.as_str())
                        .is_ok()
                );
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, "op:native-alert:other")
                        .is_err()
                );
            }
            assert!(
                scope
                    .authority
                    .require_grant_for(RuntimeGrant::ObserveStatus, &root.to_text())
                    .is_ok()
            );
            for grant in [
                RuntimeGrant::LedgerAppend,
                RuntimeGrant::ObjectStage,
                RuntimeGrant::ObjectPublish,
            ] {
                assert_eq!(
                    scope
                        .authority
                        .require_grant_for(grant, operation.as_str())
                        .is_ok(),
                    commit
                );
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, "op:native-alert:other")
                        .is_err()
                );
            }
            for grant in [
                RuntimeGrant::ObserveEvent,
                RuntimeGrant::ReadMedia,
                RuntimeGrant::AlertPrepare,
                RuntimeGrant::AlertCommit,
                RuntimeGrant::AdapterAuth,
                RuntimeGrant::AdapterNet,
                RuntimeGrant::AgentPlanPrepare,
                RuntimeGrant::AgentPlanCommit,
            ] {
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, operation.as_str())
                        .is_err()
                );
            }
            scope.finish(TimestampNs(1))?;
        }
        Ok(())
    }

    #[test]
    fn reconciliation_authority_is_operation_scoped_and_has_no_transport_authority()
    -> Result<(), Box<dyn std::error::Error>> {
        let operation = OperationId::parse("op:native-alert:retained")?;
        let basis = ContentDigest::sha256(b"native reconciliation scope");
        let root = ContentDigest::sha256(b"canonical deployment path");
        for commit in [false, true] {
            let scope =
                OperatorScope::for_reconciliation(basis, &operation, root, commit, TimestampNs(0))?;
            for grant in [RuntimeGrant::ObserveStatus, RuntimeGrant::AgentPlanPrepare] {
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, operation.as_str())
                        .is_ok()
                );
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, "op:native-alert:other")
                        .is_err()
                );
            }
            assert!(
                scope
                    .authority
                    .require_grant_for(RuntimeGrant::ObserveStatus, &root.to_text())
                    .is_ok()
            );
            for grant in [
                RuntimeGrant::AgentPlanCommit,
                RuntimeGrant::LedgerAppend,
                RuntimeGrant::ObjectStage,
                RuntimeGrant::ObjectPublish,
            ] {
                assert_eq!(
                    scope
                        .authority
                        .require_grant_for(grant, operation.as_str())
                        .is_ok(),
                    commit
                );
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, "op:native-alert:other")
                        .is_err()
                );
            }
            for grant in [
                RuntimeGrant::AlertPrepare,
                RuntimeGrant::AlertCommit,
                RuntimeGrant::AdapterAuth,
                RuntimeGrant::AdapterNet,
                RuntimeGrant::ReadMedia,
                RuntimeGrant::RetentionCommit,
            ] {
                assert!(scope.authority.require_grant(grant).is_err());
            }
            scope.finish(TimestampNs(1))?;
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn statement_reader_bounds_owner_text_and_refuses_unsafe_file_custody()
    -> Result<(), Box<dyn std::error::Error>> {
        use fss_reference::alert_reconcile::MAX_RECONCILE_STATEMENT_BYTES;
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "fss-alert-statement-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let path = root.join("statement");
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(b"Owner confirmed delivery\r\n")?;
            file.sync_all()?;
            drop(file);
            assert_eq!(read_statement(&path)?, "Owner confirmed delivery");
            fs::write(
                &path,
                format!("{}\r\n", "a".repeat(MAX_RECONCILE_STATEMENT_BYTES)),
            )?;
            assert_eq!(read_statement(&path)?.len(), MAX_RECONCILE_STATEMENT_BYTES);
            for invalid in [
                vec![b'a'; MAX_RECONCILE_STATEMENT_BYTES + 1],
                b" \t\n".to_vec(),
                b"first\nsecond".to_vec(),
                vec![0xff],
            ] {
                fs::write(&path, invalid)?;
                assert!(read_statement(&path).is_err());
            }
            fs::write(&path, b"Owner confirmed delivery")?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            assert!(read_statement(&path).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            let link = root.join("statement-link");
            symlink(&path, &link)?;
            assert!(read_statement(&link).is_err());
            fs::hard_link(&path, root.join("statement-alias"))?;
            assert!(read_statement(&path).is_err());
            Ok(())
        })();
        fs::remove_dir_all(&root)?;
        result
    }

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

    #[test]
    fn batch_authority_names_only_selected_events_and_one_route_and_expires()
    -> Result<(), Box<dyn std::error::Error>> {
        let basis = ContentDigest::sha256(b"bounded operator batch");
        let events = [EventId::parse("event:one")?, EventId::parse("event:two")?];
        let scope = OperatorScope::for_events(
            basis,
            &events,
            Some("route:fixed"),
            Some(TimestampNs(50)),
            TimestampNs(0),
        )?;
        for event in &events {
            for grant in [
                RuntimeGrant::ObserveEvent,
                RuntimeGrant::AlertPrepare,
                RuntimeGrant::AlertCommit,
            ] {
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, event.as_str())
                        .is_ok()
                );
                assert!(
                    scope
                        .authority
                        .require_grant_for(grant, "event:replacement")
                        .is_err()
                );
            }
        }
        for grant in [RuntimeGrant::AdapterAuth, RuntimeGrant::AdapterNet] {
            assert!(
                scope
                    .authority
                    .require_grant_for(grant, "route:fixed")
                    .is_ok()
            );
            assert!(
                scope
                    .authority
                    .require_grant_for(grant, "route:replacement")
                    .is_err()
            );
        }
        assert_eq!(
            scope.tree.get(scope.authority.region())?.authority.deadline,
            Some(TimestampNs(50))
        );
        assert!(
            scope
                .authority
                .require_grant(RuntimeGrant::AgentPlanCommit)
                .is_err()
        );
        scope.finish(TimestampNs(1))?;
        assert!(
            OperatorScope::for_events(basis, &[], Some("route:fixed"), None, TimestampNs(0))
                .is_err()
        );
        Ok(())
    }
}
