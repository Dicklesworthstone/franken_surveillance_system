#![forbid(unsafe_code)]
//! Non-secret runtime descriptor (`<root>/run/daemon.meta.json`) and local UDS IPC client
//! helpers (`query_live_daemon_status`, `request_live_daemon_stop`).
//!
//! Semantic plane: `"authority"`.

use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fss_core::json_input::{self, Value};
use fss_core::{CanonicalEncoder, ContentDigest, EventId, OperationId, PrincipalId};
use fss_ipc::{
    BoundedControlOp, CameraRetentionForecast, ControlOperationState, IpcClient, IpcClientConfig,
    IpcError, IpcRequest, IpcResponse, LiveDaemonStatus, default_run_dir, default_socket_path,
    deployment_root_digest,
};
use fss_runtime::effect_journal::EffectJournalPin;

use crate::control::{
    CAP_OBSERVE_STATUS, DAEMON_RUNTIME_DESCRIPTOR_DOMAIN, DAEMON_RUNTIME_DESCRIPTOR_SCHEMA,
    DAEMON_RUNTIME_META_FILENAME, DAEMON_STOP_TARGET, daemon_stop_approval_digest,
};
use crate::error::DaemonError;
use crate::telemetry::escape_json;

/// Non-secret owner-only runtime descriptor persisted at `<root>/run/daemon.meta.json` (`0600`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonRuntimeDescriptor {
    /// Stable site / deployment identifier.
    pub site_id: String,
    /// Stable daemon instance identifier.
    pub daemon_instance_id: String,
    /// OS process identifier of the running supervisor.
    pub pid: u32,
    /// Canonical SHA-256 digest of the active site manifest.
    pub manifest_digest: ContentDigest,
    /// Canonical SHA-256 digest of the active `ContractBasis`.
    pub contract_basis_digest: ContentDigest,
    /// Canonical path to the bound Unix domain socket (`daemon.sock`).
    pub socket_path: PathBuf,
    /// Daemon start timestamp in nanoseconds.
    pub started_at_ns: i128,
}

impl DaemonRuntimeDescriptor {
    /// Computes the canonical digest of this descriptor under [`DAEMON_RUNTIME_DESCRIPTOR_DOMAIN`].
    #[must_use]
    pub fn descriptor_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.canonical.v1");
        enc.text(DAEMON_RUNTIME_DESCRIPTOR_DOMAIN);
        enc.text(&self.site_id);
        enc.text(&self.daemon_instance_id);
        enc.u32(self.pid);
        enc.digest(self.manifest_digest);
        enc.digest(self.contract_basis_digest);
        enc.i128(self.started_at_ns);
        ContentDigest::sha256(&enc.finish())
    }

    /// Atomically writes `<ipc_root>/run/daemon.meta.json` with strict `0600` permissions.
    pub fn write_atomic(&self, ipc_root: &Path) -> Result<PathBuf, DaemonError> {
        let run_dir = default_run_dir(ipc_root);
        let final_path = run_dir.join(DAEMON_RUNTIME_META_FILENAME);
        let tmp_path = run_dir.join(format!("{DAEMON_RUNTIME_META_FILENAME}.tmp.{}", self.pid));
        let json = self.to_json();
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|err| DaemonError::io("create_daemon_meta_tmp", err))?;
        file.write_all(json.as_bytes())
            .map_err(|err| DaemonError::io("write_daemon_meta_tmp", err))?;
        file.sync_all()
            .map_err(|err| DaemonError::io("sync_daemon_meta_tmp", err))?;
        drop(file);
        fs::set_permissions(&tmp_path, Permissions::from_mode(0o600))
            .map_err(|err| DaemonError::io("chmod_daemon_meta_tmp", err))?;
        fs::rename(&tmp_path, &final_path)
            .map_err(|err| DaemonError::io("rename_daemon_meta", err))?;
        Ok(final_path)
    }

    /// Reads `<ipc_root>/run/daemon.meta.json` if present.
    pub fn read_from_root(ipc_root: &Path) -> Result<Self, DaemonError> {
        let path = default_run_dir(ipc_root).join(DAEMON_RUNTIME_META_FILENAME);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(DaemonError::Ipc(IpcError::daemon_offline(
                    ipc_root,
                    &default_socket_path(ipc_root),
                    "daemon runtime descriptor does not exist",
                )));
            }
            Err(err) => return Err(DaemonError::io("read_daemon_meta", err)),
        };
        Self::parse_json(&text)
    }

    /// Removes `<ipc_root>/run/daemon.meta.json` if it belongs to this daemon instance.
    pub fn remove_if_owned(ipc_root: &Path, daemon_instance_id: &str) {
        let path = default_run_dir(ipc_root).join(DAEMON_RUNTIME_META_FILENAME);
        if let Ok(existing) = Self::read_from_root(ipc_root)
            && existing.daemon_instance_id == daemon_instance_id
        {
            let _ = fs::remove_file(path);
        }
    }

    /// Renders deterministic non-secret JSON for `daemon.meta.json`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"schema\":\"{}\",\"site_id\":\"{}\",\"daemon_instance_id\":\"{}\",",
                "\"pid\":{},\"manifest_digest\":\"{}\",\"contract_basis_digest\":\"{}\",",
                "\"socket_path\":\"{}\",\"started_at_ns\":\"{}\",\"descriptor_digest\":\"{}\"}}"
            ),
            DAEMON_RUNTIME_DESCRIPTOR_SCHEMA,
            escape_json(&self.site_id),
            escape_json(&self.daemon_instance_id),
            self.pid,
            self.manifest_digest.to_text(),
            self.contract_basis_digest.to_text(),
            escape_json(&self.socket_path.to_string_lossy()),
            self.started_at_ns,
            self.descriptor_digest().to_text(),
        )
    }

    /// Parses a [`DaemonRuntimeDescriptor`] from UTF-8 JSON without Serde.
    pub fn parse_json(text: &str) -> Result<Self, DaemonError> {
        let val = json_input::parse(text).map_err(|err| DaemonError::InvalidManifest {
            detail: format!("invalid daemon runtime descriptor JSON: {err}"),
        })?;
        let obj = val.object().ok_or_else(|| DaemonError::InvalidManifest {
            detail: "daemon runtime descriptor must be a JSON object".to_owned(),
        })?;
        let get_str = |key: &str| -> Result<&str, DaemonError> {
            obj.get(key)
                .and_then(Value::text)
                .ok_or_else(|| DaemonError::InvalidManifest {
                    detail: format!("daemon descriptor missing `{key}`"),
                })
        };
        let pid_i128 = obj.get("pid").and_then(Value::integer).ok_or_else(|| {
            DaemonError::InvalidManifest {
                detail: "daemon descriptor missing integer `pid`".to_owned(),
            }
        })?;
        let pid = u32::try_from(pid_i128).map_err(|_| DaemonError::InvalidManifest {
            detail: "daemon descriptor `pid` out of range".to_owned(),
        })?;
        let started_at_ns = obj
            .get("started_at_ns")
            .and_then(Value::integer)
            .ok_or_else(|| DaemonError::InvalidManifest {
                detail: "daemon descriptor missing `started_at_ns`".to_owned(),
            })?;
        Ok(Self {
            site_id: get_str("site_id")?.to_owned(),
            daemon_instance_id: get_str("daemon_instance_id")?.to_owned(),
            pid,
            manifest_digest: ContentDigest::parse(get_str("manifest_digest")?)?,
            contract_basis_digest: ContentDigest::parse(get_str("contract_basis_digest")?)?,
            socket_path: PathBuf::from(get_str("socket_path")?),
            started_at_ns,
        })
    }
}

fn connect_local_daemon(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
) -> Result<(DaemonRuntimeDescriptor, String, IpcClient), DaemonError> {
    let descriptor = DaemonRuntimeDescriptor::read_from_root(deployment_root)?;
    let deployment_id = site_id_override.unwrap_or(&descriptor.site_id).to_owned();
    let client = IpcClient::connect(IpcClientConfig {
        deployment_root: deployment_root.to_path_buf(),
        deployment_id: deployment_id.clone(),
        contract_basis_digest: descriptor.contract_basis_digest,
        principal,
        capabilities: vec![CAP_OBSERVE_STATUS.to_owned()],
        io_timeout: Duration::from_secs(5),
    })?;
    // After an interrupted run the socket can already serve the successor
    // while the old descriptor is still on disk. The site and contract basis
    // survive a restart, so neither pin alone identifies the observed daemon.
    let peer = client.handshake();
    if peer.daemon_instance_id != descriptor.daemon_instance_id
        || peer.deployment_id != descriptor.site_id
    {
        return Err(DaemonError::Ipc(IpcError::HandshakeMismatch {
            reason: "serving daemon does not match the runtime descriptor".to_owned(),
        }));
    }
    Ok((descriptor, deployment_id, client))
}

/// Connects to a running local `fss-daemon` over UDS and fetches its [`LiveDaemonStatus`].
pub fn query_live_daemon_status(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
) -> Result<(DaemonRuntimeDescriptor, LiveDaemonStatus), DaemonError> {
    let (descriptor, _, mut client) =
        connect_local_daemon(deployment_root, site_id_override, principal)?;
    let req_id = client.next_request_id();
    match client.query_live_status(req_id, true, true)? {
        IpcResponse::LiveStatus(status) => Ok((descriptor, status)),
        IpcResponse::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        } => Err(DaemonError::Ipc(IpcError::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        })),
        other => Err(DaemonError::Ipc(IpcError::InvalidFrame {
            reason: format!(
                "unexpected IPC response for QueryLiveStatus: req_id={}",
                other.request_id()
            ),
        })),
    }
}

/// Reads a bounded notification review page from a running daemon without offline fallback.
/// Continuation requires the exact retained journal head returned by the previous page.
/// The returned references grant no current event validity, evidence access, or delivery authority.
pub fn query_live_notification_outbox(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<(DaemonRuntimeDescriptor, fss_ipc::NotificationOutboxPage), DaemonError> {
    let (descriptor, mut client) = connect_notification_query(
        deployment_root,
        site_id_override,
        principal,
        max_entries,
        after_event_id,
        expected_head,
    )?;
    let request_id = client.next_request_id();
    let response = client.request(&IpcRequest::QueryNotificationOutbox {
        request_id,
        max_entries,
        after_event_id: after_event_id.cloned(),
        expected_head,
    })?;
    let page = validate_notification_reply(
        response,
        &descriptor,
        request_id,
        max_entries,
        after_event_id,
        expected_head,
    )?;
    Ok((descriptor, page))
}

pub(crate) fn connect_notification_query(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<(DaemonRuntimeDescriptor, IpcClient), DaemonError> {
    // Reject malformed bounds and unpinned cursors before even reading the runtime descriptor.
    fss_ipc::notification_outbox::validate_query(max_entries, after_event_id, expected_head)?;
    let (descriptor, deployment_id, client) =
        connect_local_daemon(deployment_root, site_id_override, principal)?;
    if deployment_id != descriptor.site_id {
        return Err(invalid_notification_reply());
    }
    Ok((descriptor, client))
}

/// Query historical standing counts at the same pin as the live review inventory.
/// Refuse peers that cannot supply the requested detail. Never reopen custody here.
pub fn query_live_notification_admissions(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<(DaemonRuntimeDescriptor, fss_ipc::NotificationAdmissionPage), DaemonError> {
    let (descriptor, mut client) = connect_notification_query(
        deployment_root,
        site_id_override,
        principal,
        max_entries,
        after_event_id,
        expected_head,
    )?;
    let page = request_admission_page(
        &mut client,
        &descriptor,
        max_entries,
        after_event_id,
        expected_head,
    )?;
    Ok((descriptor, page))
}

pub(crate) fn request_admission_page(
    client: &mut IpcClient,
    descriptor: &DaemonRuntimeDescriptor,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<fss_ipc::NotificationAdmissionPage, DaemonError> {
    let request_id = client.next_request_id();
    let response = client.request(&IpcRequest::QueryNotificationAdmissions {
        request_id,
        max_entries,
        after_event_id: after_event_id.cloned(),
        expected_head,
    })?;
    validate_admission_reply(
        response,
        descriptor,
        request_id,
        max_entries,
        after_event_id,
        expected_head,
    )
}

fn validate_admission_reply(
    response: IpcResponse,
    descriptor: &DaemonRuntimeDescriptor,
    request_id: u64,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<fss_ipc::NotificationAdmissionPage, DaemonError> {
    if let IpcResponse::NotificationAdmissions {
        request_id: echoed,
        page,
    } = response
    {
        if echoed != request_id {
            return Err(invalid_notification_reply());
        }
        page.validate().map_err(|_| invalid_notification_reply())?;
        validate_inventory(
            &page.inventory,
            descriptor,
            max_entries,
            after_event_id,
            expected_head,
        )?;
        return Ok(page);
    }
    Err(notification_reply_error(response, request_id))
}

fn validate_notification_reply(
    response: IpcResponse,
    descriptor: &DaemonRuntimeDescriptor,
    request_id: u64,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<fss_ipc::NotificationOutboxPage, DaemonError> {
    if let IpcResponse::NotificationOutbox {
        request_id: echoed,
        page,
    } = response
    {
        if echoed != request_id {
            return Err(invalid_notification_reply());
        }
        page.validate().map_err(|_| invalid_notification_reply())?;
        validate_inventory(
            &page,
            descriptor,
            max_entries,
            after_event_id,
            expected_head,
        )?;
        return Ok(page);
    }
    Err(notification_reply_error(response, request_id))
}

fn validate_inventory(
    page: &fss_ipc::NotificationOutboxPage,
    descriptor: &DaemonRuntimeDescriptor,
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<(), DaemonError> {
    let returned = page.entries.len();
    let total = page.total_entries as usize;
    let limit = max_entries as usize;
    let coverage_valid = if after_event_id.is_none() {
        returned == total.min(limit) && page.next_cursor.is_some() == (total > returned)
    } else {
        // At least the supplied cursor precedes this page. If another page follows,
        // both that cursor and at least one later incident are outside this page.
        returned < total
            && (page.next_cursor.is_none() || (returned == limit && returned + 1 < total))
    };
    if page.deployment_id != descriptor.site_id
        || page.contract_basis_digest != descriptor.contract_basis_digest
        || returned > limit
        || !coverage_valid
        || expected_head.is_some_and(|expected| expected != page.head)
        || after_event_id.is_some_and(|after| {
            page.entries
                .iter()
                .any(|entry| &entry.latest.event_id <= after)
        })
    {
        return Err(invalid_notification_reply());
    }
    Ok(())
}

fn notification_reply_error(response: IpcResponse, expected_id: u64) -> DaemonError {
    if response.request_id() != expected_id {
        return invalid_notification_reply();
    }
    match response {
        IpcResponse::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        } => DaemonError::Ipc(IpcError::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        }),
        IpcResponse::Cancelled { request_id } => {
            DaemonError::Ipc(IpcError::Cancelled { request_id })
        }
        _ => invalid_notification_reply(),
    }
}

pub(crate) fn invalid_notification_reply() -> DaemonError {
    DaemonError::Ipc(IpcError::InvalidFrame {
        reason: "notification review response does not bind the request, deployment, or inventory generation".to_owned(),
    })
}

/// Reads a configured camera's last acquisition and visual-screen assessment from the running daemon.
pub fn query_camera_health(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
    camera_id: &str,
) -> Result<(DaemonRuntimeDescriptor, fss_ipc::CameraHealthSnapshot), DaemonError> {
    let (descriptor, _, mut client) =
        connect_local_daemon(deployment_root, site_id_override, principal)?;
    let req_id = client.next_request_id();
    match client.request(&IpcRequest::QueryCameraHealth {
        request_id: req_id,
        camera_id: camera_id.to_owned(),
    })? {
        IpcResponse::CameraHealth {
            request_id,
            snapshot,
        } if request_id == req_id && snapshot.camera_id == camera_id => Ok((descriptor, snapshot)),
        IpcResponse::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        } if request_id == req_id => Err(DaemonError::Ipc(IpcError::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        })),
        other => Err(DaemonError::Ipc(IpcError::InvalidFrame {
            reason: format!(
                "unexpected IPC response for QueryCameraHealth: req_id={}",
                other.request_id()
            ),
        })),
    }
}

/// Reads a configured camera's last retention assessment from the running daemon.
pub fn query_camera_retention_forecast(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
    camera_id: &str,
) -> Result<(DaemonRuntimeDescriptor, CameraRetentionForecast), DaemonError> {
    let (descriptor, _, mut client) =
        connect_local_daemon(deployment_root, site_id_override, principal)?;
    let req_id = client.next_request_id();
    match client.request(&IpcRequest::QueryRetentionForecast {
        request_id: req_id,
        camera_id: camera_id.to_owned(),
    })? {
        IpcResponse::RetentionForecast {
            request_id,
            forecast,
        } if request_id == req_id && forecast.camera_id == camera_id => Ok((descriptor, forecast)),
        IpcResponse::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        } if request_id == req_id => Err(DaemonError::Ipc(IpcError::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        })),
        other => Err(DaemonError::Ipc(IpcError::InvalidFrame {
            reason: format!(
                "unexpected IPC response for QueryRetentionForecast: req_id={}",
                other.request_id()
            ),
        })),
    }
}

/// Connects to a running local `fss-daemon` over UDS and issues a clean graceful shutdown request.
pub fn request_live_daemon_stop(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
) -> Result<(DaemonRuntimeDescriptor, OperationId, ControlOperationState), DaemonError> {
    let (descriptor, deployment_id, mut client) =
        connect_local_daemon(deployment_root, site_id_override, principal)?;
    let root_digest = deployment_root_digest(deployment_root);
    let approval = daemon_stop_approval_digest(&deployment_id, root_digest);
    let req_id = client.next_request_id();
    match client.submit_bounded_control(
        req_id,
        BoundedControlOp::StopCamera,
        Some(DAEMON_STOP_TARGET.to_owned()),
        approval,
    )? {
        IpcResponse::ControlAccepted {
            operation_id,
            state,
            ..
        } => Ok((descriptor, operation_id, state)),
        IpcResponse::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        } => Err(DaemonError::Ipc(IpcError::Refused {
            request_id,
            error_id,
            reason,
            retryable,
        })),
        other => Err(DaemonError::Ipc(IpcError::InvalidFrame {
            reason: format!(
                "unexpected IPC response for StopDaemon: req_id={}",
                other.request_id()
            ),
        })),
    }
}

#[cfg(test)]
mod notification_tests {
    use super::{
        DaemonRuntimeDescriptor, query_live_notification_outbox, validate_notification_reply,
    };
    use crate::error::DaemonError;
    use fss_core::{ContentDigest, ErrorId, EventId, EventState, PrincipalId};
    use fss_ipc::{
        IpcError, IpcResponse, NotificationOutboxPage, NotificationReviewEntry,
        NotificationReviewObservation,
    };
    use fss_runtime::effect_journal::EffectJournalPin;
    use std::path::{Path, PathBuf};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn descriptor() -> DaemonRuntimeDescriptor {
        DaemonRuntimeDescriptor {
            site_id: "site:review".to_owned(),
            daemon_instance_id: "daemon:review".to_owned(),
            pid: 1,
            manifest_digest: ContentDigest::sha256(b"manifest"),
            contract_basis_digest: ContentDigest::sha256(b"basis"),
            socket_path: PathBuf::from("/unused/daemon.sock"),
            started_at_ns: 1,
        }
    }

    fn page(ids: &[&str]) -> Result<NotificationOutboxPage, Box<dyn std::error::Error>> {
        let mut entries = Vec::new();
        for &id in ids {
            let digest = ContentDigest::sha256(id.as_bytes());
            let first = NotificationReviewObservation {
                event_id: EventId::parse(id)?,
                event_revision: 1,
                event_digest: digest,
                decision_fingerprint: digest,
                state: EventState::Corroborated,
                prepare_alert: true,
                commit_sequence: 100 + entries.len() as u64,
                history_root: digest,
                state_root: digest,
            };
            entries.push(NotificationReviewEntry {
                candidate_id: digest,
                first: first.clone(),
                latest: first,
                observed_revisions: 1,
                recovered: true,
            });
        }
        Ok(NotificationOutboxPage {
            deployment_id: descriptor().site_id,
            contract_basis_digest: descriptor().contract_basis_digest,
            head: EffectJournalPin {
                sequence: entries.len() as u64 + 1,
                root: ContentDigest::sha256(b"head"),
            },
            total_entries: entries.len() as u32,
            review_required_entries: entries.len() as u32,
            entries,
            next_cursor: None,
            scanned_through_sequence: 100,
            scan_in_progress: false,
            refusal: None,
        })
    }

    fn response(page: NotificationOutboxPage) -> IpcResponse {
        IpcResponse::NotificationOutbox {
            request_id: 17,
            page,
        }
    }

    fn invalid(result: Result<NotificationOutboxPage, DaemonError>) -> bool {
        matches!(result, Err(DaemonError::Ipc(IpcError::InvalidFrame { .. })))
    }

    #[test]
    fn admission_query_rejects_silent_downgrade_displaced_rows_and_stale_heads() -> TestResult {
        let inventory = page(&["event:a"])?;
        let latest = &inventory.entries[0];
        let row = fss_ipc::NotificationAdmissionRow {
            candidate_id: latest.candidate_id,
            event_revision: latest.latest.event_revision,
            event_digest: latest.latest.event_digest,
            decision: fss_ipc::NotificationAdmission::Unknown,
        };
        let reply = |request_id, row| IpcResponse::NotificationAdmissions {
            request_id,
            page: fss_ipc::NotificationAdmissionPage {
                inventory: inventory.clone(),
                admissions: vec![row],
            },
        };
        let check = |response, pin| {
            super::validate_admission_reply(response, &descriptor(), 17, 1, None, Some(pin))
        };
        let pin = inventory.head;
        let valid = check(reply(17, row.clone()), pin)?;
        assert_eq!(valid.inventory, inventory);
        assert!(check(response(inventory.clone()), pin).is_err());
        assert!(check(reply(18, row.clone()), pin).is_err());
        let wrong = EffectJournalPin {
            root: ContentDigest::sha256(b"another head"),
            ..pin
        };
        assert!(check(reply(17, row.clone()), wrong).is_err());
        assert!(invalid(validate_notification_reply(
            reply(17, row.clone()),
            &descriptor(),
            17,
            1,
            None,
            Some(pin),
        )));
        let mut changed = row;
        changed.event_revision += 1;
        assert!(check(reply(17, changed), pin).is_err());
        assert!(matches!(
            check(IpcResponse::Cancelled { request_id: 17 }, pin),
            Err(DaemonError::Ipc(IpcError::Cancelled { request_id: 17 }))
        ));
        Ok(())
    }

    #[test]
    fn malformed_notification_queries_fail_before_descriptor_io() -> TestResult {
        let after = EventId::parse("event:a")?;
        for (limit, after, pin) in [
            (0, None, None),
            (257, None, None),
            (1, Some(&after), None),
            (
                1,
                None,
                Some(EffectJournalPin {
                    sequence: 0,
                    root: ContentDigest::sha256(b"head"),
                }),
            ),
        ] {
            let result = query_live_notification_outbox(
                Path::new("/nonexistent-notification-client-contract"),
                None,
                PrincipalId::parse("principal:operator")?,
                limit,
                after,
                pin,
            );
            assert!(matches!(result, Err(DaemonError::Contract(_))));
        }
        Ok(())
    }

    #[test]
    fn live_page_reply_requires_exact_request_deployment_basis_and_generation() -> TestResult {
        let descriptor = descriptor();
        let mut page = page(&["event:a", "event:b"])?;
        page.entries.remove(0);
        let after = EventId::parse("event:a")?;
        assert_eq!(
            validate_notification_reply(
                response(page.clone()),
                &descriptor,
                17,
                1,
                Some(&after),
                Some(page.head),
            )?,
            page
        );
        assert!(invalid(validate_notification_reply(
            response(page.clone()),
            &descriptor,
            18,
            1,
            Some(&after),
            Some(page.head),
        )));
        let mut wrong_deployment = page.clone();
        wrong_deployment.deployment_id = "site:another".to_owned();
        assert!(invalid(validate_notification_reply(
            response(wrong_deployment),
            &descriptor,
            17,
            1,
            Some(&after),
            Some(page.head),
        )));
        let mut wrong_basis = page.clone();
        wrong_basis.contract_basis_digest = ContentDigest::sha256(b"other-basis");
        assert!(invalid(validate_notification_reply(
            response(wrong_basis),
            &descriptor,
            17,
            1,
            Some(&after),
            Some(page.head),
        )));
        for expected in [
            EffectJournalPin {
                sequence: page.head.sequence + 1,
                ..page.head
            },
            EffectJournalPin {
                root: ContentDigest::sha256(b"other-generation"),
                ..page.head
            },
        ] {
            assert!(invalid(validate_notification_reply(
                response(page.clone()),
                &descriptor,
                17,
                1,
                Some(&after),
                Some(expected),
            )));
        }
        Ok(())
    }

    #[test]
    fn live_page_reply_enforces_bounds_cursor_progress_and_wire_consistency() -> TestResult {
        let descriptor = descriptor();
        let mut page = page(&["event:a", "event:b", "event:c"])?;
        page.entries.remove(0);
        let after = EventId::parse("event:a")?;
        let head = page.head;
        assert!(invalid(validate_notification_reply(
            response(page.clone()),
            &descriptor,
            17,
            1,
            Some(&after),
            Some(head),
        )));
        for cursor in ["event:b", "event:z"] {
            let cursor = EventId::parse(cursor)?;
            assert!(invalid(validate_notification_reply(
                response(page.clone()),
                &descriptor,
                17,
                2,
                Some(&cursor),
                Some(head),
            )));
        }
        let mut unsorted = page.clone();
        unsorted.entries.reverse();
        assert!(invalid(validate_notification_reply(
            response(unsorted),
            &descriptor,
            17,
            2,
            Some(&after),
            Some(head),
        )));
        let mut inaccurate_count = page;
        inaccurate_count.review_required_entries = 0;
        assert!(invalid(validate_notification_reply(
            response(inaccurate_count),
            &descriptor,
            17,
            2,
            Some(&after),
            Some(head),
        )));
        Ok(())
    }

    #[test]
    fn live_page_reply_refuses_hidden_first_page_remainder_and_short_continuation() -> TestResult {
        let descriptor = descriptor();
        let complete = page(&["event:a", "event:b", "event:c"])?;
        let mut truncated = complete.clone();
        truncated.entries.truncate(1);
        // The inert wire schema permits a terminal suffix; only the request reveals that
        // returning it as a complete first page would silently hide the other incidents.
        truncated.validate()?;
        assert!(invalid(validate_notification_reply(
            response(truncated.clone()),
            &descriptor,
            17,
            1,
            None,
            None,
        )));
        truncated.next_cursor = Some(EventId::parse("event:a")?);
        assert!(invalid(validate_notification_reply(
            response(truncated.clone()),
            &descriptor,
            17,
            2,
            None,
            None,
        )));
        assert_eq!(
            validate_notification_reply(
                response(truncated.clone()),
                &descriptor,
                17,
                1,
                None,
                None,
            )?,
            truncated
        );
        let mut empty = complete.clone();
        empty.entries.clear();
        empty.validate()?;
        assert!(invalid(validate_notification_reply(
            response(empty.clone()),
            &descriptor,
            17,
            1,
            None,
            None,
        )));
        let last = EventId::parse("event:c")?;
        assert_eq!(
            validate_notification_reply(
                response(empty.clone()),
                &descriptor,
                17,
                1,
                Some(&last),
                Some(empty.head),
            )?,
            empty
        );

        let after = EventId::parse("event:a")?;
        let mut middle = complete;
        middle.entries.remove(0);
        middle.entries.truncate(1);
        middle.next_cursor = Some(EventId::parse("event:b")?);
        assert!(invalid(validate_notification_reply(
            response(middle.clone()),
            &descriptor,
            17,
            2,
            Some(&after),
            Some(middle.head),
        )));
        assert_eq!(
            validate_notification_reply(
                response(middle.clone()),
                &descriptor,
                17,
                1,
                Some(&after),
                Some(middle.head),
            )?,
            middle
        );
        Ok(())
    }

    #[test]
    fn live_page_refusal_and_cancel_preserve_typed_failure_without_fallback() -> TestResult {
        let descriptor = descriptor();
        let refusal = IpcResponse::Refused {
            request_id: 17,
            error_id: ErrorId::parse("ERR-PRECONDITION-STALE-001")?,
            reason: "inventory generation changed; request a fresh first page".to_owned(),
            retryable: false,
        };
        assert!(matches!(
            validate_notification_reply(refusal.clone(), &descriptor, 17, 1, None, None),
            Err(DaemonError::Ipc(IpcError::Refused { request_id: 17, error_id, retryable: false, .. }))
                if error_id.as_str() == "ERR-PRECONDITION-STALE-001"
        ));
        assert!(invalid(validate_notification_reply(
            refusal,
            &descriptor,
            18,
            1,
            None,
            None
        )));
        assert!(matches!(
            validate_notification_reply(
                IpcResponse::Cancelled { request_id: 17 },
                &descriptor,
                17,
                1,
                None,
                None,
            ),
            Err(DaemonError::Ipc(IpcError::Cancelled { request_id: 17 }))
        ));
        Ok(())
    }
}
