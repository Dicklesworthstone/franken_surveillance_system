#![forbid(unsafe_code)]
//! Exact, secret-free operator arguments for native event notification.

mod outbox;

pub(super) use outbox::OutboxOptions;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use fss_core::{ContentDigest, DigestAlgorithm, EventId, OperationId, validate_id};
use fss_reference::notify::webhook::ValidatedHttpsUrl;
use fss_vault::SecretId;

pub(super) const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MAX_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug)]
pub(super) struct RouteOptions {
    pub(super) event_id: EventId,
    pub(super) target_id: String,
    pub(super) url: String,
    pub(super) secret_id: SecretId,
    pub(super) pin_spki: ContentDigest,
    pub(super) timeout: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AttestedOutcome {
    Delivered,
    NotDelivered,
    Acknowledged,
}

#[derive(Debug)]
pub(super) struct ReconciliationOptions {
    pub(super) operation_id: OperationId,
    pub(super) outcome: AttestedOutcome,
    pub(super) evidence: ContentDigest,
    pub(super) statement_file: PathBuf,
}

#[derive(Debug)]
pub(super) enum Command {
    Preview(RouteOptions),
    Dispatch {
        route: RouteOptions,
        approval: ContentDigest,
        vault_dir: PathBuf,
        passphrase_file: PathBuf,
    },
    Status(OperationId),
    CancelPreview(OperationId),
    Cancel {
        operation_id: OperationId,
        approval: ContentDigest,
    },
    ReconcilePreview(ReconciliationOptions),
    Reconcile {
        request: ReconciliationOptions,
        approval: ContentDigest,
    },
    OutboxPreview(OutboxOptions),
    OutboxDispatch {
        request: OutboxOptions,
        approval: ContentDigest,
        vault_dir: PathBuf,
        passphrase_file: PathBuf,
    },
}

impl Command {
    pub(super) fn action(&self) -> &'static str {
        match self {
            Self::Preview(_) => "preview",
            Self::Dispatch { .. } => "dispatch",
            Self::Status(_) => "status",
            Self::CancelPreview(_) => "cancel-preview",
            Self::Cancel { .. } => "cancel",
            Self::ReconcilePreview(_) => "reconcile-preview",
            Self::Reconcile { .. } => "reconcile",
            Self::OutboxPreview(_) => "outbox-preview",
            Self::OutboxDispatch { .. } => "outbox-dispatch",
        }
    }

    pub(super) fn route(&self) -> Option<&RouteOptions> {
        match self {
            Self::Preview(route) | Self::Dispatch { route, .. } => Some(route),
            _ => None,
        }
    }

    pub(super) fn cancellation(&self) -> Option<&OperationId> {
        match self {
            Self::CancelPreview(operation_id) | Self::Cancel { operation_id, .. } => {
                Some(operation_id)
            }
            _ => None,
        }
    }

    pub(super) fn reconciliation(&self) -> Option<&ReconciliationOptions> {
        match self {
            Self::ReconcilePreview(request) | Self::Reconcile { request, .. } => Some(request),
            _ => None,
        }
    }

    pub(super) fn outbox(&self) -> Option<&OutboxOptions> {
        match self {
            Self::OutboxPreview(request) | Self::OutboxDispatch { request, .. } => Some(request),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(super) struct Options {
    pub(super) manifest: PathBuf,
    pub(super) root: Option<PathBuf>,
    pub(super) command: Command,
    pub(super) json: bool,
}

impl Options {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        let action = args
            .first()
            .map(String::as_str)
            .ok_or("alert requires preview, dispatch, outbox-preview, outbox-dispatch, status, cancel-preview, cancel, reconcile-preview or reconcile")?;
        if matches!(action, "outbox-preview" | "outbox-dispatch") {
            return outbox::parse(args);
        }
        if !matches!(
            action,
            "preview"
                | "dispatch"
                | "status"
                | "cancel-preview"
                | "cancel"
                | "reconcile-preview"
                | "reconcile"
        ) {
            return Err(
                "alert requires preview, dispatch, outbox-preview, outbox-dispatch, status, cancel-preview, cancel, reconcile-preview or reconcile",
            );
        }
        let mut manifest = None;
        let mut root = None;
        let mut event_id = None;
        let mut target_id = None;
        let mut url = None;
        let mut secret_id = None;
        let mut pin_spki = None;
        let mut timeout_ms = None;
        let mut approval = None;
        let mut vault_dir = None;
        let mut passphrase_file = None;
        let mut operation_id = None;
        let mut outcome = None;
        let mut evidence = None;
        let mut statement_file = None;
        let mut json = false;
        let mut seen = BTreeSet::new();
        let mut index = 1;
        while index < args.len() {
            let flag = args[index].as_str();
            if !seen.insert(flag) {
                return Err("duplicate alert option");
            }
            match flag {
                "--manifest" => manifest = Some(PathBuf::from(value(args, &mut index)?)),
                "--root" => root = Some(PathBuf::from(value(args, &mut index)?)),
                "--event-id" => {
                    event_id = Some(
                        EventId::parse(value(args, &mut index)?)
                            .map_err(|_| "invalid --event-id")?,
                    );
                }
                "--target-id" => {
                    let target = value(args, &mut index)?;
                    validate_id(target).map_err(|_| "invalid --target-id")?;
                    target_id = Some(target.to_owned());
                }
                "--url" => {
                    let endpoint = value(args, &mut index)?;
                    ValidatedHttpsUrl::parse_production(endpoint).map_err(
                        |_| "--url requires a valid HTTPS endpoint without embedded credentials",
                    )?;
                    if endpoint.contains('?') {
                        return Err(
                            "webhook URL query parameters are refused; use a vault secret handle",
                        );
                    }
                    url = Some(endpoint.to_owned());
                }
                "--secret-id" => {
                    secret_id = Some(
                        SecretId::parse(value(args, &mut index)?)
                            .map_err(|_| "invalid --secret-id")?,
                    );
                }
                "--pin-spki" => pin_spki = Some(digest(value(args, &mut index)?)?),
                "--timeout-ms" => {
                    let raw = value(args, &mut index)?;
                    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err("--timeout-ms must be an integer in 1..=30000");
                    }
                    let timeout = raw
                        .parse::<u64>()
                        .map_err(|_| "--timeout-ms must be an integer in 1..=30000")?;
                    if timeout == 0 || timeout > MAX_TIMEOUT_MS {
                        return Err("--timeout-ms must be an integer in 1..=30000");
                    }
                    timeout_ms = Some(timeout);
                }
                "--approve" => approval = Some(digest(value(args, &mut index)?)?),
                "--vault-dir" => vault_dir = Some(PathBuf::from(value(args, &mut index)?)),
                "--passphrase-file" => {
                    passphrase_file = Some(PathBuf::from(value(args, &mut index)?));
                }
                "--operation-id" => {
                    operation_id = Some(
                        OperationId::parse(value(args, &mut index)?)
                            .map_err(|_| "invalid --operation-id")?,
                    );
                }
                "--outcome" => {
                    outcome = Some(match value(args, &mut index)? {
                        "delivered" => AttestedOutcome::Delivered,
                        "not_delivered" => AttestedOutcome::NotDelivered,
                        "acknowledged" => AttestedOutcome::Acknowledged,
                        _ => {
                            return Err(
                                "--outcome must be delivered, not_delivered or acknowledged",
                            );
                        }
                    });
                }
                "--evidence-digest" => evidence = Some(digest(value(args, &mut index)?)?),
                "--statement-file" => {
                    statement_file = Some(PathBuf::from(value(args, &mut index)?))
                }
                "--json" => json = true,
                // Never include an unrecognized argument or its value in the error: it may
                // contain an accidentally supplied credential, including --token=value.
                _ => return Err("unknown alert option; plaintext credentials are never accepted"),
            }
            index += 1;
        }
        let manifest = manifest.ok_or("--manifest is required")?;
        let command = if action == "status" {
            if event_id.is_some()
                || target_id.is_some()
                || url.is_some()
                || secret_id.is_some()
                || pin_spki.is_some()
                || timeout_ms.is_some()
                || approval.is_some()
                || vault_dir.is_some()
                || passphrase_file.is_some()
                || outcome.is_some()
                || evidence.is_some()
                || statement_file.is_some()
            {
                return Err("status accepts only --manifest, --root, --operation-id and --json");
            }
            Command::Status(operation_id.ok_or("status requires --operation-id")?)
        } else if matches!(action, "cancel-preview" | "cancel") {
            if event_id.is_some()
                || target_id.is_some()
                || url.is_some()
                || secret_id.is_some()
                || pin_spki.is_some()
                || timeout_ms.is_some()
                || vault_dir.is_some()
                || passphrase_file.is_some()
                || outcome.is_some()
                || evidence.is_some()
                || statement_file.is_some()
            {
                return Err(
                    "cancellation accepts only --manifest, --root, --operation-id, --approve and --json",
                );
            }
            let operation_id = operation_id.ok_or("cancellation requires --operation-id")?;
            if action == "cancel-preview" {
                if approval.is_some() {
                    return Err("cancel-preview does not accept --approve");
                }
                Command::CancelPreview(operation_id)
            } else {
                Command::Cancel {
                    operation_id,
                    approval: approval
                        .ok_or("cancel requires --approve from the exact cancellation preview")?,
                }
            }
        } else if matches!(action, "reconcile-preview" | "reconcile") {
            if event_id.is_some()
                || target_id.is_some()
                || url.is_some()
                || secret_id.is_some()
                || pin_spki.is_some()
                || timeout_ms.is_some()
                || vault_dir.is_some()
                || passphrase_file.is_some()
            {
                return Err("reconciliation does not accept event, transport or vault options");
            }
            let request = ReconciliationOptions {
                operation_id: operation_id.ok_or("reconciliation requires --operation-id")?,
                outcome: outcome.ok_or("reconciliation requires --outcome")?,
                evidence: evidence.ok_or("reconciliation requires --evidence-digest")?,
                statement_file: statement_file.ok_or("reconciliation requires --statement-file")?,
            };
            if action == "reconcile-preview" {
                if approval.is_some() {
                    return Err("reconcile-preview does not accept --approve");
                }
                Command::ReconcilePreview(request)
            } else {
                Command::Reconcile {
                    request,
                    approval: approval.ok_or(
                        "reconcile requires --approve from the exact reconciliation preview",
                    )?,
                }
            }
        } else {
            if operation_id.is_some()
                || outcome.is_some()
                || evidence.is_some()
                || statement_file.is_some()
            {
                return Err(
                    "dispatch identity is derived; operation and attestation options belong to status or reconciliation",
                );
            }
            let route = RouteOptions {
                event_id: event_id.ok_or("--event-id is required")?,
                target_id: target_id.ok_or("--target-id is required")?,
                url: url.ok_or("--url is required")?,
                secret_id: secret_id.ok_or("--secret-id is required")?,
                pin_spki: pin_spki.ok_or("--pin-spki is required")?,
                timeout: Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS)),
            };
            if action == "preview" {
                if approval.is_some() || vault_dir.is_some() || passphrase_file.is_some() {
                    return Err("preview does not accept approval or vault credentials");
                }
                Command::Preview(route)
            } else {
                Command::Dispatch {
                    route,
                    approval: approval
                        .ok_or("dispatch requires --approve from the exact preview")?,
                    vault_dir: vault_dir.ok_or("dispatch requires --vault-dir")?,
                    passphrase_file: passphrase_file
                        .ok_or("dispatch requires --passphrase-file")?,
                }
            }
        };
        Ok(Self {
            manifest,
            root,
            command,
            json,
        })
    }
}

fn value<'a>(args: &'a [String], index: &mut usize) -> Result<&'a str, &'static str> {
    *index += 1;
    let next = args.get(*index).ok_or("missing alert option value")?;
    if next.is_empty() || next.starts_with("--") {
        return Err("missing alert option value");
    }
    Ok(next)
}

fn digest(value: &str) -> Result<ContentDigest, &'static str> {
    let parsed = ContentDigest::parse(value).map_err(|_| "invalid SHA-256 digest")?;
    if parsed.algorithm() != DigestAlgorithm::Sha256
        || parsed.is_laboratory()
        || parsed.bytes() == [0; 32]
    {
        return Err("approval, evidence and TLS pin require nonzero canonical SHA-256 digests");
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(action: &str) -> Vec<String> {
        [
            action,
            "--manifest",
            "site.json",
            "--event-id",
            "event:gate",
            "--target-id",
            "target:local-relay",
            "--url",
            "https://relay.example/fss",
            "--secret-id",
            "secret:notifications:relay",
            "--pin-spki",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([ContentDigest::sha256(b"approved peer").to_text()])
        .collect()
    }

    #[test]
    fn preview_is_secret_free_and_dispatch_requires_exact_approval_inputs()
    -> Result<(), &'static str> {
        let parsed = Options::parse(&request("preview"))?;
        assert!(matches!(parsed.command, Command::Preview(_)));
        assert_eq!(
            parsed.command.route().map(|route| route.timeout),
            Some(Duration::from_millis(5_000))
        );
        let mut dispatch = request("dispatch");
        assert!(Options::parse(&dispatch).is_err());
        dispatch.extend([
            "--approve".to_owned(),
            ContentDigest::sha256(b"native plan").to_text(),
            "--vault-dir".to_owned(),
            "vault".to_owned(),
            "--passphrase-file".to_owned(),
            "owner-only-passphrase".to_owned(),
        ]);
        assert!(matches!(
            Options::parse(&dispatch)?.command,
            Command::Dispatch { .. }
        ));
        Ok(())
    }

    #[test]
    fn malformed_or_ambiguous_routes_never_reach_storage_or_secrets() {
        for (flag, replacement) in [
            ("--url", "http://relay.example/fss"),
            ("--url", "https://user:password@relay.example/fss"),
            ("--url", "https://relay.example/fss?token=secret"),
            ("--target-id", "target:\nsecret"),
            (
                "--pin-spki",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ] {
            let mut args = request("preview");
            let position = args.iter().position(|value| value == flag);
            if let Some(position) = position {
                args[position + 1] = replacement.to_owned();
            }
            assert!(Options::parse(&args).is_err());
        }
        for suffix in [
            vec!["--timeout-ms", "0"],
            vec!["--timeout-ms", "30001"],
            vec!["--timeout-ms", "+5000"],
            vec!["--manifest", "another.json"],
            vec!["--passphrase-file", "secret"],
            vec!["--password=secret"],
            vec!["--operation-id", "op:caller-selected"],
        ] {
            let mut args = request("preview");
            args.extend(suffix.into_iter().map(str::to_owned));
            assert!(Options::parse(&args).is_err());
        }
    }

    #[test]
    fn status_does_not_require_a_still_eligible_event_or_vault() -> Result<(), &'static str> {
        let mut args = [
            "status",
            "--manifest",
            "site.json",
            "--operation-id",
            "op:native-alert:retained",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        assert!(matches!(Options::parse(&args)?.command, Command::Status(_)));
        args.extend(["--event-id".to_owned(), "event:gate".to_owned()]);
        assert!(Options::parse(&args).is_err());
        Ok(())
    }

    fn cancellation_request(action: &str) -> Vec<String> {
        [
            action,
            "--manifest",
            "site.json",
            "--operation-id",
            "op:native-alert:retained",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn cancellation_requires_exact_operation_and_reviewed_approval() -> Result<(), &'static str> {
        let preview = Options::parse(&cancellation_request("cancel-preview"))?;
        assert!(matches!(preview.command, Command::CancelPreview(_)));
        assert_eq!(preview.command.action(), "cancel-preview");
        assert_eq!(
            preview.command.cancellation().map(OperationId::as_str),
            Some("op:native-alert:retained")
        );
        assert!(preview.command.route().is_none());
        assert!(preview.command.reconciliation().is_none());

        let mut commit = cancellation_request("cancel");
        assert!(Options::parse(&commit).is_err());
        let approval = ContentDigest::sha256(b"exact cancellation plan");
        commit.extend(["--approve".to_owned(), approval.to_text()]);
        match Options::parse(&commit)?.command {
            Command::Cancel {
                operation_id,
                approval: actual,
            } => {
                assert_eq!(operation_id.as_str(), "op:native-alert:retained");
                assert_eq!(actual, approval);
            }
            _ => return Err("wrong cancellation command"),
        }
        let mut preview = cancellation_request("cancel-preview");
        preview.extend(["--approve".to_owned(), approval.to_text()]);
        assert!(Options::parse(&preview).is_err());
        for action in ["cancel-preview", "cancel"] {
            let mut incomplete = cancellation_request(action);
            incomplete.truncate(3);
            assert!(Options::parse(&incomplete).is_err());
            let mut duplicate = cancellation_request(action);
            duplicate.extend(["--operation-id".to_owned(), "op:other".to_owned()]);
            assert!(Options::parse(&duplicate).is_err());
        }
        Ok(())
    }

    #[test]
    fn cancellation_refuses_dispatch_credentials_and_delivery_attestations() {
        let digest = ContentDigest::sha256(b"unrelated input").to_text();
        for action in ["cancel-preview", "cancel"] {
            for (flag, value) in [
                ("--event-id", "event:gate"),
                ("--target-id", "target:relay"),
                ("--url", "https://relay.example/fss"),
                ("--secret-id", "secret:notifications:relay"),
                ("--pin-spki", digest.as_str()),
                ("--timeout-ms", "5000"),
                ("--vault-dir", "vault"),
                ("--passphrase-file", "secret"),
                ("--outcome", "delivered"),
                ("--evidence-digest", digest.as_str()),
                ("--statement-file", "attestation"),
            ] {
                let mut args = cancellation_request(action);
                if action == "cancel" {
                    args.extend(["--approve".to_owned(), digest.clone()]);
                }
                args.extend([flag.to_owned(), value.to_owned()]);
                assert!(Options::parse(&args).is_err());
            }
        }
    }

    fn reconciliation_request(action: &str, outcome: &str) -> Vec<String> {
        [
            action,
            "--manifest",
            "site.json",
            "--operation-id",
            "op:native-alert:retained",
            "--outcome",
            outcome,
            "--statement-file",
            "owner-statement",
            "--evidence-digest",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([ContentDigest::sha256(b"owner confirmation").to_text()])
        .collect()
    }

    #[test]
    fn all_attestation_kinds_require_complete_input_and_exact_commit_approval()
    -> Result<(), &'static str> {
        for (outcome, expected) in [
            ("delivered", AttestedOutcome::Delivered),
            ("not_delivered", AttestedOutcome::NotDelivered),
            ("acknowledged", AttestedOutcome::Acknowledged),
        ] {
            let args = reconciliation_request("reconcile-preview", outcome);
            let preview = Options::parse(&args)?;
            assert!(matches!(preview.command, Command::ReconcilePreview(_)));
            assert_eq!(
                preview.command.reconciliation().map(|r| r.outcome),
                Some(expected)
            );
            assert!(preview.command.route().is_none());
            for required in [
                "--operation-id",
                "--outcome",
                "--statement-file",
                "--evidence-digest",
            ] {
                let mut incomplete = args.clone();
                let position = incomplete
                    .iter()
                    .position(|arg| arg == required)
                    .ok_or("test input absent")?;
                incomplete.drain(position..position + 2);
                assert!(Options::parse(&incomplete).is_err());
            }
            let mut commit = reconciliation_request("reconcile", outcome);
            assert!(Options::parse(&commit).is_err());
            let approval = ContentDigest::sha256(b"reviewed reconciliation");
            commit.extend(["--approve".to_owned(), approval.to_text()]);
            match Options::parse(&commit)?.command {
                Command::Reconcile {
                    approval: actual,
                    request,
                } => {
                    assert_eq!(actual, approval);
                    assert_eq!(request.outcome, expected);
                }
                _ => return Err("wrong parsed command"),
            }
            let mut preview_with_approval = args;
            preview_with_approval.extend(["--approve".to_owned(), approval.to_text()]);
            assert!(Options::parse(&preview_with_approval).is_err());
        }
        Ok(())
    }

    #[test]
    fn reconciliation_cannot_accept_event_dispatch_or_vault_inputs() {
        let pin = ContentDigest::sha256(b"peer pin").to_text();
        for (flag, value) in [
            ("--event-id", "event:gate"),
            ("--target-id", "target:relay"),
            ("--url", "https://relay.example/fss"),
            ("--secret-id", "secret:notifications:relay"),
            ("--pin-spki", pin.as_str()),
            ("--timeout-ms", "5000"),
            ("--vault-dir", "vault"),
            ("--passphrase-file", "secret"),
        ] {
            let mut args = reconciliation_request("reconcile-preview", "delivered");
            args.extend([flag.to_owned(), value.to_owned()]);
            assert!(Options::parse(&args).is_err());
        }
        for outcome in ["accepted", "read", "verified", "", "DELIVERED"] {
            assert!(Options::parse(&reconciliation_request("reconcile-preview", outcome)).is_err());
        }
    }
}
