#![forbid(unsafe_code)]
//! A fixed bounded outbox page and one route; no caller-selected operation identities.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use fss_core::EventId;
use fss_daemon::notification_delivery::{
    MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES, NativeWebhookRoute,
};
use fss_daemon::notification_outbox::MAX_NOTIFICATION_HISTORY_RECORDS;
use fss_runtime::effect_journal::EffectJournalPin;
use fss_vault::SecretId;

use super::{Command, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, Options, digest, value};

#[derive(Debug)]
pub(in crate::alert_cli) struct OutboxOptions {
    pub(in crate::alert_cli) route: NativeWebhookRoute,
    pub(in crate::alert_cli) maximum: usize,
    pub(in crate::alert_cli) after_event_id: Option<EventId>,
    pub(in crate::alert_cli) expected_head: Option<EffectJournalPin>,
}

pub(super) fn parse(args: &[String]) -> Result<Options, &'static str> {
    let dispatch = args
        .first()
        .is_some_and(|action| action == "outbox-dispatch");
    let mut manifest = None;
    let mut root = None;
    let mut target_id = None;
    let mut url = None;
    let mut secret_id = None;
    let mut pin_spki = None;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut maximum = MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES;
    let mut after_event_id = None;
    let mut head_sequence = None;
    let mut head_root = None;
    let mut approval = None;
    let mut vault_dir = None;
    let mut passphrase_file = None;
    let mut json = false;
    let mut seen = BTreeSet::new();
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_str();
        if !seen.insert(flag) {
            return Err("duplicate alert outbox option");
        }
        match flag {
            "--manifest" => manifest = Some(PathBuf::from(value(args, &mut index)?)),
            "--root" => root = Some(PathBuf::from(value(args, &mut index)?)),
            "--target-id" => target_id = Some(value(args, &mut index)?.to_owned()),
            "--url" => url = Some(value(args, &mut index)?.to_owned()),
            "--secret-id" => {
                secret_id = Some(
                    SecretId::parse(value(args, &mut index)?).map_err(|_| "invalid --secret-id")?,
                );
            }
            "--pin-spki" => pin_spki = Some(digest(value(args, &mut index)?)?),
            "--timeout-ms" => {
                timeout_ms = positive_integer(value(args, &mut index)?, MAX_TIMEOUT_MS)
                    .ok_or("--timeout-ms must be an integer in 1..=30000")?;
            }
            "--max-entries" => {
                maximum = positive_integer(
                    value(args, &mut index)?,
                    MAX_NATIVE_NOTIFICATION_BATCH_ENTRIES as u64,
                )
                .ok_or("--max-entries must be an integer in 1..=16")?
                    as usize;
            }
            "--after-event-id" => {
                let id = value(args, &mut index)?;
                if id.len() > fss_ipc::MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES {
                    return Err("invalid --after-event-id");
                }
                after_event_id = Some(EventId::parse(id).map_err(|_| "invalid --after-event-id")?);
            }
            "--head-sequence" => {
                head_sequence = Some(
                    positive_integer(
                        value(args, &mut index)?,
                        MAX_NOTIFICATION_HISTORY_RECORDS as u64,
                    )
                    .ok_or("--head-sequence is outside the retained outbox bound")?,
                );
            }
            "--head-root" => head_root = Some(digest(value(args, &mut index)?)?),
            "--approve" => approval = Some(digest(value(args, &mut index)?)?),
            "--vault-dir" => vault_dir = Some(PathBuf::from(value(args, &mut index)?)),
            "--passphrase-file" => {
                passphrase_file = Some(PathBuf::from(value(args, &mut index)?));
            }
            "--json" => json = true,
            _ => return Err("unknown alert outbox option; credentials must use the vault"),
        }
        index += 1;
    }
    let expected_head = match (head_sequence, head_root) {
        (None, None) => None,
        (Some(sequence), Some(root)) => Some(EffectJournalPin { sequence, root }),
        _ => return Err("--head-sequence and --head-root must be supplied together"),
    };
    if after_event_id.is_some() && expected_head.is_none() {
        return Err("--after-event-id requires the prior --head-sequence and --head-root");
    }
    let route = NativeWebhookRoute::new(
        &target_id.ok_or("--target-id is required")?,
        &url.ok_or("--url is required")?,
        secret_id.ok_or("--secret-id is required")?,
        pin_spki.ok_or("--pin-spki is required")?,
        Duration::from_millis(timeout_ms),
    )
    .map_err(|_| "invalid HTTPS route, target, secret scope, TLS pin or attempt bound")?;
    let request = OutboxOptions {
        route,
        maximum,
        after_event_id,
        expected_head,
    };
    let command = if dispatch {
        Command::OutboxDispatch {
            request,
            approval: approval
                .ok_or("outbox-dispatch requires --approve from the exact preview")?,
            vault_dir: vault_dir.ok_or("outbox-dispatch requires --vault-dir")?,
            passphrase_file: passphrase_file.ok_or("outbox-dispatch requires --passphrase-file")?,
        }
    } else {
        if approval.is_some() || vault_dir.is_some() || passphrase_file.is_some() {
            return Err("outbox-preview does not accept approval or vault credentials");
        }
        Command::OutboxPreview(request)
    };
    Ok(Options {
        manifest: manifest.ok_or("--manifest is required")?,
        root,
        command,
        json,
    })
}

fn positive_integer(value: &str, maximum: u64) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|number| *number > 0 && *number <= maximum)
}

#[cfg(test)]
mod tests {
    use fss_core::ContentDigest;

    use super::*;

    fn request(action: &str) -> Vec<String> {
        [
            action,
            "--manifest",
            "site.json",
            "--target-id",
            "target:relay",
            "--url",
            "https://relay.example/fss",
            "--secret-id",
            "secret:notifications:relay",
            "--pin-spki",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([ContentDigest::sha256(b"peer").to_text()])
        .collect()
    }

    #[test]
    fn fixed_batch_requires_bounded_exact_page_and_explicit_dispatch_inputs()
    -> Result<(), &'static str> {
        let preview = Options::parse(&request("outbox-preview"))?;
        assert!(matches!(preview.command, Command::OutboxPreview(_)));
        assert_eq!(
            preview.command.outbox().map(|options| options.maximum),
            Some(16)
        );
        assert!(preview.command.route().is_none());
        let mut dispatch = request("outbox-dispatch");
        assert!(Options::parse(&dispatch).is_err());
        dispatch.extend([
            "--approve".to_owned(),
            ContentDigest::sha256(b"batch").to_text(),
            "--vault-dir".to_owned(),
            "vault".to_owned(),
            "--passphrase-file".to_owned(),
            "owner-only".to_owned(),
            "--max-entries".to_owned(),
            "3".to_owned(),
            "--after-event-id".to_owned(),
            "event:cursor".to_owned(),
            "--head-sequence".to_owned(),
            "9".to_owned(),
            "--head-root".to_owned(),
            ContentDigest::sha256(b"head").to_text(),
        ]);
        let parsed = Options::parse(&dispatch)?;
        assert!(matches!(parsed.command, Command::OutboxDispatch { .. }));
        let page = parsed.command.outbox().ok_or("missing page")?;
        assert_eq!(page.maximum, 3);
        assert_eq!(
            page.after_event_id.as_ref().map(EventId::as_str),
            Some("event:cursor")
        );
        assert_eq!(page.expected_head.map(|head| head.sequence), Some(9));
        Ok(())
    }

    #[test]
    fn ambiguous_unbounded_or_individual_effect_options_are_refused_before_io()
    -> Result<(), &'static str> {
        let digest = ContentDigest::sha256(b"head").to_text();
        for suffix in [
            vec!["--max-entries", "0"],
            vec!["--max-entries", "17"],
            vec!["--max-entries", "+1"],
            vec!["--timeout-ms", "30001"],
            vec!["--after-event-id", "event:cursor"],
            vec!["--head-root", &digest],
            vec!["--head-sequence", "0", "--head-root", &digest],
            vec!["--head-sequence", "16385", "--head-root", &digest],
            vec!["--event-id", "event:replacement"],
            vec!["--operation-id", "op:new"],
            vec!["--outcome", "delivered"],
            vec!["--vault-dir", "vault"],
            vec!["--approve", &digest],
            vec!["--manifest", "another.json"],
            vec!["--password=must-not-appear-in-errors"],
        ] {
            let mut args = request("outbox-preview");
            args.extend(suffix.into_iter().map(str::to_owned));
            let error = Options::parse(&args)
                .err()
                .ok_or("invalid batch options were accepted")?;
            assert!(!error.contains("must-not-appear"));
        }
        for url in [
            "http://relay.example",
            "https://user:secret@relay.example",
            "https://relay.example/?token=secret",
        ] {
            let mut args = request("outbox-preview");
            let position = args
                .iter()
                .position(|arg| arg == "--url")
                .ok_or("route flag")?;
            args[position + 1] = url.to_owned();
            assert!(Options::parse(&args).is_err());
        }
        Ok(())
    }
}
