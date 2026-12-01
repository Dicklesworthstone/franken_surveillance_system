#![forbid(unsafe_code)]
//! Bounded argument contract for offline inspection and explicit live review pagination.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, EventId};
use fss_ipc::{
    MAX_NOTIFICATION_OUTBOX_HISTORY_RECORDS, MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES,
    MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES,
};
use fss_runtime::effect_journal::EffectJournalPin;

#[derive(Debug, Eq, PartialEq)]
pub(super) struct NotificationOutboxArgs {
    pub(super) root: PathBuf,
    pub(super) site_id: Option<String>,
    pub(super) json: bool,
    pub(super) live: bool,
    pub(super) max_entries: u32,
    pub(super) after_event_id: Option<EventId>,
    pub(super) expected_head: Option<EffectJournalPin>,
}

impl NotificationOutboxArgs {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        let mut root = None;
        let mut site_id = None;
        let mut json = false;
        let mut live = false;
        let mut max_entries = MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32;
        let mut after_event_id = None;
        let mut head_sequence = None;
        let mut head_root = None;
        let mut seen = BTreeSet::new();
        let mut index = 0;
        while index < args.len() {
            let flag = args[index].as_str();
            if !seen.insert(flag) {
                return Err("duplicate notification-outbox option");
            }
            match flag {
                "--root" => root = Some(PathBuf::from(value(args, &mut index)?)),
                "--site-id" => {
                    let id = value(args, &mut index)?;
                    if id.len() > 256 || id.bytes().any(|byte| byte.is_ascii_control()) {
                        return Err("invalid --site-id");
                    }
                    site_id = Some(id.to_owned());
                }
                "--json" => json = true,
                "--live" => live = true,
                "--max-entries" => {
                    max_entries = value(args, &mut index)?
                        .parse::<u32>()
                        .map_err(|_| "--max-entries must be an integer in 1..=256")?;
                    if max_entries == 0 || max_entries > MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32
                    {
                        return Err("--max-entries must be an integer in 1..=256");
                    }
                }
                "--after-event-id" => {
                    let id = value(args, &mut index)?;
                    if id.len() > MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES {
                        return Err("invalid --after-event-id");
                    }
                    after_event_id =
                        Some(EventId::parse(id).map_err(|_| "invalid --after-event-id")?);
                }
                "--head-sequence" => {
                    let sequence = value(args, &mut index)?
                        .parse::<u64>()
                        .map_err(|_| "invalid --head-sequence")?;
                    if sequence == 0 || sequence > MAX_NOTIFICATION_OUTBOX_HISTORY_RECORDS {
                        return Err("--head-sequence is outside the retained journal bound");
                    }
                    head_sequence = Some(sequence);
                }
                "--head-root" => {
                    let digest = ContentDigest::parse(value(args, &mut index)?)
                        .map_err(|_| "invalid --head-root digest")?;
                    if digest.algorithm() != DigestAlgorithm::Sha256
                        || digest.is_laboratory()
                        || digest.bytes() == [0; 32]
                    {
                        return Err("--head-root must be a nonzero canonical SHA-256 digest");
                    }
                    head_root = Some(digest);
                }
                _ => return Err("unknown notification-outbox option"),
            }
            index += 1;
        }
        let root = root.ok_or("--root is required")?;
        let expected_head = match (head_sequence, head_root) {
            (None, None) => None,
            (Some(sequence), Some(root)) => Some(EffectJournalPin { sequence, root }),
            _ => return Err("--head-sequence and --head-root must be supplied together"),
        };
        if !live && (after_event_id.is_some() || expected_head.is_some()) {
            return Err("notification pagination flags require --live");
        }
        if after_event_id.is_some() && expected_head.is_none() {
            return Err("--after-event-id requires the prior --head-sequence and --head-root");
        }
        if !live && site_id.is_none() {
            return Err("offline inspection requires --site-id to bind notification custody");
        }
        Ok(Self {
            root,
            site_id,
            json,
            live,
            max_entries,
            after_event_id,
            expected_head,
        })
    }
}

fn value<'a>(args: &'a [String], index: &mut usize) -> Result<&'a str, &'static str> {
    *index += 1;
    let value = args
        .get(*index)
        .ok_or("missing notification-outbox option value")?;
    if value.is_empty() || value.starts_with("--") {
        return Err("missing notification-outbox option value");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::NotificationOutboxArgs;
    use fss_core::ContentDigest;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn offline_default_still_requires_site_and_live_can_discover_it() {
        assert!(NotificationOutboxArgs::parse(&args(&["--root", "/deploy"])).is_err());
        let offline = NotificationOutboxArgs::parse(&args(&[
            "--root",
            "/deploy",
            "--site-id",
            "site:one",
            "--max-entries",
            "3",
        ]));
        assert!(matches!(offline, Ok(value) if !value.live && value.max_entries == 3));
        let live = NotificationOutboxArgs::parse(&args(&["--root", "/deploy", "--live", "--json"]));
        assert!(matches!(live, Ok(value) if value.live && value.json && value.site_id.is_none()));
    }

    #[test]
    fn live_continuation_binds_both_parts_of_the_previous_pin() -> Result<(), &'static str> {
        let root = ContentDigest::sha256(b"journal-root").to_text();
        let value = NotificationOutboxArgs::parse(&args(&[
            "--live",
            "--root",
            "/deploy",
            "--after-event-id",
            "event:next",
            "--head-sequence",
            "31",
            "--head-root",
            &root,
            "--max-entries",
            "1",
        ]))?;
        assert_eq!(value.max_entries, 1);
        assert_eq!(
            value.after_event_id.as_ref().map(|id| id.as_str()),
            Some("event:next")
        );
        assert_eq!(value.expected_head.map(|pin| pin.sequence), Some(31));
        assert_eq!(
            value.expected_head.map(|pin| pin.root.to_text()),
            Some(root)
        );
        Ok(())
    }

    #[test]
    fn incomplete_invalid_or_ambiguous_pagination_is_refused_before_io() {
        let root = ContentDigest::sha256(b"journal-root").to_text();
        let overlong_id = "x".repeat(129);
        for extra in [
            vec!["--after-event-id", "event:next"],
            vec!["--head-sequence", "31"],
            vec!["--head-root", &root],
            vec!["--head-sequence", "0", "--head-root", &root],
            vec!["--head-sequence", "16385", "--head-root", &root],
            vec!["--max-entries", "0"],
            vec!["--max-entries", "257"],
            vec!["--max-entries", "1", "--max-entries", "2"],
            vec![
                "--after-event-id",
                &overlong_id,
                "--head-sequence",
                "31",
                "--head-root",
                &root,
            ],
            vec![
                "--after-event-id",
                "event:invalid/identity",
                "--head-sequence",
                "31",
                "--head-root",
                &root,
            ],
            vec![
                "--head-sequence",
                "31",
                "--head-root",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ],
        ] {
            let mut input = args(&["--live", "--root", "/deploy"]);
            input.extend(extra.into_iter().map(str::to_owned));
            assert!(NotificationOutboxArgs::parse(&input).is_err());
        }
    }

    #[test]
    fn offline_pagination_and_missing_values_never_fall_through_to_another_mode() {
        let root = ContentDigest::sha256(b"journal-root").to_text();
        assert!(
            NotificationOutboxArgs::parse(&args(&[
                "--root",
                "/deploy",
                "--site-id",
                "site:one",
                "--head-sequence",
                "1",
                "--head-root",
                &root,
            ]))
            .is_err()
        );
        assert!(NotificationOutboxArgs::parse(&args(&["--root", "--live"])).is_err());
        assert!(NotificationOutboxArgs::parse(&args(&["--live", "--root", ""])).is_err());
        assert_eq!(
            NotificationOutboxArgs::parse(&args(&[
                "--live",
                "--root",
                "/deploy",
                "--token=private-value"
            ]))
            .err(),
            Some("unknown notification-outbox option")
        );
    }
}
