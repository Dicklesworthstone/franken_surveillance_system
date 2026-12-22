#![forbid(unsafe_code)]
//! Bounded argument contract for offline inspection and explicit live review pagination.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, EventId};
use fss_daemon::notification_outbox::{LiveAdmissionFilter, NotificationHistoryMode};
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
    pub(super) admissions: bool,
    pub(super) filter: Option<LiveAdmissionFilter>,
    pub(super) history: Option<NotificationHistoryMode>,
    pub(super) history_event_id: Option<EventId>,
    pub(super) after_record: Option<u64>,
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
        let mut admissions = false;
        let mut filter = None;
        let mut history = None;
        let mut history_event_id = None;
        let mut after_record = None;
        let mut max_entries = MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32;
        let mut after_event_id = None;
        let mut head_sequence = None;
        let mut head_root = None;
        let mut seen = BTreeSet::new();
        let mut index = 0;
        while index < args.len() {
            // Portable IDs can start with "--", including the name of
            // another option. Keep the option parser unambiguous even then.
            let (flag, inline_id) = match args[index].split_once('=') {
                Some((flag @ ("--history-event-id" | "--after-event-id" | "--site-id"), id)) => {
                    (flag, Some(id))
                }
                _ => (args[index].as_str(), None),
            };
            if !seen.insert(flag) {
                return Err("duplicate notification-outbox option");
            }
            match flag {
                "--root" => root = Some(PathBuf::from(value(args, &mut index)?)),
                "--site-id" => {
                    let id = inline_id.map_or_else(|| value(args, &mut index), Ok)?;
                    if id.is_empty()
                        || id.len() > 256
                        || id.bytes().any(|byte| byte.is_ascii_control())
                    {
                        return Err("invalid --site-id");
                    }
                    site_id = Some(id.to_owned());
                }
                "--json" => json = true,
                "--live" => live = true,
                "--admissions" => admissions = true,
                "--filter" => {
                    filter = Some(match value(args, &mut index)? {
                        "attention" => LiveAdmissionFilter::Attention,
                        "unknown" => LiveAdmissionFilter::Unknown,
                        "gaps-and-holds" => LiveAdmissionFilter::GapsAndHolds,
                        _ => return Err("--filter requires attention, unknown or gaps-and-holds"),
                    });
                }
                "--history" => {
                    history = Some(match value(args, &mut index)? {
                        "all" => NotificationHistoryMode::All,
                        "gaps-and-holds" => NotificationHistoryMode::GapsAndHolds,
                        _ => return Err("--history requires all or gaps-and-holds"),
                    });
                }
                "--history-event-id" | "--after-event-id" => {
                    let (slot, error) = if flag == "--history-event-id" {
                        (&mut history_event_id, "invalid --history-event-id")
                    } else {
                        (&mut after_event_id, "invalid --after-event-id")
                    };
                    let id = inline_id.map_or_else(|| value(args, &mut index), Ok)?;
                    if id.len() > MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES {
                        return Err(error);
                    }
                    *slot = Some(EventId::parse(id).map_err(|_| error)?);
                }
                "--after-record" => {
                    let sequence = value(args, &mut index)?
                        .parse::<u64>()
                        .map_err(|_| "invalid --after-record")?;
                    if !(2..=MAX_NOTIFICATION_OUTBOX_HISTORY_RECORDS).contains(&sequence) {
                        return Err("--after-record is outside the observation record bound");
                    }
                    after_record = Some(sequence);
                }
                "--max-entries" => {
                    max_entries = value(args, &mut index)?
                        .parse::<u32>()
                        .map_err(|_| "--max-entries must be an integer in 1..=256")?;
                    if max_entries == 0 || max_entries > MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32
                    {
                        return Err("--max-entries must be an integer in 1..=256");
                    }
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
        if admissions && !live {
            return Err("--admissions requires --live");
        }
        if filter.is_some() && !admissions {
            return Err("--filter requires --live --admissions");
        }
        if history.is_some() && history_event_id.is_some() {
            return Err("choose either --history or --history-event-id");
        }
        let historical = history.is_some() || history_event_id.is_some();
        if live && historical {
            return Err("notification history requires a stopped recorder");
        }
        if after_record.is_some() && (!historical || expected_head.is_none()) {
            return Err("--after-record requires a history query and both prior head fields");
        }
        if !live && after_event_id.is_some() {
            return Err("--after-event-id requires --live");
        }
        if !live && !historical && expected_head.is_some() {
            return Err("head pins require --live or a history query");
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
            admissions,
            filter,
            history,
            history_event_id,
            after_record,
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
    fn option_shaped_identifiers_are_explicit_values_and_never_select_a_mode()
    -> Result<(), &'static str> {
        let mut input = args(&[
            "--root",
            "/deploy",
            "--site-id=--json",
            "--history-event-id=--live",
        ]);
        let parsed = NotificationOutboxArgs::parse(&input)?;
        assert!(!parsed.live && !parsed.json);
        assert_eq!(parsed.site_id.as_deref(), Some("--json"));
        assert_eq!(
            parsed.history_event_id.as_ref().map(|id| id.as_str()),
            Some("--live")
        );
        input.extend(args(&["--history-event-id", "event:b"]));
        assert!(NotificationOutboxArgs::parse(&input).is_err());
        let root = ContentDigest::sha256(b"head").to_text();
        let live = NotificationOutboxArgs::parse(&args(&[
            "--root",
            "/deploy",
            "--live",
            "--after-event-id=--admissions",
            "--head-sequence",
            "3",
            "--head-root",
            &root,
        ]))?;
        assert!(live.live && !live.admissions);
        assert_eq!(
            live.after_event_id.as_ref().map(|id| id.as_str()),
            Some("--admissions")
        );
        for bad in [
            "--site-id=",
            "--history-event-id=",
            "--live=x",
            "--admissions=false",
        ] {
            let flags = args(&["--root", "/deploy", "--live", bad]);
            assert!(NotificationOutboxArgs::parse(&flags).is_err());
        }
        Ok(())
    }

    #[test]
    fn site_history_requires_an_explicit_mode_and_exclusive_stopped_custody() {
        let base = args(&["--root", "/deploy", "--site-id", "site:a", "--history"]);
        for flags in [
            vec![],
            vec!["unknown"],
            vec!["all", "--live"],
            vec!["all", "--admissions"],
            vec!["all", "--history", "all"],
            vec!["all", "--after-record", "2"],
            vec!["all", "--after-event-id", "event:a"],
            vec!["gaps-and-holds", "--history-event-id=event:a"],
        ] {
            let mut input = base.clone();
            input.extend(args(&flags));
            assert!(NotificationOutboxArgs::parse(&input).is_err(), "{flags:?}");
        }
        for mode in ["all", "gaps-and-holds"] {
            let mut input = base.clone();
            input.push(mode.to_owned());
            assert!(NotificationOutboxArgs::parse(&input).is_ok());
        }
    }

    #[test]
    fn stopped_event_history_cannot_mix_modes_or_resume_without_a_pin() {
        let mut base = args(&["--root", "/deploy", "--site-id", "site:one"]);
        let pin = ContentDigest::sha256(b"journal").to_text();
        let resume = args(&[
            "--after-record",
            "2",
            "--head-sequence",
            "4",
            "--head-root",
            &pin,
        ]);
        let mut invalid = base.clone();
        invalid.extend_from_slice(&resume);
        assert!(NotificationOutboxArgs::parse(&invalid).is_err());
        base.extend(args(&["--history-event-id", "event:door"]));
        for extra in [
            vec!["--live"],
            vec!["--admissions"],
            vec!["--after-record", "2"],
            vec!["--after-event-id", "event:b"],
            vec!["--history-event-id", "event:again"],
        ] {
            let mut invalid = base.clone();
            invalid.extend(args(&extra));
            assert!(NotificationOutboxArgs::parse(&invalid).is_err());
        }
        base.extend(resume);
        assert_eq!(
            NotificationOutboxArgs::parse(&base).map(|q| q.after_record),
            Ok(Some(2))
        );
        for bad in ["0", "1", "16385", "a"] {
            base[7] = bad.to_owned();
            assert!(NotificationOutboxArgs::parse(&base).is_err());
        }
    }

    #[test]
    fn admission_filters_require_a_single_explicit_live_selection() {
        use super::LiveAdmissionFilter;
        let live = args(&["--root", "/deploy", "--live", "--admissions", "--filter"]);
        for (label, expected) in [
            ("attention", LiveAdmissionFilter::Attention),
            ("unknown", LiveAdmissionFilter::Unknown),
            ("gaps-and-holds", LiveAdmissionFilter::GapsAndHolds),
        ] {
            let mut flags = live.clone();
            flags.push(label.to_owned());
            assert_eq!(
                NotificationOutboxArgs::parse(&flags).map(|q| q.filter),
                Ok(Some(expected))
            );
            flags.extend(args(&["--filter", label]));
            assert!(NotificationOutboxArgs::parse(&flags).is_err());
        }
        for invalid in [
            live,
            args(&[
                "--root",
                "/deploy",
                "--live",
                "--admissions",
                "--filter",
                "all",
            ]),
            args(&["--root", "/deploy", "--live", "--filter", "unknown"]),
            args(&[
                "--root",
                "/deploy",
                "--site-id",
                "site:x",
                "--filter",
                "attention",
            ]),
        ] {
            assert!(NotificationOutboxArgs::parse(&invalid).is_err());
        }
    }

    #[test]
    fn admission_counts_require_explicit_live_mode_and_exactly_one_flag() {
        let mut flags = args(&["--root", "/deploy", "--site-id", "site:x", "--admissions"]);
        assert!(NotificationOutboxArgs::parse(&flags).is_err());
        flags.push("--live".to_owned());
        assert!(NotificationOutboxArgs::parse(&flags).is_ok_and(|q| q.admissions));
        flags.push("--admissions".to_owned());
        assert!(NotificationOutboxArgs::parse(&flags).is_err());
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
