#![forbid(unsafe_code)]
//! Exact operator arguments for previewing and releasing one terminal incident's pins.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, EventId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    Preview,
    Release,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Options {
    pub(super) action: Action,
    pub(super) manifest: PathBuf,
    pub(super) root: Option<PathBuf>,
    pub(super) event_id: EventId,
    pub(super) approval: Option<ContentDigest>,
    pub(super) json: bool,
}

impl Options {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        let action = match args.first().map(String::as_str) {
            Some("preview") => Action::Preview,
            Some("release") => Action::Release,
            _ => return Err("event-holds requires preview or release"),
        };
        let mut manifest = None;
        let mut root = None;
        let mut event_id = None;
        let mut approval = None;
        let mut json = false;
        let mut seen = BTreeSet::new();
        let mut index = 1;
        while index < args.len() {
            let flag = args[index].as_str();
            if !seen.insert(flag) {
                return Err("duplicate event-holds option");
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
                "--approve" => {
                    let digest = ContentDigest::parse(value(args, &mut index)?)
                        .map_err(|_| "invalid --approve digest")?;
                    if digest.algorithm() != DigestAlgorithm::Sha256
                        || digest.is_laboratory()
                        || digest.bytes() == [0; 32]
                    {
                        return Err("--approve requires a nonzero canonical SHA-256 digest");
                    }
                    approval = Some(digest);
                }
                "--json" => json = true,
                _ => return Err("unknown event-holds option"),
            }
            index += 1;
        }
        if action == Action::Release && approval.is_none() {
            return Err("release requires --approve from an exact current preview");
        }
        if action == Action::Preview && approval.is_some() {
            return Err("--approve is accepted only with release");
        }
        Ok(Self {
            action,
            manifest: manifest.ok_or("--manifest is required")?,
            root,
            event_id: event_id.ok_or("--event-id is required")?,
            approval,
            json,
        })
    }
}

fn value<'a>(args: &'a [String], index: &mut usize) -> Result<&'a str, &'static str> {
    *index += 1;
    let value = args.get(*index).ok_or("missing event-holds option value")?;
    if value.is_empty() || value.starts_with("--") {
        return Err("missing event-holds option value");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn preview_and_approved_release_are_distinct() -> Result<(), &'static str> {
        let preview = Options::parse(&words(&[
            "preview",
            "--manifest",
            "site.json",
            "--event-id",
            "event:gate",
            "--json",
        ]))?;
        assert_eq!(preview.action, Action::Preview);
        assert!(preview.approval.is_none());
        assert!(preview.json);
        let digest = ContentDigest::sha256(b"exact approved closure").to_text();
        let release = Options::parse(&words(&[
            "release",
            "--manifest",
            "site.json",
            "--root",
            "/deployment",
            "--event-id",
            "event:gate",
            "--approve",
            &digest,
        ]))?;
        assert_eq!(release.action, Action::Release);
        assert_eq!(release.approval.map(|value| value.to_text()), Some(digest));
        assert_eq!(release.root, Some(PathBuf::from("/deployment")));
        Ok(())
    }

    #[test]
    fn missing_ambiguous_or_misapplied_approval_is_refused_before_storage_open() {
        let digest = ContentDigest::sha256(b"approval").to_text();
        for input in [
            words(&[
                "release",
                "--manifest",
                "site.json",
                "--event-id",
                "event:gate",
            ]),
            words(&[
                "preview",
                "--manifest",
                "site.json",
                "--event-id",
                "event:gate",
                "--approve",
                &digest,
            ]),
            words(&[
                "release",
                "--manifest",
                "site.json",
                "--event-id",
                "event:gate",
                "--approve",
                &digest,
                "--approve",
                &digest,
            ]),
            words(&[
                "release",
                "--manifest",
                "site.json",
                "--event-id",
                "event:gate",
                "--approve",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ]),
            words(&["preview", "--manifest", "--event-id", "event:gate"]),
            words(&[
                "preview",
                "--manifest",
                "site.json",
                "--event-id",
                "event:bad/identity",
            ]),
            words(&[
                "preview",
                "--manifest",
                "site.json",
                "--event-id",
                "event:gate",
                "--token=secret",
            ]),
        ] {
            assert!(Options::parse(&input).is_err());
        }
    }
}
