#![forbid(unsafe_code)]
//! Explicit, non-ambiguous arguments for native lifecycle review.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, EventId};
use fss_reference::event_review::ReviewDisposition;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    Show,
    Preview,
    Commit,
}

#[derive(Debug)]
pub(super) struct Options {
    pub(super) action: Action,
    pub(super) manifest: PathBuf,
    pub(super) root: Option<PathBuf>,
    pub(super) event: EventId,
    pub(super) expected: Option<ContentDigest>,
    pub(super) disposition: Option<ReviewDisposition>,
    pub(super) reason_file: Option<PathBuf>,
    pub(super) approval: Option<ContentDigest>,
    pub(super) json: bool,
}

impl Options {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        if args.len() > 24 || args.iter().any(|arg| arg.len() > 4096) {
            return Err("event-review arguments exceed their bound");
        }
        let action = match args.first().map(String::as_str) {
            Some("show") => Action::Show,
            Some("preview") => Action::Preview,
            Some("commit") => Action::Commit,
            _ => return Err("event-review requires show, preview or commit"),
        };
        let (
            mut manifest,
            mut root,
            mut event,
            mut expected,
            mut disposition,
            mut reason_file,
            mut approval,
        ) = (None, None, None, None, None, None, None);
        let mut json = false;
        let mut seen = BTreeSet::new();
        let mut index = 1;
        while index < args.len() {
            let flag = args[index].as_str();
            if !seen.insert(flag) {
                return Err("duplicate event-review option");
            }
            match flag {
                "--manifest" => manifest = Some(PathBuf::from(value(args, &mut index)?)),
                "--root" => root = Some(PathBuf::from(value(args, &mut index)?)),
                "--event-id" => {
                    event = Some(
                        EventId::parse(value(args, &mut index)?)
                            .map_err(|_| "invalid --event-id")?,
                    )
                }
                "--expected-revision" => expected = Some(digest(value(args, &mut index)?)?),
                "--disposition" => {
                    disposition = Some(
                        ReviewDisposition::parse(value(args, &mut index)?)
                            .map_err(|_| "--disposition requires investigate, resolve or reject")?,
                    )
                }
                "--reason-file" => reason_file = Some(PathBuf::from(value(args, &mut index)?)),
                "--approve" => approval = Some(digest(value(args, &mut index)?)?),
                "--json" => json = true,
                _ => return Err("unknown event-review option"),
            }
            index += 1;
        }
        if action == Action::Show {
            if expected.is_some()
                || disposition.is_some()
                || reason_file.is_some()
                || approval.is_some()
            {
                return Err("show does not accept review or approval options");
            }
        } else if expected.is_none() || disposition.is_none() || reason_file.is_none() {
            return Err(
                "preview and commit require --expected-revision, --disposition and --reason-file",
            );
        }
        if (action == Action::Commit) != approval.is_some() {
            return Err(
                "commit requires --approve from its exact preview; other actions refuse it",
            );
        }
        Ok(Self {
            action,
            manifest: manifest.ok_or("--manifest is required")?,
            root,
            event: event.ok_or("--event-id is required")?,
            expected,
            disposition,
            reason_file,
            approval,
            json,
        })
    }
}

fn value<'a>(args: &'a [String], index: &mut usize) -> Result<&'a str, &'static str> {
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .ok_or("missing event-review option value")
}

fn digest(value: &str) -> Result<ContentDigest, &'static str> {
    let digest = ContentDigest::parse(value).map_err(|_| "invalid event-review digest")?;
    if digest.algorithm() != DigestAlgorithm::Sha256
        || digest.is_laboratory()
        || digest.bytes() == [0; 32]
    {
        return Err("event-review requires nonzero canonical SHA-256 digests");
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn write_requires_explicit_revision_reason_disposition_and_approval() -> Result<(), &'static str>
    {
        let revision = ContentDigest::sha256(b"reviewed event").to_text();
        let approval = ContentDigest::sha256(b"approved review").to_text();
        let input = words(&[
            "preview",
            "--manifest",
            "site.json",
            "--event-id",
            "event:gate",
            "--expected-revision",
            &revision,
            "--disposition",
            "resolve",
            "--reason-file",
            "reason.txt",
            "--json",
        ]);
        assert_eq!(Options::parse(&input)?.action, Action::Preview);
        let mut commit = input.clone();
        commit[0] = "commit".to_owned();
        assert!(Options::parse(&commit).is_err());
        commit.extend(words(&["--approve", &approval]));
        assert_eq!(Options::parse(&commit)?.action, Action::Commit);
        for flag in ["--expected-revision", "--disposition", "--reason-file"] {
            let mut incomplete = commit.clone();
            let index = incomplete
                .iter()
                .position(|arg| arg == flag)
                .ok_or("missing fixture option")?;
            incomplete.drain(index..index + 2);
            assert!(Options::parse(&incomplete).is_err());
        }
        Ok(())
    }

    #[test]
    fn show_and_preview_refuse_mutation_flags_duplicates_unknowns_and_ambient_latest() {
        let base = words(&[
            "show",
            "--manifest",
            "site.json",
            "--event-id",
            "event:gate",
        ]);
        assert!(Options::parse(&base).is_ok());
        for extra in [
            vec!["--json", "--json"],
            vec!["--expected-revision", "latest"],
            vec!["--reason", "trust me"],
            vec!["--approve", "latest"],
            vec!["--token=secret"],
            vec!["--event-id", "event:other"],
        ] {
            let mut args = base.clone();
            args.extend(words(&extra));
            assert!(Options::parse(&args).is_err());
        }
    }
}
