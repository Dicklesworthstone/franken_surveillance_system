#![forbid(unsafe_code)]
//! Approved retained class-selected zone derivation and exact cold source verification.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fss_cli::{ERR_CLI_MALFORMED_VALUE, ERR_CLI_RUNTIME_FAILURE, ExitIdentity};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, DigestAlgorithm, OperationId, PrincipalId};
use fss_reference::ingest::package_event::PackageTrackingConfig;
use fss_reference::ingest::package_zones::occupancy::PackageOccupancyReport;
use fss_reference::ingest::package_zones::{
    PackageZone, PackageZoneConfig, PackageZoneDwell, PackageZoneOperation, PackageZoneReport,
};
use fss_reference::retained_source::{
    ImmutableRetainedReadLimits, ImmutableRetainedSource, RetainedReadUsage,
};
use fss_reference::{ReferenceDeployment, ReplayCx, RetainedSource};

type Run<T> = Result<T, Box<dyn Error>>;
const HELP: &str = "fss-event package-zones analyze --root EXISTING_DIR --site SITE\n\
  --package-report sha256:RETAINED_DETECTION_REPORT --label EXACT_PACKAGE_LABEL\n\
  --zone NAME:X:Y:WIDTH:HEIGHT[:MARGIN] [--zone ...] --maximum-sample-gap-ns N\n\
  [--dwell-ns N --minimum-observations N] [--require-health-screening yes]\n\
  [--confirmation-hits N --maximum-missed-frames N --minimum-iou-ppm N]\n\
  [--retain sha256:EXACT_APPROVAL] [--principal ID]\n\
  [--max-read-bytes N --max-read-objects N] (unapproved previews only)\n\
fss-event package-zones read --root EXISTING_DIR --site SITE\n\
  --report-digest sha256:RETAINED_ZONE_REPORT [--principal ID]\n\
  [--max-read-bytes N --max-read-objects N]\n\
fss-event package-zones occupancy --root EXISTING_DIR --site SITE\n\
  --report-digest sha256:RETAINED_ZONE_REPORT [--principal ID]\n\
  [--max-read-bytes N --max-read-objects N]\n\
Occupancy returns every source frame and zone with confirmed class-selected counts,\n\
supporting track identities and explicit tentative, boundary, missing, privacy and health\n\
exclusions. It reopens retained custody and revalidates current source/privacy/deletion\n\
before return. Zero is no positive observation, never absence; null is an unavailable count.\n\
It neither re-runs inference nor retains a new report. Output is bounded to 4 MiB.\n\
Reads and unapproved previews use immutable retained custody while capture owns the writer.\n\
No publisher lock, recovery, initialization or effect reconciliation runs on these paths.\n\
One cumulative allowance includes final source, privacy, authority and payload checks:\n\
1 GiB and 1,000,000 payload read attempts by default, at most 4 GiB and 4,000,000 attempts.\n\
The 60-second deadline is cooperative; complete output is withheld on any final refusal.\n\
Approved retention keeps the exclusive publisher and its ordinary recovery contract.\n\
Analyze reopens fss-infer package-detect --retain yes custody and selects exactly one\n\
package vocabulary label. It does not run inference, decode media or use foreground tracks.\n\
The full output includes source frames, every track/zone/frame cell, actual assigned boxes\n\
in 1/256 pixels, per-sample confirmation, interruptions, observed transitions and sampled dwell.\n\
Clipped, masked, tentative and missing samples interrupt observation. Boundary samples\n\
preserve observed crossing endpoints but never count as inside dwell or a definite side.\n\
Dwell requires the retained import's explicit capture-time hints. Missing source bytes and\n\
unreliable frame-index timing cannot be replaced with receive time or assumed continuity.\n\
Preview first, inspect the complete report, then rerun with its exact approval_digest.\n\
Retention is root-last cognition and exact retries preserve the original commit. Read rebuilds\n\
the exact retained recipe with current source/privacy/deletion checks, without loose source,\n\
model or report files. It never repairs missing custody. A report is not a canonical event,\n\
calibrated class/presence assertion, continuous occupancy, absence proof or effect grant.\n\
At most 16 zones, 64 source frames and 8192 total track/zone/frame cells; complete overflow\n\
refuses. Output is complete JSON on stdout (maximum 16 MiB); no safety fields are truncated.\n\
The default v1 report leaves source health unassessed. --require-health-screening yes selects\n\
v2: only matching complete finite historical screens without findings can support observations.\n\
Unknown, incomplete and finding-bearing samples preserve boxes but interrupt dwell/crossings.\n\
This does not establish current camera health, continuous occupancy, physical cause or absence.\n";

enum Action {
    Analyze {
        package: ContentDigest,
        label: String,
        tracking: PackageTrackingConfig,
        config: PackageZoneConfig,
        approval: Option<ContentDigest>,
        screened: bool,
    },
    Read(ContentDigest),
    Occupancy(ContentDigest),
}
impl Action {
    fn requires_publisher(&self) -> bool {
        matches!(
            self,
            Self::Analyze {
                approval: Some(_),
                ..
            }
        )
    }
}
struct Options {
    root: PathBuf,
    site: String,
    principal: String,
    action: Action,
    read_limits: ImmutableRetainedReadLimits,
}
fn text<'a>(values: &'a BTreeMap<String, OsString>, key: &str) -> Result<&'a str, String> {
    values
        .get(key)
        .ok_or_else(|| format!("required option {key}"))?
        .to_str()
        .ok_or_else(|| format!("{key} requires UTF-8"))
}
fn digest(value: &str) -> Result<ContentDigest, String> {
    let value = ContentDigest::parse(value).map_err(|_| "invalid content digest")?;
    if value.algorithm() != DigestAlgorithm::Sha256 || value.bytes() == [0; 32] {
        return Err("nonzero SHA-256 required".into());
    }
    Ok(value)
}
fn integer(value: &str) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("unsigned decimal required".into());
    }
    value.parse().map_err(|_| "integer overflow".into())
}
fn number(values: &BTreeMap<String, OsString>, key: &str, default: u64) -> Result<u64, String> {
    values
        .get(key)
        .map_or(Ok(default), |_| integer(text(values, key)?))
}
fn zone(value: &str) -> Result<PackageZone, String> {
    let fields: Vec<_> = value.split(':').collect();
    if !(5..=6).contains(&fields.len()) {
        return Err("zone requires NAME:X:Y:WIDTH:HEIGHT[:MARGIN]".into());
    }
    let mut numbers = [0_u32; 5];
    for (index, value) in fields[1..].iter().enumerate() {
        numbers[index] = u32::try_from(integer(value)?).map_err(|_| "zone coordinate overflow")?;
    }
    Ok(PackageZone {
        id: fields[0].to_owned(),
        x: numbers[0],
        y: numbers[1],
        width: numbers[2],
        height: numbers[3],
        margin: numbers[4],
    })
}
fn parse(args: &[OsString]) -> Result<Options, String> {
    if args.len() > 65 || args.iter().any(|arg| arg.as_encoded_bytes().len() > 4096) {
        return Err("argument bounds exceeded".into());
    }
    let action_name = args
        .first()
        .and_then(|arg| arg.to_str())
        .ok_or("expected package-zones action")?;
    let analyze = match action_name {
        "analyze" => true,
        "read" | "occupancy" => false,
        _ => return Err("expected package-zones analyze, read or occupancy".into()),
    };
    let mut values = BTreeMap::new();
    let mut zones = Vec::new();
    for pair in args[1..].chunks(2) {
        let key = pair[0].to_str().ok_or("option names require UTF-8")?;
        let common = [
            "--root",
            "--site",
            "--principal",
            "--max-read-bytes",
            "--max-read-objects",
        ];
        let analysis = [
            "--package-report",
            "--label",
            "--zone",
            "--maximum-sample-gap-ns",
            "--dwell-ns",
            "--minimum-observations",
            "--confirmation-hits",
            "--maximum-missed-frames",
            "--minimum-iou-ppm",
            "--retain",
            "--require-health-screening",
        ];
        if !common.contains(&key)
            && !(analyze && analysis.contains(&key))
            && !(key == "--report-digest" && !analyze)
        {
            return Err(format!("unknown or inapplicable option {key}"));
        }
        let value = pair
            .get(1)
            .filter(|v| !v.is_empty() && !v.to_str().is_some_and(|s| s.starts_with("--")))
            .ok_or_else(|| format!("missing value for {key}"))?;
        if key == "--zone" {
            if zones.len() == 16 {
                return Err("zone count exceeds 16".into());
            }
            zones.push(zone(value.to_str().ok_or("zone requires UTF-8")?)?);
        } else if values.insert(key.to_owned(), value.clone()).is_some() {
            return Err(format!("duplicate {key}"));
        }
    }
    let root = PathBuf::from(values.get("--root").ok_or("required option --root")?);
    if !root.is_absolute() {
        return Err("--root must be absolute".into());
    }
    let site = text(&values, "--site")?.to_owned();
    fss_reference::reference_deployment::validate_site_lineage(&site)
        .map_err(|_| "invalid site lineage")?;
    let principal = values
        .get("--principal")
        .map_or(Ok("principal:local-operator"), |v| {
            v.to_str().ok_or("principal requires UTF-8")
        })?
        .to_owned();
    if site.len() > 256 || principal.len() > 128 {
        return Err("site or principal exceeds bound".into());
    }
    PrincipalId::parse(&principal).map_err(|_| "invalid principal ID")?;
    let action = if analyze {
        let label = text(&values, "--label")?.to_owned();
        if label.is_empty() || label.len() > 512 || zones.is_empty() {
            return Err("bounded exact label and at least one zone required".into());
        }
        let dwell = if values.contains_key("--dwell-ns") {
            Some(PackageZoneDwell {
                minimum_duration_ns: integer(text(&values, "--dwell-ns")?)?,
                minimum_observations: usize::try_from(number(
                    &values,
                    "--minimum-observations",
                    2,
                )?)
                .map_err(|_| "observation count overflow")?,
            })
        } else {
            if values.contains_key("--minimum-observations") {
                return Err("--minimum-observations requires --dwell-ns".into());
            }
            None
        };
        let u32_number = |key, default| -> Result<u32, String> {
            u32::try_from(number(&values, key, default)?).map_err(|_| format!("{key} overflow"))
        };
        let screened = if values.contains_key("--require-health-screening") {
            if text(&values, "--require-health-screening")? != "yes" {
                return Err("--require-health-screening accepts exactly yes".into());
            }
            true
        } else {
            false
        };
        Action::Analyze {
            screened,
            package: digest(text(&values, "--package-report")?)?,
            label,
            tracking: PackageTrackingConfig {
                confirmation_hits: u32_number("--confirmation-hits", 2)?,
                maximum_missed_frames: u32_number("--maximum-missed-frames", 1)?,
                minimum_iou_ppm: u32_number("--minimum-iou-ppm", 100_000)?,
            },
            config: PackageZoneConfig {
                maximum_sample_gap_ns: integer(text(&values, "--maximum-sample-gap-ns")?)?,
                dwell,
                zones,
            },
            approval: values
                .get("--retain")
                .map(|_| digest(text(&values, "--retain")?))
                .transpose()?,
        }
    } else if action_name == "occupancy" {
        Action::Occupancy(digest(text(&values, "--report-digest")?)?)
    } else {
        Action::Read(digest(text(&values, "--report-digest")?)?)
    };
    if action.requires_publisher()
        && (values.contains_key("--max-read-bytes") || values.contains_key("--max-read-objects"))
    {
        return Err("immutable read allowances cannot accompany --retain".into());
    }
    let read_limits = super::retained_read::parse_limits(&values)?;
    Ok(Options {
        root,
        site,
        principal,
        action,
        read_limits,
    })
}
fn run(options: Options) -> Run<String> {
    let publishing = options.action.requires_publisher();
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:package-zones-cli".into(),
        operation_id: OperationId::parse("operation:package-zones-cli")?,
        principal: options.principal.clone(),
        capabilities: if publishing {
            vec!["ADP-REPLAY-001".into()]
        } else {
            vec!["ADP-REPLAY-001".into(), "CAP-READ-MEDIA-001".into()]
        },
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(if publishing {
                512 * 1024 * 1024
            } else {
                options.read_limits.max_read_bytes as u64
            })
            .storage_operations(if publishing {
                65_536
            } else {
                options.read_limits.max_read_objects as u64
            })
            .build()?,
        privacy_scope: "privacy:current-deployment-policy".into(),
        retention_scope: "retention:approved-derived-report".into(),
        anchor_universe: ContentDigest::sha256(options.site.as_bytes()),
        generation: 1,
    })?;
    if !publishing {
        if !std::fs::symlink_metadata(&options.root)?
            .file_type()
            .is_dir()
        {
            return Err("existing non-symlink deployment required".into());
        }
        let root = std::fs::canonicalize(&options.root)?;
        let cx = ReplayCx::from_context_authority_read_only(&authority, root.clone())?;
        let deadline = super::retained_read::ReadDeadline::start(super::retained_read::DEADLINE);
        let cancelled = || deadline.stopped();
        let result = run_immutable_with(&options, &root, &cx, &cancelled).and_then(|report| {
            deadline.admit_delivery()?;
            Ok(report)
        });
        cx.drain_and_finalize();
        return deadline.finish(result).map(|(json, _)| json);
    }
    let root = super::replay::preflight(&options.root, &options.site, &authority)?;
    let cx = ReplayCx::from_context_authority(&authority, root.clone())?;
    let result = (|| -> Run<String> {
        let mut deployment = ReferenceDeployment::open(&root, &options.site, &cx)?;
        let (report, operation) = match options.action {
            Action::Occupancy(digest) => {
                return Ok(PackageOccupancyReport::open(&deployment, digest, &cx)?
                    .to_json()
                    .to_owned());
            }
            Action::Read(digest) => (
                PackageZoneReport::open(&deployment, digest, &cx)?,
                PackageZoneOperation::ReadVerified,
            ),
            Action::Analyze {
                package,
                label,
                tracking,
                config,
                approval,
                screened,
            } => {
                let mut report = if screened {
                    PackageZoneReport::analyze_screened(
                        &deployment, package, &label, tracking, config,
                        fss_reference::ingest::historical_health::exposure::HealthExposureLimits::default(),
                        &cx,
                    )?
                } else {
                    PackageZoneReport::analyze(&deployment, package, &label, tracking, config, &cx)?
                };
                report.admit_retention_json()?;
                let operation = match approval {
                    None => PackageZoneOperation::Analyzed,
                    Some(approval) => {
                        if report.retain(&mut deployment, approval, &cx)? {
                            PackageZoneOperation::AlreadyRetained
                        } else {
                            PackageZoneOperation::Retained
                        }
                    }
                };
                (report, operation)
            }
        };
        Ok(report.to_json(operation)?)
    })();
    cx.drain_and_finalize();
    result
}

fn run_immutable_with(
    options: &Options,
    root: &Path,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Run<(String, RetainedReadUsage)> {
    if options.action.requires_publisher() {
        return Err("immutable package zones require a read or unapproved preview".into());
    }
    let source =
        ImmutableRetainedSource::open_cancellable(root, options.read_limits, cx, cancelled)?;
    if source.site_lineage() != options.site {
        return Err("retained package-zone site lineage mismatch".into());
    }
    let json = match &options.action {
        Action::Occupancy(digest) => {
            // This native owner renders and revalidates the exact retained zone report,
            // sharing the same source, health and immutable-read allowances.
            PackageOccupancyReport::open(&source, *digest, cx)?
                .to_json()
                .to_owned()
        }
        action => {
            let (mut report, operation) = match action {
                Action::Read(digest) => (
                    PackageZoneReport::open(&source, *digest, cx)?,
                    PackageZoneOperation::ReadVerified,
                ),
                Action::Analyze {
                    package,
                    label,
                    tracking,
                    config,
                    screened,
                    ..
                } => {
                    let report = if *screened {
                        PackageZoneReport::analyze_screened(
                            &source, *package, label, *tracking, config.clone(),
                            fss_reference::ingest::historical_health::exposure::HealthExposureLimits::default(),
                            cx,
                        )?
                    } else {
                        PackageZoneReport::analyze(
                            &source,
                            *package,
                            label,
                            *tracking,
                            config.clone(),
                            cx,
                        )?
                    };
                    report.admit_retention_json()?;
                    (report, PackageZoneOperation::Analyzed)
                }
                Action::Occupancy(_) => return Err("invalid package-zone read routing".into()),
            };
            // Admit the complete projection before final source verification. Screened
            // revalidation adds catalog/trace work to this operation's cost receipt, so
            // render again afterwards rather than returning the earlier counters.
            report.to_json(operation)?;
            cx.checkpoint("package_zones_preview:source_revalidation")?;
            report.revalidate(&source, cx)?;
            report.to_json(operation)?
        }
    };
    // The complete report is still private. Quiet samples and health-excluded findings
    // must retain the same final metadata, source, publication and authority guarantees.
    cx.checkpoint("package_zones_preview:delivery")?;
    source.revalidate_snapshot_metadata()?;
    source.revalidate()?;
    Ok((json, source.usage()))
}
pub(super) fn main(args: &[OsString]) -> ExitCode {
    if args.is_empty() || args.iter().any(|v| v == "--help" || v == "help") {
        return match super::replay::emit(&mut io::stdout().lock(), HELP.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        };
    }
    let options = match parse(args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{ERR_CLI_MALFORMED_VALUE}: {error}; use fss-event package-zones --help");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    match run(options).and_then(|output| {
        super::replay::emit(&mut io::stdout().lock(), output.as_bytes())?;
        Ok(())
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{ERR_CLI_RUNTIME_FAILURE}: {error}");
            eprintln!(
                "A previously committed exact retention remains durable; no event or effect is authorized."
            );
            ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
        }
    }
}

#[cfg(test)]
#[path = "package_zones/immutable_tests.rs"]
mod immutable_tests;

#[cfg(test)]
mod occupancy_tests {
    use super::*;

    fn arguments() -> Vec<OsString> {
        [
            "occupancy",
            "--root",
            "/tmp/occupancy-parse-only",
            "--site",
            "site:occupancy-cli",
            "--report-digest",
            &ContentDigest::sha256(b"retained zone report").to_text(),
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn occupancy_selects_only_the_exact_retained_report() -> Result<(), String> {
        let options = parse(&arguments())?;
        assert!(
            matches!(options.action, Action::Occupancy(d) if d == ContentDigest::sha256(b"retained zone report"))
        );
        Ok(())
    }

    #[test]
    fn occupancy_refuses_derivation_retention_and_duplicate_overrides() {
        for (key, value) in [
            ("--label", "person"),
            ("--zone", "register:0:0:1:1"),
            ("--require-health-screening", "yes"),
            ("--retain", "sha256:ignored"),
            ("--confirmation-hits", "1"),
            ("--report-digest", "sha256:ignored"),
        ] {
            let mut args = arguments();
            args.extend([key.into(), value.into()]);
            assert!(parse(&args).is_err(), "{key}");
        }
    }

    #[test]
    fn occupancy_refuses_missing_zero_foreign_and_unbounded_input() {
        let mut args = arguments();
        args.pop();
        assert!(parse(&args).is_err());
        args.push(format!("sha256:{}", "00".repeat(32)).into());
        assert!(parse(&args).is_err());
        args[6] = "foreign-private-file-path".into();
        assert!(parse(&args).is_err());
        args[6] = "x".repeat(4097).into();
        assert!(parse(&args).is_err());
    }
}
