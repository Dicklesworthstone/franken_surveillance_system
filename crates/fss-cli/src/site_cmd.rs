#![forbid(unsafe_code)]
//! Site onboarding: inventory, recorded observations, capture plans and approved native probes.
//!
//! Host inputs are explicitly named manifests, receipts and recorded protocol evidence.
//! UniFi planning reads exact protected exports and checks existing output parents.
//! Planning never reads credential files, contacts cameras, or inspects rights stores.
//! The pure compiler owns plan semantics; this module owns bounded CLI/file presentation.
//! An exactly approved probe delegates network/credential ownership to `site_probe`.

use std::collections::BTreeMap;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fss_core::json_input::MAX_INPUT_BYTES;
use fss_core::{ContentDigest, PrincipalId};
use fss_daemon::{
    DaemonError, DaemonStartConfig, DaemonSupervisor, SITE_MANIFEST_V2_SCHEMA, SensorHealthPolicy,
    SiteManifest as DaemonSiteManifest, query_camera_health, query_live_daemon_status,
    render_camera_health, render_live_status_json, render_live_status_text,
    render_stop_accepted_json, request_live_daemon_stop,
};
use fss_reference::site::clock_evidence::{
    DEFAULT_MAX_CLOCK_UNCERTAINTY_NS, SITE_CLOCK_ADMISSION_DOMAIN, SiteClockAdmissionReport,
    evaluate_site_clock_admission, parse_vendor_clock_claims,
};
use fss_reference::site::payment_zone::{
    SitePaymentAdmissionReport, evaluate_site_payment_admission, parse_payment_zone_attestations,
};
use fss_reference::site::recorder_retrieval::{
    AdmittedRecorderRetrieval, evaluate_site_recorder_retrieval_admission,
    parse_recorder_window_request_json,
};
use fss_reference::site::rights_lease::{
    RightsUseContext, SiteRightsAdmissionReport, evaluate_site_rights_admission,
    parse_rights_verdict_leases, parse_rights_verifying_keyring,
};
use fss_reference::site::{MAX_SITE_SOURCES, SiteManifest, parse_manifest};

use crate::agent_json::{array, object, string};
use crate::error::{CliError, ExitIdentity};
use crate::orient_cmd::{collect_options_with_repeatable, take};
use crate::site_plan::{SitePlanOptions, compile, compile_selected};
use crate::site_probe::{SiteProbeOptions, execute_probe, parse_probe_args};
use crate::token::ArgToken;

/// Schema of the bounded, non-disclosing manifest validation summary.
pub const SITE_VALIDATION_SCHEMA: &str = "fss.site_validation.v1";
const SITE_VALIDATION_V2_SCHEMA: &str = "fss.site_validation.v2";
/// Schema of the bounded, non-disclosing payment-zone floor admission summary (`VIT-011`).
pub const SITE_PAYMENT_ADMISSION_SCHEMA: &str = "fss.site_payment_admission.v1";
/// Schema of the bounded, non-disclosing FLDT rights verdict lease admission summary (`VIT-010`).
pub const SITE_RIGHTS_ADMISSION_SCHEMA: &str = "fss.site_rights_admission.v1";
/// Schema of the bounded, non-disclosing site clock-witness admission summary (`VIT-019`).
pub const SITE_CLOCK_ADMISSION_SCHEMA: &str = SITE_CLOCK_ADMISSION_DOMAIN;
/// Schema of the bounded, non-disclosing recorder-of-record window retrieval admission summary (`VIT-022`).
pub const SITE_RETRIEVAL_ADMISSION_SCHEMA: &str = "fss.site_retrieval_admission.v1";
/// Complete site command output ceiling; results are refused rather than truncated.
pub const MAX_SITE_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_INPUT_OPERATIONS: usize = 1024;
const INPUT_ERROR: &str = "ERR-SITE-INPUT-001";
const OUTPUT_ERROR: &str = "ERR-SITE-OUTPUT-BOUND-001";

/// Parsed options for `fss site run`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteRunArgs {
    /// Path to the secret-free daemon site manifest (`site.json`).
    pub manifest: PathBuf,
    /// Optional deployment root directory overriding `manifest.deployment_root`.
    pub root: Option<PathBuf>,
    /// Optional `fss-vault` directory for scoped camera credential resolution at startup.
    pub vault_dir: Option<PathBuf>,
    /// Optional owner-only (`0600`) passphrase file unlocking `vault_dir` once during startup.
    pub passphrase_file: Option<PathBuf>,
    /// Optional bounded supervision tick count for finite / CI runs.
    pub once_ticks: Option<u64>,
    /// Inter-tick poll interval in milliseconds (default `50`).
    pub tick_ms: u64,
    /// Optional fixed visual-degradation policy; clear measurements never certify coverage.
    pub sensor_health_policy: Option<SensorHealthPolicy>,
    /// Emit structured JSON output instead of human-readable text.
    pub json: bool,
}

/// Parsed options for `fss site status`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteStatusArgs {
    /// Optional camera for a source-specific acquisition and visual-health assessment.
    pub camera: Option<String>,
    /// Deployment root directory containing `<root>/run/daemon.sock`.
    pub root: PathBuf,
    /// Optional explicit site identifier override.
    pub site_id: Option<String>,
    /// Emit structured JSON output instead of human-readable text.
    pub json: bool,
}

/// Parsed options for `fss site stop`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteStopArgs {
    /// Deployment root directory containing `<root>/run/daemon.sock`.
    pub root: PathBuf,
    /// Optional explicit site identifier override.
    pub site_id: Option<String>,
    /// Emit structured JSON output instead of human-readable text.
    pub json: bool,
}

/// Operator-only site commands. Onboarding variants never grant capture authority; `run`/`status`/`stop`
/// operate the local always-on `fss-daemon` supervisor over owner-owned roots and `fss-ipc` UDS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SiteCommand {
    /// Measure a supplied native DESCRIBE response and RTPdump into a probe receipt.
    ProbeFile(Box<crate::site_probe_cmd::ProbeFileArgs>),
    /// Inspect or approve one bounded native RTSP observation, without recording.
    Probe {
        /// Exact site inventory to read before approval revalidation.
        manifest: PathBuf,
        /// Exact selected source, protocol, observation budget and approval.
        options: SiteProbeOptions,
    },
    /// Parse one manifest and return its canonical identity and bounded source inventory.
    Validate {
        /// The only file the validation request may read.
        manifest: PathBuf,
    },
    /// Compile one complete set of native capture plans, atomically.
    Plan {
        /// Exact manifest file to read.
        manifest: PathBuf,
        /// Exact file containing the complete array of supplied probe receipts.
        probes: PathBuf,
        /// Optional exact bindings for protected UniFi exports and rendition selection.
        unifi_bindings: Option<PathBuf>,
        /// Optional exact historical ONVIF handoffs and independently pinned RTSP scope.
        onvif_bindings: Option<PathBuf>,
        /// Explicit source subset, or the complete manifest inventory when omitted.
        source_ids: Option<Vec<String>>,
        /// Explicit identity epoch, output destinations, principal and picture budget.
        options: SitePlanOptions,
    },
    /// Verify source-side payment-zone mask attestations against the manifest (`VIT-011`).
    PaymentCheck {
        /// Exact manifest file to read.
        manifest: PathBuf,
        /// Exact file containing the bounded JSON array of payment-zone attestations.
        attestations: PathBuf,
        /// Explicit caller-supplied UTC Unix nanoseconds for expiry checks.
        now_unix_ns: u64,
        /// Explicit source subset, or the complete manifest inventory when omitted.
        source_ids: Option<Vec<String>>,
    },
    /// Verify Ed25519-signed FLDT `FootageRightsProfile` verdict leases against the manifest (`VIT-010`).
    RightsCheck {
        /// Exact manifest file to read.
        manifest: PathBuf,
        /// Exact file containing the bounded JSON array of signed FLDT verdict leases.
        leases: PathBuf,
        /// Exact file containing the trusted Ed25519 verifying keyring (public keys only).
        keyring: PathBuf,
        /// Explicit caller-supplied UTC Unix nanoseconds for validity/expiry checks.
        now_unix_ns: u64,
        /// Explicit requested capability use contexts (non-empty, non-transitive).
        contexts: Vec<RightsUseContext>,
        /// Explicit source subset, or the complete manifest inventory when omitted.
        source_ids: Option<Vec<String>>,
        /// Optional evidence-object digest to bind with `policy_epoch` and `decision_key`.
        evidence_digest: Option<ContentDigest>,
    },
    /// Verify node-owned clock witnesses on probe receipts and compare optional vendor clock claims (`VIT-019`).
    ClockCheck {
        /// Exact manifest file to read.
        manifest: PathBuf,
        /// Exact file containing the complete array of supplied probe receipts.
        probes: PathBuf,
        /// Optional file containing separate unverified camera/NVR clock claims.
        vendor_claims: Option<PathBuf>,
        /// Maximum permitted NTP witness uncertainty in nanoseconds (default 2_000_000_000 ns).
        max_uncertainty_ns: u64,
        /// Explicit source subset, or the complete manifest inventory when omitted.
        source_ids: Option<Vec<String>>,
    },
    /// Verify a `VIT-022` read-only recorder-of-record window retrieval request against manifest,
    /// `VIT-010` signed FLDT rights leases, and `VIT-011` payment-zone floor without network I/O.
    RetrievalCheck {
        /// Exact manifest file to read.
        manifest: PathBuf,
        /// Exact file containing the bounded JSON `RecorderWindowRequest`.
        request: PathBuf,
        /// Exact file containing the bounded JSON array of signed FLDT verdict leases.
        leases: PathBuf,
        /// Exact file containing the trusted Ed25519 verifying keyring (public keys only).
        keyring: PathBuf,
        /// Optional file containing the bounded JSON array of payment-zone attestations.
        attestations: Option<PathBuf>,
        /// Explicit caller-supplied UTC Unix nanoseconds for lease & attestation expiry checks.
        now_unix_ns: u64,
    },
    /// Run the always-on Asupersync-owned `fss-daemon` supervising all cameras in `site.json`.
    Run(Box<SiteRunArgs>),
    /// Query live daemon status over the local `fss-ipc` Unix domain socket.
    Status(SiteStatusArgs),
    /// Request graceful `request -> drain -> finalize` shutdown over `fss-ipc`.
    Stop(SiteStopArgs),
}

impl SiteCommand {
    /// Returns true if JSON output is requested for this site subcommand.
    #[must_use]
    pub const fn is_json(&self) -> bool {
        match self {
            Self::ProbeFile(_)
            | Self::Probe { .. }
            | Self::Validate { .. }
            | Self::Plan { .. }
            | Self::PaymentCheck { .. }
            | Self::RightsCheck { .. }
            | Self::ClockCheck { .. }
            | Self::RetrievalCheck { .. } => true,
            Self::Run(args) => args.json,
            Self::Status(args) => args.json,
            Self::Stop(args) => args.json,
        }
    }
}

/// Parse site validation, recorded/native probing, planning, or daemon control with exact exhaustion.
pub fn parse_site_args(tokens: &[ArgToken]) -> Result<SiteCommand, CliError> {
    let action = tokens.get(1).ok_or_else(|| CliError::MissingValue {
        option: "site".to_owned(),
        command: Some("site".to_owned()),
        expected: "validate, plan, probe, probe-file, check-payment, check-rights, check-clock, check-retrieval, run, status or stop"
            .to_owned(),
    })?;
    if action.as_str() == "run" {
        return parse_site_run_args(tokens).map(|a| SiteCommand::Run(Box::new(a)));
    }
    if action.as_str() == "status" {
        return parse_site_root_args("site status", tokens).map(|(root, site_id, camera, json)| {
            SiteCommand::Status(SiteStatusArgs {
                camera,
                root,
                site_id,
                json,
            })
        });
    }
    if action.as_str() == "stop" {
        return parse_site_root_args("site stop", tokens).map(|(root, site_id, _, json)| {
            SiteCommand::Stop(SiteStopArgs {
                root,
                site_id,
                json,
            })
        });
    }
    if action.as_str() == "probe" {
        let (manifest, options) = parse_probe_args(tokens)?;
        return Ok(SiteCommand::Probe { manifest, options });
    }
    if action.as_str() == "probe-file" {
        return crate::site_probe_cmd::parse(tokens)
            .map(|args| SiteCommand::ProbeFile(Box::new(args)));
    }
    let command = match action.as_str() {
        "validate" => "site validate",
        "plan" => "site plan",
        "check-payment" => "site check-payment",
        "check-rights" => "site check-rights",
        "check-clock" => "site check-clock",
        "check-retrieval" => "site check-retrieval",
        _ => {
            return Err(CliError::UnknownCommand {
                command: "site: unsupported subcommand".to_owned(),
                context: Some("site".to_owned()),
                index: action.index,
            });
        }
    };
    let allowed: &[&str] = if action.as_str() == "validate" {
        &["--manifest"]
    } else if action.as_str() == "check-payment" {
        &["--manifest", "--attestations", "--now-unix-ns", "--source"]
    } else if action.as_str() == "check-rights" {
        &[
            "--manifest",
            "--leases",
            "--keyring",
            "--now-unix-ns",
            "--context",
            "--source",
            "--evidence-digest",
        ]
    } else if action.as_str() == "check-clock" {
        &[
            "--manifest",
            "--probes",
            "--vendor-claims",
            "--max-uncertainty-ns",
            "--source",
        ]
    } else if action.as_str() == "check-retrieval" {
        &[
            "--manifest",
            "--request",
            "--leases",
            "--keyring",
            "--attestations",
            "--now-unix-ns",
        ]
    } else {
        &[
            "--manifest",
            "--probes",
            "--unifi-bindings",
            "--onvif-bindings",
            "--source",
            "--archive-root",
            "--pins-root",
            "--epoch",
            "--stop-after-pictures",
            "--principal",
        ]
    };
    // collect_options skips its command token; original argument indices remain intact.
    let values = collect_options_with_repeatable(
        command,
        &tokens[1..],
        allowed,
        &[
            ("--source", MAX_SITE_SOURCES),
            ("--context", RightsUseContext::ALL.len()),
        ],
    )?;
    let required = |name: &str| -> Result<String, CliError> {
        take(&values, name)
            .map(|(_, value, _)| value.clone())
            .ok_or_else(|| CliError::MissingValue {
                option: name.to_owned(),
                command: Some(command.to_owned()),
                expected: format!("a value for {name}"),
            })
    };
    let number = |name: &str| -> Result<u64, CliError> {
        let text = required(name)?;
        let parsed = text.parse::<u64>().ok();
        match parsed {
            Some(value) if value != 0 && value.to_string() == text => Ok(value),
            _ => Err(CliError::MalformedValue {
                option: name.to_owned(),
                value: "[invalid integer]".to_owned(),
                reason: "expected a positive canonical decimal integer".to_owned(),
                command: Some(command.to_owned()),
                index: take(&values, name).map_or(0, |(_, _, index)| *index),
            }),
        }
    };
    let manifest = PathBuf::from(required("--manifest")?);
    if action.as_str() == "validate" {
        return Ok(SiteCommand::Validate { manifest });
    }
    let source_ids: Vec<_> = values
        .iter()
        .filter(|(name, _, _)| name == "--source")
        .map(|(_, value, _)| value.clone())
        .collect();
    if action.as_str() == "check-payment" {
        return Ok(SiteCommand::PaymentCheck {
            manifest,
            attestations: PathBuf::from(required("--attestations")?),
            now_unix_ns: number("--now-unix-ns")?,
            source_ids: (!source_ids.is_empty()).then_some(source_ids),
        });
    }
    if action.as_str() == "check-rights" {
        let mut contexts = Vec::new();
        for (name, value, index) in &values {
            if name == "--context" {
                let parsed = RightsUseContext::parse(value).ok_or_else(|| {
                    CliError::MalformedValue {
                        option: "--context".to_owned(),
                        value: "[invalid context]".to_owned(),
                        reason: "expected one of collect, persist, local_inference, archive_egress, identity_bearing_analytics, audio, annotation, disclosure".to_owned(),
                        command: Some(command.to_owned()),
                        index: *index,
                    }
                })?;
                contexts.push(parsed);
            }
        }
        if contexts.is_empty() {
            return Err(CliError::MissingValue {
                option: "--context".to_owned(),
                command: Some(command.to_owned()),
                expected: "one or more FLDT use contexts".to_owned(),
            });
        }
        let evidence_digest = match take(&values, "--evidence-digest") {
            None => None,
            Some((_, value, index)) => {
                let parsed = ContentDigest::parse(value).map_err(|_| CliError::MalformedValue {
                    option: "--evidence-digest".to_owned(),
                    value: "[invalid digest]".to_owned(),
                    reason: "expected canonical sha256:<64-lowercase-hex>".to_owned(),
                    command: Some(command.to_owned()),
                    index: *index,
                })?;
                if parsed.to_text() != *value {
                    return Err(CliError::MalformedValue {
                        option: "--evidence-digest".to_owned(),
                        value: "[invalid digest]".to_owned(),
                        reason: "expected canonical sha256:<64-lowercase-hex>".to_owned(),
                        command: Some(command.to_owned()),
                        index: *index,
                    });
                }
                Some(parsed)
            }
        };
        return Ok(SiteCommand::RightsCheck {
            manifest,
            leases: PathBuf::from(required("--leases")?),
            keyring: PathBuf::from(required("--keyring")?),
            now_unix_ns: number("--now-unix-ns")?,
            contexts,
            source_ids: (!source_ids.is_empty()).then_some(source_ids),
            evidence_digest,
        });
    }
    if action.as_str() == "check-clock" {
        let max_uncertainty_ns = if take(&values, "--max-uncertainty-ns").is_some() {
            number("--max-uncertainty-ns")?
        } else {
            DEFAULT_MAX_CLOCK_UNCERTAINTY_NS
        };
        return Ok(SiteCommand::ClockCheck {
            manifest,
            probes: PathBuf::from(required("--probes")?),
            vendor_claims: take(&values, "--vendor-claims")
                .map(|(_, value, _)| PathBuf::from(value)),
            max_uncertainty_ns,
            source_ids: (!source_ids.is_empty()).then_some(source_ids),
        });
    }
    if action.as_str() == "check-retrieval" {
        return Ok(SiteCommand::RetrievalCheck {
            manifest,
            request: PathBuf::from(required("--request")?),
            leases: PathBuf::from(required("--leases")?),
            keyring: PathBuf::from(required("--keyring")?),
            attestations: take(&values, "--attestations").map(|(_, value, _)| PathBuf::from(value)),
            now_unix_ns: number("--now-unix-ns")?,
        });
    }
    Ok(SiteCommand::Plan {
        manifest,
        probes: PathBuf::from(required("--probes")?),
        unifi_bindings: take(&values, "--unifi-bindings").map(|(_, value, _)| PathBuf::from(value)),
        onvif_bindings: take(&values, "--onvif-bindings").map(|(_, value, _)| PathBuf::from(value)),
        source_ids: (!source_ids.is_empty()).then_some(source_ids),
        options: SitePlanOptions {
            epoch: number("--epoch")?,
            archive_root: PathBuf::from(required("--archive-root")?),
            pins_root: PathBuf::from(required("--pins-root")?),
            principal: take(&values, "--principal").map_or_else(
                || "principal:local-operator".to_owned(),
                |(_, value, _)| value.clone(),
            ),
            stop_after_pictures: number("--stop-after-pictures")?,
        },
    })
}

/// A read capability restricted to the input documents named in one operator command.
/// Every native file boundary spends this request's finite operation budget.
pub(crate) struct InputAuthority {
    paths: BTreeMap<PathBuf, usize>,
    operations: usize,
    bytes: usize,
}

impl InputAuthority {
    fn new(command: &SiteCommand) -> Self {
        match command {
            SiteCommand::Validate { manifest } | SiteCommand::Probe { manifest, .. } => {
                Self::for_inputs(&[(manifest, MAX_INPUT_BYTES)])
            }
            SiteCommand::Plan {
                manifest,
                probes,
                unifi_bindings,
                onvif_bindings,
                ..
            } => {
                let mut inputs = vec![
                    (manifest.as_path(), MAX_INPUT_BYTES),
                    (probes.as_path(), MAX_INPUT_BYTES),
                ];
                if let Some(bindings) = unifi_bindings {
                    inputs.push((
                        bindings.as_path(),
                        crate::site_unifi::MAX_SITE_UNIFI_BINDINGS_BYTES,
                    ));
                }
                if let Some(bindings) = onvif_bindings {
                    inputs.push((
                        bindings.as_path(),
                        crate::site_onvif::MAX_SITE_ONVIF_BINDINGS_BYTES,
                    ));
                }
                Self::for_inputs(&inputs)
            }
            SiteCommand::ProbeFile(args) => Self::for_inputs(&args.input_scopes()),
            SiteCommand::PaymentCheck {
                manifest,
                attestations,
                ..
            } => Self::for_inputs(&[
                (manifest.as_path(), MAX_INPUT_BYTES),
                (attestations.as_path(), MAX_INPUT_BYTES),
            ]),
            SiteCommand::RightsCheck {
                manifest,
                leases,
                keyring,
                ..
            } => Self::for_inputs(&[
                (manifest.as_path(), MAX_INPUT_BYTES),
                (leases.as_path(), MAX_INPUT_BYTES),
                (keyring.as_path(), MAX_INPUT_BYTES),
            ]),
            SiteCommand::ClockCheck {
                manifest,
                probes,
                vendor_claims,
                ..
            } => {
                let mut inputs = vec![
                    (manifest.as_path(), MAX_INPUT_BYTES),
                    (probes.as_path(), MAX_INPUT_BYTES),
                ];
                if let Some(claims) = vendor_claims {
                    inputs.push((claims.as_path(), MAX_INPUT_BYTES));
                }
                Self::for_inputs(&inputs)
            }
            SiteCommand::RetrievalCheck {
                manifest,
                request,
                leases,
                keyring,
                attestations,
                ..
            } => {
                let mut inputs = vec![
                    (manifest.as_path(), MAX_INPUT_BYTES),
                    (request.as_path(), MAX_INPUT_BYTES),
                    (leases.as_path(), MAX_INPUT_BYTES),
                    (keyring.as_path(), MAX_INPUT_BYTES),
                ];
                if let Some(att) = attestations {
                    inputs.push((att.as_path(), MAX_INPUT_BYTES));
                }
                Self::for_inputs(&inputs)
            }
            SiteCommand::Run(args) => Self::for_inputs(&[(&args.manifest, MAX_INPUT_BYTES)]),
            SiteCommand::Status(_) | SiteCommand::Stop(_) => Self::for_inputs(&[]),
        }
    }

    pub(crate) fn for_inputs(inputs: &[(&Path, usize)]) -> Self {
        let mut paths = BTreeMap::new();
        let mut bytes = 0usize;
        for (path, bound) in inputs {
            // Aliased names retain the stricter admission ceiling; one role cannot
            // widen the authority of another input role.
            paths
                .entry((*path).to_path_buf())
                .and_modify(|old: &mut usize| *old = (*old).min(*bound))
                .or_insert(*bound);
            bytes = bytes.saturating_add(bound.saturating_add(1));
        }
        Self {
            paths,
            operations: MAX_INPUT_OPERATIONS,
            bytes,
        }
    }

    fn boundary(&mut self, path: &Path) -> Result<(), &'static str> {
        if !self.paths.contains_key(path) || self.operations == 0 {
            return Err(INPUT_ERROR);
        }
        self.operations -= 1;
        Ok(())
    }

    pub(crate) fn read(&mut self, path: &Path) -> Result<Vec<u8>, &'static str> {
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            // The admitted open must refuse raced symlinks and nonblocking special
            // files. Other targets have no declared native open contract here.
            return Err(INPUT_ERROR);
        }
        let maximum = *self.paths.get(path).ok_or(INPUT_ERROR)?;
        self.boundary(path)?;
        let before = fs::symlink_metadata(path).map_err(|_| INPUT_ERROR)?;
        if !before.is_file() || before.len() == 0 || before.len() > maximum as u64 {
            return Err(INPUT_ERROR);
        }
        let mut options = OpenOptions::new();
        options.read(true);
        // Nonblocking open plus no-follow prevents a raced symlink/FIFO replacement from
        // turning a bounded control-document read into an unintended or unbounded read.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(crate::digest_platform::LINUX_OPEN_FLAGS);
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(crate::digest_platform::DARWIN_OPEN_FLAGS);
        }
        self.boundary(path)?;
        let mut file = options.open(path).map_err(|_| INPUT_ERROR)?;
        self.boundary(path)?;
        let opened = file.metadata().map_err(|_| INPUT_ERROR)?;
        if !same_file(&before, &opened) {
            return Err(INPUT_ERROR);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(before.len() as usize)
            .map_err(|_| INPUT_ERROR)?;
        let mut chunk = [0_u8; 16 * 1024];
        loop {
            self.boundary(path)?;
            let count = match file.read(&mut chunk) {
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(INPUT_ERROR),
            };
            if count == 0 {
                break;
            }
            self.bytes = self.bytes.checked_sub(count).ok_or(INPUT_ERROR)?;
            if bytes.len().checked_add(count).ok_or(INPUT_ERROR)? > maximum {
                return Err(INPUT_ERROR);
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        self.boundary(path)?;
        let after = file.metadata().map_err(|_| INPUT_ERROR)?;
        self.boundary(path)?;
        let named = fs::symlink_metadata(path).map_err(|_| INPUT_ERROR)?;
        if !same_file(&before, &after)
            || !same_file(&before, &named)
            || bytes.len() != before.len() as usize
        {
            return Err(INPUT_ERROR);
        }
        Ok(bytes)
    }
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    if !right.is_file()
        || left.len() != right.len()
        || left.modified().ok() != right.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev()
            && left.ino() == right.ino()
            && left.mode() == right.mode()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        left.created().ok() == right.created().ok()
    }
}

/// Read exactly the named control inputs and return a complete plan, daemon result, or safe diagnostic.
#[must_use]
pub fn execute_site(command: &SiteCommand) -> (String, ExitIdentity) {
    match command {
        SiteCommand::ProbeFile(args) => return crate::site_probe_cmd::execute(args),
        SiteCommand::Run(args) => return execute_site_run(args),
        SiteCommand::Status(args) => return execute_site_status(args),
        SiteCommand::Stop(args) => return execute_site_stop(args),
        SiteCommand::Validate { .. }
        | SiteCommand::Plan { .. }
        | SiteCommand::Probe { .. }
        | SiteCommand::PaymentCheck { .. }
        | SiteCommand::RightsCheck { .. }
        | SiteCommand::ClockCheck { .. }
        | SiteCommand::RetrievalCheck { .. } => {}
    }
    let mut authority = InputAuthority::new(command);
    let manifest_path = match command {
        SiteCommand::Validate { manifest }
        | SiteCommand::Plan { manifest, .. }
        | SiteCommand::Probe { manifest, .. }
        | SiteCommand::PaymentCheck { manifest, .. }
        | SiteCommand::RightsCheck { manifest, .. }
        | SiteCommand::ClockCheck { manifest, .. }
        | SiteCommand::RetrievalCheck { manifest, .. } => manifest,
        SiteCommand::ProbeFile(args) => &args.manifest,
        SiteCommand::Run(args) => &args.manifest,
        SiteCommand::Status(args) => &args.root,
        SiteCommand::Stop(args) => &args.root,
    };
    let bytes = match authority.read(manifest_path) {
        Ok(bytes) => bytes,
        Err(code) => {
            return refusal(
                code,
                "manifest input could not be read within its bounds",
                None,
            );
        }
    };
    if matches!(command, SiteCommand::Validate { .. })
        && let Some(v2_response) = try_validate_v2_manifest(&bytes)
    {
        return v2_response;
    }
    let manifest = match parse_manifest(&bytes) {
        Ok(manifest) => manifest,
        Err(error) => return refusal(error.code(), &error.to_string(), None),
    };
    let output = match command {
        SiteCommand::Probe { options, .. } => return execute_probe(&manifest, options),
        SiteCommand::ProbeFile(args) => return crate::site_probe_cmd::execute(args),
        SiteCommand::Run(args) => return execute_site_run(args),
        SiteCommand::Status(args) => return execute_site_status(args),
        SiteCommand::Stop(args) => return execute_site_stop(args),
        SiteCommand::Validate { .. } => match render_validation(&manifest) {
            Ok(output) => output,
            Err(error) => return refusal(error.code(), &error.to_string(), None),
        },
        SiteCommand::PaymentCheck {
            attestations,
            now_unix_ns,
            source_ids,
            ..
        } => {
            let att_bytes = match authority.read(attestations) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return refusal(
                        code,
                        "payment attestation input could not be read within its bounds",
                        None,
                    );
                }
            };
            let parsed = match parse_payment_zone_attestations(&att_bytes) {
                Ok(parsed) => parsed,
                Err(error) => return refusal(error.code(), &error.to_string(), None),
            };
            match evaluate_site_payment_admission(
                &manifest,
                &parsed,
                *now_unix_ns,
                source_ids.as_deref(),
            ) {
                Ok(report) => render_payment_admission(&report),
                Err((idx, error)) => return refusal(error.code(), &error.to_string(), idx),
            }
        }
        SiteCommand::RightsCheck {
            leases,
            keyring,
            now_unix_ns,
            contexts,
            source_ids,
            evidence_digest,
            ..
        } => {
            let keyring_bytes = match authority.read(keyring) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return rights_refusal(
                        "site check-rights",
                        code,
                        "rights verifying keyring input could not be read within its bounds",
                        &[],
                        None,
                    );
                }
            };
            let parsed_keyring = match parse_rights_verifying_keyring(&keyring_bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return rights_refusal(
                        "site check-rights",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        None,
                    );
                }
            };
            let lease_bytes = match authority.read(leases) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return rights_refusal(
                        "site check-rights",
                        code,
                        "rights verdict lease input could not be read within its bounds",
                        &[],
                        None,
                    );
                }
            };
            let parsed_leases = match parse_rights_verdict_leases(&lease_bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return rights_refusal(
                        "site check-rights",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        None,
                    );
                }
            };
            match evaluate_site_rights_admission(
                &manifest,
                &parsed_leases,
                &parsed_keyring,
                contexts,
                *now_unix_ns,
                source_ids.as_deref(),
                *evidence_digest,
            ) {
                Ok(report) => render_rights_admission(&report),
                Err((idx, error)) => {
                    return rights_refusal(
                        "site check-rights",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        idx,
                    );
                }
            }
        }
        SiteCommand::ClockCheck {
            probes,
            vendor_claims,
            max_uncertainty_ns,
            source_ids,
            ..
        } => {
            let probe_bytes = match authority.read(probes) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return refusal(
                        code,
                        "probe input could not be read within its bounds",
                        None,
                    );
                }
            };
            let receipts = match manifest.parse_probe_receipts_with_diagnostics(&probe_bytes) {
                Ok(receipts) => receipts,
                Err((index, error)) => return refusal(error.code(), &error.to_string(), index),
            };
            let claims = if let Some(path) = vendor_claims {
                let claim_bytes = match authority.read(path) {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        return refusal(
                            code,
                            "vendor clock claims input could not be read within its bounds",
                            None,
                        );
                    }
                };
                match parse_vendor_clock_claims(&claim_bytes) {
                    Ok(parsed) => parsed,
                    Err(error) => return refusal(error.code(), &error.to_string(), None),
                }
            } else {
                BTreeMap::new()
            };
            match evaluate_site_clock_admission(
                &manifest,
                &receipts,
                &claims,
                *max_uncertainty_ns,
                source_ids.as_deref(),
            ) {
                Ok(report) => render_clock_admission(&report),
                Err((idx, error)) => return refusal(error.code(), &error.to_string(), idx),
            }
        }
        SiteCommand::RetrievalCheck {
            request,
            leases,
            keyring,
            attestations,
            now_unix_ns,
            ..
        } => {
            let req_bytes = match authority.read(request) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return rights_refusal(
                        "site check-retrieval",
                        code,
                        "recorder retrieval request input could not be read within its bounds",
                        &[],
                        None,
                    );
                }
            };
            let parsed_req = match parse_recorder_window_request_json(&req_bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return rights_refusal(
                        "site check-retrieval",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        None,
                    );
                }
            };
            let keyring_bytes = match authority.read(keyring) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return rights_refusal(
                        "site check-retrieval",
                        code,
                        "rights verifying keyring input could not be read within its bounds",
                        &[],
                        None,
                    );
                }
            };
            let parsed_keyring = match parse_rights_verifying_keyring(&keyring_bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return rights_refusal(
                        "site check-retrieval",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        None,
                    );
                }
            };
            let lease_bytes = match authority.read(leases) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return rights_refusal(
                        "site check-retrieval",
                        code,
                        "rights verdict lease input could not be read within its bounds",
                        &[],
                        None,
                    );
                }
            };
            let parsed_leases = match parse_rights_verdict_leases(&lease_bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return rights_refusal(
                        "site check-retrieval",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        None,
                    );
                }
            };
            let parsed_attestations = if let Some(path) = attestations {
                let att_bytes = match authority.read(path) {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        return rights_refusal(
                            "site check-retrieval",
                            code,
                            "payment attestation input could not be read within its bounds",
                            &[],
                            None,
                        );
                    }
                };
                match parse_payment_zone_attestations(&att_bytes) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        return rights_refusal(
                            "site check-retrieval",
                            error.code(),
                            &error.to_string(),
                            &[],
                            None,
                        );
                    }
                }
            } else {
                Vec::new()
            };
            match evaluate_site_recorder_retrieval_admission(
                &manifest,
                &parsed_req,
                &parsed_leases,
                &parsed_keyring,
                &parsed_attestations,
                *now_unix_ns,
            ) {
                Ok(admitted) => render_retrieval_admission(&admitted),
                Err(error) => {
                    return rights_refusal(
                        "site check-retrieval",
                        error.code(),
                        &error.to_string(),
                        &error.cited_constraints(),
                        None,
                    );
                }
            }
        }
        SiteCommand::Plan {
            probes,
            unifi_bindings,
            onvif_bindings,
            source_ids,
            options,
            ..
        } => {
            let bytes = match authority.read(probes) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return refusal(
                        code,
                        "probe input could not be read within its bounds",
                        None,
                    );
                }
            };
            let receipts = match manifest.parse_probe_receipts_with_diagnostics(&bytes) {
                Ok(receipts) => receipts,
                Err((index, error)) => return refusal(error.code(), &error.to_string(), index),
            };
            let unifi_bytes = if let Some(path) = unifi_bindings {
                let bytes = match authority.read(path) {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        return refusal(
                            code,
                            "UniFi binding input could not be read within its bounds",
                            None,
                        );
                    }
                };
                Some(bytes)
            } else {
                None
            };
            let result = if let Some(path) = onvif_bindings {
                let bytes = match authority.read(path) {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        return refusal(
                            code,
                            "ONVIF binding input could not be read within its bounds",
                            None,
                        );
                    }
                };
                if let Some(source_ids) = source_ids {
                    crate::site_unifi::compile_selected_with_onvif_bindings(
                        &manifest,
                        &receipts,
                        options,
                        source_ids,
                        &bytes,
                        unifi_bytes.as_deref(),
                    )
                } else {
                    crate::site_unifi::compile_with_onvif_bindings(
                        &manifest,
                        &receipts,
                        options,
                        &bytes,
                        unifi_bytes.as_deref(),
                    )
                }
            } else if let Some(bytes) = unifi_bytes {
                if let Some(source_ids) = source_ids {
                    crate::site_unifi::compile_selected_from_bindings(
                        &manifest, &receipts, options, source_ids, &bytes,
                    )
                } else {
                    crate::site_unifi::compile_from_bindings(&manifest, &receipts, options, &bytes)
                }
            } else if let Some(source_ids) = source_ids {
                compile_selected(&manifest, &receipts, options, source_ids)
            } else {
                compile(&manifest, &receipts, options)
            };
            match result {
                Ok(plan) => plan.render_json(),
                Err(error) => return refusal(error.code, error.reason, error.source_index),
            }
        }
    };
    if output.len() > MAX_SITE_OUTPUT_BYTES {
        return refusal(
            OUTPUT_ERROR,
            "complete site result exceeds its output bound",
            None,
        );
    }
    (output, ExitIdentity::SUCCESS)
}

fn try_validate_v2_manifest(bytes: &[u8]) -> Option<(String, ExitIdentity)> {
    let raw_text = std::str::from_utf8(bytes).ok()?;
    let value = fss_core::json_input::parse(raw_text).ok()?;
    let fields = value.object()?;
    if fields
        .get("schema")
        .and_then(fss_core::json_input::Value::text)
        != Some(SITE_MANIFEST_V2_SCHEMA)
    {
        return None;
    }
    if fields.contains_key("sources") {
        let onboarding = match parse_manifest(bytes) {
            Ok(m) => m,
            Err(error) => return Some(refusal(error.code(), &error.to_string(), None)),
        };
        let daemon = match DaemonSiteManifest::parse_json(raw_text) {
            Ok(m) => m,
            Err(error) => return Some(daemon_error_response(&error, DaemonStage::Validate, true)),
        };
        let output = match render_validation_with_daemon(&onboarding, Some(daemon.digest())) {
            Ok(out) => out,
            Err(error) => return Some(refusal(error.code(), &error.to_string(), None)),
        };
        if output.len() > MAX_SITE_OUTPUT_BYTES {
            return Some(refusal(
                OUTPUT_ERROR,
                "complete site result exceeds its output bound",
                None,
            ));
        }
        return Some((output, ExitIdentity::SUCCESS));
    }
    if fields.contains_key("cameras") {
        let generation = match fields
            .get("generation")
            .and_then(fss_core::json_input::Value::integer)
            .and_then(|n| u64::try_from(n).ok())
            .filter(|n| *n >= 1)
        {
            Some(g) => g,
            None => {
                return Some(refusal(
                    "ERR-SITE-SCHEMA-001",
                    "fss.site_manifest.v2 requires positive integer `generation`",
                    None,
                ));
            }
        };
        if !matches!(
            fields
                .get("network_route")
                .and_then(fss_core::json_input::Value::text),
            Some("lan" | "vpn")
        ) {
            return Some(refusal(
                "ERR-SITE-SCHEMA-001",
                "fss.site_manifest.v2 requires `network_route` of `lan` or `vpn`",
                None,
            ));
        }
        let daemon = match DaemonSiteManifest::parse_json(raw_text) {
            Ok(m) => m,
            Err(error) => return Some(daemon_error_response(&error, DaemonStage::Validate, true)),
        };
        let daemon_digest = daemon.digest().to_text();
        let sources: Vec<_> = daemon
            .cameras
            .iter()
            .map(|cam| {
                object(&[
                    ("source_id", string(cam.sensor_id.as_str())),
                    ("kind", string(cam.adapter.as_str())),
                    ("stream_role", string("not_declared")),
                ])
            })
            .collect();
        let output = object(&[
            ("schema", string(SITE_VALIDATION_V2_SCHEMA)),
            ("status", string("validated")),
            ("site_id", string(&daemon.site_id)),
            ("generation", generation.to_string()),
            ("manifest_digest", string(&daemon_digest)),
            ("onboarding_manifest_digest", "null".to_owned()),
            ("daemon_manifest_digest", string(&daemon_digest)),
            ("daemon_only_cameras", "true".to_owned()),
            ("source_count", daemon.cameras.len().to_string()),
            ("sources", array(&sources)),
            ("device_contacted", "false".to_owned()),
            ("credentials_read", "false".to_owned()),
            ("rights_verdict_verified", "false".to_owned()),
            ("capture_authorized", "false".to_owned()),
        ]);
        if output.len() > MAX_SITE_OUTPUT_BYTES {
            return Some(refusal(
                OUTPUT_ERROR,
                "complete site result exceeds its output bound",
                None,
            ));
        }
        return Some((output, ExitIdentity::SUCCESS));
    }
    None
}

fn render_validation(manifest: &SiteManifest) -> Result<String, fss_reference::site::SiteError> {
    render_validation_with_daemon(manifest, None)
}

fn render_validation_with_daemon(
    manifest: &SiteManifest,
    daemon_digest: Option<ContentDigest>,
) -> Result<String, fss_reference::site::SiteError> {
    let sources: Vec<_> = manifest
        .sources
        .iter()
        .map(|source| {
            object(&[
                ("source_id", string(&source.source_id)),
                ("kind", string(source.kind.as_str())),
                ("stream_role", string(source.stream_role.as_str())),
            ])
        })
        .collect();
    let onboarding_digest = manifest.digest()?.to_text();
    let schema = if daemon_digest.is_some() {
        SITE_VALIDATION_V2_SCHEMA
    } else {
        SITE_VALIDATION_SCHEMA
    };
    let mut entries = vec![
        ("schema", string(schema)),
        ("status", string("validated")),
        ("site_id", string(&manifest.site_id)),
        ("generation", manifest.generation.to_string()),
        ("manifest_digest", string(&onboarding_digest)),
    ];
    if let Some(dd) = daemon_digest {
        entries.push(("onboarding_manifest_digest", string(&onboarding_digest)));
        entries.push(("daemon_manifest_digest", string(&dd.to_text())));
        entries.push(("daemon_only_cameras", "false".to_owned()));
    }
    entries.extend([
        ("source_count", manifest.sources.len().to_string()),
        ("sources", array(&sources)),
        ("device_contacted", "false".to_owned()),
        ("credentials_read", "false".to_owned()),
        ("rights_verdict_verified", "false".to_owned()),
        ("capture_authorized", "false".to_owned()),
    ]);
    Ok(object(&entries))
}

fn render_payment_admission(report: &SitePaymentAdmissionReport) -> String {
    let sources: Vec<_> = report
        .admitted_sources
        .iter()
        .map(|s| {
            object(&[
                ("source_id", string(&s.source_id)),
                ("source_generation", s.source_generation.to_string()),
                (
                    "payment_floor_required",
                    if s.payment_floor_required {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                (
                    "attestation_digest",
                    s.attestation_digest
                        .map_or_else(|| "null".to_owned(), |d| string(&d.to_text())),
                ),
                (
                    "fldt_permit_id",
                    s.fldt_permit_id
                        .as_deref()
                        .map_or_else(|| "null".to_owned(), string),
                ),
                ("decode_mask_count", s.decode_mask_count.to_string()),
                (
                    "expires_at_unix_ns",
                    s.expires_at_unix_ns
                        .map_or_else(|| "null".to_owned(), |v| v.to_string()),
                ),
            ])
        })
        .collect();
    object(&[
        ("schema", string(SITE_PAYMENT_ADMISSION_SCHEMA)),
        ("status", string("admitted")),
        ("site_id", string(&report.site_id)),
        (
            "manifest_generation",
            report.manifest_generation.to_string(),
        ),
        ("manifest_digest", string(&report.manifest_digest.to_text())),
        (
            "evaluated_at_unix_ns",
            report.evaluated_at_unix_ns.to_string(),
        ),
        ("decision_digest", string(&report.decision_digest.to_text())),
        ("admitted_sources", array(&sources)),
        ("device_contacted", "false".to_owned()),
        ("credentials_read", "false".to_owned()),
        ("grants_capture_authority", "false".to_owned()),
        ("decode_masks_satisfy_floor", "false".to_owned()),
    ])
}

fn render_rights_admission(report: &SiteRightsAdmissionReport) -> String {
    let grants: Vec<_> = report
        .admitted_grants
        .iter()
        .map(|g| {
            object(&[
                ("source_id", string(&g.source_id)),
                ("source_generation", g.source_generation.to_string()),
                ("use_context", string(g.use_context.as_str())),
                ("linkage_scope", string(g.linkage_scope.as_str())),
                ("profile_id", string(&g.profile_id)),
                ("policy_epoch", g.policy_epoch.to_string()),
                ("decision_key", string(&g.decision_key)),
                ("lease_id", string(&g.lease_id)),
                ("lease_digest", string(&g.lease_digest.to_text())),
                ("signing_key_id", string(&g.signing_key_id)),
                (
                    "max_retention_secs",
                    g.max_retention_secs
                        .map_or_else(|| "null".to_owned(), |v| v.to_string()),
                ),
                ("expires_at_unix_ns", g.expires_at_unix_ns.to_string()),
                (
                    "grants_additional_contexts",
                    if g.grants_additional_contexts {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                (
                    "grants_ambient_effect_authority",
                    if g.grants_ambient_effect_authority {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                ("binding_digest", string(&g.binding_digest.to_text())),
            ])
        })
        .collect();
    let bound_evidence: Vec<_> = report
        .bound_evidence
        .iter()
        .map(|b| {
            object(&[
                ("evidence_digest", string(&b.evidence_digest.to_text())),
                ("use_context", string(b.use_context.as_str())),
                ("policy_epoch", b.policy_epoch.to_string()),
                ("decision_key", string(&b.decision_key)),
                ("lease_digest", string(&b.lease_digest.to_text())),
                ("binding_digest", string(&b.binding_digest.to_text())),
                (
                    "bound_evidence_digest",
                    string(&b.bound_evidence_digest.to_text()),
                ),
            ])
        })
        .collect();
    object(&[
        ("schema", string(SITE_RIGHTS_ADMISSION_SCHEMA)),
        ("status", string("admitted")),
        ("site_id", string(&report.site_id)),
        (
            "manifest_generation",
            report.manifest_generation.to_string(),
        ),
        ("manifest_digest", string(&report.manifest_digest.to_text())),
        (
            "evaluated_at_unix_ns",
            report.evaluated_at_unix_ns.to_string(),
        ),
        ("decision_digest", string(&report.decision_digest.to_text())),
        ("admitted_grants", array(&grants)),
        ("bound_evidence", array(&bound_evidence)),
        ("rights_verdict_verified", "true".to_owned()),
        ("grants_unverified_contexts", "false".to_owned()),
        ("device_contacted", "false".to_owned()),
        ("credentials_read", "false".to_owned()),
        ("grants_capture_authority", "false".to_owned()),
    ])
}

fn render_clock_admission(report: &SiteClockAdmissionReport) -> String {
    let sources: Vec<_> = report
        .admitted_sources
        .iter()
        .map(|ev| {
            let comparisons: Vec<_> = ev
                .vendor_clock_comparisons
                .iter()
                .map(|cmp| {
                    object(&[
                        ("origin", string(cmp.claim.origin.as_str())),
                        ("label", string(&cmp.claim.label)),
                        ("claimed_utc_ns", cmp.claim.claimed_utc_ns.to_string()),
                        (
                            "raw_claim_digest",
                            cmp.claim
                                .raw_claim_digest
                                .map_or_else(|| "null".to_owned(), |d| string(&d.to_text())),
                        ),
                        ("vendor_provenance", string(cmp.vendor_provenance.as_str())),
                        ("disposition", string(cmp.disposition.as_str())),
                        ("skew_direction", string(cmp.skew_direction.as_str())),
                        (
                            "offset_outside_witness_ns",
                            cmp.offset_outside_witness_ns.to_string(),
                        ),
                        ("knowledge_state", string(cmp.knowledge_state.as_str())),
                        (
                            "narrowed_node_window",
                            if cmp.narrowed_node_window {
                                "true".to_owned()
                            } else {
                                "false".to_owned()
                            },
                        ),
                        (
                            "promoted_to_node_witness",
                            if cmp.promoted_to_node_witness {
                                "true".to_owned()
                            } else {
                                "false".to_owned()
                            },
                        ),
                    ])
                })
                .collect();
            object(&[
                ("source_id", string(&ev.source_id)),
                ("source_generation", ev.source_generation.to_string()),
                ("target", string(ev.target.as_str())),
                ("target_digest", string(&ev.target_digest.to_text())),
                ("earliest_ns", ev.utc_interval.earliest_ns.to_string()),
                ("latest_ns", ev.utc_interval.latest_ns.to_string()),
                (
                    "wall_clock_unix_ns",
                    ev.witness.wall_clock_unix_ns.to_string(),
                ),
                ("monotonic_ns", ev.witness.monotonic_ns.to_string()),
                ("ntp_offset_ns", ev.witness.ntp_offset_ns.to_string()),
                (
                    "ntp_offset_direction",
                    string(ev.witness.ntp_offset_direction.as_str()),
                ),
                (
                    "ntp_uncertainty_ns",
                    ev.witness.ntp_uncertainty_ns.to_string(),
                ),
                (
                    "synchronization_source_digest",
                    string(&ev.synchronization_source_digest.to_text()),
                ),
                ("heartbeat_count", ev.heartbeat_count.to_string()),
                ("vendor_clock_comparisons", array(&comparisons)),
                (
                    "has_vendor_clock_disagreement",
                    if ev.has_vendor_clock_disagreement {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                ("knowledge_state", string(ev.knowledge_state.as_str())),
                (
                    "node_witness_provenance",
                    string(ev.node_witness_provenance.as_str()),
                ),
                (
                    "camera_clock_promoted",
                    if ev.camera_clock_promoted {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                (
                    "certifies_camera_exposure_time",
                    if ev.certifies_camera_exposure_time {
                        "true".to_owned()
                    } else {
                        "false".to_owned()
                    },
                ),
                ("evidence_digest", string(&ev.evidence_digest.to_text())),
            ])
        })
        .collect();
    object(&[
        ("schema", string(SITE_CLOCK_ADMISSION_SCHEMA)),
        ("status", string("admitted")),
        ("site_id", string(&report.site_id)),
        (
            "manifest_generation",
            report.manifest_generation.to_string(),
        ),
        ("manifest_digest", string(&report.manifest_digest.to_text())),
        ("max_uncertainty_ns", report.max_uncertainty_ns.to_string()),
        (
            "has_vendor_clock_disagreement",
            if report.has_vendor_clock_disagreement {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        ("knowledge_state", string(report.knowledge_state.as_str())),
        ("decision_digest", string(&report.decision_digest.to_text())),
        ("admitted_sources", array(&sources)),
        ("camera_clock_promoted", "false".to_owned()),
        ("certifies_camera_exposure_time", "false".to_owned()),
        ("device_contacted", "false".to_owned()),
        ("credentials_read", "false".to_owned()),
        ("grants_capture_authority", "false".to_owned()),
    ])
}

fn render_retrieval_admission(admitted: &AdmittedRecorderRetrieval) -> String {
    object(&[
        ("schema", string(SITE_RETRIEVAL_ADMISSION_SCHEMA)),
        ("status", string("admitted")),
        ("site_id", string(&admitted.site_id)),
        ("source_id", string(&admitted.source_id)),
        ("source_generation", admitted.source_generation.to_string()),
        (
            "manifest_digest",
            string(&admitted.manifest_digest.to_text()),
        ),
        (
            "evaluated_at_unix_ns",
            admitted.evaluated_at_unix_ns.to_string(),
        ),
        ("request_digest", string(&admitted.request_digest.to_text())),
        ("protocol", string(admitted.protocol.as_str())),
        (
            "requested_start_utc_ns",
            admitted.requested_start_utc_ns.to_string(),
        ),
        (
            "requested_end_utc_ns",
            admitted.requested_end_utc_ns.to_string(),
        ),
        (
            "allow_audio",
            if admitted.allow_audio {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        (
            "collect_policy_epoch",
            admitted.collect_binding.policy_epoch.to_string(),
        ),
        (
            "collect_decision_key",
            string(&admitted.collect_binding.decision_key),
        ),
        (
            "collect_lease_digest",
            string(&admitted.collect_binding.lease_digest.to_text()),
        ),
        (
            "persist_policy_epoch",
            admitted.persist_binding.policy_epoch.to_string(),
        ),
        (
            "persist_decision_key",
            string(&admitted.persist_binding.decision_key),
        ),
        (
            "persist_lease_digest",
            string(&admitted.persist_binding.lease_digest.to_text()),
        ),
        (
            "audio_verified",
            if admitted.audio_binding.is_some() {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        (
            "audio_lease_digest",
            admitted
                .audio_binding
                .as_ref()
                .map_or_else(|| "null".to_owned(), |b| string(&b.lease_digest.to_text())),
        ),
        (
            "payment_floor_required",
            if admitted.payment_admission.payment_floor_required {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        (
            "payment_attestation_digest",
            admitted
                .payment_admission
                .attestation_digest
                .map_or_else(|| "null".to_owned(), |d| string(&d.to_text())),
        ),
        ("read_only_verified", "true".to_owned()),
        ("device_contacted", "false".to_owned()),
        ("credentials_read", "false".to_owned()),
        (
            "grants_control_authority",
            if admitted.grants_control_authority {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
        (
            "grants_capture_authority",
            if admitted.grants_capture_authority {
                "true".to_owned()
            } else {
                "false".to_owned()
            },
        ),
    ])
}

fn rights_refusal(
    command: &'static str,
    code: &str,
    reason: &str,
    cited_constraints: &[String],
    source_index: Option<usize>,
) -> (String, ExitIdentity) {
    let exit = ExitIdentity::MALFORMED_VALUE;
    let constraints: Vec<_> = cited_constraints.iter().map(|c| string(c)).collect();
    (
        object(&[
            ("schema", string("fss.site_policy_diagnostic.v1")),
            ("phase", string("execution")),
            ("binary", string("fss")),
            ("command", string(command)),
            ("error_id", string(code)),
            ("exit_id", string(exit.identifier)),
            ("exit_code", exit.code.to_string()),
            ("reason", string(reason)),
            ("cited_constraints", array(&constraints)),
            (
                "source_index",
                source_index.map_or_else(|| "null".to_owned(), |i| i.to_string()),
            ),
            ("device_contacted", "false".to_owned()),
            ("credentials_read", "false".to_owned()),
            ("effect_started", "false".to_owned()),
            ("partial_plan", "false".to_owned()),
        ]),
        exit,
    )
}

pub(crate) fn refusal(
    code: &str,
    reason: &str,
    source_index: Option<usize>,
) -> (String, ExitIdentity) {
    let exit = ExitIdentity::MALFORMED_VALUE;
    (
        object(&[
            ("schema", string("fss.site_diagnostic.v1")),
            ("phase", string("execution")),
            ("binary", string("fss")),
            ("command", string("site")),
            ("error_id", string(code)),
            ("exit_id", string(exit.identifier)),
            ("exit_code", exit.code.to_string()),
            ("reason", string(reason)),
            (
                "source_index",
                source_index.map_or_else(|| "null".to_owned(), |i| i.to_string()),
            ),
            ("device_contacted", "false".to_owned()),
            ("credentials_read", "false".to_owned()),
            ("effect_started", "false".to_owned()),
            ("partial_plan", "false".to_owned()),
        ]),
        exit,
    )
}

type ParsedDaemonFlags = (BTreeMap<String, (String, usize)>, bool);

fn parse_daemon_flags(
    command: &str,
    tokens: &[ArgToken],
    allowed: &[&str],
) -> Result<ParsedDaemonFlags, CliError> {
    let (cmd, mut opts, mut json, mut idx) =
        (Some(command.to_owned()), BTreeMap::new(), false, 2_usize);
    while idx < tokens.len() {
        let (arg, s) = (&tokens[idx], tokens[idx].as_str());
        if s == "--json" {
            if json {
                return Err(CliError::DuplicateOption {
                    option: "--json".to_owned(),
                    command: cmd,
                    index: arg.index,
                });
            }
            json = true;
            idx += 1;
            continue;
        }
        if !s.starts_with("--") {
            return Err(CliError::UnexpectedPositional {
                argument: arg.raw.clone(),
                command: cmd,
                index: arg.index,
            });
        }
        let (opt, val, val_idx, step) = if let Some((k, v)) = s.split_once('=') {
            (k, v, arg.index, 1)
        } else {
            let next = tokens.get(idx + 1).ok_or_else(|| CliError::MissingValue {
                option: s.to_owned(),
                command: cmd.clone(),
                expected: format!("a value for `{s}`"),
            })?;
            (s, next.as_str(), next.index, 2)
        };
        if !allowed.contains(&opt) {
            return Err(CliError::UnknownOption {
                option: opt.to_owned(),
                command: cmd,
                index: arg.index,
            });
        }
        if val.is_empty() {
            return Err(CliError::MissingValue {
                option: opt.to_owned(),
                command: cmd,
                expected: format!("non-empty value for `{opt}`"),
            });
        }
        if opts
            .insert(opt.to_owned(), (val.to_owned(), val_idx))
            .is_some()
        {
            return Err(CliError::DuplicateOption {
                option: opt.to_owned(),
                command: cmd,
                index: arg.index,
            });
        }
        idx += step;
    }
    Ok((opts, json))
}

const FORBIDDEN_DAEMON_SECRET_FLAGS: &[&str] = &[
    "--passphrase",
    "--password",
    "--secret",
    "--token",
    "--api-key",
];

fn parse_site_run_args(tokens: &[ArgToken]) -> Result<SiteRunArgs, CliError> {
    for tok in &tokens[2..] {
        let s = tok.as_str();
        let flag = s.split_once('=').map_or(s, |(k, _)| k);
        if FORBIDDEN_DAEMON_SECRET_FLAGS.contains(&flag) {
            return Err(CliError::MalformedValue {
                option: flag.to_owned(),
                value: "[redacted]".to_owned(),
                reason: "plaintext secrets and passphrases are forbidden on CLI argv; use --vault-dir and --passphrase-file (0600)".to_owned(),
                command: Some("site run".to_owned()),
                index: tok.index,
            });
        }
    }
    let (mut opts, json) = parse_daemon_flags(
        "site run",
        tokens,
        &[
            "--manifest",
            "--root",
            "--vault-dir",
            "--passphrase-file",
            "--once-ticks",
            "--tick-ms",
            "--sensor-health",
        ],
    )?;
    let cmd = Some("site run".to_owned());
    let manifest = opts
        .remove("--manifest")
        .map(|(v, _)| PathBuf::from(v))
        .ok_or_else(|| CliError::MissingValue {
            option: "--manifest".to_owned(),
            command: cmd.clone(),
            expected: "path to site.json".to_owned(),
        })?;
    let once_ticks = opts
        .remove("--once-ticks")
        .map(|(raw, i)| parse_u64_flag(&raw, "--once-ticks", i, &cmd, true))
        .transpose()?;
    let tick_ms = opts
        .remove("--tick-ms")
        .map(|(raw, i)| parse_u64_flag(&raw, "--tick-ms", i, &cmd, false))
        .transpose()?
        .unwrap_or(50);
    let sensor_health_policy = opts
        .remove("--sensor-health")
        .map(|(value, index)| {
            SensorHealthPolicy::parse(&value).map_err(|_| CliError::MalformedValue {
                option: "--sensor-health".to_owned(),
                value,
                reason: "expected conservative-v1 or conservative-optical-v1".to_owned(),
                command: cmd.clone(),
                index,
            })
        })
        .transpose()?;
    Ok(SiteRunArgs {
        manifest,
        root: opts.remove("--root").map(|(v, _)| PathBuf::from(v)),
        vault_dir: opts.remove("--vault-dir").map(|(v, _)| PathBuf::from(v)),
        passphrase_file: opts
            .remove("--passphrase-file")
            .map(|(v, _)| PathBuf::from(v)),
        once_ticks,
        tick_ms,
        sensor_health_policy,
        json,
    })
}

fn parse_site_root_args(
    command: &str,
    tokens: &[ArgToken],
) -> Result<(PathBuf, Option<String>, Option<String>, bool), CliError> {
    let flags: &[&str] = if command == "site status" {
        &["--root", "--site-id", "--camera"]
    } else {
        &["--root", "--site-id"]
    };
    let (mut opts, json) = parse_daemon_flags(command, tokens, flags)?;
    let root = opts
        .remove("--root")
        .map(|(v, _)| PathBuf::from(v))
        .ok_or_else(|| CliError::MissingValue {
            option: "--root".to_owned(),
            command: Some(command.to_owned()),
            expected: "deployment root".to_owned(),
        })?;
    Ok((
        root,
        opts.remove("--site-id").map(|(v, _)| v),
        opts.remove("--camera").map(|(v, _)| v),
        json,
    ))
}

fn parse_u64_flag(
    raw: &str,
    opt: &str,
    index: usize,
    cmd: &Option<String>,
    positive: bool,
) -> Result<u64, CliError> {
    match raw.parse::<u64>().ok() {
        Some(v) if (!positive || v > 0) && v.to_string() == raw => Ok(v),
        _ => Err(CliError::MalformedValue {
            option: opt.to_owned(),
            value: "[invalid integer]".to_owned(),
            reason: if positive {
                "expected positive integer"
            } else {
                "expected non-negative integer"
            }
            .to_owned(),
            command: cmd.clone(),
            index,
        }),
    }
}

fn execute_site_run(args: &SiteRunArgs) -> (String, ExitIdentity) {
    let manifest = match DaemonSiteManifest::from_file(&args.manifest) {
        Ok(m) => m,
        Err(e) => return daemon_error_response(&e, DaemonStage::Manifest, args.json),
    };
    let effective_root = args
        .root
        .clone()
        .unwrap_or_else(|| manifest.deployment_root.clone());
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.manifest_path = Some(args.manifest.clone());
    cfg.root_override = args.root.clone();
    cfg.vault_dir = args.vault_dir.clone();
    cfg.vault_passphrase_file = args.passphrase_file.clone();
    cfg.sensor_health_policy = args.sensor_health_policy;
    let sup = match DaemonSupervisor::start(cfg) {
        Ok(s) => s,
        Err(e) => return daemon_error_response(&e, DaemonStage::Start, args.json),
    };
    let r = match sup.run_until_stopped_with_standing_alerts(
        args.once_ticks,
        Duration::from_millis(args.tick_ms),
        &effective_root,
        args.vault_dir.as_deref(),
        args.passphrase_file.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => return daemon_error_response(&e, DaemonStage::Run, args.json),
    };
    let out = if args.json {
        r.to_json()
    } else {
        format!(
            "fss site run stopped site={} ticks={} head_seq={} active_tasks={} leaked_obligations={}",
            r.site_id,
            r.ticks_executed,
            r.head_commit_sequence,
            r.active_tasks,
            r.leaked_obligations
        )
    };
    (out, ExitIdentity::SUCCESS)
}

fn execute_site_status(args: &SiteStatusArgs) -> (String, ExitIdentity) {
    let p = match PrincipalId::parse("principal:local-operator") {
        Ok(principal) => principal,
        Err(err) => return daemon_error_response(&err.into(), DaemonStage::Status, args.json),
    };
    if let Some(camera) = &args.camera {
        return match query_camera_health(&args.root, args.site_id.as_deref(), p, camera) {
            Ok((d, s)) => (
                render_camera_health(&d, &s, args.json),
                ExitIdentity::SUCCESS,
            ),
            Err(e) => daemon_error_response(&e, DaemonStage::Status, args.json),
        };
    }
    let (d, s) = match query_live_daemon_status(&args.root, args.site_id.as_deref(), p) {
        Ok(v) => v,
        Err(e) => return daemon_error_response(&e, DaemonStage::Status, args.json),
    };
    let out = if args.json {
        render_live_status_json(&d, &s)
    } else {
        format!("fss site status {}", render_live_status_text(&d, &s))
    };
    (out, ExitIdentity::SUCCESS)
}

fn execute_site_stop(args: &SiteStopArgs) -> (String, ExitIdentity) {
    let p = match PrincipalId::parse("principal:local-operator") {
        Ok(principal) => principal,
        Err(err) => return daemon_error_response(&err.into(), DaemonStage::Stop, args.json),
    };
    let (d, op, st) = match request_live_daemon_stop(&args.root, args.site_id.as_deref(), p) {
        Ok(v) => v,
        Err(e) => return daemon_error_response(&e, DaemonStage::Stop, args.json),
    };
    let out = if args.json {
        render_stop_accepted_json(&d, &op, st)
    } else {
        format!(
            "fss site stop accepted site={} operation_id={} state={st:?}",
            d.site_id,
            op.as_str()
        )
    };
    (out, ExitIdentity::SUCCESS)
}

#[derive(Clone, Copy)]
enum DaemonStage {
    Validate,
    Manifest,
    Start,
    Run,
    Status,
    Stop,
}

// Supervision can fail independently of cleanup. Project the original typed
// control evidence before redacting either error's private context. The
// supervisor owns the queue bounds and the disposition receipt encoding.
fn control_evidence(err: &DaemonError) -> String {
    let mut evidence = Vec::new();
    let (primary, cleanup) = match err {
        DaemonError::RunWithControlDisposition { run, shutdown } => {
            evidence.push((
                "verified_disposition",
                shutdown.control_disposition.to_json(),
            ));
            (run.as_ref(), None)
        }
        DaemonError::RunAndShutdown { run, shutdown } => (run.as_ref(), Some(shutdown.as_ref())),
        DaemonError::ShutdownWithControlDisposition { .. } => (err, Some(err)),
        _ => (err, None),
    };
    if let DaemonError::ControlExecutionIndeterminate {
        operation_id,
        cause,
    } = primary
    {
        evidence.push(("indeterminate_operation", string(operation_id.as_str())));
        evidence.push(("cause_id", string(cause.error_id())));
    }
    if let Some(failure) = cleanup {
        evidence.push(("shutdown_error_id", string(failure.error_id())));
        if let DaemonError::ShutdownWithControlDisposition {
            cancelled_before_execution,
            indeterminate,
            ..
        } = failure
        {
            evidence.push((
                "unverified_disposition",
                object(&[
                    ("durable", "false".to_owned()),
                    (
                        "cancelled_before_execution",
                        crate::json_output::strings(
                            cancelled_before_execution
                                .iter()
                                .map(fss_core::OperationId::as_str),
                        ),
                    ),
                    (
                        "indeterminate",
                        crate::json_output::strings(
                            indeterminate.iter().map(fss_core::OperationId::as_str),
                        ),
                    ),
                ]),
            ));
        }
    }
    object(&evidence)
}

fn daemon_error_response(
    err: &DaemonError,
    stage: DaemonStage,
    json: bool,
) -> (String, ExitIdentity) {
    let exit = match err {
        DaemonError::SecretInManifest { .. }
        | DaemonError::InvalidManifest { .. }
        | DaemonError::InvalidConfig { .. } => ExitIdentity::MALFORMED_VALUE,
        _ => ExitIdentity::RUNTIME_FAILURE,
    };
    // A failed reply after startup or a stop request is insufficient evidence
    // that the operation had no effect. Never copy a private I/O path, route or
    // user-supplied manifest value out of the nested error's Display text.
    let (command, stage, effect_status, reason) = match stage {
        DaemonStage::Validate | DaemonStage::Manifest => (
            if matches!(stage, DaemonStage::Validate) {
                "site validate"
            } else {
                "site run"
            },
            "manifest",
            "not_attempted",
            match err {
                DaemonError::SecretInManifest { .. } => {
                    "Remove inline credentials and use a scoped vault reference."
                }
                DaemonError::InvalidManifest { .. } => {
                    "Check the manifest schema, routes and source permissions. Recording requires retain_originals for every source."
                }
                _ => "Check the named manifest and its read permissions before starting.",
            },
        ),
        DaemonStage::Start => (
            "site run",
            "start",
            "indeterminate",
            "Startup failed. Check the deployment and reconcile any published state before restarting.",
        ),
        DaemonStage::Run => (
            "site run",
            "supervision",
            "indeterminate",
            "Supervision failed. Reconcile retained evidence, effects and shutdown before restarting.",
        ),
        DaemonStage::Status => (
            "site status",
            "status",
            "not_attempted",
            "Status is unavailable. Check the selected site, camera and local daemon.",
        ),
        DaemonStage::Stop => (
            "site stop",
            "stop",
            "indeterminate",
            "Stop was not confirmed. Check the site and its shutdown record before retrying.",
        ),
    };
    let evidence = control_evidence(err);
    if !json {
        let mut message = format!("{}: {reason}", err.error_id());
        if evidence != "{}" {
            message.push('\n');
            message.push_str(&evidence);
        }
        return (message, exit);
    }
    (
        object(&[
            ("schema", string("fss.site_daemon_diagnostic.v1")),
            ("phase", string("execution")),
            ("binary", string("fss")),
            ("command", string(command)),
            ("stage", string(stage)),
            ("effect_status", string(effect_status)),
            ("control_evidence", evidence),
            ("error_id", string(err.error_id())),
            ("exit_id", string(exit.identifier)),
            ("exit_code", exit.code.to_string()),
            ("reason", string(reason)),
        ]),
        exit,
    )
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use fss_core::OperationId;
    use fss_core::json_input::{Value, parse};

    #[test]
    fn failure_and_failed_cleanup_keep_separate_control_evidence()
    -> Result<(), Box<dyn std::error::Error>> {
        let attempted = OperationId::parse("op:uncertain")?;
        let error = DaemonError::RunAndShutdown {
            run: Box::new(DaemonError::ControlExecutionIndeterminate {
                operation_id: attempted.clone(),
                cause: Box::new(DaemonError::Io {
                    operation: "write",
                    detail: "/private/target".into(),
                }),
            }),
            shutdown: Box::new(DaemonError::ShutdownWithControlDisposition {
                cause: Box::new(DaemonError::ShutdownViolation {
                    detail: "/private/socket".into(),
                }),
                cancelled_before_execution: vec![OperationId::parse("op:pending")?],
                indeterminate: vec![attempted],
            }),
        };
        let (wire, exit) = daemon_error_response(&error, DaemonStage::Run, true);
        assert_eq!(exit, ExitIdentity::RUNTIME_FAILURE);
        assert!(!wire.contains("/private"));
        let reply = parse(&wire)?;
        let fields = reply.object().ok_or("no diagnostic")?;
        assert_eq!(
            fields.get("error_id").and_then(Value::text),
            Some("ERR-EFFECT-INDETERMINATE-001")
        );
        assert_eq!(
            fields.get("effect_status").and_then(Value::text),
            Some("indeterminate")
        );
        let expected = parse(
            r#"{
            "indeterminate_operation":"op:uncertain",
            "cause_id":"ERR-DAEMON-IO-001",
            "shutdown_error_id":"ERR-DAEMON-SHUTDOWN-001",
            "unverified_disposition":{
                "durable":false, "indeterminate":["op:uncertain"],
                "cancelled_before_execution":["op:pending"]
            }
        }"#,
        )?;
        assert_eq!(fields.get("control_evidence"), Some(&expected));
        let (human, _) = daemon_error_response(&error, DaemonStage::Run, false);
        assert!(!human.contains("/private"));
        assert_eq!(
            parse(human.lines().nth(1).ok_or("missing control evidence")?)?,
            expected
        );
        Ok(())
    }
}
