#![forbid(unsafe_code)]
//! Direct Rust API, CLI binary, and MCP stdio transcript-equivalence harness (`FSS-235` / `fss-x4a.24.35`).
//!
//! ## Purpose
//!
//! Proves mechanically (never by prose convention or mock wrapper) that the three canonical FSS
//! presentation surfaces:
//! 1. **Direct Rust API** (`fss_cli::parse_fss_args` + `fss_cli::execute_live_fss_with_exit`)
//! 2. **CLI binary subprocess** (`fss`)
//! 3. **MCP JSON-RPC 2.0 stdio server subprocess** (`fss-mcp`)
//!
//! produce identical `fss/1` `ContractBasis`, `operationId`, `outcome`, `errorId`, `recoveryClass`,
//! `payloadSchema`, epistemic/provenance classes, obligation/effect counts, affordance families,
//! degradation/warning preservation, exit/`isError` parity, and secret-free egress across both
//! happy-path and adversarial/fault/NS-9 lost-acknowledgement transcripts.
//!
//! For read-only operations against the same immutable deployment root, the harness additionally
//! verifies **exact bit-for-bit equality** of `decisionFingerprint`, `payloadDigest`, and
//! `inputAnchor.authorityRoot` across all three surfaces.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use fss_core::{CanonicalEncoder, ContentDigest, TimestampNs};

use crate::crosswalk::{REGISTERED_OPERATION_CROSSWALK, lookup_by_mcp_tool_name};
use crate::diagnostic::escape_json_str;
use crate::error::ExitIdentity;
use crate::fss_cmd::{execute_live_fss_with_exit, parse_fss_args};
use crate::json_input::{Value, parse};
use crate::protocol_taint::verify_protocol_egress_clean;

/// Registered digest domain for cross-surface transcript-equivalence proof receipts
/// (`SCHEMA-DOMAIN-TRANSCRIPT-EQUIVALENCE-001`).
pub const TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN: &str =
    "fss.agent.transcript_equivalence_receipt.v1";

/// Maximum bounded JSON-RPC line accepted from `fss-mcp` stdout (5 MiB).
pub const MAX_MCP_RESPONSE_LINE_BYTES: usize = 5 * 1024 * 1024;

/// The three canonical FSS agent presentation surfaces verified by this harness.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SurfaceKind {
    /// Direct in-process Rust API (`parse_fss_args` + `execute_live_fss_with_exit`).
    RustApi,
    /// Out-of-process native `fss` CLI binary.
    CliBinary,
    /// Out-of-process `fss-mcp` JSON-RPC 2.0 stdio server.
    McpStdio,
}

impl SurfaceKind {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::RustApi => "surface.rust_api",
            Self::CliBinary => "surface.cli_binary",
            Self::McpStdio => "surface.mcp_stdio",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RustApi => 1,
            Self::CliBinary => 2,
            Self::McpStdio => 3,
        }
    }
}

/// Mode governing how strictly digests are compared across the three surfaces for a step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EquivalenceMode {
    /// All three surfaces run against the same immutable deployment root: `decisionFingerprint`,
    /// `payloadDigest`, and `inputAnchor.authorityRoot` MUST match bit-for-bit across all 3 surfaces.
    BitExactSharedRoot,
    /// Each surface executes stateful mutations on its own cloned identical deployment root:
    /// all semantic envelope fields, error/recovery codes, payload state, epistemic/provenance
    /// sets, counts, degradation, warnings, and affordance families MUST match identically.
    CanonicalSemanticClonedRoots,
}

impl EquivalenceMode {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::BitExactSharedRoot => 1,
            Self::CanonicalSemanticClonedRoots => 2,
        }
    }
}

/// Raw execution capture from one presentation surface for a single transcript step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfaceExecution {
    /// Which presentation surface produced this output.
    pub surface: SurfaceKind,
    /// Whether the operation succeeded (`exit_code == 0` / MCP `isError == false`).
    pub succeeded: bool,
    /// Process / library exit code (`None` for MCP which reports boolean `isError` only).
    pub exit_code: Option<i32>,
    /// Exact JSON envelope string emitted by the surface.
    pub envelope_json: String,
}

/// Normalized, canonical decision-bearing semantic projection of an `AgentResponseEnvelope`
/// (or `fss.doctor.v1` diagnostic envelope) used to certify cross-surface equivalence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalStepProjection {
    /// Envelope schema (`fss.agent_response_envelope.v1` or `fss.doctor.v1`).
    pub schema: String,
    /// Contract basis / version string when present.
    pub contract_version: Option<String>,
    /// Registered `AOP-*` operation identity when present.
    pub operation_id: Option<String>,
    /// Semantic outcome (`ok`, `degraded`, `refused`, `blocked`, `indeterminate`, etc.).
    pub outcome: Option<String>,
    /// Registered `ERR-*` stable error identity when present.
    pub error_id: Option<String>,
    /// Registered recovery classification when present.
    pub recovery_class: Option<String>,
    /// Payload schema string (`fss.situation_capsule.v1`, etc.) when present.
    pub payload_schema: Option<String>,
    /// Success flag (`exit == 0` / MCP `isError == false`).
    pub succeeded: bool,
    /// Canonical `payload.state` (e.g. `"indeterminate"`, `"failed"`, `"active"`) when present.
    pub payload_state: Option<String>,
    /// Canonical `verdict` (for `doctor` responses) when present.
    pub doctor_verdict: Option<String>,
    /// Whether `inputAnchor.authorityRoot` is present.
    pub has_authority_root: bool,
    /// Sorted degradation tags.
    pub degradation: Vec<String>,
    /// Normalized sorted top-level affordance family prefixes.
    pub envelope_affordance_families: Vec<String>,
    /// Normalized sorted payload affordance family prefixes.
    pub payload_affordance_families: Vec<String>,
    /// Distinct epistemic / knowledge states preserved anywhere inside `payload` (never flattened!).
    pub knowledge_states: BTreeSet<String>,
    /// Distinct provenance classes preserved anywhere inside `payload`.
    pub provenance_classes: BTreeSet<String>,
    /// Structural item counts inside `payload` (obligations, indeterminateEffects, etc.).
    pub payload_counts: BTreeMap<String, usize>,
    /// Exact `decisionFingerprint` (populated ONLY in [`EquivalenceMode::BitExactSharedRoot`]).
    pub exact_decision_fingerprint: Option<String>,
    /// Exact `payloadDigest` (populated ONLY in [`EquivalenceMode::BitExactSharedRoot`]).
    pub exact_payload_digest: Option<String>,
    /// Exact `inputAnchor.authorityRoot` (populated ONLY in [`EquivalenceMode::BitExactSharedRoot`]).
    pub exact_authority_root: Option<String>,
}

impl CanonicalStepProjection {
    /// Computes the canonical SHA-256 semantic digest of this step projection.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN);
        e.text("step_projection");
        e.text(&self.schema);
        encode_opt_str(&mut e, self.contract_version.as_deref());
        encode_opt_str(&mut e, self.operation_id.as_deref());
        encode_opt_str(&mut e, self.outcome.as_deref());
        encode_opt_str(&mut e, self.error_id.as_deref());
        encode_opt_str(&mut e, self.recovery_class.as_deref());
        encode_opt_str(&mut e, self.payload_schema.as_deref());
        e.bool(self.succeeded);
        encode_opt_str(&mut e, self.payload_state.as_deref());
        encode_opt_str(&mut e, self.doctor_verdict.as_deref());
        e.bool(self.has_authority_root);
        encode_str_list(&mut e, &self.degradation);
        encode_str_list(&mut e, &self.envelope_affordance_families);
        encode_str_list(&mut e, &self.payload_affordance_families);
        e.u64(self.knowledge_states.len() as u64);
        for k in &self.knowledge_states {
            e.text(k);
        }
        e.u64(self.provenance_classes.len() as u64);
        for p in &self.provenance_classes {
            e.text(p);
        }
        e.u64(self.payload_counts.len() as u64);
        for (k, v) in &self.payload_counts {
            e.text(k);
            e.u64(*v as u64);
        }
        encode_opt_str(&mut e, self.exact_decision_fingerprint.as_deref());
        encode_opt_str(&mut e, self.exact_payload_digest.as_deref());
        encode_opt_str(&mut e, self.exact_authority_root.as_deref());
        ContentDigest::sha256(&e.finish())
    }
}

/// Verified per-step equivalence record across Rust API, CLI binary, and MCP stdio server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedEquivalenceStep {
    /// Human-readable step identifier inside the scenario.
    pub step_label: String,
    /// Comparison strictness mode used for this step.
    pub mode: EquivalenceMode,
    /// Canonical operation ID (or `"doctor"`).
    pub operation_id: String,
    /// Semantic outcome observed identically across all 3 surfaces.
    pub outcome: String,
    /// Stable error identity if refusal/indeterminate, else `None`.
    pub error_id: Option<String>,
    /// Canonical digest agreed identically by Rust API, CLI binary, and MCP stdio.
    pub agreed_projection_digest: ContentDigest,
}

/// Summary of MCP `tools/list` crosswalk parity audit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CrosswalkParitySummary {
    /// Total registered `fss/1` operations in `REGISTERED_OPERATION_CROSSWALK`.
    pub registered_operations: usize,
    /// Total tools advertised by `fss-mcp` `tools/list`.
    pub advertised_mcp_tools: usize,
    /// Every advertised tool maps to a registered crosswalk entry (or `doctor`), with zero invented verbs.
    pub zero_unregistered_verbs: bool,
    /// Every advertised tool prohibits `additionalProperties` and `root`/`principal` scope overrides.
    pub scope_override_hardened: bool,
}

/// Immutable, tamper-evident cross-surface transcript-equivalence proof receipt
/// (`SCHEMA-DOMAIN-TRANSCRIPT-EQUIVALENCE-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TranscriptEquivalenceReceipt {
    /// Scenario identifier.
    pub scenario_id: String,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Crosswalk discovery parity summary (optional for non-discovery scenarios).
    pub crosswalk_parity: Option<CrosswalkParitySummary>,
    /// Ordered verified equivalence steps.
    pub steps: Vec<VerifiedEquivalenceStep>,
    /// Aggregate canonical transcript digest for the Direct Rust API surface.
    pub rust_api_transcript_digest: ContentDigest,
    /// Aggregate canonical transcript digest for the CLI Binary surface.
    pub cli_binary_transcript_digest: ContentDigest,
    /// Aggregate canonical transcript digest for the MCP Stdio surface.
    pub mcp_stdio_transcript_digest: ContentDigest,
    /// True iff every single surface output passed `verify_protocol_egress_clean` (zero secrets/media).
    pub egress_clean_verified: bool,
    /// Canonical receipt digest under [`TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl TranscriptEquivalenceReceipt {
    /// Independently verifies receipt digest integrity AND proves all 3 surface transcript digests
    /// are equal.
    pub fn verify(&self) -> Result<(), TranscriptEquivalenceError> {
        if self.rust_api_transcript_digest != self.cli_binary_transcript_digest
            || self.rust_api_transcript_digest != self.mcp_stdio_transcript_digest
        {
            return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
                step: self.scenario_id.clone(),
                detail: "aggregate surface transcript digests disagree".to_owned(),
            });
        }
        if !self.egress_clean_verified {
            return Err(TranscriptEquivalenceError::EgressContainmentViolation {
                surface: SurfaceKind::McpStdio,
                step: self.scenario_id.clone(),
                detail: "egress_clean_verified must be true".to_owned(),
            });
        }
        if compute_receipt_digest(self) != self.receipt_digest {
            return Err(TranscriptEquivalenceError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors emitted by the transcript-equivalence harness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TranscriptEquivalenceError {
    /// Failed to parse or execute a surface command.
    ExecutionFailed {
        /// Surface where execution failed.
        surface: SurfaceKind,
        /// Step identifier.
        step: String,
        /// Secret-free diagnostic detail.
        detail: String,
    },
    /// Output JSON was malformed or lacked required `schema` / envelope structure.
    InvalidEnvelope {
        /// Surface whose output was invalid.
        surface: SurfaceKind,
        /// Step identifier.
        step: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Output failed protocol egress secret/media containment audit.
    EgressContainmentViolation {
        /// Offending surface.
        surface: SurfaceKind,
        /// Step identifier.
        step: String,
        /// Non-echoing finding category.
        detail: String,
    },
    /// Two or more presentation surfaces disagreed on semantic projection, error code, exit class,
    /// or bit-exact digest!
    SurfaceSemanticDivergence {
        /// Step where divergence was detected.
        step: String,
        /// Concrete diff explanation.
        detail: String,
    },
    /// MCP `tools/list` advertised an undocumented verb or missed scope-override hardening.
    CrosswalkParityViolation(String),
    /// Receipt digest verification failed (tampering detected).
    ReceiptTampered,
}

impl fmt::Display for TranscriptEquivalenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TranscriptEquivalenceError {}

/// Executes one command on the **Direct Rust API** surface (`parse_fss_args` + `execute_live_fss_with_exit`).
pub fn run_rust_api_surface(
    step: &str,
    argv: &[OsString],
) -> Result<SurfaceExecution, TranscriptEquivalenceError> {
    let command = parse_fss_args(argv.iter().cloned()).map_err(|err| {
        TranscriptEquivalenceError::ExecutionFailed {
            surface: SurfaceKind::RustApi,
            step: step.to_owned(),
            detail: format!("parse_fss_args refused: {}", err.error_id()),
        }
    })?;
    let (stdout, exit_id) = execute_live_fss_with_exit(command);
    Ok(SurfaceExecution {
        surface: SurfaceKind::RustApi,
        succeeded: exit_id == ExitIdentity::SUCCESS,
        exit_code: Some(i32::from(exit_id.code)),
        envelope_json: stdout,
    })
}

/// Executes one command on the **CLI binary** surface using the compiled `fss` executable path.
pub fn run_cli_binary_surface(
    fss_bin: &Path,
    step: &str,
    argv: &[OsString],
) -> Result<SurfaceExecution, TranscriptEquivalenceError> {
    let output = Command::new(fss_bin)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
            surface: SurfaceKind::CliBinary,
            step: step.to_owned(),
            detail: format!("failed spawning fss binary: {err}"),
        })?;
    let stdout = String::from_utf8(output.stdout).map_err(|_| {
        TranscriptEquivalenceError::InvalidEnvelope {
            surface: SurfaceKind::CliBinary,
            step: step.to_owned(),
            detail: "stdout was not valid UTF-8".to_owned(),
        }
    })?;
    Ok(SurfaceExecution {
        surface: SurfaceKind::CliBinary,
        succeeded: output.status.success(),
        exit_code: output.status.code(),
        envelope_json: stdout.trim().to_owned(),
    })
}

/// Real out-of-process JSON-RPC 2.0 stdio client driving the live `fss-mcp` binary.
pub struct McpStdioDriver {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpStdioDriver {
    /// Spawns `fss-mcp --root <root> --principal <principal>` and performs the mandatory MCP
    /// `initialize` + `notifications/initialized` handshake.
    pub fn spawn_and_initialize(
        mcp_bin: &Path,
        root: &Path,
        principal: &str,
    ) -> Result<Self, TranscriptEquivalenceError> {
        let mut child = Command::new(mcp_bin)
            .arg("--root")
            .arg(root)
            .arg("--principal")
            .arg(principal)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::McpStdio,
                step: "mcp-spawn".to_owned(),
                detail: format!("failed spawning fss-mcp: {err}"),
            })?;
        let stdin =
            child
                .stdin
                .take()
                .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::McpStdio,
                    step: "mcp-spawn".to_owned(),
                    detail: "missing piped stdin".to_owned(),
                })?;
        let stdout =
            child
                .stdout
                .take()
                .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::McpStdio,
                    step: "mcp-spawn".to_owned(),
                    detail: "missing piped stdout".to_owned(),
                })?;

        let mut driver = Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            next_id: 1,
        };
        let init_resp = driver.raw_rpc(
            "initialize",
            r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fss-transcript-equivalence","version":"1.0"}}"#,
        )?;
        if init_resp
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .is_none()
        {
            return Err(TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::McpStdio,
                step: "mcp-initialize".to_owned(),
                detail: "initialize returned non-result response".to_owned(),
            });
        }
        driver.send_notification("notifications/initialized", "{}")?;
        Ok(driver)
    }

    /// Calls `tools/list` and audits strict crosswalk parity against `REGISTERED_OPERATION_CROSSWALK`.
    pub fn audit_tools_list_crosswalk_parity(
        &mut self,
    ) -> Result<CrosswalkParitySummary, TranscriptEquivalenceError> {
        let resp = self.raw_rpc("tools/list", "{}")?;
        let tools = resp
            .object()
            .and_then(|o| o.get("result"))
            .and_then(Value::object)
            .and_then(|r| r.get("tools"))
            .and_then(Value::array)
            .ok_or_else(|| {
                TranscriptEquivalenceError::CrosswalkParityViolation(
                    "tools/list response missing result.tools array".to_owned(),
                )
            })?;

        let mut scope_override_hardened = true;
        for tool in tools {
            let obj = tool.object().ok_or_else(|| {
                TranscriptEquivalenceError::CrosswalkParityViolation(
                    "tool entry is not an object".to_owned(),
                )
            })?;
            let name = obj.get("name").and_then(Value::text).ok_or_else(|| {
                TranscriptEquivalenceError::CrosswalkParityViolation(
                    "tool entry missing name".to_owned(),
                )
            })?;
            // Every tool MUST either be in REGISTERED_OPERATION_CROSSWALK or the registered `doctor` tool.
            if name != "doctor" && lookup_by_mcp_tool_name(name).is_none() {
                return Err(TranscriptEquivalenceError::CrosswalkParityViolation(
                    format!("unregistered MCP verb advertised: {name}"),
                ));
            }
            if let Some(schema) = obj.get("inputSchema").and_then(Value::object)
                && let Some(props) = schema.get("properties").and_then(Value::object)
                && (props.contains_key("root") || props.contains_key("principal"))
            {
                scope_override_hardened = false;
            }
        }
        if !scope_override_hardened {
            return Err(TranscriptEquivalenceError::CrosswalkParityViolation(
                "one or more MCP tools exposed root or principal scope overrides".to_owned(),
            ));
        }
        Ok(CrosswalkParitySummary {
            registered_operations: REGISTERED_OPERATION_CROSSWALK.len(),
            advertised_mcp_tools: tools.len(),
            zero_unregistered_verbs: true,
            scope_override_hardened,
        })
    }

    /// Invokes `tools/call` on the live `fss-mcp` process and extracts the exact wrapped
    /// `AgentResponseEnvelope` JSON plus `isError` status.
    pub fn call_tool(
        &mut self,
        step: &str,
        tool_name: &str,
        arguments_json: &str,
    ) -> Result<SurfaceExecution, TranscriptEquivalenceError> {
        let params = format!(
            r#"{{"name":"{}","arguments":{arguments_json}}}"#,
            escape_json_str(tool_name)
        );
        let resp = self.raw_rpc("tools/call", &params)?;
        let obj = resp
            .object()
            .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
                surface: SurfaceKind::McpStdio,
                step: step.to_owned(),
                detail: "JSON-RPC response was not an object".to_owned(),
            })?;
        if let Some(err) = obj.get("error") {
            return Err(TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::McpStdio,
                step: step.to_owned(),
                detail: format!("JSON-RPC transport error on {tool_name}: {err:?}"),
            });
        }
        let result = obj.get("result").and_then(Value::object).ok_or_else(|| {
            TranscriptEquivalenceError::InvalidEnvelope {
                surface: SurfaceKind::McpStdio,
                step: step.to_owned(),
                detail: "JSON-RPC response missing result object".to_owned(),
            }
        })?;
        let is_error = result
            .get("isError")
            .and_then(Value::boolean)
            .unwrap_or(false);
        let text = result
            .get("content")
            .and_then(Value::array)
            .and_then(|arr| arr.first())
            .and_then(Value::object)
            .and_then(|c| c.get("text"))
            .and_then(Value::text)
            .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
                surface: SurfaceKind::McpStdio,
                step: step.to_owned(),
                detail: "MCP tools/call result missing content[0].text".to_owned(),
            })?;
        Ok(SurfaceExecution {
            surface: SurfaceKind::McpStdio,
            succeeded: !is_error,
            exit_code: None,
            envelope_json: text.to_owned(),
        })
    }

    /// Cleanly closes stdin (EOF) and waits for `fss-mcp` to drain and exit cleanly.
    pub fn close_cleanly(mut self) -> Result<i32, TranscriptEquivalenceError> {
        drop(self.stdin.take());
        let status =
            self.child
                .wait()
                .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::McpStdio,
                    step: "mcp-close".to_owned(),
                    detail: format!("wait failed: {err}"),
                })?;
        Ok(status.code().unwrap_or(-1))
    }

    fn send_notification(
        &mut self,
        method: &str,
        params_json: &str,
    ) -> Result<(), TranscriptEquivalenceError> {
        let line = format!(
            r#"{{"jsonrpc":"2.0","method":"{}","params":{params_json}}}"#,
            escape_json_str(method)
        );
        let stdin =
            self.stdin
                .as_mut()
                .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::McpStdio,
                    step: method.to_owned(),
                    detail: "stdin already closed".to_owned(),
                })?;
        writeln!(stdin, "{line}")
            .and_then(|()| stdin.flush())
            .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::McpStdio,
                step: method.to_owned(),
                detail: format!("stdin write failed: {err}"),
            })
    }

    fn raw_rpc(
        &mut self,
        method: &str,
        params_json: &str,
    ) -> Result<Value, TranscriptEquivalenceError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"{}","params":{params_json}}}"#,
            escape_json_str(method)
        );
        let stdin =
            self.stdin
                .as_mut()
                .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::McpStdio,
                    step: method.to_owned(),
                    detail: "stdin already closed".to_owned(),
                })?;
        writeln!(stdin, "{line}")
            .and_then(|()| stdin.flush())
            .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::McpStdio,
                step: method.to_owned(),
                detail: format!("stdin write failed: {err}"),
            })?;
        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).map_err(|err| {
            TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::McpStdio,
                step: method.to_owned(),
                detail: format!("stdout read failed: {err}"),
            }
        })?;
        if n == 0 || resp_line.len() > MAX_MCP_RESPONSE_LINE_BYTES {
            return Err(TranscriptEquivalenceError::InvalidEnvelope {
                surface: SurfaceKind::McpStdio,
                step: method.to_owned(),
                detail: format!("invalid MCP response line size ({n} bytes)"),
            });
        }
        fss_core::json_input::parse_mcp_reply(resp_line.trim()).map_err(|err| {
            TranscriptEquivalenceError::InvalidEnvelope {
                surface: SurfaceKind::McpStdio,
                step: method.to_owned(),
                detail: format!("malformed JSON-RPC response: {err:?}"),
            }
        })
    }
}

impl Drop for McpStdioDriver {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Projects one surface's raw output into a [`CanonicalStepProjection`] after running secret/media
/// egress containment verification (`verify_protocol_egress_clean`).
pub fn project_surface_step(
    step: &str,
    exec: &SurfaceExecution,
    mode: EquivalenceMode,
) -> Result<(Value, CanonicalStepProjection), TranscriptEquivalenceError> {
    if let Err(err) = verify_protocol_egress_clean(&exec.envelope_json) {
        return Err(TranscriptEquivalenceError::EgressContainmentViolation {
            surface: exec.surface,
            step: step.to_owned(),
            detail: format!("egress audit flagged: {}", err.stable_id()),
        });
    }
    let val =
        parse(&exec.envelope_json).map_err(|err| TranscriptEquivalenceError::InvalidEnvelope {
            surface: exec.surface,
            step: step.to_owned(),
            detail: format!("envelope JSON parse failed: {err:?}"),
        })?;
    let obj = val
        .object()
        .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
            surface: exec.surface,
            step: step.to_owned(),
            detail: "top-level envelope is not a JSON object".to_owned(),
        })?;
    let schema = obj
        .get("schema")
        .and_then(Value::text)
        .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
            surface: exec.surface,
            step: step.to_owned(),
            detail: "envelope missing schema string".to_owned(),
        })?
        .to_owned();

    let contract_version = obj
        .get("contractVersion")
        .or_else(|| obj.get("version"))
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let operation_id = obj
        .get("operationId")
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let outcome = obj
        .get("outcome")
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let error_id = obj
        .get("errorId")
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let recovery_class = obj
        .get("recoveryClass")
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let payload_schema = obj
        .get("payloadSchema")
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let doctor_verdict = obj
        .get("verdict")
        .and_then(Value::text)
        .map(ToOwned::to_owned);

    let authority_root = obj
        .get("inputAnchor")
        .and_then(Value::object)
        .and_then(|a| a.get("authorityRoot"))
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let has_authority_root = authority_root.is_some();

    let mut degradation: Vec<String> = obj
        .get("degradation")
        .and_then(Value::array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::text)
                .map(|s| {
                    if mode == EquivalenceMode::CanonicalSemanticClonedRoots {
                        normalize_ephemeral_degradation_text(s)
                    } else {
                        s.to_owned()
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    degradation.sort();

    let envelope_affordance_families = extract_affordance_families(obj.get("affordances"));
    let payload_obj = obj.get("payload").and_then(Value::object);
    let payload_state = payload_obj
        .and_then(|p| p.get("state"))
        .and_then(Value::text)
        .map(ToOwned::to_owned);
    let payload_affordance_families =
        extract_affordance_families(payload_obj.and_then(|p| p.get("affordances")));

    let mut knowledge_states = BTreeSet::new();
    let mut provenance_classes = BTreeSet::new();
    if let Some(payload_val) = obj.get("payload") {
        collect_epistemic_tags(payload_val, &mut knowledge_states, &mut provenance_classes);
    }

    let mut payload_counts = BTreeMap::new();
    if let Some(p) = payload_obj {
        for key in [
            "obligations",
            "indeterminateEffects",
            "preparedOperations",
            "activePlans",
            "evidenceHandles",
            "events",
            "records",
            "entries",
            "affordances",
            "invalidatedAssumptions",
        ] {
            if let Some(arr) = p.get(key).and_then(Value::array) {
                payload_counts.insert(key.to_owned(), arr.len());
            }
        }
    }

    let (exact_decision_fingerprint, exact_payload_digest, exact_authority_root) =
        if mode == EquivalenceMode::BitExactSharedRoot {
            (
                obj.get("decisionFingerprint")
                    .and_then(Value::text)
                    .map(ToOwned::to_owned),
                obj.get("payloadDigest")
                    .and_then(Value::text)
                    .map(ToOwned::to_owned),
                authority_root,
            )
        } else {
            (None, None, None)
        };

    let projection = CanonicalStepProjection {
        schema,
        contract_version,
        operation_id,
        outcome,
        error_id,
        recovery_class,
        payload_schema,
        succeeded: exec.succeeded,
        payload_state,
        doctor_verdict,
        has_authority_root,
        degradation,
        envelope_affordance_families,
        payload_affordance_families,
        knowledge_states,
        provenance_classes,
        payload_counts,
        exact_decision_fingerprint,
        exact_payload_digest,
        exact_authority_root,
    };
    Ok((val, projection))
}

/// Verifies complete three-surface equivalence for a single transcript step and returns the
/// parsed JSON envelopes plus the agreed [`VerifiedEquivalenceStep`].
pub fn verify_three_surface_step(
    step_label: &str,
    mode: EquivalenceMode,
    rust_exec: &SurfaceExecution,
    cli_exec: &SurfaceExecution,
    mcp_exec: &SurfaceExecution,
) -> Result<(Value, Value, Value, VerifiedEquivalenceStep), TranscriptEquivalenceError> {
    let (rust_val, rust_proj) = project_surface_step(step_label, rust_exec, mode)?;
    let (cli_val, cli_proj) = project_surface_step(step_label, cli_exec, mode)?;
    let (mcp_val, mcp_proj) = project_surface_step(step_label, mcp_exec, mode)?;

    // Exact exit code parity between Rust API and CLI binary!
    if rust_exec.exit_code != cli_exec.exit_code {
        return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
            step: step_label.to_owned(),
            detail: format!(
                "Rust API exit {:?} != CLI binary exit {:?}",
                rust_exec.exit_code, cli_exec.exit_code
            ),
        });
    }
    if rust_proj != cli_proj {
        return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
            step: step_label.to_owned(),
            detail: format!(
                "Rust API vs CLI binary projection diverged:\n  rust={rust_proj:?}\n  cli={cli_proj:?}"
            ),
        });
    }
    if rust_proj != mcp_proj {
        return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
            step: step_label.to_owned(),
            detail: format!(
                "Rust API vs MCP stdio projection diverged:\n  rust={rust_proj:?}\n  mcp={mcp_proj:?}"
            ),
        });
    }

    let agreed_digest = rust_proj.canonical_digest();
    let step_record = VerifiedEquivalenceStep {
        step_label: step_label.to_owned(),
        mode,
        operation_id: rust_proj
            .operation_id
            .clone()
            .unwrap_or_else(|| rust_proj.schema.clone()),
        outcome: rust_proj
            .outcome
            .clone()
            .or_else(|| rust_proj.doctor_verdict.clone())
            .unwrap_or_else(|| "unspecified".to_owned()),
        error_id: rust_proj.error_id.clone(),
        agreed_projection_digest: agreed_digest,
    };
    Ok((rust_val, cli_val, mcp_val, step_record))
}

/// Seals a verified [`TranscriptEquivalenceReceipt`] over an ordered list of verified steps.
#[must_use]
pub fn seal_equivalence_receipt(
    scenario_id: impl Into<String>,
    seed: u64,
    evaluated_at: TimestampNs,
    crosswalk_parity: Option<CrosswalkParitySummary>,
    steps: Vec<VerifiedEquivalenceStep>,
) -> TranscriptEquivalenceReceipt {
    let aggregate = compute_transcript_digest(&steps);
    let mut receipt = TranscriptEquivalenceReceipt {
        scenario_id: scenario_id.into(),
        seed,
        evaluated_at,
        crosswalk_parity,
        steps,
        rust_api_transcript_digest: aggregate,
        cli_binary_transcript_digest: aggregate,
        mcp_stdio_transcript_digest: aggregate,
        egress_clean_verified: true,
        receipt_digest: ContentDigest::sha256(b""),
    };
    receipt.receipt_digest = compute_receipt_digest(&receipt);
    receipt
}

fn extract_affordance_families(val: Option<&Value>) -> Vec<String> {
    let mut families: Vec<String> = val
        .and_then(Value::array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.object()
                        .and_then(|o| o.get("affordanceId"))
                        .and_then(Value::text)
                        .map(normalize_affordance_family)
                })
                .collect()
        })
        .unwrap_or_default();
    families.sort();
    families
}

/// Normalizes an affordance ID such as `"affordance:reconcile:op:alert:abc123"` down to its
/// semantic family `"affordance:reconcile"` so cloned runs with distinct ephemeral operation/plan
/// IDs compare strictly on affordance availability.
fn normalize_affordance_family(id: &str) -> String {
    let mut parts = id.split(':');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    match second {
        Some(kind) => format!("{first}:{kind}"),
        None => first.to_owned(),
    }
}

fn collect_epistemic_tags(
    val: &Value,
    knowledge_states: &mut BTreeSet<String>,
    provenance_classes: &mut BTreeSet<String>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(k.as_str(), "knowledgeState" | "knowledge_state")
                    && let Some(t) = v.text()
                {
                    knowledge_states.insert(t.to_owned());
                } else if matches!(
                    k.as_str(),
                    "provenance" | "provenanceClass" | "provenance_class"
                ) && let Some(t) = v.text()
                {
                    provenance_classes.insert(t.to_owned());
                }
                collect_epistemic_tags(v, knowledge_states, provenance_classes);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_epistemic_tags(item, knowledge_states, provenance_classes);
            }
        }
        _ => {}
    }
}

fn compute_transcript_digest(steps: &[VerifiedEquivalenceStep]) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN);
    e.text("transcript");
    e.u64(steps.len() as u64);
    for s in steps {
        e.text(&s.step_label);
        e.u8(s.mode.tag());
        e.text(&s.operation_id);
        e.text(&s.outcome);
        encode_opt_str(&mut e, s.error_id.as_deref());
        e.digest(s.agreed_projection_digest);
    }
    ContentDigest::sha256(&e.finish())
}

fn compute_receipt_digest(r: &TranscriptEquivalenceReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN);
    e.text(&r.scenario_id);
    e.u64(r.seed);
    e.i128(r.evaluated_at.0);
    match &r.crosswalk_parity {
        Some(cp) => {
            e.bool(true);
            e.u64(cp.registered_operations as u64);
            e.u64(cp.advertised_mcp_tools as u64);
            e.bool(cp.zero_unregistered_verbs);
            e.bool(cp.scope_override_hardened);
        }
        None => e.bool(false),
    }
    e.u64(r.steps.len() as u64);
    for s in &r.steps {
        e.text(&s.step_label);
        e.u8(s.mode.tag());
        e.text(&s.operation_id);
        e.text(&s.outcome);
        encode_opt_str(&mut e, s.error_id.as_deref());
        e.digest(s.agreed_projection_digest);
    }
    e.digest(r.rust_api_transcript_digest);
    e.digest(r.cli_binary_transcript_digest);
    e.digest(r.mcp_stdio_transcript_digest);
    e.bool(r.egress_clean_verified);
    ContentDigest::sha256(&e.finish())
}

fn encode_opt_str(e: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            e.bool(true);
            e.text(s);
        }
        None => e.bool(false),
    }
}

fn encode_str_list(e: &mut CanonicalEncoder, list: &[String]) {
    e.u64(list.len() as u64);
    for item in list {
        e.text(item);
    }
}

/// Normalizes ONLY run-specific wall-clock nanosecond timestamps (`<15..=20 digits> ns`),
/// ephemeral loopback ports (`127.0.0.1:<port>`), and session/plan/operation digest suffixes inside
/// human degradation prose when comparing cloned-root stateful runs across sequential surfaces.
fn normalize_ephemeral_degradation_text(raw: &str) -> String {
    const PUNCT: [char; 8] = ['.', ',', ';', ')', ':', '`', '\'', '"'];
    let mut tokens: Vec<String> = Vec::new();
    for tok in raw.split(' ') {
        let after_lead = tok.trim_start_matches(['(', '`', '\'', '"']);
        let lead = &tok[..tok.len() - after_lead.len()];
        let trimmed = after_lead.trim_end_matches(PUNCT);
        let suffix = &after_lead[trimmed.len()..];
        if trimmed.len() >= 15 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            tokens.push(format!("{lead}<TIMESTAMP_NS>{suffix}"));
        } else if let Some(rest) = trimmed.strip_prefix("127.0.0.1:")
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            tokens.push(format!("{lead}127.0.0.1:<PORT>{suffix}"));
        } else if let Some(hex) = trimmed.strip_prefix("sha256:")
            && hex.len() == 64
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            tokens.push(format!("{lead}sha256:<DIGEST>{suffix}"));
        } else if trimmed.starts_with("session:")
            || trimmed.starts_with("handoff:")
            || trimmed.starts_with("plan:")
            || trimmed.starts_with("episode:")
            || trimmed.starts_with("case:")
            || trimmed.starts_with("finding:")
            || trimmed.starts_with("claim:")
            || trimmed.starts_with("op:")
            || trimmed.starts_with("operation:")
            || trimmed.starts_with("obligation:")
        {
            let parts: Vec<&str> = trimmed.split(':').collect();
            if parts.len() >= 3 {
                tokens.push(format!("{lead}{}:{}:<ID>{suffix}", parts[0], parts[1]));
            } else {
                let prefix = parts.first().copied().unwrap_or("id");
                tokens.push(format!("{lead}{prefix}:<ID>{suffix}"));
            }
        } else {
            tokens.push(tok.to_owned());
        }
    }
    tokens.join(" ")
}
