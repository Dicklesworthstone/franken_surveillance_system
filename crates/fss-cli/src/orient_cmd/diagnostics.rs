#![forbid(unsafe_code)]
//! Execution-phase diagnostics, redaction, render errors, request digests, and read-only
//! execution boundaries shared across CLI agent commands.

use fss_core::{CanonicalEncoder, ContentDigest, ExecutionBoundary};
use fss_reference::agent_orient::DeploymentReadError;

use crate::diagnostic::escape_json_str;
use crate::error::{ERR_CLI_RUNTIME_FAILURE, ERR_DOCTOR_NOT_A_DEPLOYMENT, ExitIdentity};
use crate::redact::redact_value_or_digest;

/// Why a typed answer could not be rendered (an internal failure, never a partial answer).
#[derive(Debug)]
pub(crate) struct RenderError(pub(crate) &'static str);

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RenderError {}

/// Execution-phase refusal rendered as `fss.cli_diagnostic.v1` (no anchor exists to answer at).
pub(crate) fn execution_diagnostic(
    command: &str,
    root: &std::path::Path,
    error_id: &str,
    exit: ExitIdentity,
) -> String {
    execution_diagnostic_with_detail(command, root, error_id, exit, None, None)
}

/// Execution-phase refusal rendered as `fss.cli_diagnostic.v1`, preserving redacted error detail
/// and a safe recovery hint so callers never see opaque `ERR-CLI-RUNTIME-FAILURE-001` swallows.
pub(crate) fn execution_diagnostic_with_detail(
    command: &str,
    root: &std::path::Path,
    error_id: &str,
    exit: ExitIdentity,
    detail: Option<&str>,
    recovery_hint: Option<&str>,
) -> String {
    ExecutionDiagnostic::new(command, error_id, exit).render(
        &root.to_string_lossy(),
        detail,
        recovery_hint,
    )
}

/// Keep the action state and retry advice together. Once a requested write has
/// begun, a failed operation can have durable output and must be reconciled.
#[derive(Clone, Copy)]
pub(crate) enum Recovery {
    Operator,
    NeverUnchanged,
    SafeReadRetry,
    WriteStarted,
}

/// One closed execution diagnostic for refusals before a typed answer is available.
pub(crate) struct ExecutionDiagnostic<'a> {
    command: &'a str,
    error_id: &'a str,
    exit: ExitIdentity,
    recovery: Recovery,
    site_filter: bool,
}

impl<'a> ExecutionDiagnostic<'a> {
    pub(crate) const fn new(command: &'a str, error_id: &'a str, exit: ExitIdentity) -> Self {
        Self {
            command,
            error_id,
            exit,
            recovery: Recovery::Operator,
            site_filter: false,
        }
    }

    pub(crate) const fn recovery(mut self, recovery: Recovery) -> Self {
        self.recovery = recovery;
        self
    }

    pub(crate) fn wrong_site(command: &'a str, site: &str, reason: &str) -> (String, ExitIdentity) {
        let mut diagnostic = Self::new(
            command,
            crate::session_cmd::ERR_OP_REQUEST_REFUSED,
            ExitIdentity::AGENT_REFUSED,
        )
        .recovery(Recovery::NeverUnchanged);
        diagnostic.site_filter = true;
        (diagnostic.render(site, Some(reason), None), diagnostic.exit)
    }

    pub(crate) fn refusal(self, detail: &str, hint: &str) -> (String, ExitIdentity) {
        (
            self.render("[redacted]", Some(detail), Some(hint)),
            self.exit,
        )
    }

    pub(crate) fn render(&self, input: &str, detail: Option<&str>, hint: Option<&str>) -> String {
        let (effect_started, retryable, recovery_class) = match self.recovery {
            Recovery::Operator => (false, false, "operator_action_required"),
            Recovery::NeverUnchanged => (false, false, "never_unchanged"),
            Recovery::SafeReadRetry => (false, true, "safe_read_retry"),
            Recovery::WriteStarted => (true, false, "reconciliation_required"),
        };
        let mut extras = String::new();
        for (key, value) in [("detail", detail), ("recovery_hint", hint)] {
            if let Some(text) = value.filter(|text| !text.trim().is_empty()) {
                extras.push_str(",\"");
                extras.push_str(key);
                extras.push_str("\":\"");
                extras.push_str(&escape_json_str(&sanitize_diagnostic_text(text)));
                extras.push('"');
            }
        }
        let command = escape_json_str(self.command);
        let error_id = escape_json_str(self.error_id);
        let suffix = if self.site_filter { "-site" } else { "" };
        format!(
            concat!(
                r#"{{"schema":"fss.cli_diagnostic.v1","phase":"execution","binary":"fss","command":"{command}","#,
                r#""argument_index":null,"redacted_input":"{input}","error_id":"{error_id}","exit_id":"{exit_id}","#,
                r#""exit_code":{code},"contract_basis":"fss/1","effect_started":{effect_started},"retryable":{retryable},"#,
                r#""recovery_class":"{recovery_class}","correlation_id":"corr-fss-{error_id}","#,
                r#""proof_handle":"fss://proof/cli/{command}{suffix}-refusal"{extras}}}"#,
            ),
            command = command,
            input = escape_json_str(&redact_value_or_digest(input)),
            error_id = error_id,
            exit_id = self.exit.identifier,
            code = self.exit.code,
            effect_started = effect_started,
            retryable = retryable,
            recovery_class = recovery_class,
            suffix = suffix,
            extras = extras,
        )
    }
}

pub(super) fn sanitize_diagnostic_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let scrubbed_tokens: Vec<String> = cleaned
        .split_whitespace()
        .map(scrub_diagnostic_token)
        .collect();
    let joined = scrubbed_tokens.join(" ");
    const MAX_DETAIL_BYTES: usize = 512;
    if joined.len() <= MAX_DETAIL_BYTES {
        return joined;
    }
    let mut end = MAX_DETAIL_BYTES.saturating_sub(3);
    while !joined.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &joined[..end])
}

fn scrub_diagnostic_token(token: &str) -> String {
    // Redact URL userinfo (`scheme://user:pass@host/...` -> `scheme://<redacted>@host/...`).
    if let Some(scheme_end) = token.find("://") {
        let after_scheme = &token[scheme_end + 3..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let scheme = &token[..scheme_end + 3];
            let rest = &after_scheme[at_pos + 1..];
            return format!("{scheme}<redacted>@{rest}");
        }
    }
    // Redact secret key=value or key:value tokens while preserving the key name.
    let lower = token.to_ascii_lowercase();
    for sep in ['=', ':'] {
        if let Some(pos) = lower.find(sep) {
            let key = &lower[..pos];
            if matches!(
                key,
                "password"
                    | "passwd"
                    | "pwd"
                    | "token"
                    | "access_token"
                    | "refresh_token"
                    | "secret"
                    | "api_key"
                    | "apikey"
                    | "authorization"
                    | "cookie"
                    | "bearer"
            ) {
                return format!("{}{sep}<redacted>", &token[..pos]);
            }
        }
    }
    token.to_owned()
}

pub(crate) fn read_refusal(
    command: &str,
    root: &std::path::Path,
    error: &DeploymentReadError,
) -> (String, ExitIdentity) {
    let detail = error.to_string();
    match error {
        DeploymentReadError::NotADeployment { .. } => (
            execution_diagnostic_with_detail(
                command,
                root,
                ERR_DOCTOR_NOT_A_DEPLOYMENT,
                ExitIdentity::DOCTOR_NOT_A_DEPLOYMENT,
                Some(&detail),
                Some(
                    "Verify --root points to an initialized FSS deployment containing LAYOUT and ledger/.",
                ),
            ),
            ExitIdentity::DOCTOR_NOT_A_DEPLOYMENT,
        ),
        DeploymentReadError::Unreadable { .. }
        | DeploymentReadError::Corrupt { .. }
        | DeploymentReadError::NotCommitted { .. } => (
            execution_diagnostic_with_detail(
                command,
                root,
                ERR_CLI_RUNTIME_FAILURE,
                ExitIdentity::RUNTIME_FAILURE,
                Some(&detail),
                Some(
                    "Inspect the deployment read-only with `fss doctor --json --root <DIR>` before retrying.",
                ),
            ),
            ExitIdentity::RUNTIME_FAILURE,
        ),
    }
}

pub(crate) fn internal_failure(command: &str, root: &std::path::Path) -> (String, ExitIdentity) {
    internal_failure_with_detail(
        command,
        root,
        "unexpected internal rendering or contract failure",
    )
}

pub(crate) fn internal_failure_with_detail(
    command: &str,
    root: &std::path::Path,
    detail: &str,
) -> (String, ExitIdentity) {
    (
        execution_diagnostic_with_detail(
            command,
            root,
            ERR_CLI_RUNTIME_FAILURE,
            ExitIdentity::RUNTIME_FAILURE,
            Some(detail),
            Some(
                "Inspect the `detail` field and run `fss doctor --json --root <DIR>` to verify deployment integrity.",
            ),
        ),
        ExitIdentity::RUNTIME_FAILURE,
    )
}

pub(crate) fn request_identity(
    domain: &str,
    parts: impl FnOnce(&mut CanonicalEncoder),
) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(domain);
    parts(&mut encoder);
    ContentDigest::sha256(&encoder.finish())
}

pub(crate) fn read_only_boundary(completed: String) -> ExecutionBoundary {
    ExecutionBoundary {
        completed: vec![completed],
        not_started: vec!["Every listed affordance: this read executes none of them.".to_owned()],
        possibly_occurred: Vec::new(),
        preserved_truth: vec![
            "The deployment root was only read: no file was created, written, locked, or \
             repaired."
                .to_owned(),
        ],
        invalidated: Vec::new(),
    }
}

pub(crate) fn rendered(
    result: Result<String, Box<dyn std::error::Error>>,
    exit: ExitIdentity,
    command: &str,
    root: &std::path::Path,
) -> (String, ExitIdentity) {
    match result {
        Ok(json) => (json, exit),
        Err(error) => internal_failure_with_detail(command, root, &error.to_string()),
    }
}
