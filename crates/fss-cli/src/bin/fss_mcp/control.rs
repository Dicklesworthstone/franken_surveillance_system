#![forbid(unsafe_code)]
//! Pure MCP projection of the existing native alert control grammar.
//! No deployment read, file lookup, capability minting, execution or retry lives here.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

use fss_cli::effect_cmd::EffectCommand;
pub(super) use fss_cli::query_cmd::ops_targets::intents::{CommitIntentId, PlanIntentId};
use fss_cli::{FssCommand, parse_fss_args};
use fss_reference::alert_reconcile::MAX_RECONCILE_STATEMENT_BYTES;

use super::json::Value;

type Refusal = (i32, &'static str);

pub(super) const PLAN_TOOL: &str = r#"{"name":"plan","description":"AOP-007: publish a witnessed native ControlPlan in the fixed deployment. intent=alert without approve publishes cognition only; the exact returned plan approval durably prepares that same alert and still sends nothing. intent=close records the native immutable execution episode or withdraws a never-prepared plan; unresolved effects cannot be silently closed. Plans and recommendations grant no effect authority. intent=mission-bind explicitly enrolls one owned plan-outcome objective and session admission-clock deadline; intent=mission-assess records proof-derived lifecycle under an exact retained mission revision. These intents write cognition only and do not establish physical-event truth. intent=camera-supervision, intent=privacy-mask, intent=evidence-hold, and intent=retention-policy preview bounded operational mutations and return exact approvalDigest values for commit.","inputSchema":{"type":"object","oneOf":[{"type":"object","properties":{"intent":{"const":"alert"},"session":{"type":"string","minLength":1,"maxLength":128},"event_id":{"type":"string","minLength":1,"maxLength":128},"relay":{"type":"string","minLength":1,"maxLength":128,"description":"Exact literal IP:PORT; no DNS or URL."},"path":{"type":"string","minLength":1,"maxLength":4096,"description":"Literal absolute webhook path."},"plaintext_approval":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71},"disclosure_profile":{"type":"string","enum":["references-v1","event-metadata-v1"],"description":"Default references-v1 preserves opaque references only. event-metadata-v1 discloses declared event/zone/uncertainty metadata and requires separate metadata_approval."},"metadata_approval":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"description":"Nonzero owner metadata-disclosure approval; required only for event-metadata-v1 and rejected otherwise.","not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"deadline_ms":{"type":"integer","minimum":1,"maximum":60000},"case":{"type":"string","minLength":1,"maxLength":128},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71}},"required":["intent","session","event_id","relay","path","plaintext_approval","deadline_ms"],"additionalProperties":false,"allOf":[{"if":{"properties":{"disclosure_profile":{"const":"event-metadata-v1"}},"required":["disclosure_profile"]},"then":{"required":["metadata_approval"]},"else":{"not":{"required":["metadata_approval"]}}}]},{"type":"object","properties":{"intent":{"const":"close"},"session":{"type":"string","minLength":1,"maxLength":128},"plan":{"type":"string","minLength":1,"maxLength":128}},"required":["intent","session","plan"],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"mission-bind"},"session":{"type":"string","minLength":1,"maxLength":128},"plan":{"type":"string","minLength":1,"maxLength":128},"decision_deadline_ns":{"oneOf":[{"type":"integer","minimum":1},{"type":"string","pattern":"^[1-9][0-9]*$"}],"description":"Exact signed 128-bit Unix nanoseconds for live admission; use a decimal string when a client cannot preserve integer precision."}},"required":["intent","session","plan","decision_deadline_ns"],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"mission-assess"},"session":{"type":"string","minLength":1,"maxLength":128},"plan":{"type":"string","minLength":1,"maxLength":128},"expected_mission":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71}},"required":["intent","session","plan","expected_mission"],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"camera-supervision"},"session":{"type":"string","minLength":1,"maxLength":128},"op":{"type":"string","enum":["start_camera","stop_camera","snapshot_camera","reload_manifest","probe_detect","trigger_scrub"]},"camera_id":{"type":"string","minLength":1,"maxLength":128},"site_id":{"type":"string","minLength":1,"maxLength":128},"idempotency_key":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"description":"Exact stable request key. Preserve for retries; use a distinct key for a distinct intended control."}},"required":["intent","op"],"additionalProperties":false,"allOf":[{"if":{"properties":{"op":{"enum":["start_camera","stop_camera","snapshot_camera"]}},"required":["op"]},"then":{"required":["camera_id"]}},{"if":{"properties":{"op":{"enum":["reload_manifest","trigger_scrub"]}},"required":["op"]},"then":{"not":{"required":["camera_id"]}}}]},{"type":"object","properties":{"intent":{"const":"privacy-mask"},"session":{"type":"string","minLength":1,"maxLength":128},"sensor":{"type":"string","minLength":1,"maxLength":128},"resolution":{"type":"array","minItems":2,"maxItems":2,"items":{"oneOf":[{"type":"integer","minimum":1,"maximum":4294967295},{"type":"string","pattern":"^[1-9][0-9]*$"}]}},"rectangles":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"array","minItems":4,"maxItems":4,"prefixItems":[{"oneOf":[{"type":"integer","minimum":0,"maximum":4294967295},{"type":"string","pattern":"^(0|[1-9][0-9]*)$"}]},{"oneOf":[{"type":"integer","minimum":0,"maximum":4294967295},{"type":"string","pattern":"^(0|[1-9][0-9]*)$"}]},{"oneOf":[{"type":"integer","minimum":1,"maximum":4294967295},{"type":"string","pattern":"^[1-9][0-9]*$"}]},{"oneOf":[{"type":"integer","minimum":1,"maximum":4294967295},{"type":"string","pattern":"^[1-9][0-9]*$"}]}],"items":false}}},"required":["intent","sensor","resolution","rectangles"],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"evidence-hold"},"session":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["place","release","retain","expire"]},"hold_id":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_-]+$"},"import_id":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"reason":{"type":"string","minLength":1,"maxLength":512},"until_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"attested_earliest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"attested_latest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]}},"required":["intent","hold_id","import_id","reason"],"dependentRequired":{"attested_earliest_ns":["attested_latest_ns"],"attested_latest_ns":["attested_earliest_ns"]},"allOf":[{"if":{"properties":{"action":{"const":"retain"}},"required":["action"]},"then":{"required":["until_ns"]}},{"if":{"properties":{"action":{"const":"expire"}},"required":["action"]},"then":{"required":["until_ns","attested_earliest_ns","attested_latest_ns"]}}],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"retention-policy"},"session":{"type":"string","minLength":1,"maxLength":128},"sensor":{"type":"string","minLength":1,"maxLength":128},"enabled":{"type":"boolean"},"retain_for_ns":{"oneOf":[{"type":"integer","minimum":1},{"type":"string","pattern":"^[1-9][0-9]*$"}]},"max_retained_source_bytes":{"oneOf":[{"type":"integer","minimum":1},{"type":"string","pattern":"^[1-9][0-9]*$"}]},"expected_policy":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"attested_earliest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"attested_latest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"reason":{"type":"string","minLength":1,"maxLength":512}},"required":["intent","sensor","retain_for_ns","attested_earliest_ns","attested_latest_ns","reason"],"additionalProperties":false}]},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}"#;

pub(super) const COMMIT_TOOL: &str = r#"{"name":"commit","description":"AOP-008: dispatch, reconcile, or commit an exact approved operational intent through its durable native owner. intent=dispatch requires a retained plan and its exact prepared dispatch approval; it revalidates before durably committing and makes at most one bounded relay attempt. An already-dispatched operation is never resent. Relay acceptance is not human delivery. intent=reconcile previews or records an exactly approved owner attestation with explicit operator_asserted provenance and no network I/O. After response loss inspect with wait and reconcile indeterminacy; never invent an approval or blindly resend. intent=camera-supervision, intent=privacy-mask, intent=evidence-hold, and intent=retention-policy durably commit exact preview-bound operational approvals.","inputSchema":{"type":"object","oneOf":[{"type":"object","properties":{"intent":{"const":"dispatch"},"plan":{"type":"string","minLength":1,"maxLength":128},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71}},"required":["intent","plan","approve"],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"reconcile"},"operation_id":{"type":"string","minLength":1,"maxLength":128},"outcome":{"type":"string","enum":["delivered","not_delivered"]},"evidence":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71},"statement":{"type":"string","minLength":1,"maxLength":1024,"description":"Literal owner attestation, at most 1024 UTF-8 bytes; never a file path to read."},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71}},"required":["intent","operation_id","outcome","evidence","statement"],"additionalProperties":false},{"type":"object","properties":{"intent":{"const":"camera-supervision"},"session":{"type":"string","minLength":1,"maxLength":128},"op":{"type":"string","enum":["start_camera","stop_camera","snapshot_camera","reload_manifest","probe_detect","trigger_scrub"]},"camera_id":{"type":"string","minLength":1,"maxLength":128},"site_id":{"type":"string","minLength":1,"maxLength":128},"idempotency_key":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"description":"Exact stable request key. Preserve for retries; use a distinct key for a distinct intended control."},"approval_digest":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}},"required":["intent","op","idempotency_key"],"additionalProperties":false,"allOf":[{"if":{"properties":{"op":{"enum":["start_camera","stop_camera","snapshot_camera"]}},"required":["op"]},"then":{"required":["camera_id"]}},{"if":{"properties":{"op":{"enum":["reload_manifest","trigger_scrub"]}},"required":["op"]},"then":{"not":{"required":["camera_id"]}}}],"oneOf":[{"required":["approval_digest"],"not":{"required":["approve"]}},{"required":["approve"],"not":{"required":["approval_digest"]}}]},{"type":"object","properties":{"intent":{"const":"privacy-mask"},"session":{"type":"string","minLength":1,"maxLength":128},"sensor":{"type":"string","minLength":1,"maxLength":128},"resolution":{"type":"array","minItems":2,"maxItems":2,"items":{"oneOf":[{"type":"integer","minimum":1,"maximum":4294967295},{"type":"string","pattern":"^[1-9][0-9]*$"}]}},"rectangles":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"array","minItems":4,"maxItems":4,"prefixItems":[{"oneOf":[{"type":"integer","minimum":0,"maximum":4294967295},{"type":"string","pattern":"^(0|[1-9][0-9]*)$"}]},{"oneOf":[{"type":"integer","minimum":0,"maximum":4294967295},{"type":"string","pattern":"^(0|[1-9][0-9]*)$"}]},{"oneOf":[{"type":"integer","minimum":1,"maximum":4294967295},{"type":"string","pattern":"^[1-9][0-9]*$"}]},{"oneOf":[{"type":"integer","minimum":1,"maximum":4294967295},{"type":"string","pattern":"^[1-9][0-9]*$"}]}],"items":false}},"approval_digest":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}},"required":["intent","sensor","resolution","rectangles"],"additionalProperties":false,"oneOf":[{"required":["approval_digest"],"not":{"required":["approve"]}},{"required":["approve"],"not":{"required":["approval_digest"]}}]},{"type":"object","properties":{"intent":{"const":"evidence-hold"},"session":{"type":"string","minLength":1,"maxLength":128},"action":{"type":"string","enum":["place","release","retain","expire"]},"hold_id":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_-]+$"},"import_id":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"reason":{"type":"string","minLength":1,"maxLength":512},"until_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"attested_earliest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"attested_latest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"approval_digest":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}},"required":["intent","hold_id","import_id","reason"],"dependentRequired":{"attested_earliest_ns":["attested_latest_ns"],"attested_latest_ns":["attested_earliest_ns"]},"allOf":[{"if":{"properties":{"action":{"const":"retain"}},"required":["action"]},"then":{"required":["until_ns"]}},{"if":{"properties":{"action":{"const":"expire"}},"required":["action"]},"then":{"required":["until_ns","attested_earliest_ns","attested_latest_ns"]}}],"additionalProperties":false,"oneOf":[{"required":["approval_digest"],"not":{"required":["approve"]}},{"required":["approve"],"not":{"required":["approval_digest"]}}]},{"type":"object","properties":{"intent":{"const":"retention-policy"},"session":{"type":"string","minLength":1,"maxLength":128},"sensor":{"type":"string","minLength":1,"maxLength":128},"enabled":{"type":"boolean"},"retain_for_ns":{"oneOf":[{"type":"integer","minimum":1},{"type":"string","pattern":"^[1-9][0-9]*$"}]},"max_retained_source_bytes":{"oneOf":[{"type":"integer","minimum":1},{"type":"string","pattern":"^[1-9][0-9]*$"}]},"expected_policy":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"attested_earliest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"attested_latest_ns":{"oneOf":[{"type":"integer"},{"type":"string","pattern":"^(0|-?[1-9][0-9]*)$"}]},"reason":{"type":"string","minLength":1,"maxLength":512},"approval_digest":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71,"not":{"const":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}},"required":["intent","sensor","retain_for_ns","attested_earliest_ns","attested_latest_ns","reason"],"additionalProperties":false,"oneOf":[{"required":["approval_digest"],"not":{"required":["approve"]}},{"required":["approve"],"not":{"required":["approval_digest"]}}]}]},"annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":true}}"#;

pub(super) const CANCEL_TOOL: &str = r#"{"name":"cancel","description":"AOP-010: preview then exactly approve cancellation of one still-prepared native alert or revocation of one owned session. Choose exactly one of operation_id or session. Session revocation drains the existing session lock, retains a durable tombstone and original approval, clears aliases and prevents future session use. Plans, pending deliveries, claims and external obligations remain retained; live claims can be explicitly reclaimed by an admitted same-mission session. It never cancels a dispatched effect or proves delivery. Exact completed retries recover the original receipt. No network I/O or implicit retry.","inputSchema":{"type":"object","oneOf":[{"type":"object","properties":{"operation_id":{"type":"string","minLength":1,"maxLength":128},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71}},"required":["operation_id"],"additionalProperties":false},{"type":"object","properties":{"session":{"type":"string","minLength":1,"maxLength":128},"approve":{"type":"string","pattern":"^sha256:[0-9a-fA-F]{64}$","minLength":71,"maxLength":71}},"required":["session"],"additionalProperties":false}]},"annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}}"#;

fn only(args: &BTreeMap<String, Value>, names: &[&str]) -> Result<(), Refusal> {
    if args.keys().all(|key| names.contains(&key.as_str())) {
        Ok(())
    } else {
        Err((
            -32602,
            "Unexpected control argument, mixed intent or scope override",
        ))
    }
}

fn text<'a>(
    args: &'a BTreeMap<String, Value>,
    key: &str,
    maximum: usize,
) -> Result<&'a str, Refusal> {
    args.get(key)
        .and_then(Value::text)
        .filter(|value| !value.is_empty() && value.len() <= maximum)
        .ok_or((-32602, "Expected a non-empty bounded control string"))
}

fn put(
    argv: &mut Vec<OsString>,
    args: &BTreeMap<String, Value>,
    key: &str,
    flag: &str,
    maximum: usize,
) -> Result<(), Refusal> {
    let value = text(args, key, maximum)?;
    // Inline values are literal values even if they resemble another flag or a filename.
    argv.push(format!("{flag}={value}").into());
    Ok(())
}

fn optional_approval(
    argv: &mut Vec<OsString>,
    args: &BTreeMap<String, Value>,
) -> Result<(), Refusal> {
    if args.contains_key("approve") {
        put(argv, args, "approve", "--approve", 71)?;
    }
    Ok(())
}

fn deadline(args: &BTreeMap<String, Value>) -> Result<u64, Refusal> {
    let Some(Value::Number(raw)) = args.get("deadline_ms") else {
        return Err((-32602, "Expected a positive integer deadline_ms"));
    };
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err((-32602, "Expected a positive integer deadline_ms"));
    }
    raw.parse::<u64>()
        .ok()
        .filter(|value| (1..=fss_cli::alert_effect::MAX_DEADLINE_MS).contains(value))
        .ok_or((-32602, "Dispatch deadline_ms must be in 1..60000"))
}

fn mission_deadline(args: &BTreeMap<String, Value>) -> Result<String, Refusal> {
    let value = args
        .get("decision_deadline_ns")
        .ok_or((-32602, "Expected an explicit mission decision_deadline_ns"))?;
    let raw = match value {
        Value::Number(raw) => raw.as_str(),
        value => value
            .text()
            .ok_or((-32602, "Expected exact signed decimal nanoseconds"))?,
    };
    raw.parse::<i128>()
        .ok()
        .filter(|value| *value > 0 && value.to_string() == raw)
        .map(|value| value.to_string())
        .ok_or((
            -32602,
            "Expected canonical positive signed 128-bit decision_deadline_ns",
        ))
}

/// Convert one admitted control tool into the existing typed CLI command. The caller alone
/// invokes the native owner after its ordinary JSON-RPC initialization/notification checks.
pub(super) fn command(
    name: &str,
    root: &OsStr,
    principal: &str,
    args: &BTreeMap<String, Value>,
) -> Result<FssCommand, Refusal> {
    let mut argv: Vec<OsString> = vec![
        name.into(),
        "--json".into(),
        "--root".into(),
        root.to_owned(),
        format!("--principal={principal}").into(),
    ];
    match name {
        "plan" => match PlanIntentId::parse(text(args, "intent", 32)?) {
            Some(PlanIntentId::Alert) => {
                only(
                    args,
                    &[
                        "intent",
                        "session",
                        "event_id",
                        "relay",
                        "path",
                        "plaintext_approval",
                        "disclosure_profile",
                        "metadata_approval",
                        "deadline_ms",
                        "case",
                        "approve",
                    ],
                )?;
                argv.push("--intent=alert".into());
                for (key, flag, maximum) in [
                    ("session", "--session", 128),
                    ("event_id", "--event-id", 128),
                    ("relay", "--relay", 128),
                    ("path", "--path", 4096),
                    ("plaintext_approval", "--plaintext-approval", 71),
                ] {
                    put(&mut argv, args, key, flag, maximum)?;
                }
                for (key, flag, maximum) in [
                    ("disclosure_profile", "--disclosure-profile", 32),
                    ("metadata_approval", "--metadata-approval", 71),
                ] {
                    if args.contains_key(key) {
                        put(&mut argv, args, key, flag, maximum)?;
                    }
                }
                argv.push(format!("--deadline-ms={}", deadline(args)?).into());
                if args.contains_key("case") {
                    put(&mut argv, args, "case", "--case", 128)?;
                }
                optional_approval(&mut argv, args)?;
            }
            Some(PlanIntentId::Close) => {
                only(args, &["intent", "session", "plan"])?;
                put(&mut argv, args, "session", "--session", 128)?;
                put(&mut argv, args, "plan", "--close", 128)?;
            }
            Some(PlanIntentId::MissionBind) => {
                only(args, &["intent", "session", "plan", "decision_deadline_ns"])?;
                put(&mut argv, args, "session", "--session", 128)?;
                put(&mut argv, args, "plan", "--mission-bind", 128)?;
                argv.push(format!("--mission-deadline-ns={}", mission_deadline(args)?).into());
            }
            Some(PlanIntentId::MissionAssess) => {
                only(args, &["intent", "session", "plan", "expected_mission"])?;
                put(&mut argv, args, "session", "--session", 128)?;
                put(&mut argv, args, "plan", "--mission-assess", 128)?;
                put(
                    &mut argv,
                    args,
                    "expected_mission",
                    "--expected-mission",
                    71,
                )?;
            }
            Some(
                PlanIntentId::CameraSupervision
                | PlanIntentId::PrivacyMask
                | PlanIntentId::EvidenceHold
                | PlanIntentId::RetentionPolicy,
            ) => return Err((-32602, "Operational plan intent must route via ops")),
            None => return Err((-32602, "Unsupported plan intent")),
        },
        "commit" => match CommitIntentId::parse(text(args, "intent", 32)?) {
            Some(CommitIntentId::Dispatch) => {
                only(args, &["intent", "plan", "approve"])?;
                put(&mut argv, args, "plan", "--plan", 128)?;
                put(&mut argv, args, "approve", "--approve", 71)?;
            }
            Some(CommitIntentId::Reconcile) => {
                only(
                    args,
                    &[
                        "intent",
                        "operation_id",
                        "outcome",
                        "evidence",
                        "statement",
                        "approve",
                    ],
                )?;
                let outcome = text(args, "outcome", 32)?;
                if !matches!(outcome, "delivered" | "not_delivered") {
                    return Err((-32602, "Unsupported reconciliation outcome"));
                }
                argv.push(format!("--reconcile={outcome}").into());
                put(&mut argv, args, "operation_id", "--operation", 128)?;
                put(&mut argv, args, "evidence", "--evidence", 71)?;
                put(
                    &mut argv,
                    args,
                    "statement",
                    "--statement",
                    MAX_RECONCILE_STATEMENT_BYTES,
                )?;
                optional_approval(&mut argv, args)?;
            }
            Some(
                CommitIntentId::CameraSupervision
                | CommitIntentId::PrivacyMask
                | CommitIntentId::EvidenceHold
                | CommitIntentId::RetentionPolicy,
            ) => return Err((-32602, "Operational commit intent must route via ops")),
            None => return Err((-32602, "Unsupported commit intent")),
        },
        "cancel" => {
            if args.contains_key("session") {
                only(args, &["session", "approve"])?;
                put(&mut argv, args, "session", "--session", 128)?;
            } else {
                only(args, &["operation_id", "approve"])?;
                put(&mut argv, args, "operation_id", "--operation", 128)?;
            }
            optional_approval(&mut argv, args)?;
        }
        _ => return Err((-32602, "Unsupported control tool")),
    }
    let command = parse_fss_args(argv)
        .map_err(|_| (-32602, "Control arguments failed native typed validation"))?;
    let admitted = match &command {
        FssCommand::Effect(effect) => matches!(
            (name, effect.as_ref()),
            (
                "plan",
                EffectCommand::Plan(_) | EffectCommand::Close(_) | EffectCommand::Mission(_)
            ) | (
                "commit",
                EffectCommand::Commit(_) | EffectCommand::Reconcile(_)
            ) | (
                "cancel",
                EffectCommand::Cancel(_) | EffectCommand::CancelSession(_)
            )
        ),
        _ => false,
    };
    if !admitted {
        return Err((-32603, "Native control command boundary refused conversion"));
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRINCIPAL: &str = "principal:mcp-control-test";
    const ROOT: &str = "/owner/fixed/deployment";
    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const ALERT: &str = r#"{"intent":"alert","session":"session:one","event_id":"event:one","relay":"127.0.0.1:9","path":"/alert","plaintext_approval":"sha256:1111111111111111111111111111111111111111111111111111111111111111","deadline_ms":5000}"#;

    fn args(raw: &str) -> Result<BTreeMap<String, Value>, &'static str> {
        match super::super::json::parse(raw).map_err(|()| "invalid test JSON")? {
            Value::Object(args) => Ok(args),
            _ => Err("test arguments are not an object"),
        }
    }

    fn mapped(name: &str, raw: &str) -> Result<EffectCommand, &'static str> {
        match command(name, OsStr::new(ROOT), PRINCIPAL, &args(raw)?)
            .map_err(|(_, message)| message)?
        {
            FssCommand::Effect(effect) => Ok(*effect),
            _ => Err("not a native effect command"),
        }
    }

    #[test]
    fn mission_mapping_preserves_exact_deadlines_and_refuses_scope_or_state_overrides()
    -> Result<(), &'static str> {
        use fss_reference::deployment_session::mission::MissionAction;
        for deadline in [
            "170141183460469231731687303715884105727",
            "\"170141183460469231731687303715884105727\"",
        ] {
            let raw = format!(
                r#"{{"intent":"mission-bind","session":"session:one","plan":"plan:one","decision_deadline_ns":{deadline}}}"#
            );
            let EffectCommand::Mission(mission) = mapped("plan", &raw)? else {
                return Err("not a mission enrollment");
            };
            assert_eq!(mission.root, std::path::Path::new(ROOT));
            assert_eq!(mission.principal.as_str(), PRINCIPAL);
            assert!(matches!(
                mission.action,
                MissionAction::Adopt {
                    decision_deadline: fss_core::TimestampNs(i128::MAX),
                    ..
                }
            ));
        }
        let raw = format!(
            r#"{{"intent":"mission-assess","session":"session:one","plan":"plan:one","expected_mission":"{DIGEST}"}}"#
        );
        let EffectCommand::Mission(mission) = mapped("plan", &raw)? else {
            return Err("not a mission assessment");
        };
        assert!(
            matches!(mission.action, MissionAction::Assess { expected, .. }
            if expected.to_text() == DIGEST)
        );
        for forbidden in [
            "root",
            "principal",
            "state",
            "approve",
            "decision_deadline_ns",
        ] {
            let mut candidate = args(&raw)?;
            candidate.insert(forbidden.to_owned(), Value::Text("ignored".to_owned()));
            assert!(command("plan", OsStr::new(ROOT), PRINCIPAL, &candidate).is_err());
        }
        for deadline in [
            "1e9",
            "1.0",
            "\"+12\"",
            "\"01\"",
            "true",
            "null",
            "170141183460469231731687303715884105728",
        ] {
            let raw = format!(
                r#"{{"intent":"mission-bind","session":"session:one","plan":"plan:one","decision_deadline_ns":{deadline}}}"#
            );
            assert!(mapped("plan", &raw).is_err());
        }
        Ok(())
    }

    #[test]
    fn control_mapping_keeps_fixed_scope_and_exact_native_approvals() -> Result<(), &'static str> {
        let EffectCommand::Plan(plan) = mapped("plan", ALERT)? else {
            return Err("not an alert plan");
        };
        assert_eq!(plan.root, std::path::Path::new(ROOT));
        assert_eq!(plan.principal.as_str(), PRINCIPAL);
        assert_eq!(plan.session.as_str(), "session:one");
        assert_eq!(plan.deadline_ms, 5000);
        assert!(plan.approve.is_none());
        assert_eq!(plan.disclosure_profile.as_str(), "references-v1");
        assert!(plan.metadata_approval.is_none());

        let EffectCommand::Commit(commit) = mapped(
            "commit",
            &format!(r#"{{"intent":"dispatch","plan":"plan:abc","approve":"{DIGEST}"}}"#),
        )?
        else {
            return Err("not a dispatch");
        };
        assert_eq!(commit.root, std::path::Path::new(ROOT));
        assert_eq!(commit.principal.as_str(), PRINCIPAL);
        assert_eq!(commit.approve.to_text(), DIGEST);
        assert_eq!(commit.plan, "plan:abc");

        let EffectCommand::Cancel(cancel) = mapped(
            "cancel",
            &format!(r#"{{"operation_id":"operation:one","approve":"{DIGEST}"}}"#),
        )?
        else {
            return Err("not a cancellation");
        };
        assert_eq!(cancel.principal.as_str(), PRINCIPAL);
        assert_eq!(
            cancel.approve.map(|digest| digest.to_text()).as_deref(),
            Some(DIGEST)
        );
        Ok(())
    }

    #[test]
    fn rich_alert_mapping_preserves_explicit_disclosure_and_refuses_incomplete_selection()
    -> Result<(), &'static str> {
        let rich = format!(
            r#"{},"disclosure_profile":"event-metadata-v1","metadata_approval":"{DIGEST}"}}"#,
            ALERT.trim_end_matches('}')
        );
        let EffectCommand::Plan(plan) = mapped("plan", &rich)? else {
            return Err("not an alert plan");
        };
        assert_eq!(plan.disclosure_profile.as_str(), "event-metadata-v1");
        assert_eq!(
            plan.metadata_approval
                .map(|digest| digest.to_text())
                .as_deref(),
            Some(DIGEST)
        );
        assert_eq!(plan.root, std::path::Path::new(ROOT));
        assert_eq!(plan.principal.as_str(), PRINCIPAL);
        for extra in [
            r#""disclosure_profile":"event-metadata-v1""#.to_owned(),
            format!(r#""metadata_approval":"{DIGEST}""#),
            format!(r#""disclosure_profile":"references-v1","metadata_approval":"{DIGEST}""#),
            format!(r#""disclosure_profile":"invented","metadata_approval":"{DIGEST}""#),
            format!(
                r#""disclosure_profile":"event-metadata-v1","metadata_approval":"sha256:{}""#,
                "0".repeat(64)
            ),
            format!(
                r#""disclosure_profile":"event-metadata-v1","metadata_approval":"blake3:{}""#,
                "1".repeat(64)
            ),
        ] {
            let raw = format!("{},{}{}", ALERT.trim_end_matches('}'), extra, "}");
            assert!(mapped("plan", &raw).is_err(), "admitted {extra}");
        }
        Ok(())
    }

    #[test]
    fn session_cancellation_uses_fixed_principal_and_exclusive_target() -> Result<(), &'static str>
    {
        let EffectCommand::CancelSession(cancel) = mapped(
            "cancel",
            &format!(r#"{{"session":"session:one","approve":"{DIGEST}"}}"#),
        )?
        else {
            return Err("not a session cancellation");
        };
        assert_eq!(cancel.session.as_str(), "session:one");
        assert_eq!(cancel.principal.as_str(), PRINCIPAL);
        assert_eq!(cancel.root, std::path::PathBuf::from(ROOT));
        for raw in [
            r#"{"session":"session:one","operation_id":"operation:one"}"#,
            r#"{"session":"session:one","principal":"principal:other"}"#,
            r#"{"session":"session:one","root":"/other"}"#,
            r#"{"session":"session:one","approve":"invented"}"#,
            r#"{"approve":"invented"}"#,
        ] {
            assert!(mapped("cancel", raw).is_err());
        }
        Ok(())
    }

    #[test]
    fn reconciliation_is_literal_and_close_uses_its_existing_intent() -> Result<(), &'static str> {
        let literal = "@/outside/attestation.json --approve=not-an-option";
        let EffectCommand::Reconcile(reconcile) = mapped(
            "commit",
            &format!(
                r#"{{"intent":"reconcile","operation_id":"operation:one","outcome":"delivered","evidence":"{DIGEST}","statement":"{literal}"}}"#
            ),
        )?
        else {
            return Err("not a reconciliation");
        };
        assert_eq!(reconcile.attestation.statement, literal);
        assert_eq!(reconcile.principal.as_str(), PRINCIPAL);
        assert!(reconcile.approve.is_none());
        let EffectCommand::Close(close) = mapped(
            "plan",
            r#"{"intent":"close","session":"session:one","plan":"plan:abc"}"#,
        )?
        else {
            return Err("not a closure");
        };
        assert_eq!(close.session.as_str(), "session:one");
        assert_eq!(close.plan, "plan:abc");
        Ok(())
    }

    #[test]
    fn controls_refuse_scope_overrides_mixed_intents_and_unpriced_dispatches()
    -> Result<(), &'static str> {
        for forbidden in [
            "root",
            "principal",
            "command",
            "url",
            "input",
            "output",
            "view",
        ] {
            let mut candidate = args(ALERT)?;
            candidate.insert(forbidden.to_owned(), Value::Text("ignored".to_owned()));
            assert!(command("plan", OsStr::new(ROOT), PRINCIPAL, &candidate).is_err());
        }
        for (name, raw) in [
            ("commit", r#"{"intent":"dispatch","plan":"plan:abc"}"#),
            (
                "commit",
                r#"{"intent":"dispatch","plan":"plan:abc","approve":"wrong"}"#,
            ),
            (
                "commit",
                r#"{"intent":"dispatch","plan":"plan:abc","approve":"wrong","operation_id":"operation:one"}"#,
            ),
            (
                "commit",
                r#"{"intent":"reconcile","plan":"plan:abc","operation_id":"operation:one","outcome":"delivered","evidence":"wrong","statement":"literal"}"#,
            ),
            (
                "plan",
                r#"{"intent":"close","session":"session:one","plan":"plan:abc","approve":"wrong"}"#,
            ),
            ("plan", r#"{"intent":"shell","session":"session:one"}"#),
            (
                "cancel",
                r#"{"operation_id":"operation:one","relay":"127.0.0.1:9"}"#,
            ),
        ] {
            assert!(mapped(name, raw).is_err(), "{name} {raw}");
        }
        for deadline in ["0", "60001", "1.5", "1e3", "-1", "\"1\""] {
            let raw = ALERT.replace(
                "\"deadline_ms\":5000",
                &format!("\"deadline_ms\":{deadline}"),
            );
            assert!(mapped("plan", &raw).is_err(), "{deadline}");
        }
        let oversized = "é".repeat(MAX_RECONCILE_STATEMENT_BYTES / 2 + 1);
        let raw = format!(
            r#"{{"intent":"reconcile","operation_id":"operation:one","outcome":"delivered","evidence":"{DIGEST}","statement":"{oversized}"}}"#
        );
        assert!(mapped("commit", &raw).is_err());
        Ok(())
    }

    #[test]
    fn schemas_are_complete_json_and_disclose_effects_and_nonautomatic_retry()
    -> Result<(), &'static str> {
        for schema in [PLAN_TOOL, COMMIT_TOOL, CANCEL_TOOL] {
            let value = fss_cli::json_input::parse(schema).map_err(|_| "invalid tool schema")?;
            let tool = value.object().ok_or("tool is not an object")?;
            assert!(tool.contains_key("inputSchema"));
            assert!(tool.contains_key("annotations"));
        }
        assert!(COMMIT_TOOL.contains("\"openWorldHint\":true"));
        assert!(COMMIT_TOOL.contains("\"idempotentHint\":false"));
        assert!(CANCEL_TOOL.contains("still-prepared"));
        Ok(())
    }

    #[test]
    fn rc91_plan_and_commit_schemas_biject_exhaustive_intent_registry() -> Result<(), &'static str>
    {
        use fss_core::json_input::{Value as JsonValue, parse_mcp_reply};
        use std::collections::BTreeSet;

        fn extract_oneof_intent_consts(raw_schema: &str) -> Result<BTreeSet<String>, &'static str> {
            let parsed = parse_mcp_reply(raw_schema).map_err(|_| "invalid schema")?;
            let one_of = parsed
                .object()
                .and_then(|o| o.get("inputSchema"))
                .and_then(JsonValue::object)
                .and_then(|o| o.get("oneOf"))
                .and_then(JsonValue::array)
                .ok_or("missing inputSchema.oneOf")?;
            let mut out = BTreeSet::new();
            for branch in one_of {
                let intent = branch
                    .object()
                    .and_then(|o| o.get("properties"))
                    .and_then(JsonValue::object)
                    .and_then(|o| o.get("intent"))
                    .and_then(JsonValue::object)
                    .and_then(|o| o.get("const"))
                    .and_then(JsonValue::text)
                    .ok_or("missing branch intent.const")?;
                assert!(
                    out.insert(intent.to_owned()),
                    "duplicate intent branch in schema: {intent}"
                );
            }
            Ok(out)
        }

        let plan_enum: BTreeSet<String> = PlanIntentId::ALL
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let plan_schema = extract_oneof_intent_consts(PLAN_TOOL)?;
        assert_eq!(
            plan_schema, plan_enum,
            "RC-91 sheaf H1 violation: PLAN_TOOL branches must biject PlanIntentId::ALL"
        );
        for id in PlanIntentId::ALL {
            assert_eq!(PlanIntentId::parse(id.as_str()), Some(*id));
        }

        let commit_enum: BTreeSet<String> = CommitIntentId::ALL
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let commit_schema = extract_oneof_intent_consts(COMMIT_TOOL)?;
        assert_eq!(
            commit_schema, commit_enum,
            "RC-91 sheaf H1 violation: COMMIT_TOOL branches must biject CommitIntentId::ALL"
        );
        for id in CommitIntentId::ALL {
            assert_eq!(CommitIntentId::parse(id.as_str()), Some(*id));
        }

        // Unsupported intents (RC-86/87/88) must stay fail-closed and unadvertised until implemented.
        for unsupported in ["export", "ptz", "delete", "shell"] {
            assert_eq!(PlanIntentId::parse(unsupported), None);
            assert_eq!(CommitIntentId::parse(unsupported), None);
            assert!(!plan_schema.contains(unsupported));
            assert!(!commit_schema.contains(unsupported));
        }
        Ok(())
    }
}
