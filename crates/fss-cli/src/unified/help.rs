#![forbid(unsafe_code)]
//! Deterministic, structured `--help` / `-h` rendering for every `fss/1` top-level command,
//! nested `session`/`site` verb, and unified `fss <domain> <verb>` command.
//!
//! Semantic plane: `"support"` (read-only static help formatter; zero I/O or mutation).

use std::fmt::Write as _;

use crate::token::ArgToken;

use super::domains::{DomainSpec, VerbSpec, find_domain, find_verb};

/// Static help entry for a top-level `fss/1` verb or registered sub-verb.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TopLevelHelpSpec {
    /// Primary top-level command token (for example `"session"` or `"query"`).
    pub command: &'static str,
    /// Optional nested sub-verb (for example `Some("open")` for `fss session open`).
    pub subverb: Option<&'static str>,
    /// Canonical usage line.
    pub usage: &'static str,
    /// Concise summary of semantics and plane guarantees.
    pub summary: &'static str,
    /// Key flags and behavior notes.
    pub details: &'static str,
}

/// Complete help catalog for all canonical `fss/1` verbs and built-in `fss` commands.
pub const TOP_LEVEL_HELP_SPECS: &[TopLevelHelpSpec] = &[
    TopLevelHelpSpec {
        command: "session",
        subverb: None,
        usage: "fss session <open|resume|orient|follow|handoff> [options] [--help]",
        summary: "Durable mission-scoped agent sessions (AOP-001..004, AOP-012); agent-plane writes only",
        details: "SUBCOMMANDS:\n  open     Open a mission-scoped session and initial workspace revision (AOP-001)\n  resume   Accept a HandoffCapsule and rebase onto current head (AOP-002)\n  orient   Read-only SituationCapsule orientation at current head (AOP-003)\n  follow   Read-only or durable MeaningfulDelta stream since anchor (AOP-004)\n  handoff  Seal and publish a root-last HandoffCapsule (AOP-012)\n\nOPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --json                   Required machine-readable AgentResponseEnvelope output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "session",
        subverb: Some("open"),
        usage: "fss session open --json --root <deployment-dir> (--mission <text-or-file> | --mission-text <literal>) --objective <text> [--principal <id>] [--view pulse|brief|epistemic_map] [--budget-tokens <n>] [--help]",
        summary: "AOP-001 session.open: create a durable mission-scoped session at the current orient anchor",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root (writes agent/ only)\n  --mission <text|file>    Mission statement text or path to a regular UTF-8 file\n  --mission-text <literal> Literal mission text (never interpreted as a file path)\n  --objective <text>       Concrete mission objective statement\n  --principal <id>         Audit principal identity (default principal:local-operator)\n  --view <view>            pulse, brief (default), or epistemic_map\n  --budget-tokens <n>      Cumulative session token budget\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "session",
        subverb: Some("resume"),
        usage: "fss session resume --json --root <deployment-dir> --handoff <handoff-id> [--principal <id>] [--help]",
        summary: "AOP-002 session.resume: accept a published HandoffCapsule and rebase onto current head",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --handoff <id>           Published HandoffCapsule identifier\n  --principal <id>         Resuming principal identity\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "session",
        subverb: Some("orient"),
        usage: "fss session orient --json --root <deployment-dir> [--session <id>] [--view pulse|brief|epistemic_map] [--principal <id>] [--budget-tokens <n>] [--help]",
        summary: "AOP-003 session.orient: read-only anchor-pinned SituationCapsule listing valid affordances",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root (strictly read-only)\n  --session <id>           Optional owned session to inspect without rebasing\n  --view <view>            pulse, brief (default), or epistemic_map\n  --principal <id>         Audit principal identity\n  --budget-tokens <n>      Bounded output token budget\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "session",
        subverb: Some("follow"),
        usage: "fss session follow --json --root <deployment-dir> --since <anchor> [--view pulse|brief] [--max-entries <n>] [--continuation <token> | --wait-ms <1..10000>] [--help]",
        summary: "AOP-004 session.follow: exact MeaningfulDelta pages since an earlier committed anchor",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --since <anchor>         Exact prior anchor token\n  --view <view>            pulse (default) or brief\n  --max-entries <n>        Maximum delta entries per page\n  --continuation <token>   Exact pagination continuation cursor\n  --wait-ms <1..10000>     Bounded read-only long-poll wait\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "session",
        subverb: Some("handoff"),
        usage: "fss session handoff --json --root <deployment-dir> --session <id> [--principal <id>] [--note <text>] [--help]",
        summary: "AOP-012 handoff: publish a root-last HandoffCapsule sealed as of the session anchor",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --session <id>           Active session identifier to hand off\n  --principal <id>         Owning principal identity\n  --note <text>            Optional operator handoff note\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "orient",
        subverb: None,
        usage: "fss orient --json --root <deployment-dir> [--session <id>] [--view pulse|brief|epistemic_map] [--principal <id>] [--budget-tokens <n>] [--help]",
        summary: "Alias for `fss session orient` (AOP-003): read-only SituationCapsule orientation",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root (read-only)\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "follow",
        subverb: None,
        usage: "fss follow --json --root <deployment-dir> --since <anchor> [--view pulse|brief] [--max-entries <n>] [--json] [--help]",
        summary: "Alias for `fss session follow` (AOP-004): exact MeaningfulDelta pages since anchor",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --since <anchor>         Exact prior anchor token\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "handoff",
        subverb: None,
        usage: "fss handoff --json --root <deployment-dir> --session <id> [--principal <id>] [--note <text>] [--help]",
        summary: "Registered spelling for AOP-012 handoff: publish a root-last HandoffCapsule",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --session <id>           Active session identifier\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "query",
        subverb: None,
        usage: "fss query --json --root <deployment-dir> [--target events|footage|recordings|reports|sources|tracks|qsr|onvif|localizations|evidence-hydration|cameras|graph|fusion|holds|privacy-masks] [filters...] [--help]",
        summary: "AOP-005 query: read-only exact, bounded query over committed history and operational targets",
        details: "OPTIONS:\n  --root <deployment-dir>  Deployment root (a session may record clock or budget changes)\n  --target <target>        events (default), footage, recordings, reports, sources, tracks,\n                           qsr, onvif, localizations, evidence-hydration, cameras, graph,\n                           fusion, holds, or privacy-masks\n  --event-id <id>          Event filter or source for --target fusion\n  --evidence-sensor <id>   Events with this sensor linked to a source capsule\n  --evidence <array>       Fusion inputs as JSON (1..32 records, at most 4096 bytes per argument)\n  --capability <id>        Explicit grant for operational targets (fusion needs CAP-AGENT-QUERY-001)\n  --max-entries <1..32>    Bounded page size\n  --anchor <token>         Current-head precondition\n  --at <historical-token>  Exact historical prefix (mutually exclusive with --anchor)\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "explain",
        subverb: None,
        usage: "fss explain --json --root <deployment-dir> (--event-id <id> [--question what_changed|what_if] | --session <id> --learning-root <sha256>) [--view decision_diff|forensic] [--help]",
        summary: "AOP-011 explain: read-only evidence-linked event, diff, counterfactual, or learning explanation",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root (strictly read-only)\n  --event-id <id>          Published event identifier to explain\n  --question <kind>        Optional what_changed or what_if counterfactual query\n  --view <view>            decision_diff (default) or forensic\n  --custody yes|no         Check retained support byte custody\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "investigate",
        subverb: None,
        usage: "fss investigate --json --root <deployment-dir> --session <id> --transition <open|inspect|list|activate|cite|assess|set-state|conclude|rebase|readmit|expand|claim*|finding*|probe*|probe-detect|probe-corroborate> [options] [--help]",
        summary: "AOP-006 investigate: durable investigation cases, hypotheses, work claims, findings, and retained probes",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root (writes agent/ only)\n  --session <id>           Owning session identifier\n  --transition <verb>      Case, claim, finding, retained probe or operational probe\n  --capability <id>        Both operational probes need CAP-AGENT-INVESTIGATE-001\n  probe-detect             --case-id <id> --hypothesis-id <id> (--event-id <id> | --import-id <sha256>) [--max-frames <1..16>]\n  probe-corroborate        --cameras <JSON array, 2..8> --observations <JSON array, 2..16> [--corridors <JSON array, 0..8>]\n                           [--max-clock-uncertainty-ns <n>] [--shared-zone-max-separation-ns <n>]\n                           [--use-probe-calibration true|false] (4096 bytes per argument)\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "plan",
        subverb: None,
        usage: "fss plan --json --root <deployment-dir> [--session <id>] (--intent alert|privacy-mask|evidence-hold|retention-policy|camera-supervision ... | --close <plan-id> | --mission-bind <plan-id> --mission-deadline-ns <ns> | --mission-assess <plan-id> --expected-mission <sha256>) [--help]",
        summary: "AOP-007 plan: publish or prepare a plan, bind or assess a mission, or close an episode",
        details: concat!(
            "OPTIONS:\n",
            "  --root <deployment-dir>     Existing deployment root\n",
            "  --session <id>              Owning session for an alert, closure or mission\n",
            "  --principal <id>            Principal of the original session\n",
            "  --intent <kind>             alert, privacy-mask, evidence-hold, retention-policy, or camera-supervision\n",
            "  --capability <cap>          Explicit capability grant for operational intents (repeatable)\n",
            "  --approve <sha256>          Exact alert preparation approval. Omit to preview.\n",
            "  Alert preview and preparation require an existing V1 site. Close and mission checks also read V2.\n",
            "  --close <plan-id>           Record the terminal episode or withdraw an unprepared plan\n",
            "  --mission-bind <plan-id>    Enroll the exact plan from this session\n",
            "  --mission-deadline-ns <ns>  Absolute decision deadline on the admission clock\n",
            "  --mission-assess <plan-id>  Assess the enrolled plan without dispatching an effect\n",
            "  --expected-mission <sha256> Retained mission digest from proofPointers[0]\n",
            "  --json                      Required AgentResponseEnvelope JSON output\n",
            "  --help, -h                  Print this help and exit 0",
        ),
    },
    TopLevelHelpSpec {
        command: "commit",
        subverb: None,
        usage: "fss commit --json --root <deployment-dir> (--plan <plan-id> --approve <sha256> | --reconcile delivered|not_delivered --operation <id> --evidence <sha256> --statement <text> [--approve <sha256>] | --intent privacy-mask|evidence-hold|retention-policy|camera-supervision --approve <sha256> ...) [--help]",
        summary: "AOP-008 commit an approved V1 alert or reconciliation, or an operational intent",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --plan <plan-id>         Prepared alert plan identifier to commit\n  --intent <kind>          dispatch, reconcile, privacy-mask, evidence-hold, retention-policy, or camera-supervision\n  --capability <cap>       Explicit capability grant for operational intents (repeatable)\n  --approve <sha256>       Exact dispatch, reconciliation, or operational approval digest\n  --reconcile <outcome>    delivered or not_delivered (owner-attested reconciliation)\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "wait",
        subverb: None,
        usage: "fss wait --json --root <deployment-dir> --operation <id> --deadline-ms <n> [--principal <id>] [--help]",
        summary: "AOP-009 wait: bounded read until an operation leaves its current state",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --operation <id>         Effect operation identifier\n  --deadline-ms <n>        Bounded wait deadline in milliseconds\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "cancel",
        subverb: None,
        usage: "fss cancel --json --root <deployment-dir> (--operation <id> | --session <id>) [--approve <sha256>] [--principal <id>] [--help]",
        summary: "AOP-010 preview or cancel a prepared V1 alert, or revoke future session authority on V1 or V2",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --operation <id>         Prepared operation identifier to cancel\n  --session <id>           Session identifier to revoke\n  --approve <sha256>       Exact cancellation approval digest (omit to preview)\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "feedback",
        subverb: None,
        usage: "fss feedback --json --root <deployment-dir> --session <id> --target <event|case|operation|plan>:<id> --kind <kind> --statement <text> [--help]",
        summary: "AOP-013 feedback: publish an advisory, evidence-linked learning proposal (never mutates policy)",
        details: "OPTIONS:\n  --root <deployment-dir>  Existing deployment root\n  --session <id>           Owning session identifier\n  --target <kind:id>       Existing event, case, operation, or plan target\n  --kind <kind>            Registered feedback classification\n  --statement <text>       Non-secret evidence-linked feedback statement\n  --json                   Required AgentResponseEnvelope JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "doctor",
        subverb: None,
        usage: "fss doctor --json [--root <deployment-dir>] [--help]",
        summary: "Read-only diagnostic health inspection of a deployment root (never writes, locks, or repairs)",
        details: "OPTIONS:\n  --root <deployment-dir>  Optional deployment root to inspect read-only\n  --json                   Required machine-readable diagnostic JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "status",
        subverb: None,
        usage: "fss status --json [--root <deployment-dir>] [--max-journal-bytes <n>] [--help]",
        summary: "Read-only retained inventory summary (SCHEMA-STATUS-001; never claims live readiness)",
        details: "OPTIONS:\n  --root <deployment-dir>  Optional deployment root to inspect read-only\n  --max-journal-bytes <n>  Optional journal read byte ceiling (requires --root)\n  --json                   Required machine-readable status JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "capabilities",
        subverb: None,
        usage: "fss capabilities --json [--evidence <id> | --schema-bundle] [--help]",
        summary: "Report disjoint implemented, partial, and unimplemented capabilities as JSON",
        details: "OPTIONS:\n  --json                   Required machine-readable capabilities JSON output\n  --evidence <id>          Show one exact catalog entry, its limits and the test to run\n  --schema-bundle          Export this binary's schemas for offline validation\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "version",
        subverb: None,
        usage: "fss version [--help]",
        summary: "Print the compiled `fss` binary version",
        details: "OPTIONS:\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "help",
        subverb: None,
        usage: "fss help",
        summary: "Print top-level usage for the `fss` binary",
        details: "Use `fss <command> --help` or `fss <domain> <verb> --help` for command-specific options.",
    },
    TopLevelHelpSpec {
        command: "negative-evidence",
        subverb: None,
        usage: "fss negative-evidence <init|list|verify|append> [--path <file>] [--json] [--help]",
        summary: "Manage the append-only negative evidence ledger",
        details: "OPTIONS:\n  --path <file>            Path to the negative evidence ledger file\n  --json                   Emit machine-readable JSON output\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "config",
        subverb: None,
        usage: "fss config explain <path> [--root <dir>] [--manifest <file>] [--user-config <file>] [--set <key=value>]... [--principal <id>] [--expected-generation <sha256>] [--json] [--help]",
        summary: "Read-only Plan §26.7 configuration precedence and redacted validation inspection (RC-28)",
        details: "SUBCOMMANDS:\n  explain  Report winning source class, precedence, generation digest, defaults, and safe remediation\n\nPRECEDENCE (highest to lowest):\n  1. cli_override        (--root, --set <key=value>)\n  2. deployment_config   (--manifest <file> or <root>/site.json)\n  3. user_config         (--user-config <file>)\n  4. env_override        (admitted FSS_* secret handles / limited overrides)\n  5. builtin_default     (safe startup defaults)\n\nOPTIONS:\n  --help, -h               Print this help and exit 0",
    },
    TopLevelHelpSpec {
        command: "config",
        subverb: Some("explain"),
        usage: "fss config explain <path> [--root <dir>] [--manifest <file>] [--user-config <file>] [--set <key=value>]... [--principal <id>] [--expected-generation <sha256>] [--json] [--help]",
        summary: "Explain winning effective configuration source without disclosing private values or mutating the site",
        details: "PATHS & ALIASES:\n  site                                  All 12 site settings\n  site.deployment_root                  (alias: deployment_root; redacted)\n  site.ring_cap_bytes                   (alias: storage.ring_cap_bytes)\n  site.soft_watermark_pct               (alias: storage.soft_watermark_pct)\n  site.hard_watermark_pct               (alias: storage.hard_watermark_pct)\n  site.pack_target_bytes                (alias: storage.pack_target_bytes)\n  site.scrub_budget_bytes_per_tick      (alias: storage.scrub_budget_bytes_per_tick)\n  site.retain_hot_ns                    (alias: retention.retain_hot_ns)\n  site.ipc_socket_override              (alias: egress.ipc_socket_override; redacted)\n  site.detector_package_path            (alias: models.detector_package_path; redacted)\n  site.detector_package_digest          (alias: models.detector_package_digest)\n  site.detector_min_score_ppm           (alias: observability.detector_min_score_ppm)\n  site.vault_secret_handle              (alias: secrets.vault_handle; redacted)\n\nEXAMPLES:\n  fss config explain site --root /var/lib/fss --json\n  fss config explain retention.retain_hot_ns --manifest site.json --set retention.retain_hot_ns=3600000000000 --json\n\nOPTIONS:\n  --root <dir>                          Existing deployment root (never initialized or mutated)\n  --manifest <file>                     Deployment site.json path\n  --user-config <file>                  Bounded regular UTF-8 user configuration JSON\n  --set <key=value>                     Repeatable typed CLI override (duplicates/alias conflicts fail closed)\n  --principal <id>                      Authorized owner/operator principal (default principal:owner)\n  --expected-generation <sha256:...>    Fail closed if resolved effective generation differs\n  --json                                Machine-readable redacted JSON output\n  --help, -h                            Print this help and exit 0",
    },
];

/// Free-text value flags whose immediately following argument must not be interpreted as `--help`.
const FREE_TEXT_VALUE_FLAGS: &[&str] = &[
    "--mission",
    "--mission-text",
    "--objective",
    "--note",
    "--statement",
    "--reason",
    "--claim",
    "--purpose",
    "--counterfactual",
    "--zone-policy",
    "--sources",
    "--sessions",
    "--zone-roles",
    "--lane-stages",
    "--continuation",
];

/// Returns `true` if `tokens` contains a standalone `--help` or `-h` flag not consumed as the
/// value of a free-text flag.
#[must_use]
pub fn has_standalone_help_flag(tokens: &[ArgToken]) -> bool {
    let mut idx = 0;
    while idx < tokens.len() {
        let raw = tokens[idx].as_str();
        if FREE_TEXT_VALUE_FLAGS.contains(&raw) {
            idx += 2;
            continue;
        }
        if matches!(raw, "--help" | "-h") {
            return true;
        }
        idx += 1;
    }
    false
}

/// Renders structured help for a unified operational domain (`fss <domain> --help`).
#[must_use]
pub fn render_domain_help(domain: &DomainSpec) -> String {
    // Migration is a single flag-only action. Its registry identifier is not
    // an argument accepted by parse_migrate_args.
    if domain.name == "migrate"
        && let [migration] = domain.verbs
    {
        return render_verb_help(migration);
    }
    let mut out = String::new();
    let _ = writeln!(out, "fss {} — {}", domain.name, domain.summary);
    let _ = writeln!(out);
    let _ = writeln!(out, "USAGE:");
    let _ = writeln!(out, "  fss {} <verb> [options]", domain.name);
    let _ = writeln!(out);
    let _ = writeln!(out, "VERBS:");
    for verb in domain.verbs {
        let _ = writeln!(out, "  {:<16} {}", verb.verb, verb.summary);
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Run fss {} <verb> --help or -h before acting. Options and approvals vary by verb.",
        domain.name
    );
    let _ = writeln!(
        out,
        "  --json selects output. Some actions write on the first run."
    );
    out
}

// A mutation can be immediate, staged, or subject to a separate preview.
// JSON normalization alone says nothing about when the owner will write.
fn action_guidance(verb: &VerbSpec) -> &'static str {
    match (verb.domain, verb.verb) {
        ("migrate", _) => "Writes directly to a new v2 root. Keep the v1 source for verification.",
        ("site", "run") => {
            "Starts the supervisor directly. Review the manifest and its destination before launch."
        }
        ("site", "stop") => {
            "Requests shutdown directly. Check that the supervisor drained and stopped."
        }
        ("camera", "capture-onvif" | "capture-tutk") => {
            "With explicit owner authorization this performs acquisition directly. It can contact a device and retain data."
        }
        ("camera", "discover" | "probe-unifi") => {
            "This operation can contact devices. Use only the authorized scope and the approvals shown above."
        }
        ("media", "import") => {
            "Writes retained media directly to a recorded V1 root and can initialize a new one. Use a separate destination from a native V2 camera site."
        }
        ("media", "decode") => {
            "Decodes directly. Requested image and receipt files are written during this run."
        }
        ("infer", "activity") => {
            "Retains activity evidence directly. Check for an existing receipt after interrupted output."
        }
        ("infer", "profile") => {
            "Runs analysis directly and writes the requested report. Check the output path first."
        }
        ("infer", "package-detect") => {
            "By default detection reads existing media. --retain yes saves the report directly. --report-out can also write a file. The three review options enable an unretained YOLOX and SqueezeNet preview. Both models share a source and abstain from corroboration."
        }
        ("event", "alert") => {
            "Review the relay and --plaintext-approval. --approve prepares a durable intent. Sending also requires the separate --dispatch digest. Relay acceptance alone leaves delivery unverified."
        }
        ("event", "watch" | "corroborate") => {
            "Review individual proposals before --approve. Coverage retention uses --retain-coverage separately. A requested report can write a file."
        }
        ("event", "delete") | ("hold", "policy") => {
            "Review the matching plan before committing. A commit needs its own approval and may change retained evidence or policy."
        }
        ("event", "detect-osd" | "read") => {
            "Reads retained evidence. Check requested output paths before exporting results."
        }
        ("vault", "init" | "set" | "revoke") => {
            "Changes the selected vault directly. Verify the destination before running."
        }
        ("notify", "preview") => {
            "Review the outgoing notification and approval digest. Sending is a separate action."
        }
        ("notify", "dispatch") => {
            "Requires --approve from fss notify preview for this exact request. This action can send a notification."
        }
        ("archive", "copy-root") => {
            "Copies original objects directly to a new store. Verify the pinned source and destination first."
        }
        ("archive", "seal" | "restore") => {
            "Writes directly. Check all destinations and any remote sources before running."
        }
        ("archive", "audit") => {
            "Can read remote archive data. Check the endpoint and request budget first."
        }
        ("observer", "key") => {
            "Changes the selected observer key directly. Review the action and scope first."
        }
        ("observer", "reset") => {
            "Requests a live session reset directly. Confirm the selected camera first."
        }
        ("observer", "probe") => {
            "The default check is offline. --allow-live-probe permits an external request."
        }
        ("site", "probe")
        | ("camera", "capture-rtsp")
        | ("media", "import-rtsp" | "import-http" | "export")
        | ("hold", "place" | "release")
        | ("privacy", "set-mask" | "review")
        | ("archive", "upload" | "crypto-erase") => {
            "Review the exact preview before supplying --approve. A changed request needs fresh review."
        }
        _ if verb.mutating => {
            "This operation may write directly. Review the requested changes before running."
        }
        _ => "This result grants no authority to perform a subsequent action.",
    }
}

/// Renders structured help for a single unified verb (`fss <domain> <verb> --help`).
#[must_use]
pub fn render_verb_help(verb: &VerbSpec) -> String {
    let mut out = String::new();
    if verb.domain == "migrate" {
        let _ = writeln!(out, "fss migrate — {}", verb.summary);
    } else {
        let _ = writeln!(out, "fss {} {} — {}", verb.domain, verb.verb, verb.summary);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "USAGE:");
    let _ = writeln!(out, "  {}", verb.usage);
    let _ = writeln!(out);
    let _ = writeln!(out, "OPTIONS:");
    for flag in verb.flags {
        let label = match flag.value_hint {
            Some(hint) => format!("{} {}", flag.name, hint),
            None => flag.name.to_owned(),
        };
        let req = if flag.required { " (required)" } else { "" };
        let _ = writeln!(out, "  {label:<28} {}{req}", flag.description);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "AUTHORITY & OUTPUT:");
    if (verb.domain, verb.verb) == ("backup", "plan") {
        let _ = writeln!(
            out,
            "  Planning reads the source and never creates a bundle."
        );
        let _ = writeln!(
            out,
            "  Supply --bundle to get an approve_command for backup create. Without it,"
        );
        let _ = writeln!(
            out,
            "  approve_command is null and approval_requires names the missing flag."
        );
    } else if verb.domain == "backup" {
        let _ = writeln!(
            out,
            "  Use the independently retained manifest digest from backup plan for --approve."
        );
        if verb.mutating {
            let _ = writeln!(out, "  Review the destination separately. It must be new.");
        }
    } else {
        let _ = writeln!(out, "  {}", action_guidance(verb));
    }
    let _ = writeln!(
        out,
        "  Use `--json` for structured output and `--help` / `-h` for this usage summary."
    );
    out
}

/// Renders crisp help for a top-level `fss/1` command, `site` verb, or `migrate`.
#[must_use]
pub fn render_top_level_help(command: &str, subverb: Option<&str>) -> Option<String> {
    let canonical_cmd = match command {
        "neg" | "negative" => "negative-evidence",
        other => other,
    };
    if matches!(canonical_cmd, "site" | "migrate") {
        if let Some(sub) = subverb {
            return find_verb(canonical_cmd, sub).map(render_verb_help);
        }
        return find_domain(canonical_cmd).map(render_domain_help);
    }
    if canonical_cmd == "negative-evidence"
        && let Some(sub) = subverb
        && matches!(sub, "init" | "list" | "verify" | "append")
    {
        return Some(format!(
            "fss negative-evidence {sub} — Negative evidence ledger `{sub}` action\n\n\
             USAGE:\n  fss negative-evidence {sub} [--path <file>] [--json] [--help]\n\n\
             OPTIONS:\n  --path <file>  Path to ledger file\n  --json         Emit JSON output\n  --help, -h     Print this help and exit 0\n"
        ));
    }
    TOP_LEVEL_HELP_SPECS
        .iter()
        .find(|spec| spec.command == canonical_cmd && spec.subverb == subverb)
        .map(|spec| {
            format!(
                "fss {}{} — {}\n\nUSAGE:\n  {}\n\n{}\n",
                spec.command,
                spec.subverb.map_or_else(String::new, |s| format!(" {s}")),
                spec.summary,
                spec.usage,
                spec.details
            )
        })
}

/// Detects `--help` / `-h` on any top-level `fss/1`, `site`, `migrate`, or `negative-evidence`
/// invocation and returns its structured help text without interfering with normal argument errors.
#[must_use]
pub fn detect_subcommand_help(tokens: &[ArgToken]) -> Option<String> {
    let first = tokens.first()?.as_str();
    if tokens.len() < 2 {
        return None;
    }
    if matches!(first, "help" | "--help" | "-h") {
        return None;
    }
    if matches!(first, "version" | "--version" | "-V") {
        return (tokens.len() == 2 && matches!(tokens[1].as_str(), "--help" | "-h"))
            .then(|| render_top_level_help("version", None))
            .flatten();
    }
    if matches!(
        first,
        "session" | "site" | "config" | "negative-evidence" | "neg" | "negative"
    ) {
        if tokens.len() == 2 && matches!(tokens[1].as_str(), "--help" | "-h") {
            return render_top_level_help(first, None);
        }
        let second = tokens[1].as_str();
        if !second.starts_with('-')
            && let Some(text) = render_top_level_help(first, Some(second))
            && has_standalone_help_flag(&tokens[2..])
        {
            return Some(text);
        }
        return None;
    }
    if matches!(
        first,
        "capabilities"
            | "doctor"
            | "status"
            | "orient"
            | "explain"
            | "follow"
            | "query"
            | "investigate"
            | "plan"
            | "commit"
            | "wait"
            | "cancel"
            | "feedback"
            | "handoff"
            | "migrate"
    ) && has_standalone_help_flag(&tokens[1..])
    {
        return render_top_level_help(first, None);
    }
    None
}
