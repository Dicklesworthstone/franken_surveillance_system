#!/usr/bin/env bash
# scripts/e2e/lib.sh
# Deterministic E2E test harness and structured JSON-lines logging library.
# Summary failures name retained failed records only. run_failures carries
# cargo_test_failed, no_caplog_emitted, all_steps_skipped, caplog_parser_failed,
# script_exit, no_steps_executed, and log_cap_exceeded. A valid failure log never implies success.
# Strictly conforms to the CAP- E2E harness specification (fss-2h5zq.1).
# Run scripts that source this library through the parent runner, scripts/e2e/run.sh: it judges
# the run from this log (a script that disarms the EXIT trap below and exits 0 still FAILs there).
# The trap and exit-status protections in this file are defense in depth, not the verdict.

set -euo pipefail

# Determine library and repo directory
_E2E_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_E2E_REPO_ROOT="$(git -C "$_E2E_LIB_DIR" rev-parse --show-toplevel 2>/dev/null || pwd)"

# Global state
_E2E_INITIALIZED=0
_E2E_NAME=""
_E2E_BEAD=""
_E2E_SCRIPT_NAME="$(basename "$0")"
_E2E_SCRIPT_PATH="$0"
_E2E_START_MS=0
_E2E_LOG_DIR=""
_E2E_RUN_DIR=""
_E2E_LOG_FILE=""
_E2E_STEP_COUNT=0
_E2E_LAST_STEP=""
_E2E_FAILURES=()
_E2E_RUN_FAILURES=()
_E2E_CARGO_USED=0
_E2E_CARGO_EXIT=0
_E2E_SKIPPED=()
_E2E_TMPDIRS=()
_E2E_LIST=0
_E2E_ONLY=""
_E2E_SUMMARY_WRITTEN=0
_E2E_CAP_EXCEEDED=0
_E2E_CURRENT_RUNNING_STEP=""

declare -A _E2E_STEP_EXIT=()
declare -A _E2E_STEP_STDOUT=()
declare -A _E2E_STEP_STDERR=()
declare -A _E2E_SEEN_STEPS=()
declare -A _E2E_STEP_TARGET=()

# The shell that sourced this library owns the run. Only it may write the summary; a subshell or
# background job that calls e2e_summary records a failed step instead (exactly one summary).
_E2E_MAIN_PID="$BASHPID"
_E2E_EXIT_HOOKS=()
_E2E_EXIT_HOOKS_RAN=0

# e2e_on_exit <command...>: register cleanup that runs once when the run finishes (from
# e2e_summary or the EXIT trap). Each hook runs in its own subshell, so it can neither change the
# run's exit status nor its verdict: `exit 0` inside a hook only ends that subshell. A hook that
# fails is recorded as a failed step, so a broken cleanup cannot pass silently either.
e2e_on_exit() {
    if [[ $# -eq 0 ]]; then
        echo "Usage: e2e_on_exit <command...>" >&2
        return 1
    fi
    if [[ "$BASHPID" != "$_E2E_MAIN_PID" ]]; then
        echo "Error: e2e_on_exit called from a subshell; the hook would be lost (failing closed)" >&2
        return 1
    fi
    _E2E_EXIT_HOOKS+=("$*")
}

# A script must not be able to replace the harness EXIT trap: `trap 'exit 0' EXIT` used to turn a
# failed or unfinished run into exit status 0. In the owning shell, EXIT actions given to `trap`
# are registered as e2e_on_exit hooks and the harness trap stays installed; `trap - EXIT` and
# `trap '' EXIT` only clear hooks registered that way. Other signals, listings and subshells go
# to the builtin unchanged.
_E2E_TRAP_HOOKS=()
trap() {
    if [[ "$BASHPID" != "${_E2E_MAIN_PID:-}" ]]; then
        builtin trap "$@"
        return
    fi
    local args=("$@")
    if [[ ${#args[@]} -gt 0 && "${args[0]}" == "--" ]]; then
        args=("${args[@]:1}")
    fi
    if [[ ${#args[@]} -lt 2 || "${args[0]}" == -* && "${args[0]}" != "-" ]]; then
        builtin trap "$@"
        return
    fi
    local action="${args[0]}" sig upper passthrough=()
    for sig in "${args[@]:1}"; do
        upper="${sig^^}"
        if [[ "$upper" == "EXIT" || "$upper" == "SIGEXIT" || "$upper" == "0" ]]; then
            if [[ "$action" == "-" || -z "$action" ]]; then
                _E2E_TRAP_HOOKS=()
            else
                _E2E_TRAP_HOOKS=("$action")
            fi
        else
            passthrough+=("$sig")
        fi
    done
    if [[ ${#passthrough[@]} -gt 0 ]]; then
        builtin trap -- "$action" "${passthrough[@]}"
    fi
    return 0
}

_e2e_run_exit_hooks() {
    if [[ "${_E2E_EXIT_HOOKS_RAN:-0}" -eq 1 ]]; then
        return 0
    fi
    _E2E_EXIT_HOOKS_RAN=1
    local hook hook_rc failed=0
    for hook in "${_E2E_TRAP_HOOKS[@]}" "${_E2E_EXIT_HOOKS[@]}"; do
        [[ -z "$hook" ]] && continue
        hook_rc=0
        ( eval "$hook" ) || hook_rc=$?
        if [[ $hook_rc -ne 0 ]]; then
            echo "Error: exit hook failed with status ${hook_rc}: ${hook}" >&2
            failed=1
        fi
    done
    return $failed
}

# Append one failed harness record (full step schema) for a harness-detected defect.
_e2e_harness_fail_record() {
    local step="$1" observed="$2"
    [[ -n "${_E2E_LOG_FILE:-}" && -f "${_E2E_LOG_FILE:-}" ]] || return 0
    local rec_json
    rec_json=$(python3 -c '
import json, sys
ts, script, bead, step, observed, repro = sys.argv[1:7]
used = set()
with open(sys.argv[7], encoding="utf-8") as log:
    for line in log:
        try:
            used.add(json.loads(line).get("step"))
        except ValueError:
            pass
candidate, n = step, 1
while candidate in used:
    candidate, n = f"{step}_{n}", n + 1
print(json.dumps({
    "ts": ts, "script": script, "bead": bead, "step": candidate,
    "cmd": ["harness", step], "exit": 1, "duration_ms": 0,
    "expected": "harness invariant holds", "observed": observed,
    "digest": None, "stdout_sha256": "", "stdout_excerpt": "", "stderr_excerpt": "",
    "verdict": "fail", "repro": repro,
}))
' "$(_e2e_iso8601)" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$step" "$observed" "${_E2E_SCRIPT_PATH}" "$_E2E_LOG_FILE") || return 0
    # Harness records obey the same cap as step records and leave the summary reserve intact; a
    # record that does not fit marks the cap exceeded, which fails the run on its own.
    local cur_size line_bytes
    cur_size=$(wc -c < "$_E2E_LOG_FILE" 2>/dev/null || echo 0)
    line_bytes=$(printf "%s\n" "$rec_json" | wc -c)
    if (( cur_size + line_bytes > _E2E_MAX_LOG_BYTES - _E2E_SUMMARY_RESERVE_BYTES )); then
        _E2E_CAP_EXCEEDED=1
        echo "Error: 10 MiB log cap exceeded; harness record '${step}' dropped (failing closed)" >&2
        # A subshell cannot set the owner's flag; the marker file carries it to e2e_summary.
        : > "${_E2E_LOG_FILE}.cap_exceeded" 2>/dev/null || true
        return 0
    fi
    printf "%s\n" "$rec_json" >> "$_E2E_LOG_FILE"
}

# Max log file size: 10 MiB (10485760 bytes). Every record, the closing summary included, is
# written inside this cap. A caller may LOWER it (tests do, through FSS_E2E_MAX_LOG_BYTES or a
# pre-set _E2E_MAX_LOG_BYTES) but never raise it: a value above 10 MiB, a non-numeric value or an
# absurdly long one is ignored, and a value below the floor is clamped up to the floor so the
# reserved summary room always exists.
_E2E_MAX_LOG_BYTES_CEILING=10485760
_E2E_MAX_LOG_BYTES_FLOOR=16384
# Bytes kept free for the closing summary record; step records may not eat into it.
_E2E_SUMMARY_RESERVE_BYTES=4096
_e2e_resolve_max_log_bytes() {
    local requested="${FSS_E2E_MAX_LOG_BYTES:-${_E2E_MAX_LOG_BYTES:-}}"
    local cap="$_E2E_MAX_LOG_BYTES_CEILING"
    if [[ -n "$requested" ]]; then
        if [[ "$requested" =~ ^[0-9]{1,9}$ ]] && (( 10#$requested < cap )); then
            cap=$(( 10#$requested ))
            if (( cap < _E2E_MAX_LOG_BYTES_FLOOR )); then
                cap="$_E2E_MAX_LOG_BYTES_FLOOR"
            fi
        elif [[ "$requested" != "$_E2E_MAX_LOG_BYTES_CEILING" ]]; then
            echo "Warning: ignoring log cap override '${requested}' (only a lower numeric cap is honoured)" >&2
        fi
    fi
    printf '%s\n' "$cap"
}
_E2E_MAX_LOG_BYTES="$(_e2e_resolve_max_log_bytes)"
# Max excerpt size: 4 KiB (4096 bytes)
_E2E_MAX_EXCERPT_BYTES=4096

_e2e_now_ms() {
    local n
    n=$(date +%s%N 2>/dev/null) || true
    if [[ -n "$n" && "$n" =~ ^[0-9]+$ ]]; then
        echo $(( n / 1000000 ))
    else
        python3 -c 'import time; print(int(time.time() * 1000))'
    fi
}

_e2e_iso8601() {
    date -u +"%Y-%m-%dT%H:%M:%SZ"
}

_e2e_parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --list)
                _E2E_LIST=1
                shift
                ;;
            --only)
                if [[ $# -lt 2 ]]; then
                    echo "Error: --only requires a step pattern argument" >&2
                    exit 1
                fi
                _E2E_ONLY="$2"
                shift 2
                ;;
            --only=*)
                _E2E_ONLY="${1#*=}"
                shift
                ;;
            -h|--help)
                echo "Usage: $0 [--list] [--only <pattern>]"
                exit 0
                ;;
            "")
                shift
                ;;
            *)
                echo "Error: unrecognized argument: $1" >&2
                exit 1
                ;;
        esac
    done
}

# Parse any args passed at source time
_e2e_parse_args "$@"

_e2e_step_matches_only() {
    local step="$1"
    if [[ -z "${_E2E_ONLY:-}" ]]; then
        return 0
    fi
    local IFS=','
    for pat in $_E2E_ONLY; do
        pat="$(echo "$pat" | tr -d '\"'\'' ')"
        if [[ -n "$pat" ]]; then
            if [[ "$step" == $pat ]]; then
                return 0
            fi
            local base_pat="${pat%_exit*}"
            base_pat="${base_pat%_[0-9]*}"
            if [[ "$base_pat" != "$pat" && "$step" == "$base_pat" ]]; then
                return 0
            fi
            local base_step="${step%_exit*}"
            base_step="${base_step%_[0-9]*}"
            if [[ "$base_step" != "$step" && "$base_step" == "$pat" ]]; then
                return 0
            fi
            if [[ "$pat" == "${step}_"* ]]; then
                return 0
            fi
        fi
    done
    return 1
}

# Append a line to the run log with 10 MiB cap enforcement
_e2e_append_log() {
    local line="$1"
    local step_id="${2:-}"
    if [[ -z "${_E2E_LOG_FILE:-}" ]]; then
        return 0
    fi

    local cur_size=0
    if [[ -f "$_E2E_LOG_FILE" ]]; then
        cur_size=$(wc -c < "$_E2E_LOG_FILE" 2>/dev/null || echo 0)
    fi

    local line_bytes
    line_bytes=$(printf "%s\n" "$line" | wc -c)

    # Reserve room for the closing summary record.
    if (( cur_size + line_bytes > _E2E_MAX_LOG_BYTES - _E2E_SUMMARY_RESERVE_BYTES )); then
        if [[ "$_E2E_CAP_EXCEEDED" -eq 0 ]]; then
            _E2E_CAP_EXCEEDED=1
            echo "Error: 10 MiB log cap exceeded (cap ${_E2E_MAX_LOG_BYTES} bytes)" >&2
            e2e_summary
        fi
        return 1
    fi

    printf "%s\n" "$line" >> "$_E2E_LOG_FILE"
    if [[ -n "$step_id" ]]; then
        _E2E_STEP_COUNT=$((_E2E_STEP_COUNT + 1))
        _E2E_LAST_STEP="$step_id"
    fi
}

_e2e_redact_file() {
    local input_file="$1"
    python3 -c '
import os, sys, re

input_path = sys.argv[1]

# Collect known secret variable values from environment
secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

# Known token shape patterns
token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
drop_line_pat = re.compile(r"authorization|password|token|secret|cookie", re.IGNORECASE)
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")
max_bytes = 4096

out_lines = []
total_bytes = 0
try:
    with open(input_path, "r", encoding="utf-8", errors="replace") as f:
        drop_next = False
        for line in f:
            if drop_next:
                # The value of a dangling "Password:" style prompt sits on this line.
                drop_next = False
                continue
            if drop_line_pat.search(line):
                drop_next = dangling_pat.search(line) is not None
                continue
            for s in env_secrets:
                if s in line:
                    line = line.replace(s, "<redacted>")
            for pat in token_patterns:
                line = pat.sub("<redacted>", line)
            line = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", line)
            line = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", line)
            line = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", line)
            line = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", line)
            out_lines.append(line)
            total_bytes += len(line.encode("utf-8"))
            if total_bytes >= max_bytes * 2:
                break
except Exception:
    pass

result = "".join(out_lines)
res_bytes = result.encode("utf-8")
if len(res_bytes) > max_bytes:
    result = res_bytes[:max_bytes].decode("utf-8", errors="ignore")

sys.stdout.write(result)
' "$input_file"
}

_e2e_sha256_file() {
    local input_file="$1"
    if [[ -f "$input_file" ]]; then
        sha256sum "$input_file" | cut -d' ' -f1
    else
        echo ""
    fi
}

e2e_init() {
    if [[ $# -lt 2 ]]; then
        echo "Usage: e2e_init <name> <bead-id> [options...]" >&2
        exit 1
    fi

    _E2E_NAME="$1"
    _E2E_BEAD="$2"
    shift 2

    # Validate suite name and bead id (no path traversal, alphanumeric/dashes/underscores)
    if [[ ! "$_E2E_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || [[ "$_E2E_NAME" == *".."* ]]; then
        echo "Error: invalid suite name '${_E2E_NAME}'" >&2
        exit 1
    fi
    if [[ "$_E2E_NAME" == "." ]]; then
        echo "Error: invalid suite name '${_E2E_NAME}'" >&2
        exit 1
    fi
    if [[ ! "$_E2E_BEAD" =~ ^[A-Za-z0-9_.-]+$ ]] || [[ "$_E2E_BEAD" == *".."* ]] || [[ "$_E2E_BEAD" == "." ]]; then
        echo "Error: invalid bead id '${_E2E_BEAD}'" >&2
        exit 1
    fi

    # Parse any additional arguments passed to e2e_init
    _e2e_parse_args "$@"

    _E2E_START_MS=$(_e2e_now_ms)
    _E2E_INITIALIZED=1
    _E2E_SUMMARY_WRITTEN=0
    _E2E_CAP_EXCEEDED=0
    _E2E_STEP_COUNT=0
    _E2E_LAST_STEP=""
    _E2E_FAILURES=()
    _E2E_RUN_FAILURES=()
    _E2E_CARGO_USED=0
    _E2E_CARGO_EXIT=0
    _E2E_SKIPPED=()
    _E2E_TMPDIRS=()
    _E2E_SEEN_STEPS=()

    # Install early EXIT trap so any abort before log file creation fails closed
    builtin trap _e2e_trap_exit EXIT

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        return 0
    fi

    _E2E_LOG_DIR="${FSS_E2E_LOG_DIR:-${_E2E_REPO_ROOT}/target/e2e-logs}"
    _E2E_RUN_DIR="${_E2E_LOG_DIR}/${_E2E_NAME}"
    mkdir -p "$_E2E_RUN_DIR"

    # Find next monotonic run_NNNN.log index, ignoring non-numeric names
    local max_idx=0
    if [[ -d "$_E2E_RUN_DIR" ]]; then
        for f in "${_E2E_RUN_DIR}"/run_*.log; do
            if [[ -f "$f" ]]; then
                local base
                base="$(basename "$f" .log)"
                local idx_str="${base#run_}"
                if [[ "$idx_str" =~ ^[0-9]+$ ]]; then
                    local num=$((10#$idx_str))
                    if (( num > max_idx )); then
                        max_idx=$num
                    fi
                fi
            fi
        done
    fi
    local next_idx=$((max_idx + 1))
    _E2E_LOG_FILE="${_E2E_RUN_DIR}/$(printf "run_%04d.log" "$next_idx")"

    # Gather environment details
    local git_sha
    git_sha="$(git -C "$_E2E_REPO_ROOT" rev-parse HEAD 2>/dev/null || echo "unknown")"
    local dirty="false"
    if [[ -n "$(git -C "$_E2E_REPO_ROOT" status --porcelain 2>/dev/null)" ]]; then
        dirty="true"
    fi

    local host_triple
    host_triple="$(rustc -vV 2>/dev/null | grep '^host:' | cut -d' ' -f2 || true)"
    if [[ -z "$host_triple" ]]; then
        host_triple="$(uname -m)-unknown-linux-gnu"
    fi

    # Check for binaries in FSS_BIN_DIR or target/debug
    local bins_json="[]"
    if [[ -n "${FSS_BIN_DIR:-}" && -d "$FSS_BIN_DIR" ]]; then
        bins_json=$(python3 -c '
import os, sys, hashlib, json

bin_dir = sys.argv[1]
bins = []
if os.path.isdir(bin_dir):
    for fname in sorted(os.listdir(bin_dir)):
        p = os.path.join(bin_dir, fname)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            h = hashlib.sha256()
            with open(p, "rb") as f:
                while chunk := f.read(65536):
                    h.update(chunk)
            bins.append({"name": fname, "path": os.path.abspath(p), "sha256": h.hexdigest()})
print(json.dumps(bins))
' "$FSS_BIN_DIR")
    fi

    local env_json
    env_json=$(python3 -c '
import json, sys

script, bead, git_sha, dirty_str, host, bins_raw, bin_dir, log_dir = sys.argv[1:9]
rec = {
    "step": "env",
    "script": script,
    "bead": bead,
    "git_sha": git_sha,
    "dirty": dirty_str == "true",
    "host": host,
    "bins": json.loads(bins_raw),
    "fss_env": {
        "FSS_BIN_DIR": bin_dir,
        "FSS_E2E_LOG_DIR": log_dir
    }
}
print(json.dumps(rec))
' "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$git_sha" "$dirty" "$host_triple" "$bins_json" "${FSS_BIN_DIR:-}" "${FSS_E2E_LOG_DIR:-}")

    printf "%s\n" "$env_json" > "$_E2E_LOG_FILE"

    if [[ -z "${_E2E_LOG_FILE:-}" || ! -f "$_E2E_LOG_FILE" ]]; then
        echo "Error: failed to initialize E2E log file" >&2
        exit 1
    fi

    builtin trap _e2e_trap_exit EXIT
}

_e2e_trap_exit() {
    local rc=$?
    if [[ "${_E2E_LIST:-0}" -eq 1 ]]; then
        return
    fi
    if [[ -z "${_E2E_LOG_FILE:-}" || ! -f "${_E2E_LOG_FILE:-}" ]]; then
        _e2e_run_exit_hooks || true
        echo "Error: E2E uninitialized or log file not set (failing closed)" >&2
        exit 1
    fi
    if [[ "${_E2E_SUMMARY_WRITTEN:-0}" -eq 1 ]]; then
        return
    fi
    # Reaching the EXIT trap without e2e_summary means the script ended early: a non-zero exit,
    # an `exit 0` before the remaining steps ran, or a signal/ERR handler that exited. The run
    # did not complete, so it fails whatever status the shell was leaving with (rc=${rc}).
    _E2E_RUN_FAILURES+=("script_exit")
    if [[ -n "${_E2E_RUN_DIR:-}" && -d "${_E2E_RUN_DIR:-}" ]]; then
        rm -f "${_E2E_RUN_DIR}"/stdout_* "${_E2E_RUN_DIR}"/stderr_* "${_E2E_RUN_DIR}"/cargo_test_* "${_E2E_RUN_DIR}"/cargo_stdout.* 2>/dev/null || true
    fi
    e2e_summary
}

# Install EXIT trap so any uninitialized exit fails closed
builtin trap _e2e_trap_exit EXIT

e2e_step() {
    local step="$1"
    shift
    if [[ $# -gt 0 && "$1" == "--" ]]; then
        shift
    fi

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        echo "$step"
        return 0
    fi

    if ! _e2e_step_matches_only "$step"; then
        return 0
    fi

    local record_step="$step"
    local idx=1
    while [[ -n "${_E2E_SEEN_STEPS["$record_step"]:-}" ]]; do
        record_step="${step}_${idx}"
        idx=$((idx + 1))
    done
    _E2E_SEEN_STEPS["$record_step"]=1
    _E2E_CURRENT_RUNNING_STEP="$step"

    local stdout_file
    stdout_file=$(mktemp "${_E2E_RUN_DIR}/stdout_XXXXXX")
    local stderr_file
    stderr_file=$(mktemp "${_E2E_RUN_DIR}/stderr_XXXXXX")

    local start_ms
    start_ms=$(_e2e_now_ms)

    local cmd_exit=0
    "$@" > "$stdout_file" 2> "$stderr_file" || cmd_exit=$?

    local end_ms
    end_ms=$(_e2e_now_ms)
    local duration_ms=$(( end_ms - start_ms ))

    _E2E_STEP_EXIT["$step"]=$cmd_exit
    _E2E_STEP_EXIT["$record_step"]=$cmd_exit
    _E2E_STEP_STDOUT["$step"]="$stdout_file"
    _E2E_STEP_STDERR["$step"]="$stderr_file"

    local stdout_sha256
    stdout_sha256=$(_e2e_sha256_file "$stdout_file")
    local stdout_excerpt
    stdout_excerpt=$(_e2e_redact_file "$stdout_file")
    local stderr_excerpt
    stderr_excerpt=$(_e2e_redact_file "$stderr_file")

    local cmd_str="$*"
    local repro_cmd="${_E2E_SCRIPT_PATH} --only ${step}"
    local ts
    ts=$(_e2e_iso8601)

    local rec_json
    rec_json=$(python3 -c '
import os, json, sys, re

ts, script, bead, step, cmd, exit_code, duration_ms, stdout_sha256, stdout_excerpt, stderr_excerpt, repro = sys.argv[1:12]

secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

rec = {
    "ts": ts,
    "script": script,
    "bead": bead,
    "step": step,
    "cmd": sanitize(cmd),
    "exit": int(exit_code),
    "duration_ms": max(0, int(duration_ms)),
    "expected": None,
    "observed": None,
    "digest": stdout_sha256 if stdout_sha256 else None,
    "stdout_sha256": stdout_sha256,
    "stdout_excerpt": sanitize(stdout_excerpt),
    "stderr_excerpt": sanitize(stderr_excerpt),
    "verdict": "ran",
    "repro": sanitize(repro)
}
print(json.dumps(rec))
' "$ts" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$record_step" "$cmd_str" "$cmd_exit" "$duration_ms" "$stdout_sha256" "$stdout_excerpt" "$stderr_excerpt" "$repro_cmd")
    rm -f "$stdout_file" "$stderr_file"
    _E2E_CURRENT_RUNNING_STEP=""
    _e2e_append_log "$rec_json" "$record_step"
}

e2e_expect_eq() {
    local step="$1"
    local expected="$2"
    local observed="$3"

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        return 0
    fi

    if ! _e2e_step_matches_only "$step"; then
        return 0
    fi

    local record_step="$step"
    local idx=1
    while [[ -n "${_E2E_SEEN_STEPS["$record_step"]:-}" ]]; do
        record_step="${step}_${idx}"
        idx=$((idx + 1))
    done
    _E2E_SEEN_STEPS["$record_step"]=1
    _E2E_CURRENT_RUNNING_STEP="$step"

    local verdict="pass"
    if [[ "$expected" != "$observed" ]]; then
        verdict="fail"
        _E2E_FAILURES+=("$record_step")
    fi

    local ts
    ts=$(_e2e_iso8601)
    local repro_cmd="${_E2E_SCRIPT_PATH} --only ${step}"

    local rec_json
    rec_json=$(python3 -c '
import os, json, sys, re

ts, script, bead, step, expected_str, observed_str, verdict, repro = sys.argv[1:9]

secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

def sanitize_data(data):
    if isinstance(data, str):
        return sanitize(data)
    elif isinstance(data, dict):
        return {sanitize(str(k)): sanitize_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(x) for x in data]
    return data

def parse_val(s):
    try:
        val = json.loads(s)
        return sanitize_data(val)
    except Exception:
        return sanitize(s)

rec = {
    "ts": ts,
    "script": script,
    "bead": bead,
    "step": sanitize(step),
    "cmd": ["e2e_expect_eq", sanitize(step), sanitize(expected_str), sanitize(observed_str)],
    "exit": 0 if verdict == "pass" else 1,
    "duration_ms": 0,
    "expected": parse_val(expected_str),
    "observed": parse_val(observed_str),
    "digest": None,
    "stdout_sha256": "",
    "stdout_excerpt": "",
    "stderr_excerpt": "",
    "verdict": verdict,
    "repro": sanitize(repro)
}
print(json.dumps(rec))
' "$ts" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$record_step" "$expected" "$observed" "$verdict" "$repro_cmd")

    _E2E_CURRENT_RUNNING_STEP=""
    _e2e_append_log "$rec_json" "$record_step"
}

e2e_expect_exit() {
    local step="$1"
    local expected_code="$2"

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        echo "$step"
        return 0
    fi

    if ! _e2e_step_matches_only "$step"; then
        return 0
    fi

    local observed_code="${_E2E_STEP_EXIT["$step"]:-}"
    local target_step="$step"
    if [[ -z "$observed_code" && "$step" == *_exit ]]; then
        target_step="${step%_exit}"
        observed_code="${_E2E_STEP_EXIT["$target_step"]:-unknown}"
    elif [[ -z "$observed_code" ]]; then
        observed_code="unknown"
    fi

    local record_step="$step"
    if [[ -n "${_E2E_SEEN_STEPS["$step"]:-}" ]]; then
        record_step="${step}_exit"
    fi
    local idx=1
    while [[ -n "${_E2E_SEEN_STEPS["$record_step"]:-}" ]]; do
        record_step="${step}_exit_${idx}"
        idx=$((idx + 1))
    done
    _E2E_SEEN_STEPS["$record_step"]=1
    _E2E_CURRENT_RUNNING_STEP="$step"

    local verdict="pass"
    if [[ "$observed_code" != "$expected_code" ]]; then
        verdict="fail"
        _E2E_FAILURES+=("$record_step")
    fi

    local ts
    ts=$(_e2e_iso8601)
    local repro_cmd="${_E2E_SCRIPT_PATH} --only ${step}"

    local rec_json
    rec_json=$(python3 -c '
import os, json, sys, re

ts, script, bead, step, expected_str, observed_str, verdict, repro = sys.argv[1:9]

secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

def sanitize_data(data):
    if isinstance(data, str):
        return sanitize(data)
    elif isinstance(data, dict):
        return {sanitize(str(k)): sanitize_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(x) for x in data]
    return data

try:
    expected_val = int(expected_str)
except Exception:
    expected_val = sanitize(expected_str)

try:
    observed_val = int(observed_str)
except Exception:
    observed_val = sanitize(observed_str)

rec = {
    "ts": ts,
    "script": script,
    "bead": bead,
    "step": sanitize(step),
    "cmd": [sanitize(x) for x in ["e2e_expect_exit", step, str(expected_str)]],
    "exit": 0 if verdict == "pass" else 1,
    "duration_ms": 0,
    "expected": sanitize_data(expected_val),
    "observed": sanitize_data(observed_val),
    "digest": None,
    "stdout_sha256": "",
    "stdout_excerpt": "",
    "stderr_excerpt": "",
    "verdict": verdict,
    "repro": sanitize(repro)
}
print(json.dumps(rec))
' "$ts" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$record_step" "$expected_code" "$observed_code" "$verdict" "$repro_cmd")

    _E2E_CURRENT_RUNNING_STEP=""
    _e2e_append_log "$rec_json" "$record_step"
}

e2e_expect_json_field() {
    local step="$1"
    local file_or_var="$2"
    local path="$3"
    local expected="$4"

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        return 0
    fi

    if ! _e2e_step_matches_only "$step"; then
        return 0
    fi

    local mode="var"
    if [[ -f "$file_or_var" ]]; then
        mode="file"
    fi

    local py_output
    local match_status=0
    py_output=$(python3 -c '
import os, json, sys, re

input_data = sys.argv[1]
path = sys.argv[2]
expected_str = sys.argv[3]
mode = sys.argv[4]

secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

def sanitize_data(data):
    if isinstance(data, str):
        return sanitize(data)
    elif isinstance(data, dict):
        return {sanitize(str(k)): sanitize_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(x) for x in data]
    return data

try:
    if mode == "file":
        with open(input_data, "r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        data = json.loads(input_data)

    if path.startswith("."):
        path = path[1:]

    cur = data
    if path:
        parts = re.split(r"\.|(?=\[)", path)
        for p in parts:
            if not p:
                continue
            if p.startswith("[") and p.endswith("]"):
                idx = int(p[1:-1])
                cur = cur[idx]
            else:
                cur = cur[p]

    try:
        expected_val = json.loads(expected_str)
    except Exception:
        expected_val = expected_str

    # Strict type equality: "1" != 1, True != 1
    matched = (cur == expected_val and type(cur) is type(expected_val))
    out = {
        "matched": matched,
        "observed": sanitize_data(cur),
        "expected": sanitize_data(expected_val)
    }
    print(json.dumps(out))
    sys.exit(0 if matched else 1)
except Exception as e:
    out = {
        "matched": False,
        "observed": sanitize(f"Error: {e}"),
        "expected": sanitize(expected_str)
    }
    print(json.dumps(out))
    sys.exit(1)
' "$file_or_var" "$path" "$expected" "$mode") || match_status=$?

    local record_step="$step"
    local idx=1
    while [[ -n "${_E2E_SEEN_STEPS["$record_step"]:-}" ]]; do
        record_step="${step}_${idx}"
        idx=$((idx + 1))
    done
    _E2E_SEEN_STEPS["$record_step"]=1
    _E2E_CURRENT_RUNNING_STEP="$step"

    local verdict="pass"
    if [[ $match_status -ne 0 ]]; then
        verdict="fail"
        _E2E_FAILURES+=("$record_step")
    fi

    local ts
    ts=$(_e2e_iso8601)
    local repro_cmd="${_E2E_SCRIPT_PATH} --only ${step}"

    local rec_json
    rec_json=$(python3 -c '
import os, json, sys, re

ts, script, bead, step, py_json_str, path, verdict, repro = sys.argv[1:9]
info = json.loads(py_json_str)

secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

def sanitize_data(data):
    if isinstance(data, str):
        return sanitize(data)
    elif isinstance(data, dict):
        return {sanitize(str(k)): sanitize_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(x) for x in data]
    return data

rec = {
    "ts": ts,
    "script": script,
    "bead": bead,
    "step": sanitize(step),
    "cmd": [sanitize(x) for x in ["e2e_expect_json_field", step, path]],
    "exit": 0 if verdict == "pass" else 1,
    "duration_ms": 0,
    "expected": sanitize_data(info.get("expected")),
    "observed": sanitize_data(info.get("observed")),
    "digest": None,
    "stdout_sha256": "",
    "stdout_excerpt": "",
    "stderr_excerpt": "",
    "verdict": verdict,
    "repro": sanitize(repro)
}
print(json.dumps(rec))
' "$ts" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$record_step" "$py_output" "$path" "$verdict" "$repro_cmd")

    _E2E_CURRENT_RUNNING_STEP=""
    _e2e_append_log "$rec_json" "$record_step"
}

e2e_skip() {
    local step="$1"
    local reason="$2"

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        echo "$step"
        return 0
    fi

    if ! _e2e_step_matches_only "$step"; then
        return 0
    fi

    local record_step="$step"
    local idx=1
    while [[ -n "${_E2E_SEEN_STEPS["$record_step"]:-}" ]]; do
        record_step="${step}_${idx}"
        idx=$((idx + 1))
    done
    _E2E_SEEN_STEPS["$record_step"]=1

    local skip_entry
    skip_entry=$(python3 -c '
import os, sys, re, json

step, reason = sys.argv[1:3]
secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

print(json.dumps({"step": sanitize(step), "reason": sanitize(reason)}))
' "$step" "$reason")
    _E2E_SKIPPED+=("$skip_entry")

    local ts
    ts=$(_e2e_iso8601)
    local repro_cmd="${_E2E_SCRIPT_PATH} --only ${step}"

    local rec_json
    rec_json=$(python3 -c '
import os, json, sys, re

ts, script, bead, step, reason, repro = sys.argv[1:7]
secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

rec = {
    "ts": ts,
    "script": script,
    "bead": bead,
    "step": sanitize(step),
    "cmd": ["skip", sanitize(reason)],
    "exit": 0,
    "duration_ms": 0,
    "expected": None,
    "observed": sanitize(reason),
    "digest": None,
    "stdout_sha256": "",
    "stdout_excerpt": "",
    "stderr_excerpt": "",
    "verdict": "skip",
    "repro": sanitize(repro)
}
print(json.dumps(rec))
' "$ts" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$record_step" "$reason" "$repro_cmd")

    _e2e_append_log "$rec_json" "$record_step"
}

e2e_bin() {
    local name="$1"
    if [[ -n "${FSS_BIN_DIR:-}" && -x "${FSS_BIN_DIR}/${name}" ]]; then
        echo "${FSS_BIN_DIR}/${name}"
        return 0
    elif [[ -x "${_E2E_REPO_ROOT}/target/debug/${name}" ]]; then
        echo "${_E2E_REPO_ROOT}/target/debug/${name}"
        return 0
    elif [[ -x "${_E2E_REPO_ROOT}/target/release/${name}" ]]; then
        echo "${_E2E_REPO_ROOT}/target/release/${name}"
        return 0
    else
        echo "Binary '${name}' not found. Build it first via: RCH_REQUIRE_REMOTE=1 rch exec -- cargo build -p fss-cli --bins --locked --offline and set FSS_BIN_DIR" >&2
        return 1
    fi
}

e2e_tmpdir() {
    local base_dir="${_E2E_RUN_DIR:-${FSS_E2E_LOG_DIR:-${_E2E_REPO_ROOT}/target/e2e-logs}}"
    mkdir -p "$base_dir"
    local tmp
    tmp=$(mktemp -d "${base_dir}/tmp_XXXXXX")
    if [[ -n "${_E2E_LOG_FILE:-}" ]]; then
        echo "$tmp" >> "${_E2E_LOG_FILE}.tmpdirs"
    fi
    _E2E_TMPDIRS+=("$tmp")
    echo "$tmp"
}

e2e_cargo_test() {
    local crate="$1"
    local target="$2"
    local filter="${3:-}"

    if [[ "$_E2E_LIST" -eq 1 ]]; then
        echo "$target"
        return 0
    fi

    local should_run=0
    if [[ -z "${_E2E_ONLY:-}" ]]; then
        should_run=1
    elif _e2e_step_matches_only "$target"; then
        should_run=1
    else
        local matched_regular=1
        if [[ -n "${_E2E_SCRIPT_PATH:-}" && -f "$_E2E_SCRIPT_PATH" ]]; then
            # Limit comma splitting to the selection list. A function-wide IFS
            # would also join every logged Cargo argument with a comma.
            local -a patterns
            local p
            IFS=, read -r -a patterns <<< "$_E2E_ONLY"
            for p in "${patterns[@]}"; do
                p="$(echo "$p" | tr -d '\"'\'' ')"
                if [[ -z "$p" ]] || ! grep -qE "e2e_(step|skip|expect_eq|expect_exit|expect_json_field)[[:space:]]+(\")?${p}(\")?" "$_E2E_SCRIPT_PATH" 2>/dev/null; then
                    matched_regular=0
                    break
                fi
            done
        else
            matched_regular=0
        fi
        if [[ $matched_regular -eq 0 ]]; then
            should_run=1
        fi
    fi

    if [[ $should_run -eq 0 ]]; then
        return 0
    fi
    if [[ -z "$filter" && -n "${_E2E_ONLY:-}" && "$target" != $_E2E_ONLY ]]; then
        filter="$_E2E_ONLY"
    fi
    _E2E_CARGO_USED=1

    _E2E_LAST_STEP="$target"
    _E2E_CURRENT_RUNNING_STEP="$target"

    if [[ -z "${_E2E_RUN_DIR:-}" || ! -d "$_E2E_RUN_DIR" ]]; then
        echo "Error: E2E uninitialized; _E2E_RUN_DIR is not set" >&2
        exit 1
    fi

    local stdout_file
    stdout_file=$(mktemp "${_E2E_RUN_DIR}/cargo_stdout.XXXXXX")
    local stderr_file
    stderr_file=$(mktemp "${_E2E_RUN_DIR}/cargo_test_stderr_XXXXXX")
    local parsed_file
    parsed_file=$(mktemp "${_E2E_RUN_DIR}/cargo_test_parsed_XXXXXX")

    local start_ms
    start_ms=$(_e2e_now_ms)

    local test_exit=0
    local cmd_args=(rch exec -- cargo test -p "$crate" --test "$target" --locked --offline)
    # These simulator contracts launch fss and fss-mcp from their own Cargo profile.
    # Selecting the CLI crosswalk integration test builds both on the same worker,
    # even when the simulator is the first target run in a fresh directory.
    case "$crate/$target" in
        fss-qual-sim/fss_235_transcript_equivalence|fss-qual-sim/fss_242_universal_envelope_dispatch)
            cmd_args+=(-p fss-cli --test operation_crosswalk_contract)
            ;;
    esac
    # An explicit job count lets the dispatcher reserve the same capacity Cargo will use.
    local cargo_jobs=""
    if [[ "${FSS_E2E_CARGO_JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
        cargo_jobs="$FSS_E2E_CARGO_JOBS"
    elif [[ "${CARGO_BUILD_JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
        cargo_jobs="$CARGO_BUILD_JOBS"
    fi
    if [[ -n "$cargo_jobs" ]]; then
        cmd_args+=(-j "$cargo_jobs")
    fi
    cmd_args+=(-- --nocapture)
    if [[ -n "$filter" ]]; then
        cmd_args+=("$filter")
    fi

    local cmd_display="RCH_REQUIRE_REMOTE=1 ${cmd_args[*]}"

    local retries=0
    while true; do
        test_exit=0
        (
            cd "$_E2E_REPO_ROOT"
            RCH_REQUIRE_REMOTE=1 "${cmd_args[@]}"
        ) > "$stdout_file" 2> "$stderr_file" || test_exit=$?

        if [[ $test_exit -eq 103 && $retries -lt 3 ]]; then
            retries=$((retries + 1))
            python3 -c 'import time; time.sleep(0.1)' 2>/dev/null || true
            continue
        fi
        break
    done
    if [[ "$test_exit" -ne 0 ]]; then
        _E2E_CARGO_EXIT="$test_exit"
    fi

    local end_ms
    end_ms=$(_e2e_now_ms)
    local duration_ms=$(( end_ms - start_ms ))

    local repro_cmd="${_E2E_SCRIPT_PATH} --only ${target}"
    local stdout_sha256
    stdout_sha256=$(_e2e_sha256_file "$stdout_file")
    local stdout_excerpt
    stdout_excerpt=$(_e2e_redact_file "$stdout_file")
    local stderr_excerpt
    stderr_excerpt=$(_e2e_redact_file "$stderr_file")
    local ts
    ts=$(_e2e_iso8601)

    local py_rc=0
    python3 -c '
import os, sys, re, json

stdout_path, stderr_path, crate, target, test_exit_str, script, bead, duration_ms_str, repro, cmd_display, stdout_sha256, stdout_excerpt, stderr_excerpt, ts = sys.argv[1:15]
log_path, script_path, only_filter = sys.argv[15:18]

def safe_int(val, default=0):
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (ValueError, TypeError):
        return default

test_exit = safe_int(test_exit_str, 0)
duration_ms = max(0, safe_int(duration_ms_str, 0))

secret_var_pat = re.compile(r"authorization|password|token|secret|cookie|pass|key", re.IGNORECASE)
env_secrets = []
for k, v in os.environ.items():
    if secret_var_pat.search(k):
        sv = v.strip()
        if len(sv) >= 4:
            env_secrets.append(sv)
env_secrets.sort(key=len, reverse=True)

token_patterns = [
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"xox[bpa]-[A-Za-z0-9_\-]{4,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(?:Basic|Bearer)\s+[A-Za-z0-9_\-\.+/=]+"),
    re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:authorization|password|passwd|token|secret|cookie|api_key|apikey|mypass|privkey|secret_key|(?:(?<![a-zA-Z])pass)|(?:(?<![a-zA-Z])key))[A-Za-z0-9_]*)\s*[:=]\s*(?:\"[^\"]*\"|\x27[^\x27]*\x27|[^\s,;\x22\x27]+)"""),
]
hex_pat = re.compile(r"[0-9a-fA-F]{65,}")
dangling_pat = re.compile(r"(?i)(?:(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*[:=]\s*[\x22\x27]?\s*$|^\W*(?:authorization|password|passwd|passphrase|token|secret|cookie|api_?key|private_?key)\w*\s*$)")

def sanitize(s):
    if not isinstance(s, str):
        return s
    if "\n" in s:
        # A dangling "Password:" style prompt carries its value on the next line; redact it.
        parts = s.split("\n")
        for i in range(len(parts) - 1):
            if dangling_pat.search(parts[i]):
                parts[i + 1] = "<redacted>"
        s = "\n".join(parts)
    for sec in env_secrets:
        if sec in s:
            s = s.replace(sec, "<redacted>")
    for pat in token_patterns:
        s = pat.sub("<redacted>", s)
    s = re.sub(r"(--password(?:=|\s+))\S+", r"\g<1><redacted>", s)
    s = re.sub(r"(://[^/\s:@]+:)[^/\s:@]+(@)", r"\g<1><redacted>\g<2>", s)
    s = re.sub(r"(?<!\S)-p\S+", "-p<redacted>", s)
    s = hex_pat.sub(lambda m: f"<{len(m.group(0))} hex chars>", s)
    b = s.encode("utf-8")
    if len(b) > 4096:
        s = b[:4096].decode("utf-8", errors="ignore")
    return s

def sanitize_data(data):
    if isinstance(data, str):
        return sanitize(data)
    elif isinstance(data, dict):
        return {sanitize(str(k)): sanitize_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(x) for x in data]
    return data

ansi_re = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[ -/]*[0-~])")
ctrl_re = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
with open(log_path, encoding="utf-8") as existing:
    used_ids = {json.loads(line)["step"] for line in existing}
seen_caplog_steps = set(used_ids)
emitted = 0

def unique_id(step):
    candidate = step
    suffix = 1
    while candidate in used_ids:
        candidate = f"{step}_{suffix}"
        suffix += 1
    used_ids.add(candidate)
    return candidate

def emit(item, step, verdict, reason=None):
    step = unique_id(sanitize(step))
    rec = {
        "ts": ts, "script": script, "bead": bead, "step": step,
        "cmd": sanitize_data(item.get("cmd", cmd_display)),
        "exit": safe_int(item.get("exit"), 0 if verdict == "pass" else 1),
        "duration_ms": max(0, safe_int(item.get("duration_ms"), duration_ms)),
        "expected": sanitize_data(item.get("expected")),
        "observed": sanitize_data(reason if reason is not None else item.get("observed")),
        "digest": stdout_sha256 or None, "stdout_sha256": stdout_sha256,
        "stdout_excerpt": sanitize(stdout_excerpt), "stderr_excerpt": sanitize(stderr_excerpt),
        "verdict": verdict,
        "repro": sanitize(repro if reason is not None else f"{script_path} --only {step}")
    }
    print(f"__STEP__: {step}")
    print(json.dumps(rec))
    if verdict == "fail":
        print(f"__FAIL__: {step}")
    elif verdict == "skip":
        skip_reason = item.get("reason", item.get("observed", "skipped"))
        if not isinstance(skip_reason, str):
            skip_reason = json.dumps(skip_reason, sort_keys=True)
        print("__SKIP__: " + json.dumps({"step": step, "reason": sanitize(skip_reason)}))

def object_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj

def invalid_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")

# Real rch forwards the remote command output on stderr, while local cargo prints test output
# on stdout, so CAPLOG records are read from BOTH streams. A marker is recognised anywhere in a
# line, whatever precedes it (libtest prefixes such as "running N tests" or a tab, interleaved
# test output, carriage-return progress), after escape sequences and control characters are
# removed. Every marker must be followed by exactly one JSON object; a marker that is not is a
# malformed record and fails closed. Nothing that carries the marker is ever silently skipped.
decoder = json.JSONDecoder(object_pairs_hook=object_pairs, parse_constant=invalid_constant)

def caplog_payloads(line):
    pos = 0
    while True:
        at = line.find("CAPLOG", pos)
        if at < 0:
            return
        after = at + len("CAPLOG")
        brace = after
        while brace < len(line) and line[brace] in " \t":
            brace += 1
        if brace >= len(line) or line[brace] != "{":
            yield MalformedAt(line[at:at + 200])
            pos = after
            continue
        try:
            item, pos = decoder.raw_decode(line, brace)
        except (ValueError, RecursionError):
            yield MalformedAt(line[at:at + 200])
            pos = after
            continue
        yield item

class MalformedAt:
    def __init__(self, text):
        self.text = text

def handle(item):
    if not isinstance(item, dict):
        where = f": {item.text}" if isinstance(item, MalformedAt) else ""
        emit({}, "malformed_caplog", "fail", "malformed CAPLOG line observed" + where)
        return
    step = item.get("step")
    if not isinstance(step, str) or not step.strip():
        emit(item, "missing_step", "fail", "missing or invalid step key")
        return
    step = step.strip()
    if step in ("env", "summary") or any(ord(c) < 32 for c in step):
        emit(item, "malformed_caplog", "fail", "invalid CAPLOG step name")
        return
    if step in seen_caplog_steps:
        emit(item, f"{step}:duplicate_step", "fail", f"duplicate step name: {step}")
        return
    seen_caplog_steps.add(step)
    verdict = item.get("verdict")
    if verdict is None:
        emit(item, f"{step}:missing_verdict", "fail", "missing verdict key")
    elif verdict not in ("pass", "fail", "skip"):
        emit(item, f"{step}:invalid_verdict", "fail", "invalid CAPLOG verdict")
    elif verdict == "pass" and item.get("expected") is not None and item.get("observed") is not None and item["expected"] != item["observed"]:
        emit(item, f"{step}:expected_observed_mismatch", "fail")
    else:
        emit(item, step, verdict)

for stream_path in (stdout_path, stderr_path):
    with open(stream_path, encoding="utf-8", errors="replace") as output:
        for raw_line in output:
            line = ctrl_re.sub("", ansi_re.sub("", raw_line))
            for item in caplog_payloads(line):
                emitted += 1
                handle(item)

if not only_filter:
    for step in dict.fromkeys(s.strip() for s in os.environ.get("FSS_EXPECTED_ROSTER", "").split(",") if s.strip()):
        if step not in seen_caplog_steps:
            emit({}, f"{step}:missing_from_roster", "fail", "step missing from execution output")
if test_exit != 0:
    print("__RUN_FAIL__: cargo_test_failed")
if emitted == 0:
    print("__RUN_FAIL__: no_caplog_emitted")
' "$stdout_file" "$stderr_file" "$crate" "$target" "$test_exit" "$_E2E_SCRIPT_NAME" "$_E2E_BEAD" "$duration_ms" "$repro_cmd" "$cmd_display" "$stdout_sha256" "$stdout_excerpt" "$stderr_excerpt" "$ts" "$_E2E_LOG_FILE" "$_E2E_SCRIPT_PATH" "$filter" > "$parsed_file" || py_rc=$?

    local current_caplog_step="" line
    if [[ "$py_rc" -eq 0 ]]; then
        while IFS= read -r line; do
            if [[ "$line" =~ ^__FAIL__:\ (.*)$ ]]; then
                _E2E_FAILURES+=("${BASH_REMATCH[1]}")
            elif [[ "$line" =~ ^__RUN_FAIL__:\ (.*)$ ]]; then
                _E2E_RUN_FAILURES+=("${BASH_REMATCH[1]}")
            elif [[ "$line" =~ ^__STEP__:\ (.*)$ ]]; then
                current_caplog_step="${BASH_REMATCH[1]}"
                _E2E_STEP_TARGET["$current_caplog_step"]="$target"
                _E2E_SEEN_STEPS["$current_caplog_step"]=1
            elif [[ "$line" =~ ^__SKIP__:\ (.*)$ ]]; then
                _E2E_SKIPPED+=("${BASH_REMATCH[1]}")
            elif [[ -n "$line" ]]; then
                _e2e_append_log "$line" "$current_caplog_step"
            fi
        done < "$parsed_file"
    else
        _E2E_RUN_FAILURES+=("caplog_parser_failed")
    fi
    if [[ "$test_exit" -ne 0 ]]; then
        # The step excerpts keep the head of the transcript (compiler progress under rch); the
        # cause of a failed cargo run is at its end. Show a redacted tail for forensics.
        echo "--- cargo test ${target} exited ${test_exit}; redacted transcript tail ---" >&2
        local tail_file
        tail_file=$(mktemp "${_E2E_RUN_DIR}/cargo_test_tail_XXXXXX")
        tail -n 40 "$stdout_file" > "$tail_file" 2>/dev/null || true
        tail -n 60 "$stderr_file" >> "$tail_file" 2>/dev/null || true
        _e2e_redact_file "$tail_file" >&2 || true
        echo "--- end of transcript tail ---" >&2
        rm -f "$tail_file"
    fi
    rm -f "$stdout_file" "$stderr_file" "$parsed_file"
    _E2E_CURRENT_RUNNING_STEP=""
}

_e2e_write_summary_record() {
    _E2E_SUMMARY_WRITTEN=1
    local verdict="$1"
    local passed="$2" step_failures="$3"
    shift 3
    local kept_tmpdirs=("$@")
    local end_ms
    end_ms=$(_e2e_now_ms)
    local total_ms=$(( end_ms - _E2E_START_MS ))

    local unique_failures=()
    for f in "${_E2E_FAILURES[@]}"; do
        if [[ -n "$f" && ! " ${unique_failures[*]:-} " =~ " ${f} " ]]; then
            unique_failures+=("$f")
        fi
    done
    _E2E_FAILURES=("${unique_failures[@]}")

    local failures_json="[]"
    if [[ ${#_E2E_FAILURES[@]} -gt 0 ]]; then
        failures_json=$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${_E2E_FAILURES[@]}")
    fi
    local run_failures_json
    run_failures_json=$(python3 -c 'import json, sys; print(json.dumps(list(dict.fromkeys(sys.argv[1:]))))' "${_E2E_RUN_FAILURES[@]}")

    local skipped_json="[]"
    if [[ ${#_E2E_SKIPPED[@]} -gt 0 ]]; then
        skipped_json=$(python3 -c 'import json, sys; print(json.dumps([json.loads(x) for x in sys.argv[1:]]))' "${_E2E_SKIPPED[@]}")
    fi

    local kept_tmpdirs_json="[]"
    if [[ "$verdict" == "fail" && ${#kept_tmpdirs[@]} -gt 0 ]]; then
        kept_tmpdirs_json=$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${kept_tmpdirs[@]}")
    fi

    local repro_cmd="${_E2E_SCRIPT_PATH}"
    if [[ -n "${_E2E_ONLY:-}" ]]; then
        repro_cmd="${_E2E_SCRIPT_PATH} --only ${_E2E_ONLY}"
    elif [[ "${_E2E_CARGO_USED:-0}" -eq 0 && "$verdict" == "fail" && ${#_E2E_FAILURES[@]} -gt 0 ]]; then
        local real_steps=()
        for f in "${_E2E_FAILURES[@]}"; do
            local rf="${f%_exit*}"
            rf="${rf%_[0-9]*}"
            if [[ -n "$rf" && ! " ${real_steps[*]:-} " =~ " ${rf} " ]]; then
                real_steps+=("$rf")
            fi
        done
        if [[ ${#real_steps[@]} -gt 0 ]]; then
            local fail_list
            fail_list=$(IFS=','; echo "${real_steps[*]}")
            repro_cmd="${_E2E_SCRIPT_PATH} --only ${fail_list}"
        fi
    fi

    # The summary is written inside the log cap like every other record. It gets whatever room is
    # left (at least the reserve kept by every other writer), bounded by the validator's per-line
    # cap. When the lists do not fit, the failures/skipped/preserved_tmpdirs lists are truncated
    # with explicit *_truncated counts, the repro falls back to the bare script path, and the run
    # fails closed with log_cap_exceeded: a truncated summary never passes. The final verdict is
    # printed on stdout for e2e_summary.
    python3 -c '
import json, os, sys

verdict, steps, failures_raw, skipped_raw, total_ms, log_path, repro, kept_tmpdirs_raw = sys.argv[1:9]
passed, step_failures, run_failures_raw, max_bytes, script_path = sys.argv[9:14]
failures = json.loads(failures_raw)
run_failures = json.loads(run_failures_raw)
skipped = json.loads(skipped_raw)
kept = json.loads(kept_tmpdirs_raw)
MAX_LINE = 65536

def build(failures, skipped, kept, repro, verdict, run_failures, truncated):
    rec = {
        "step": "summary",
        "verdict": verdict,
        "steps": int(steps),
        "passed": int(passed),
        "step_failures": int(step_failures),
        "fail_count": len(failures) + truncated[0] + len(run_failures),
        "failures": failures,
        "run_failures": run_failures,
        "skipped": skipped,
        "duration_ms": max(0, int(total_ms)),
        "log_path": log_path,
        "repro": repro,
        "preserved_tmpdirs": kept,
    }
    if truncated[0]:
        rec["failures_truncated"] = truncated[0]
    if truncated[1]:
        rec["skipped_truncated"] = truncated[1]
    if truncated[2]:
        rec["preserved_tmpdirs_truncated"] = truncated[2]
    return json.dumps(rec)

try:
    cur = os.path.getsize(log_path)
except OSError:
    cur = 0
budget = min(int(max_bytes) - cur, MAX_LINE + 1) - 1  # room for the line, minus its newline

text = build(failures, skipped, kept, repro, verdict, run_failures, (0, 0, 0))
if len(text.encode("utf-8")) > budget:
    verdict = "fail"
    if "log_cap_exceeded" not in run_failures:
        run_failures = run_failures + ["log_cap_exceeded"]
    repro = script_path
    f, sk, kp = list(failures), list(skipped), list(kept)
    while True:
        truncated = (len(failures) - len(f), len(skipped) - len(sk), len(kept) - len(kp))
        text = build(f, sk, kp, repro, verdict, run_failures, truncated)
        if len(text.encode("utf-8")) <= budget or not (f or sk or kp):
            break
        # Drop from the longest list first, halving so huge lists converge quickly.
        longest = max((f, sk, kp), key=len)
        if len(longest) > 1:
            del longest[len(longest) // 2:]
        else:
            longest.clear()
if log_path:
    with open(log_path, "a", encoding="utf-8") as log:
        log.write(text + "\n")
print(verdict)
' "$verdict" "$_E2E_STEP_COUNT" "$failures_json" "$skipped_json" "$total_ms" "${_E2E_LOG_FILE:-}" "$repro_cmd" "$kept_tmpdirs_json" "$passed" "$step_failures" "$run_failures_json" "$_E2E_MAX_LOG_BYTES" "${_E2E_SCRIPT_PATH}"
}

e2e_summary() {
    if [[ "${_E2E_LIST:-0}" -eq 1 ]]; then
        exit 0
    fi

    if [[ "${_E2E_INITIALIZED:-0}" -ne 1 || -z "${_E2E_LOG_FILE:-}" ]]; then
        echo "Error: E2E uninitialized or log file not set (failing closed)" >&2
        exit 1
    fi

    if [[ "${_E2E_SUMMARY_WRITTEN:-0}" -eq 1 ]]; then
        return 0
    fi

    if [[ "$BASHPID" != "$_E2E_MAIN_PID" ]]; then
        # A subshell or background job cannot finalize the run: its summary would be a second
        # one, and its exit status would not be the script's. Leave a failed record for the
        # owning shell's summary to count, and end only this subshell.
        _e2e_harness_fail_record "harness_subshell_summary" "e2e_summary called outside the owning shell (pid ${BASHPID}, owner ${_E2E_MAIN_PID})"
        echo "Error: e2e_summary called from a subshell or background job; refused (failing closed)" >&2
        exit 1
    fi

    if ! _e2e_run_exit_hooks; then
        _e2e_harness_fail_record "harness_exit_hook" "an e2e_on_exit or trap EXIT hook exited non-zero"
    fi

    local counts passed step_failures skip_count record_count
    counts=$(python3 -c '
import json, sys
counts = {"pass": 0, "fail": 0, "skip": 0, "ran": 0}
failures = []
with open(sys.argv[1], encoding="utf-8") as log:
    for line in log:
        record = json.loads(line)
        if record["step"] != "env":
            counts[record["verdict"]] += 1
            if record["verdict"] == "fail":
                failures.append(record["step"])
print(counts["pass"], counts["fail"], counts["skip"], sum(counts.values()))
for failure in failures:
    print(failure)
' "$_E2E_LOG_FILE")
    read -r passed step_failures skip_count record_count <<< "$counts"
    # The summary counts what the log retains, including records appended by subshells.
    _E2E_STEP_COUNT="$record_count"
    _E2E_FAILURES=()
    while IFS= read -r failure; do
        [[ -n "$failure" ]] && _E2E_FAILURES+=("$failure")
    done < <(printf '%s\n' "$counts" | sed '1d')
    if [[ "$record_count" -gt 0 && "$skip_count" -eq "$record_count" ]]; then
        _E2E_RUN_FAILURES+=("all_steps_skipped")
    elif [[ "$record_count" -eq 0 && "${_E2E_CARGO_USED:-0}" -eq 0 ]]; then
        _E2E_RUN_FAILURES+=("no_steps_executed")
    fi
    if [[ -f "${_E2E_LOG_FILE}.cap_exceeded" ]]; then
        _E2E_CAP_EXCEEDED=1
        rm -f "${_E2E_LOG_FILE}.cap_exceeded"
    fi
    if [[ "${_E2E_CAP_EXCEEDED:-0}" -eq 1 ]]; then
        _E2E_RUN_FAILURES+=("log_cap_exceeded")
    fi
    local verdict="pass"
    if [[ ${#_E2E_FAILURES[@]} -gt 0 || ${#_E2E_RUN_FAILURES[@]} -gt 0 || "$step_failures" -gt 0 || "${_E2E_CAP_EXCEEDED:-0}" -eq 1 ]]; then
        verdict="fail"
    fi

    # Handle temporary directories keyed per run file
    local raw_tmpdirs=("${_E2E_TMPDIRS[@]}")
    local tmpdirs_file="${_E2E_LOG_FILE:-}.tmpdirs"
    if [[ -n "${_E2E_LOG_FILE:-}" && -f "$tmpdirs_file" ]]; then
        while IFS= read -r line; do
            [[ -n "$line" ]] && raw_tmpdirs+=("$line")
        done < "$tmpdirs_file"
    fi
    local all_tmpdirs=()
    for tmp in "${raw_tmpdirs[@]}"; do
        if [[ -n "$tmp" && ! " ${all_tmpdirs[*]:-} " =~ " ${tmp} " ]]; then
            all_tmpdirs+=("$tmp")
        fi
    done

    # The record is written in a command substitution (it reports the final verdict, which a
    # summary truncated to fit the log cap turns into fail), so mark it written here, in the owner.
    _E2E_SUMMARY_WRITTEN=1
    local written_verdict
    written_verdict=$(_e2e_write_summary_record "$verdict" "$passed" "$step_failures" "${all_tmpdirs[@]}") || written_verdict="fail"
    if [[ "$written_verdict" != "pass" ]]; then
        verdict="fail"
    fi

    if [[ "$verdict" == "fail" ]]; then
        for tmp in "${all_tmpdirs[@]}"; do
            python3 -c 'import json, sys; print(json.dumps({"event": "forensics_preserved", "tmpdir": sys.argv[1]}))' "$tmp" >&2
        done
    fi

    # Validate log file using validate_log.py
    local validation_rc=0
    if [[ -f "${_E2E_LOG_FILE:-}" ]]; then
        python3 "${_E2E_LIB_DIR}/validate_log.py" "$_E2E_LOG_FILE" || validation_rc=$?
    fi

    if [[ "$verdict" == "pass" && "$validation_rc" -eq 0 ]]; then
        for tmp in "${all_tmpdirs[@]}"; do
            rm -rf "$tmp"
        done
        [[ -n "${_E2E_LOG_FILE:-}" ]] && rm -f "$tmpdirs_file"
    fi

    if [[ -n "${_E2E_RUN_DIR:-}" && -d "${_E2E_RUN_DIR:-}" ]]; then
        rm -f "${_E2E_RUN_DIR}"/stdout_* "${_E2E_RUN_DIR}"/stderr_* "${_E2E_RUN_DIR}"/cargo_test_* "${_E2E_RUN_DIR}"/cargo_stdout.* 2>/dev/null || true
    fi

    if [[ -n "${_E2E_LOG_FILE:-}" ]]; then
        echo "E2E Log: ${_E2E_LOG_FILE}"
    fi
    if [[ "${_E2E_CARGO_USED:-0}" -eq 1 ]]; then
        local cargo_exit="${_E2E_CARGO_EXIT:-0}"
        if [[ "$validation_rc" -ne 0 && "$verdict" == "pass" ]]; then
            echo "fail summary: log validation failed"
        elif [[ "$verdict" == "pass" ]]; then
            if [[ "$skip_count" -gt 0 ]]; then
                echo "pass summary: ${passed} steps passed, ${skip_count} skipped, 0 failures"
            else
                echo "pass summary: ${passed} steps passed, 0 failures"
            fi
        elif [[ "$step_failures" -eq 0 && "$cargo_exit" -ne 0 ]]; then
            echo "fail summary: cargo exit ${cargo_exit} with 0 failed steps (${passed} passed, ${skip_count} skipped)"
        elif [[ "$step_failures" -eq 0 && "$record_count" -eq 0 ]]; then
            echo "fail summary: no CAPLOG records emitted (cargo exit ${cargo_exit})"
        elif [[ "$step_failures" -eq 0 && "$skip_count" -eq "$record_count" ]]; then
            echo "fail summary: all ${record_count} steps skipped"
        elif [[ "$step_failures" -gt 0 ]]; then
            echo "fail summary: ${step_failures} steps failed (cargo exit ${cargo_exit})"
        else
            echo "fail summary: runner failure (${passed} passed, ${skip_count} skipped)"
        fi
    fi

    # The verdict is final: drop any EXIT trap (including one a script installed with
    # `builtin trap`) so nothing that runs after this point can rewrite the exit status.
    builtin trap - EXIT
    if [[ "$verdict" == "pass" && "$validation_rc" -eq 0 ]]; then
        exit 0
    else
        exit 1
    fi
}
