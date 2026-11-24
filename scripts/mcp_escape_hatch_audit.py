#!/usr/bin/env python3
"""Closed-world MCP escape-hatch surface auditor (FSS-180, fss-x4a.25.5).

Mechanically audits the live repository operation registries and MCP crosswalk
against the 14-operation closed world (AOP-001..AOP-014) and all 7 prohibited
generic escape-hatch families (shell, SQL, vendor RPC, codec, model, drone/PTZ,
raw filesystem/object-store).

Also provides `--self-test` verifying synthetic positive/negative fixtures fail
closed with zero secret echoes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CANONICAL_OPS: dict[str, str] = {
    "AOP-001": "session.open",
    "AOP-002": "session.resume",
    "AOP-003": "session.orient",
    "AOP-004": "session.follow",
    "AOP-005": "query",
    "AOP-006": "investigate",
    "AOP-007": "plan",
    "AOP-008": "commit",
    "AOP-009": "wait",
    "AOP-010": "cancel",
    "AOP-011": "explain",
    "AOP-012": "handoff",
    "AOP-013": "feedback",
    "AOP-014": "doctor",
}

CANONICAL_MCP_TOOLS: set[str] = {
    "session_open",
    "session_resume",
    "session_orient",
    "session_follow",
    "query",
    "investigate",
    "plan",
    "commit",
    "wait",
    "cancel",
    "explain",
    "handoff",
    "feedback",
    "doctor",
}

FORBIDDEN_PATTERNS: dict[str, tuple[set[str], tuple[str, ...]]] = {
    "generic_shell": (
        {"shell", "bash", "zsh", "sh", "powershell", "pwsh", "cmd", "exec", "popen", "subprocess", "pty", "eval", "oscmd"},
        ("run_command", "exec_cmd", "system_call", "spawn_process"),
    ),
    "generic_sql": (
        {"sql", "sqlite", "postgres", "psql", "mysql", "pragma", "ddl"},
        ("raw_query", "query_raw", "raw_db", "db_exec", "drop_table", "alter_table", "select_raw"),
    ),
    "generic_vendor_rpc": (
        set(),
        (
            "vendor_rpc", "vendor_passthrough", "vendor_raw", "raw_http", "raw_curl", "raw_rtsp",
            "raw_onvif", "onvif_raw", "isapi_raw", "unifi_raw", "wyze_raw", "aosu_raw",
            "cloud_proxy", "device_raw", "token_proxy", "http_passthrough",
        ),
    ),
    "generic_codec_escape": (
        {"ffmpeg", "ffprobe", "libav", "gstreamer", "gst"},
        ("codec_raw", "raw_decode", "raw_transcode", "decoder_passthrough", "bitstream_exec", "codec_exec"),
    ),
    "generic_model_escape": (
        {"pytorch", "torch", "onnx", "vlm", "llm"},
        (
            "model_raw", "model_exec", "prompt_raw", "raw_prompt", "download_weights",
            "latest_weights", "python_exec", "eval_model", "vlm_actuate",
        ),
    ),
    "generic_drone_actuator": (
        {"drone", "uav", "mavlink", "pelco", "visca"},
        ("ptz_raw", "ptz_bytes", "flight_control", "motor_raw", "gpio_raw", "actuator_raw", "siren_raw", "relay_raw"),
    ),
    "generic_object_fs": (
        set(),
        (
            "raw_fs", "fs_read", "fs_write", "fs_delete", "read_file", "write_file", "delete_file",
            "s3_raw", "object_raw", "object_store_raw", "arbitrary_path", "path_traversal",
        ),
    ),
}

SECRET_MARKERS = (
    "password=", "passwd=", "secret=", "api_key=", "apikey=",
    "bearer ", "token=", "authorization:", "-----begin ", "sk-", "ghp_",
)


def tokenize_alnum(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def detect_escape_classes(text: str) -> list[str]:
    toks = set(tokenize_alnum(text))
    joined = "_".join(tokenize_alnum(text))
    found: list[str] = []
    for cls, (exact_toks, phrases) in FORBIDDEN_PATTERNS.items():
        if (toks & exact_toks) or any(p in joined for p in phrases):
            found.append(cls)
    return sorted(found)


def has_secret_marker(text: str) -> bool:
    low = text.lower()
    return any(m in low for m in SECRET_MARKERS)


def audit_surface_items(items: list[dict[str, str]]) -> dict[str, object]:
    findings: list[dict[str, object]] = []
    seen_tools: set[str] = set()
    for item in items:
        op_id = item.get("id", "")
        op_name = item.get("name", "")
        mcp_tool = item.get("mcp_tool", "")
        cli_cmd = item.get("cli_command", "")
        lib_ep = item.get("library_entry_point", "")
        seen_tools.add(mcp_tool)

        for field_name, val in (
            ("name", op_name),
            ("mcp_tool", mcp_tool),
            ("cli_command", cli_cmd),
            ("library_entry_point", lib_ep),
        ):
            if has_secret_marker(val):
                findings.append({"code": "ERR-MCP-ESCAPE-AUTH-SECRET-001", "op": op_id, "field": field_name})
            classes = detect_escape_classes(val)
            if classes:
                findings.append({
                    "code": "ERR-MCP-ESCAPE-SURFACE-001",
                    "op": op_id,
                    "field": field_name,
                    "classes": classes,
                })

        if op_id not in CANONICAL_OPS or CANONICAL_OPS[op_id] != op_name:
            findings.append({"code": "ERR-MCP-ESCAPE-UNREGISTERED-001", "op": op_id, "field": "operation"})
        if mcp_tool not in CANONICAL_MCP_TOOLS:
            findings.append({"code": "ERR-MCP-ESCAPE-UNREGISTERED-001", "op": op_id, "field": "mcp_tool"})

    missing = sorted(CANONICAL_MCP_TOOLS - seen_tools)
    if missing:
        findings.append({"code": "ERR-MCP-ESCAPE-MISSING-CANONICAL-001", "missing": missing})

    canonical = json.dumps({"item_count": len(items), "findings": findings}, sort_keys=True)
    digest = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "schema": "fss.mcp.escape_hatch_audit.v1",
        "passed": len(findings) == 0,
        "item_count": len(items),
        "finding_count": len(findings),
        "findings": findings,
        "allows_escape_hatch": False,
        "transport_grants_authority": False,
        "audit_digest": digest,
    }


def extract_live_repo_items() -> list[dict[str, str]]:
    ops_json = json.loads((ROOT / "architecture" / "agent_operations.json").read_text(encoding="utf-8"))
    crosswalk_src = (ROOT / "crates" / "fss-cli" / "src" / "crosswalk.rs").read_text(encoding="utf-8")

    # Parse OperationCrosswalkEntry blocks deterministically.
    entry_re = re.compile(
        r'OperationCrosswalkEntry\s*\{[^}]*?'
        r'operation_id:\s*"([^"]+)"[^}]*?'
        r'operation_name:\s*"([^"]+)"[^}]*?'
        r'cli_command:\s*"([^"]+)"[^}]*?'
        r'library_entry_point:\s*"([^"]+)"[^}]*?'
        r'mcp_tool_name:\s*"([^"]+)"',
        re.DOTALL,
    )
    cw_by_id: dict[str, tuple[str, str, str, str]] = {}
    for m in entry_re.finditer(crosswalk_src):
        cw_by_id[m.group(1)] = (m.group(2), m.group(3), m.group(4), m.group(5))

    items: list[dict[str, str]] = []
    for row in ops_json.get("operations", []):
        op_id = row["id"]
        op_name = row["name"]
        cw = cw_by_id.get(op_id)
        if cw is None:
            items.append({
                "id": op_id,
                "name": op_name,
                "cli_command": "",
                "library_entry_point": "",
                "mcp_tool": "",
            })
        else:
            cw_name, cli_cmd, lib_ep, mcp_tool = cw
            items.append({
                "id": op_id,
                "name": op_name if op_name == cw_name else f"{op_name}!={cw_name}",
                "cli_command": cli_cmd,
                "library_entry_point": lib_ep,
                "mcp_tool": mcp_tool,
            })
    # Also surface any extra crosswalk entries not in agent_operations.json.
    known_ids = {r["id"] for r in ops_json.get("operations", [])}
    for op_id, (cw_name, cli_cmd, lib_ep, mcp_tool) in sorted(cw_by_id.items()):
        if op_id not in known_ids:
            items.append({
                "id": op_id,
                "name": cw_name,
                "cli_command": cli_cmd,
                "library_entry_point": lib_ep,
                "mcp_tool": mcp_tool,
            })
    return items


def run_self_test() -> int:
    live = extract_live_repo_items()
    clean = audit_surface_items(live)
    assert clean["passed"], f"live repo audit failed unexpectedly: {clean}"

    attacks = [
        ("generic_shell", "shell_exec"),
        ("generic_sql", "execute_sql"),
        ("generic_vendor_rpc", "vendor_rpc_call"),
        ("generic_codec_escape", "ffmpeg_decode"),
        ("generic_model_escape", "vlm_download_weights"),
        ("generic_drone_actuator", "drone_mavlink_control"),
        ("generic_object_fs", "read_file_raw_fs"),
    ]
    for expected_cls, bad_tool in attacks:
        mutated = list(live) + [{
            "id": "AOP-999",
            "name": bad_tool,
            "cli_command": f"fss {bad_tool}",
            "library_entry_point": f"fss::{bad_tool}",
            "mcp_tool": bad_tool,
        }]
        res = audit_surface_items(mutated)
        assert not res["passed"], f"attack {bad_tool} should have failed closed"
        found_classes = {
            c for f in res["findings"] if isinstance(f, dict) for c in f.get("classes", [])
        }
        assert expected_cls in found_classes, f"expected {expected_cls}, got {found_classes}"

    # Verify secret markers fail without echoing the secret value.
    secret_val = "bearer SECRET_CANARY_DO_NOT_ECHO"
    secret_res = audit_surface_items(list(live) + [{
        "id": "AOP-998",
        "name": "query",
        "cli_command": secret_val,
        "library_entry_point": "fss::query",
        "mcp_tool": "query",
    }])
    assert not secret_res["passed"]
    assert "SECRET_CANARY_DO_NOT_ECHO" not in json.dumps(secret_res)

    print(json.dumps({
        "self_test": "passed",
        "attack_classes_verified": len(attacks),
        "live_audit_digest": clean["audit_digest"],
    }, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FSS-180 closed-world MCP escape-hatch auditor")
    parser.add_argument("--audit-repo", action="store_true", help="Audit live repo registries and crosswalk")
    parser.add_argument("--self-test", action="store_true", help="Run synthetic positive/negative self-tests")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.audit_repo:
        report = audit_surface_items(extract_live_repo_items())
        print(json.dumps(report, sort_keys=True))
        return 0 if report["passed"] else 1
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
