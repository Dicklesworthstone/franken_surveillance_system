#!/usr/bin/env python3
"""FSS-149: prove the production release closure contains no foreign model
runtime.

A sealed repeatable proof, not a presence check:
  1. Cargo.lock must contain none of the foreign model-runtime crate set
     (ONNX, Torch, TensorFlow, pyo3/OpenCV/GStreamer/FFmpeg bindings, ...).
  2. No workspace Rust source binds a foreign runtime (use/extern-crate
     constructs, with literals masked so pinned model-NAME data strings are
     not conflated with bindings).
  3. No release-path process invocation or dynamic loading of a foreign
     executable/runtime.
  4. No build script links, generates, or downloads a foreign runtime.
  5. NEGATIVE CONTROLS: the scanner is fed adversarial fixtures that MUST
     fail each rule — a scanner that cannot fail proves nothing.

Exit 0 = closure proven. Exit 1 = violation, evidence on stdout. Secret-free
by construction: paths, crate names, and rule ids only.
"""

from __future__ import annotations

import functools
import json
import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

FOREIGN_MODEL_RUNTIME_CRATES: frozenset[str] = frozenset({
    "onnxruntime", "ort", "tract-onnx", "tract-tensorflow",
    "tch", "torch-sys", "candle-onnx",
    "tensorflow", "tensorflow-sys",
    "pyo3", "opencv", "ffmpeg-next", "gstreamer", "gstreamer-sys",
    "ncnn", "tensorflow-lite", "tflite",
})

def _code_identifiers(names: frozenset[str]) -> list[str]:
    """Rust code identifiers for crate names: hyphens become underscores."""
    return sorted(name.replace("-", "_") for name in names)


_FOREIGN_CRATE_IDENTS = "|".join(
    re.escape(c) for c in _code_identifiers(FOREIGN_MODEL_RUNTIME_CRATES)
)

_FOREIGN_CRATE_SET = frozenset(_code_identifiers(FOREIGN_MODEL_RUNTIME_CRATES))

FOREIGN_BINDING_CONSTRUCT = re.compile(
    r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
    + _FOREIGN_CRATE_IDENTS
    + r")\b"
)
_ROOT_GROUPED_USE_RE = re.compile(r"\buse\s+(?:::\s*)?\{")
_LEADING_IDENT_RE = re.compile(r"^\s*(?:::\s*)?(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\b")


_RUST_LEX_TOKEN_RE = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r"|\b[bc]?r(#*)(?=\")"
    r"|\b[bc]\"[^\"\\]*(?:\\[\s\S][^\"\\]*)*\""
    r"|\"[^\"\\]*(?:\\[\s\S][^\"\\]*)*\""
    r"|'(?:\\(?:u\{[^}\n]*\}|x[0-9A-Fa-f]{2}|[^\n])|[^'\\\n])'"
)


_ATTR_IDENT_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)")
_EXTERN_TAIL_RE = re.compile(r"\bextern$")
_CFG_NON_PAREN = r'(?:[^()"]|"(?:[^"\\]|\\.)*")*'
_CFG_TEST_ATTR_RE = re.compile(
    rf"#\s*\[\s*cfg\s*\(\s*(?:test|all\s*\(\s*(?:{_CFG_NON_PAREN},\s*)?test\s*(?:,{_CFG_NON_PAREN})?\))\s*\)\s*\]"
)


def _advance_cfg_attr_state(
    chunk: str,
    attr_depth: int,
    awaiting_head: bool,
    in_cfg_attr: bool,
) -> tuple[int, bool, bool]:
    """Track whether the lexer is currently inside a `#[cfg(...)]` or `#[cfg_attr(...)]` attribute."""
    i = 0
    n = len(chunk)
    while i < n:
        if attr_depth == 0:
            nxt = chunk.find("#", i)
            if nxt == -1:
                return 0, False, False
            i = nxt
            j = i + 1
            while j < n and chunk[j].isspace():
                j += 1
            if j < n and chunk[j] == "!":
                j += 1
                while j < n and chunk[j].isspace():
                    j += 1
            if j < n and chunk[j] == "[":
                attr_depth = 1
                awaiting_head = True
                in_cfg_attr = False
                i = j + 1
                continue
            i += 1
            continue
        if awaiting_head:
            if chunk[i].isspace():
                i += 1
                continue
            m_head = _ATTR_IDENT_RE.match(chunk, i)
            if m_head is not None:
                in_cfg_attr = m_head.group(1) in ("cfg", "cfg_attr")
                awaiting_head = False
                i = m_head.end()
                continue
            awaiting_head = False
        if chunk[i] == "[":
            attr_depth += 1
        elif chunk[i] == "]":
            attr_depth -= 1
            if attr_depth == 0:
                in_cfg_attr = False
                awaiting_head = False
        i += 1
    return attr_depth, awaiting_head, in_cfg_attr


def _preceded_by_extern(out: list[str]) -> bool:
    """Return True if the emitted code immediately before a string literal ends with `extern`."""
    tail_parts: list[str] = []
    collected = 0
    for part in reversed(out):
        tail_parts.append(part)
        collected += len(part)
        if collected >= 64 and part.strip():
            break
    tail = "".join(reversed(tail_parts)).rstrip()
    return bool(_EXTERN_TAIL_RE.search(tail))


def lex_rust(
    text: str,
    *,
    mask_strings: bool,
    preserve_cfg: bool = False,
    preserve_extern: bool = False,
) -> str:
    """Single-pass Rust lexer that strips line comments and nested block comments
    without letting quotes inside comments swallow subsequent real code or letting
    `//` / `/*` inside string/raw-string/char literals swallow subsequent real code.

    Preserves newline counts across stripped multi-line block comments and masked
    multi-line strings. Optionally keeps string literals inside `#[cfg(...)]` /
    `#[cfg_attr(...)]` attributes (`preserve_cfg=True`) or ABI strings immediately
    following `extern` (`preserve_extern=True`)."""
    out: list[str] = []
    n = len(text)
    pos = 0
    attr_depth = 0
    awaiting_head = False
    in_cfg_attr = False
    while pos < n:
        m = _RUST_LEX_TOKEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start, end = m.span()
        if start > pos:
            chunk = text[pos:start]
            out.append(chunk)
            if preserve_cfg:
                attr_depth, awaiting_head, in_cfg_attr = _advance_cfg_attr_state(
                    chunk, attr_depth, awaiting_head, in_cfg_attr
                )
        tok = m.group(0)
        if tok.startswith("//"):
            out.append(" ")
            pos = end
        elif tok == "/*":
            depth = 1
            i = end
            while i < n and depth > 0:
                next_open = text.find("/*", i)
                next_close = text.find("*/", i)
                if next_close == -1:
                    i = n
                    break
                if next_open != -1 and next_open < next_close:
                    depth += 1
                    i = next_open + 2
                else:
                    depth -= 1
                    i = next_close + 2
            nl = text[start:i].count("\n")
            out.append(" " + ("\n" * nl) if nl else " ")
            pos = i
        elif m.group(1) is not None:
            # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
            closer = '"' + m.group(1)
            end_idx = text.find(closer, end + 1)
            pos = n if end_idx == -1 else end_idx + len(closer)
            if mask_strings and not (preserve_cfg and in_cfg_attr):
                nl = text[start:pos].count("\n")
                out.append('""' + ("\n" * nl))
            else:
                out.append(text[start:pos])
        elif tok.startswith("'"):
            out.append("''" if mask_strings else tok)
            pos = end
        else:
            keep = (preserve_cfg and in_cfg_attr) or (
                preserve_extern and tok.startswith('"') and _preceded_by_extern(out)
            )
            if mask_strings and not keep:
                nl = tok.count("\n")
                out.append('""' + ("\n" * nl))
            else:
                out.append(tok)
            pos = end
    return "".join(out)


def _lex_rust(text: str, *, mask_strings: bool) -> str:
    return lex_rust(text, mask_strings=mask_strings)


def _mask_rust_exact_offsets(text: str) -> str:
    """Replace Rust comments and string/char literals with spaces at exact offsets."""
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _RUST_LEX_TOKEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start, end = m.span()
        if start > pos:
            out.append(text[pos:start])
        tok = m.group(0)
        if tok.startswith("//"):
            span_end = end
        elif tok == "/*":
            depth = 1
            i = end
            while i < n and depth > 0:
                next_open = text.find("/*", i)
                next_close = text.find("*/", i)
                if next_close == -1:
                    i = n
                    break
                if next_open != -1 and next_open < next_close:
                    depth += 1
                    i = next_open + 2
                else:
                    depth -= 1
                    i = next_close + 2
            span_end = i
        elif m.group(1) is not None:
            closer = '"' + m.group(1)
            end_idx = text.find(closer, end + 1)
            span_end = n if end_idx == -1 else end_idx + len(closer)
        else:
            span_end = end
        span = text[start:span_end]
        if "\n" in span:
            out.append("\n".join(" " * len(part) for part in span.split("\n")))
        else:
            out.append(" " * (span_end - start))
        pos = span_end
    return "".join(out)


def strip_cfg_test_sections(text: str) -> str:
    """Remove strictly test-only `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` items
    using comment/string-masked brace matching.

    Intentionally fails closed on `#[cfg(any(test, ...))]` (which compiles into production
    binaries whenever another predicate holds), and resists `#[cfg(test)]` inside block
    comments/strings, unmatched `{`/`}` inside strings/comments inside a test module,
    spaced `# [ ... ]` attributes, and single-line `#[cfg(test)] mod t {} pub fn bad()`.
    """
    if "cfg" not in text:
        return text
    masked = _mask_rust_exact_offsets(text)
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _CFG_TEST_ATTR_RE.search(masked, pos)
        if m is None:
            out.append(text[pos:])
            break
        attr_start = m.start()
        out.append(text[pos:attr_start])
        j = m.end()
        while j < n:
            while j < n and masked[j].isspace():
                j += 1
            if j < n and masked[j] == "#":
                k = j + 1
                while k < n and masked[k].isspace():
                    k += 1
                if k < n and masked[k] == "[":
                    b_depth = 1
                    j = k + 1
                    while j < n and b_depth > 0:
                        if masked[j] == "[":
                            b_depth += 1
                        elif masked[j] == "]":
                            b_depth -= 1
                        j += 1
                    continue
            break
        depth = 0
        found_brace = False
        while j < n:
            ch = masked[j]
            if ch == "{":
                depth += 1
                found_brace = True
            elif ch == "}":
                if found_brace:
                    depth -= 1
                    if depth <= 0:
                        j += 1
                        break
            elif ch == ";" and not found_brace:
                j += 1
                break
            j += 1
        out.append("\n" * text[attr_start:j].count("\n"))
        pos = j
    return "".join(out)


@functools.lru_cache(maxsize=64)
def _compile_crate_binding_re(sorted_idents: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile(
        r"\b(?:use|extern\s+crate)\s+(?:::\s*)?(?:(?:r#)?\w+\s*::\s*)*(?:r#)?("
        + "|".join(re.escape(c) for c in sorted_idents)
        + r")\b"
    )


def find_crate_bindings(
    text: str,
    crate_idents: set[str] | frozenset[str],
    *,
    pre_cleaned: bool = False,
) -> list[str]:
    """Return every crate identifier in `crate_idents` bound via `use` or `extern crate`,
    including raw identifiers (`r#foo`), spaced paths (`use :: foo :: Bar;`), and
    arbitrarily nested root brace groups (`use {std::{io}, foo};`, `use {{foo}};`,
    `use {::{r#foo}};`)."""
    if not crate_idents:
        return []
    cleaned = text if pre_cleaned else lex_rust(text, mask_strings=True)
    binding_re = _compile_crate_binding_re(tuple(sorted(crate_idents)))
    hits: list[str] = [m.group(1) for m in binding_re.finditer(cleaned)]
    n = len(cleaned)
    for m in _ROOT_GROUPED_USE_RE.finditer(cleaned):
        i = m.end()
        root_scope: list[bool] = [True]
        seg_start = i
        while i < n and root_scope:
            ch = cleaned[i]
            if ch == "{":
                if root_scope[-1]:
                    seg = cleaned[seg_start:i].strip()
                    if seg in ("", "::"):
                        root_scope.append(True)
                        seg_start = i + 1
                    else:
                        seg_match = _LEADING_IDENT_RE.match(seg)
                        if seg_match and seg_match.group(1) in crate_idents:
                            hits.append(seg_match.group(1))
                        root_scope.append(False)
                else:
                    root_scope.append(False)
            elif ch == "}":
                if root_scope[-1]:
                    seg_match = _LEADING_IDENT_RE.match(cleaned[seg_start:i])
                    if seg_match and seg_match.group(1) in crate_idents:
                        hits.append(seg_match.group(1))
                root_scope.pop()
                if root_scope and root_scope[-1]:
                    seg_start = i + 1
            elif ch == "," and root_scope[-1]:
                seg_match = _LEADING_IDENT_RE.match(cleaned[seg_start:i])
                if seg_match and seg_match.group(1) in crate_idents:
                    hits.append(seg_match.group(1))
                seg_start = i + 1
            i += 1
    return hits


def find_foreign_bindings(text: str, *, pre_cleaned: bool = False) -> list[str]:
    """Return every foreign runtime crate identifier bound via `use` or `extern crate`,
    including raw identifiers (`r#ort`), spaced paths (`use :: ort::Session;`), and
    arbitrarily nested root brace groups (`use {std::{io}, ort};`, `use {{ort}};`,
    `use {::{tch}};`)."""
    return find_crate_bindings(text, _FOREIGN_CRATE_SET, pre_cleaned=pre_cleaned)


LAB_SYMBOLS_RE = re.compile(
    r"fss_runtime::lab\b|runtime::lab\b|\blab::|\bmod lab\b|"
    r"\bLabSession\b|\bLabOracleExecutor\b|\bLabTaint\b|\bLabOutput\b"
)


def references_lab_surface(text: str) -> bool:
    """Keep FSS oracle references visible even in tests, including unqualified lab:: paths."""
    if not LAB_SYMBOLS_RE.search(text):
        return False
    # The Asupersync simulator shares the name "lab". It is permitted only
    # when every such reference is inside an item that requires cfg(test).
    if LAB_SYMBOLS_RE.search(re.sub(r"\basupersync::lab::", "asupersync::", text)):
        return True
    return LAB_SYMBOLS_RE.search(strip_cfg_test_sections(text)) is not None


def find_ungated_lab_lines(
    raw: str,
    lab_symbols_re: re.Pattern[str],
    gate_line_re: re.Pattern[str],
) -> list[tuple[int, str]]:
    """Return `(line_no, raw_line)` for every ungated lab-symbol reference in `fss-runtime/src/lib.rs`.

    Lexes with `mask_strings=True, preserve_cfg=True` so comments and string literals
    cannot spoof `#[cfg(any(feature = "lab-oracle", test))]`, requires a previous-line
    gate to be a standalone attribute (`fullmatch`), and rejects trailing items after `;`
    on the same line as a gate attribute.
    """
    raw_lines = raw.splitlines()
    lexed_lines = lex_rust(raw, mask_strings=True, preserve_cfg=True).splitlines()
    ungated: list[tuple[int, str]] = []
    for ln, lex_line in enumerate(lexed_lines, 1):
        matches = list(lab_symbols_re.finditer(lex_line))
        if not matches:
            continue
        prev_gated = ln >= 2 and bool(gate_line_re.fullmatch(lexed_lines[ln - 2].strip()))
        gate_m = gate_line_re.search(lex_line)
        line_ok = True
        for m in matches:
            if prev_gated and ";" not in lex_line[: m.start()]:
                continue
            if (
                gate_m is not None
                and gate_m.end() <= m.start()
                and ";" not in lex_line[gate_m.end() : m.start()]
            ):
                continue
            line_ok = False
            break
        if not line_ok:
            raw_line = raw_lines[ln - 1] if ln - 1 < len(raw_lines) else lex_line
            ungated.append((ln, raw_line))
    return ungated


def iter_workspace_build_scripts(repo_root: Path) -> tuple[list[Path], list[tuple[str, str]]]:
    """Discover all workspace build scripts (`crates/*/build.rs` and custom `package.build`)
    failing closed on malformed Cargo.toml, invalid `package.build` types, escaping paths,
    or missing custom build scripts. Returns `(sorted_script_paths, [(location, detail), ...])`."""
    resolved_root = repo_root.resolve()
    crates_dir = resolved_root / "crates"
    scripts: set[Path] = set()
    errors: list[tuple[str, str]] = []
    if not crates_dir.is_dir():
        return [], []
    for bs in sorted(crates_dir.glob("*/build.rs")):
        if bs.is_file():
            scripts.add(bs.resolve())
    for mf in sorted(crates_dir.glob("*/Cargo.toml")):
        rel_mf = mf.relative_to(resolved_root).as_posix()
        try:
            with mf.open("rb") as fh:
                doc = tomllib.load(fh)
        except Exception as exc:
            errors.append((rel_mf, f"failed to parse Cargo.toml while scanning build scripts: {exc}"))
            continue
        if not isinstance(doc, dict):
            errors.append((rel_mf, "Cargo.toml top-level document is not a table"))
            continue
        pkg = doc.get("package")
        if not isinstance(pkg, dict) or "build" not in pkg:
            continue
        custom_build = pkg["build"]
        if isinstance(custom_build, bool):
            continue
        if not isinstance(custom_build, str) or not custom_build.strip():
            errors.append((rel_mf, f"invalid package.build value {custom_build!r} (fail closed)"))
            continue
        candidate = (mf.parent / custom_build).resolve()
        try:
            candidate.relative_to(resolved_root)
        except ValueError:
            errors.append((rel_mf, f"package.build={custom_build!r} escapes repository root (fail closed)"))
            continue
        if not candidate.is_file():
            errors.append((rel_mf, f"package.build={custom_build!r} is missing (fail closed)"))
            continue
        scripts.add(candidate)
    return sorted(scripts), errors

FOREIGN_PROCESS = re.compile(
    r"\bCommand\s*::\s*new\s*\(\s*(?:[&(]\s*)*(?:r#*)?\""
    r"(?:[^\"\n]*/)?(?:ffmpeg|ffprobe|python(?:3(?:\.\d+)?)?|node|onnxruntime|java)(?:\.exe)?\""
)
DYNAMIC_LOADING = re.compile(r"\b(?:libloading|dlopen|LoadLibrary)\b")

BUILD_SCRIPT_NATIVE = re.compile(
    r"(?:println!\s*\(\s*(?:r#*)?\"cargo::?(?:rustc-link-lib|rustc-link-search)"
    r"|bindgen|pkg_config|cmake|autotools|download"
    r"|reqwest|ureq|curl"
    r")"
)

RUST_SCAN_DIRS = ("crates",)

VIOLATIONS: list[str] = []


def violation(rule: str, where: str, detail: str) -> None:
    VIOLATIONS.append(f"[{rule}] {where}: {detail}")


def rule_lockfile() -> None:
    lock = REPO / "Cargo.lock"
    if not lock.is_file():
        violation("ERR-FR-MODEL-LOCK-001", "Cargo.lock", "lockfile missing")
        return
    names = {
        m.group(1)
        for m in re.finditer(r'^\s*name = "([^"]+)"', lock.read_text(encoding="utf-8"), re.M)
    }
    for name in sorted(names & FOREIGN_MODEL_RUNTIME_CRATES):
        violation("ERR-FR-MODEL-LOCK-001", "Cargo.lock", f"foreign model-runtime crate '{name}' in the closure")


def mask_string_literals(text: str) -> str:
    """Strip Rust comments and blank out string/raw-string/char literal contents so
    pinned model-NAME data (e.g. \"opencv-people-shadow-1\") is not conflated with
    a binding construct and quotes inside comments cannot swallow subsequent code."""
    return _lex_rust(text, mask_strings=True)


def rule_sources() -> None:
    for d in RUST_SCAN_DIRS:
        for rs in sorted((REPO / d).rglob("*.rs")):
            if not rs.is_file() or any(p in {"target", ".claude"} for p in rs.parts):
                continue
            rel = rs.relative_to(REPO)
            try:
                raw = rs.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                violation("ERR-FR-MODEL-BIND-002", str(rel), f"failed to read source file (fail closed): {exc}")
                continue
            text = mask_string_literals(raw)
            for matched_crate in find_foreign_bindings(text, pre_cleaned=True):
                violation("ERR-FR-MODEL-BIND-002", str(rel), f"foreign runtime binding '{matched_crate}'")
            # Foreign process invocation and dynamic loading keep literals
            # visible (they ARE the offense), so scan comments-stripped text.
            if not any(seg in rs.as_posix() for seg in ("/tests/", "/benches/")):
                # Production surface only: the release closure is src/bin/
                # examples. Test harnesses may drive foreign tools by design
                # (sealed qualification drivers), which is NOT a production
                # path.
                if "Command" in raw and FOREIGN_PROCESS.search(_strip_rust_comments(raw)):
                    violation("ERR-FR-MODEL-PROC-003", str(rel), "foreign runtime/executable process invocation")
                if DYNAMIC_LOADING.search(text):
                    violation("ERR-FR-MODEL-DYN-004", str(rel), "dynamic loading of a native library")


def _strip_rust_comments(text: str) -> str:
    return _lex_rust(text, mask_strings=False)


def rule_build_scripts() -> None:
    repo_resolved = REPO.resolve()
    build_scripts: set[Path] = {p.resolve() for p in REPO.glob("crates/*/build.rs")}
    for mf in sorted(REPO.glob("crates/*/Cargo.toml")):
        try:
            with mf.open("rb") as fh:
                doc = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            violation(
                "ERR-FR-MODEL-BUILD-005",
                str(mf.relative_to(REPO)),
                f"failed to parse Cargo.toml (fail closed): {exc}",
            )
            continue
        pkg = doc.get("package", {})
        if not isinstance(pkg, dict):
            violation(
                "ERR-FR-MODEL-BUILD-005",
                str(mf.relative_to(REPO)),
                "non-table [package] in Cargo.toml (fail closed)",
            )
            continue
        links = pkg.get("links")
        if isinstance(links, str) and links in FOREIGN_MODEL_RUNTIME_CRATES:
            violation("ERR-FR-MODEL-BUILD-005", str(mf.relative_to(REPO)), f"package.links = '{links}' names a foreign native library")
        custom_build = pkg.get("build")
        if custom_build is not None and not isinstance(custom_build, (str, bool)):
            violation(
                "ERR-FR-MODEL-BUILD-005",
                str(mf.relative_to(REPO)),
                f"invalid package.build type '{type(custom_build).__name__}' in Cargo.toml (fail closed)",
            )
        elif isinstance(custom_build, str):
            if not custom_build.strip():
                violation(
                    "ERR-FR-MODEL-BUILD-005",
                    str(mf.relative_to(REPO)),
                    "empty package.build path in Cargo.toml (fail closed)",
                )
            else:
                candidate = (mf.parent / custom_build).resolve()
                try:
                    candidate.relative_to(repo_resolved)
                except ValueError:
                    violation(
                        "ERR-FR-MODEL-BUILD-005",
                        str(mf.relative_to(REPO)),
                        f"package.build '{custom_build}' escapes repository root (fail closed)",
                    )
                else:
                    if not candidate.is_file():
                        violation(
                            "ERR-FR-MODEL-BUILD-005",
                            str(mf.relative_to(REPO)),
                            f"declared package.build '{custom_build}' is missing (fail closed)",
                        )
                    else:
                        build_scripts.add(candidate)
    for bs in sorted(build_scripts):
        try:
            rel = bs.relative_to(repo_resolved)
        except ValueError:
            rel = bs
        try:
            text = _strip_rust_comments(bs.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            violation(
                "ERR-FR-MODEL-BUILD-005",
                str(rel),
                f"failed to read build script (fail closed): {exc}",
            )
            continue
        if BUILD_SCRIPT_NATIVE.search(text):
            violation("ERR-FR-MODEL-BUILD-005", str(rel), "build script links/generates/downloads a foreign or network-acquired artifact")


def mask_rust(text: str) -> str:
    return mask_string_literals(text)


def rule_negative_controls() -> tuple[int, int]:
    """Adversarial fixtures that MUST fail. Returns the number of controls
    that correctly fired; any control that does NOT fire is itself a
    violation (a blind scanner proves nothing)."""
    fired = 0
    fixtures = [
        # (rule-family, sample that must trip one of the patterns)
        ("binding", "use ort::session::Session;"),
        ("binding", "extern crate tch;"),
        ("binding", "use ffmpeg_next::codec;"),
        ("binding", "use tract_onnx::model;"),
        ("binding", "use ::torch_sys::lib_torch;"),
        ("binding", "use :: ort::Session;"),
        ("binding", "use {ort};"),
        ("binding", "use { :: ort };"),
        ("binding", "use {serde, tch as t};"),
        ("binding", "use {std::{io}, ort};"),
        ("binding", "use {{ort}};"),
        ("binding", "use {std::{io}, {tch}};"),
        ("binding", "use r#ort::Session;"),
        ("binding", "extern crate r#tch;"),
        ("binding", '// comment with stray "\nuse ort::Session;\nlet s = "x";'),
        ("binding", "/* outer /* inner */ */ use tch::Tensor;"),
        ("binding", 'let s = "hello \\\nworld";\nuse ort::Session;\nlet t = "ok";'),
        ("process", 'Command::new("ffmpeg")'),
        ("process", 'Command::new(&"/usr/bin/ffmpeg")'),
        ("process", 'Command::new(("python3.12"))'),
        ("process", 'Command::new(/* comment */ "ffmpeg")'),
        ("process", 'Command :: new("python3")'),
        ("dyn", "let l = libloading::Library::new(\"x\").ok();"),
        ("build", "println!(\"cargo:rustc-link-lib=onnxruntime\");"),
        ("build", "println!(\"cargo::rustc-link-lib=onnxruntime\");"),
        ("build", 'println!(r#"cargo::rustc-link-search=native=/usr/lib"#);'),
    ]
    for kind, sample in fixtures:
        hit = bool(
            find_foreign_bindings(sample)
            or FOREIGN_PROCESS.search(_strip_rust_comments(sample))
            or DYNAMIC_LOADING.search(mask_rust(sample))
            or BUILD_SCRIPT_NATIVE.search(_strip_rust_comments(sample))
        )
        if not hit:
            violation(
                "ERR-FR-MODEL-CONTROL-006",
                "<negative-control>",
                f"fixture '{sample[:48]}' did not trip any rule — scanner is blind to this family",
            )
        else:
            fired += 1
    return fired, len(fixtures)


def main() -> int:
    rule_lockfile()
    rule_sources()
    rule_build_scripts()
    controls, control_total = rule_negative_controls()
    report = {
        "schema": "fss.foreign_model_runtime_absence.v1",
        "foreignCrateSetSize": len(FOREIGN_MODEL_RUNTIME_CRATES),
        "negativeControlsFired": controls,
        "negativeControlsTotal": control_total,
        "violations": VIOLATIONS,
        "verdict": "pass" if not VIOLATIONS else "fail",
    }
    print(json.dumps(report, indent=1))
    if VIOLATIONS:
        for v in VIOLATIONS:
            print(f"  {v}", file=sys.stderr)
        return 1
    print(
        "FOREIGN-MODEL-RUNTIME ABSENCE: proven "
        "(lockfile clean, no bindings/process/dynamic-loading/build-script paths, "
        f"{controls}/{control_total} negative controls fired)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
