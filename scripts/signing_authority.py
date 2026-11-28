#!/usr/bin/env python3
"""scripts/signing_authority.py — separated build/signing authority for release
artifacts (FSS-191, bead fss-x4a.26.11).

architecture/local_qualification.toml mandates `signing_separate_from_build =
true`: the principal that BUILT an artifact must never be the principal that
SIGNS it. This module enforces that separation over minisign (Ed25519):

  * the release manifest names its builder identity;
  * signing requires a caller-named signer identity and a caller-supplied
    minisign secret-key path (the key is never read into this process's
    output, logs, or the repo);
  * builder == signer is a typed refusal (`same_authority`), not a warning;
  * the detached signature binds the manifest's exact digest;
  * verification re-computes the digest and checks the minisign signature
    against the registered public key.

Typed outcomes (stable identities, never parse prose): signed,
same_authority_refused, unavailable (minisign or key missing), verify_failed,
usage_error. Exit codes: 0 signed/verified, 1 refused/failed, 2 usage error.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "fss.signing_authority.v1"


def signing_payload(manifest_digest: str, builder: str, signer: str) -> bytes:
    """Canonical compact JSON payload signed and verified by both signing_authority
    and release_publication so detached signatures are byte-compatible across both."""
    return json.dumps(
        {"manifestDigest": manifest_digest, "builder": builder, "signer": signer},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _fsync_dir(path: Path) -> None:
    dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.tmp.")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _emit(state: str, **fields) -> int:
    payload = {"schema": SCHEMA, "state": state, **fields}
    print(json.dumps(payload, sort_keys=True))
    if state in ("signed", "verified"):
        return 0
    return 2 if state == "usage_error" else 1


def _manifest_digest(manifest_path: Path) -> str | None:
    try:
        return "sha256:" + hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    except OSError:
        return None


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _builder_identity(manifest_path: Path) -> str | None:
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    identities: set[str] = set()
    for key in ("builder", "builtBy", "builderIdentity"):
        if key not in data:
            continue
        raw = data[key]
        if not isinstance(raw, str) or not raw.strip():
            return None
        identities.add(raw.strip())
    if len(identities) != 1:
        return None
    return next(iter(identities))


def _minisign_sign(secret_key: Path, payload: bytes) -> bytes | None:
    key_arg = str(secret_key.resolve())
    with tempfile.NamedTemporaryFile() as tmp:
        tmp.write(payload)
        tmp.flush()
        try:
            proc = subprocess.run(
                ["minisign", "-s", key_arg, "-Sm", tmp.name],
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        sig_path = Path(tmp.name + ".minisig")
        try:
            return sig_path.read_bytes()
        except OSError:
            return None
        finally:
            sig_path.unlink(missing_ok=True)


def _minisign_verify(public_key: str, payload: bytes, signature: bytes) -> bool:
    if not isinstance(public_key, str) or not public_key.strip() or public_key.strip().startswith("-"):
        return False
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        msg = td_path / "msg"
        msg.write_bytes(payload)
        sig = td_path / "msg.minisig"
        sig.write_bytes(signature)
        try:
            proc = subprocess.run(
                ["minisign", "-Vm", str(msg), "-P", public_key.strip()],
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return proc.returncode == 0


def cmd_sign(args: argparse.Namespace) -> int:
    if not isinstance(args.signer, str) or not args.signer.strip():
        return _emit("usage_error", detail="signer identity must be non-empty")
    signer = args.signer.strip()
    if shutil.which("minisign") is None:
        return _emit("unavailable", detail="minisign not installed on this host")
    if not args.key.is_file():
        return _emit("unavailable", detail="secret key path unreadable")
    digest = _manifest_digest(args.manifest)
    builder = _builder_identity(args.manifest)
    if digest is None:
        return _emit("usage_error", detail="manifest unreadable")
    if builder is None:
        return _emit("usage_error", detail="manifest has no unambiguous builder identity field")
    if builder == signer:
        return _emit(
            "same_authority_refused",
            detail="builder and signer identities coincide; signing_separate_from_build forbids this",
        )
    payload = signing_payload(digest, builder, signer)
    signature = _minisign_sign(args.key, payload)
    if signature is None:
        return _emit("unavailable", detail="minisign signing failed")
    _atomic_write_bytes(args.out, signature)
    return _emit("signed", manifestDigest=digest, builder=builder, signer=signer, signature=str(args.out))


def cmd_verify(args: argparse.Namespace) -> int:
    if not isinstance(args.signer, str) or not args.signer.strip():
        return _emit("usage_error", detail="signer identity must be non-empty")
    signer = args.signer.strip()
    if shutil.which("minisign") is None:
        return _emit("unavailable", detail="minisign not installed on this host")
    digest = _manifest_digest(args.manifest)
    if digest is None:
        return _emit("usage_error", detail="manifest unreadable")
    builder = _builder_identity(args.manifest)
    if builder is None:
        return _emit("verify_failed", manifestDigest=digest, detail="manifest has no unambiguous builder identity field")
    if builder == signer:
        return _emit(
            "same_authority_refused",
            manifestDigest=digest,
            detail="builder and signer identities coincide; signing_separate_from_build forbids this",
        )
    payload = signing_payload(digest, builder, signer)
    try:
        signature = args.signature.read_bytes()
    except OSError:
        return _emit("usage_error", detail="signature unreadable")
    if _minisign_verify(args.public_key, payload, signature):
        return _emit("verified", manifestDigest=digest, signer=signer)
    return _emit("verify_failed", manifestDigest=digest)


def main() -> int:
    parser = argparse.ArgumentParser(description="FSS-191 separated signing authority")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_sign = sub.add_parser("sign")
    p_sign.add_argument("--manifest", type=Path, required=True)
    p_sign.add_argument("--signer", required=True, help="signing authority identity")
    p_sign.add_argument("--key", type=Path, required=True, help="minisign secret key path (never logged/copied)")
    p_sign.add_argument("--out", type=Path, required=True, help="detached signature output path")
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--manifest", type=Path, required=True)
    p_verify.add_argument("--signer", required=True)
    p_verify.add_argument("--public-key", required=True, help="registered minisign public key text")
    p_verify.add_argument("--signature", type=Path, required=True)
    args = parser.parse_args()
    if args.cmd == "sign":
        return cmd_sign(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
