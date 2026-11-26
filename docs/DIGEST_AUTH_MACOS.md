# RTSP and ONVIF Digest Authentication on macOS (`VIT-007`)

## Purpose

Extends the RTSP and ONVIF Digest credential-file and `/dev/urandom` entropy boundary — previously Linux-only for `fss-onvif` private output and misconfigured on Darwin — to macOS/Darwin with equivalent verification of the entropy source, identical approval and lease-revocation semantics, and zero fallback to Basic authentication.

## Implementation Surface

- **`crates/fss-cli/src/digest_platform.rs`** — Pure-Rust (`#![forbid(unsafe_code)]`), zero-I/O platform contract shared across `fss-capture-rtsp`, `fss-onvif`, `fss-onvif-metadata`, and `fss site probe`:
  - Exact per-OS `O_NONBLOCK | O_NOFOLLOW` open flags:
    - Linux UAPI: `0o4000 | 0o400000` (`LINUX_OPEN_FLAGS`).
    - Darwin `<sys/fcntl.h>`: `0x0004 | 0x0100` (`DARWIN_OPEN_FLAGS`, fixing the earlier Darwin `0o4000` bug where `0o4000` is Darwin `O_EXCL` and omitted both `O_NONBLOCK` and `O_NOFOLLOW`).
    - Unsupported targets: `None` (fail closed).
  - Exact platform backend labels in plan/preview JSON (`linux_private_regular_file`/`linux_urandom` on Linux, `darwin_private_regular_file`/`darwin_urandom` on macOS, `unsupported_target` elsewhere).
  - **Equivalent Darwin `/dev/urandom` verification (`verify_darwin_urandom`)**:
    - Refuses symlinks (`symlink_metadata`), non-canonical `/dev/urandom` paths, non-character devices, non-root ownership (`uid != 0`), zero `rdev`, and `lstat`/`fstat` TOCTOU swaps.
    - Cross-verifies `/dev/urandom` against `/dev/random` on the same `devfs` mount (`dev` equality, distinct inodes) using XNU `<sys/types.h>` `major(rdev) = (rdev >> 24) & 0xff` and `minor(rdev) = rdev & 0x00ff_ffff`: both share the live dynamically assigned `random_cdevsw` major number, `/dev/random` has minor `0`, and `/dev/urandom` has minor `1`.
    - Explicitly refuses any device node matching `/dev/null` or `/dev/zero` by `rdev`, `(dev, ino)`, or Darwin major number (preventing `/dev/null` or `/dev/zero` spoofing that a naive `rdev != 0` check would admit).
    - Rejects degenerate all-zero or all-`0xFF` 128-bit cnonce samples (`verify_non_degenerate_entropy_sample`).
  - **Shared private credential-file identity contract (`verify_private_credential_file`)**: regular file, no symlink, mode `0o600` (no group/other bits, owner-readable), `nlink == 1`, `1..=1282` bytes, and full device/inode/uid/gid/mode/nlink/size/mtime/ctime fingerprint revalidation before and after socket boundaries (rotation equals revocation).
  - Registered canonical digest domain `SCHEMA-DOMAIN-DIGEST-PLATFORM-EVIDENCE-001` (`fss.digest_platform_evidence.v1`).
- **`crates/fss-cli/src/bin/fss-capture-rtsp/authentication.rs`** — Unified `#[cfg(any(target_os = "linux", target_os = "macos"))]` `CredentialLease` and `Entropy` backed by `fss_cli::digest_platform`, plus a clean fail-closed stub on unsupported targets.
- **`crates/fss-cli/src/bin/fss-onvif/private_file.rs`** — Extended `InputLease` and `Output` to `#[cfg(any(target_os = "linux", target_os = "macos"))]` with explicit Linux vs. Darwin `OPEN_FLAGS`, atomic `create_new(true).mode(0o600)` + post-create parent/file canonical and `(dev, ino)` verification on macOS, enabling full `fss-onvif` HTTP Digest and WS-UsernameToken flows on macOS.
- **`crates/fss-cli/tests/capture_rtsp_cli.rs` & `vit_003_site_probe_e2e_contract.rs`** — Enabled RTSP Digest, ONVIF Digest, and `fss site probe` Digest tests for both Linux and macOS (with canonicalized temp-directory roots so macOS `/var` -> `/private/var` symlinks validate cleanly).

## Verification and Honest Claim Boundary

- **Verified on the pinned nightly via `rch` (`scripts/e2e/vit_007_digest_macos.sh`):**
  - Deterministic unit and contract tests for both Darwin and Linux `O_NONBLOCK | O_NOFOLLOW` flags, XNU `devfs` major/minor verification, `/dev/null`/`/dev/zero` spoofing refusal, symlink/non-root/mount-mismatch/TOCTOU/degenerate-sample refusals, private-file fingerprinting, and fail-closed unsupported targets.
  - Real-process canonical CLI loopback E2E runs of `fss-capture-rtsp` and `fss-onvif` with SHA-256 `qop="auth"` Digest challenges, fresh per-request 128-bit cnonces, Basic-auth refusal (no fallback), mid-session lease revocation, malformed/permissive/symlink/hardlink credential refusal, stale-approval refusal before I/O, replayed stale-nonce refusal, and zero-leak secret/URI/media hygiene checks across stdout, stderr, and outputs.
- **Not claimed by this Linux-hosted run:**
  - Native on-Darwin kernel execution against macOS `devfs` and APFS requires running `scripts/e2e/vit_007_digest_macos.sh` and `cargo test -p fss-cli --test capture_rtsp_cli` on a healthy macOS host (`os:darwin` runner / DSR macOS lane; `mac-mini-old` is currently offline with critical disk pressure).
  - Plaintext HTTP/RTSP Digest does not encrypt media or authenticate the server; TLS remains separately gated under `ADR-0014` / `DEP-TLS-001`.
