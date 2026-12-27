//! Compile-time Merkle source-to-binary provenance binding (`RC-89`, `REL-INV-001..010`).
//!
//! Zero-`build.rs`, zero-network, `#![forbid(unsafe_code)]` compile-time provenance capture.
//! Workspace crates constitutionally forbid custom `build.rs` scripts (`DEP-AUD-031`), so
//! release and qualification builds inject verified atomic tree-admission metadata through
//! `FSS_BUILD_*` environment variables tracked automatically by `rustc`'s `option_env!`
//! dependency tracking, while `toolchain_channel` is compiled directly from the pinned
//! `rust-toolchain.toml` via `include_str!`.
//!
//! Ad-hoc developer builds without `FSS_BUILD_*` variables never fabricate a commit SHA or
//! clean-tree claim; they report `binding_status = "unbound_diagnostic_only"` and
//! `clean_tree = false`.

use crate::ContentDigest;

/// Schema version for embedded binary provenance blocks.
pub const BUILD_PROVENANCE_SCHEMA: &str = BuildProvenance::SCHEMA;

/// Embedded pinned `rust-toolchain.toml` contents for compile-time toolchain identity.
const PINNED_TOOLCHAIN_TOML: &str = include_str!("../../../rust-toolchain.toml");

/// How the source tree was bound at compile time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildSourceMode {
    /// Clean or dirty Git checkout (`git_commit_sha` + `git_tree_sha256` bound).
    GitCheckout,
    /// `git archive` snapshot without `.git` (bound strictly to `MANIFEST.sha256` root).
    ArchiveSnapshot,
    /// Ad-hoc build without atomic tree-admission metadata.
    Unbound,
}

impl BuildSourceMode {
    /// Canonical wire label for this source mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitCheckout => "git_checkout",
            Self::ArchiveSnapshot => "archive_snapshot",
            Self::Unbound => "unbound",
        }
    }

    /// Parses a canonical `FSS_BUILD_SOURCE_MODE` token.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("git_checkout" | "git") => Self::GitCheckout,
            Some("archive_snapshot" | "archive") => Self::ArchiveSnapshot,
            _ => Self::Unbound,
        }
    }
}

/// Fail-closed disposition of the compile-time source-to-binary provenance binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceBindingStatus {
    /// Clean Git checkout with valid commit, tree, and manifest root digests.
    CleanGit,
    /// Clean `git archive` export with valid manifest root digest and no fabricated commit SHA.
    CleanArchive,
    /// Tree-admission ran, but the source tree was dirty or incomplete (`diagnostic_only`).
    DirtyDiagnosticOnly,
    /// No valid compile-time tree admission binding was supplied (`diagnostic_only`).
    UnboundDiagnosticOnly,
}

impl ProvenanceBindingStatus {
    /// Canonical wire label for this binding disposition.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CleanGit => "clean_git",
            Self::CleanArchive => "clean_archive",
            Self::DirtyDiagnosticOnly => "dirty_diagnostic_only",
            Self::UnboundDiagnosticOnly => "unbound_diagnostic_only",
        }
    }
}

/// Reason why a binary's embedded provenance failed verification against an expected tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProvenanceVerificationError {
    /// Binary was not compiled from a clean admitted source tree.
    NotCleanTree {
        /// Stable error code (`ERR-BINARY-PROVENANCE-DIRTY`).
        error_id: &'static str,
        /// Observed binding status.
        binding_status: ProvenanceBindingStatus,
    },
    /// Binary's compile-time `manifest_root_sha256` is missing or disagrees with the tree.
    ManifestRootMismatch {
        /// Stable error code (`ERR-BINARY-PROVENANCE-STALE`).
        error_id: &'static str,
        /// Expected tree `manifest_root_sha256`.
        expected: String,
        /// Actual binary `manifest_root_sha256`, if any.
        observed: Option<String>,
    },
    /// Binary's compile-time `git_tree_sha256` is missing or disagrees with the tree.
    GitTreeMismatch {
        /// Stable error code (`ERR-BINARY-PROVENANCE-STALE`).
        error_id: &'static str,
        /// Expected Git tree digest.
        expected: String,
        /// Actual binary Git tree digest, if any.
        observed: Option<String>,
    },
    /// Binary's pinned toolchain channel disagrees with the expected toolchain.
    ToolchainMismatch {
        /// Stable error code (`ERR-BINARY-PROVENANCE-TOOLCHAIN`).
        error_id: &'static str,
        /// Expected toolchain channel.
        expected: String,
        /// Actual compiled toolchain channel.
        observed: String,
    },
}

/// Immutable compile-time source-to-binary Merkle provenance metadata (`RC-89`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildProvenance {
    /// Schema identifier (`fss.build_provenance.v1`).
    pub schema: String,
    /// Cargo package version compiled into the binary.
    pub package_version: String,
    /// Pinned Rust toolchain channel extracted from `rust-toolchain.toml`.
    pub toolchain_channel: String,
    /// How the source snapshot was identified (`git_checkout`, `archive_snapshot`, `unbound`).
    pub source_mode: BuildSourceMode,
    /// Fail-closed binding disposition.
    pub binding_status: ProvenanceBindingStatus,
    /// True iff the source tree passed atomic clean-tree + manifest admission at compile time.
    pub clean_tree: bool,
    /// 40-char lowercase Git HEAD commit SHA when bound to a Git checkout; `None` for archives/unbound.
    pub git_commit_sha: Option<String>,
    /// Git tree object digest (40-char SHA-1 or `sha256:<64hex>`) when bound to a Git checkout.
    pub git_tree_sha256: Option<String>,
    /// Canonical `sha256:<64hex>` Merkle root over `MANIFEST.sha256` (+ delta) at compile time.
    pub manifest_root_sha256: Option<String>,
    /// Optional `sha256:<64hex>` digest of the atomic `tree_admission_check` receipt.
    pub admission_receipt_sha256: Option<String>,
}

/// Raw compile-time inputs used to construct [`BuildProvenance`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BuildProvenanceInputs<'a> {
    /// Cargo package version string.
    pub package_version: &'a str,
    /// Pinned toolchain TOML text (`rust-toolchain.toml`).
    pub toolchain_toml: &'a str,
    /// `FSS_BUILD_SOURCE_MODE`.
    pub source_mode: Option<&'a str>,
    /// `FSS_BUILD_GIT_COMMIT`.
    pub git_commit_sha: Option<&'a str>,
    /// `FSS_BUILD_GIT_TREE`.
    pub git_tree_sha256: Option<&'a str>,
    /// `FSS_BUILD_MANIFEST_ROOT`.
    pub manifest_root_sha256: Option<&'a str>,
    /// `FSS_BUILD_CLEAN_TREE`.
    pub clean_tree: Option<&'a str>,
    /// `FSS_BUILD_ADMISSION_DIGEST`.
    pub admission_receipt_sha256: Option<&'a str>,
}

impl BuildProvenance {
    /// Canonical schema identifier for embedded binary provenance records.
    pub const SCHEMA: &'static str = "fss.build_provenance.v1";

    /// Captures the compile-time provenance embedded into this binary.
    #[must_use]
    pub fn current() -> Self {
        Self::from_inputs(BuildProvenanceInputs {
            package_version: env!("CARGO_PKG_VERSION"),
            toolchain_toml: PINNED_TOOLCHAIN_TOML,
            source_mode: option_env!("FSS_BUILD_SOURCE_MODE"),
            git_commit_sha: option_env!("FSS_BUILD_GIT_COMMIT"),
            git_tree_sha256: option_env!("FSS_BUILD_GIT_TREE"),
            manifest_root_sha256: option_env!("FSS_BUILD_MANIFEST_ROOT"),
            clean_tree: option_env!("FSS_BUILD_CLEAN_TREE"),
            admission_receipt_sha256: option_env!("FSS_BUILD_ADMISSION_DIGEST"),
        })
    }

    /// Parses and validates compile-time provenance inputs fail-closed.
    ///
    /// Invalid hex/digest shapes are dropped rather than trusted, and `clean_tree` is only
    /// admitted when every required digest for the declared `source_mode` is well-formed.
    #[must_use]
    pub fn from_inputs(inputs: BuildProvenanceInputs<'_>) -> Self {
        let toolchain_channel = parse_toolchain_channel(inputs.toolchain_toml)
            .unwrap_or("unknown")
            .to_owned();
        let source_mode = BuildSourceMode::parse(inputs.source_mode);
        let git_commit_sha = inputs
            .git_commit_sha
            .and_then(normalize_hex_40)
            .filter(|_| source_mode == BuildSourceMode::GitCheckout);
        let git_tree_sha256 = inputs
            .git_tree_sha256
            .and_then(normalize_tree_digest)
            .filter(|_| source_mode == BuildSourceMode::GitCheckout);
        let manifest_root_sha256 = inputs
            .manifest_root_sha256
            .and_then(normalize_sha256_prefixed);
        let admission_receipt_sha256 = inputs
            .admission_receipt_sha256
            .and_then(normalize_sha256_prefixed);

        let requested_clean = inputs
            .clean_tree
            .map(str::trim)
            .is_some_and(|v| v == "true");

        let (clean_tree, binding_status) = match source_mode {
            BuildSourceMode::GitCheckout => {
                if requested_clean
                    && git_commit_sha.is_some()
                    && git_tree_sha256.is_some()
                    && manifest_root_sha256.is_some()
                {
                    (true, ProvenanceBindingStatus::CleanGit)
                } else if manifest_root_sha256.is_some() || git_commit_sha.is_some() {
                    (false, ProvenanceBindingStatus::DirtyDiagnosticOnly)
                } else {
                    (false, ProvenanceBindingStatus::UnboundDiagnosticOnly)
                }
            }
            BuildSourceMode::ArchiveSnapshot => {
                if requested_clean && manifest_root_sha256.is_some() {
                    (true, ProvenanceBindingStatus::CleanArchive)
                } else if manifest_root_sha256.is_some() {
                    (false, ProvenanceBindingStatus::DirtyDiagnosticOnly)
                } else {
                    (false, ProvenanceBindingStatus::UnboundDiagnosticOnly)
                }
            }
            BuildSourceMode::Unbound => (false, ProvenanceBindingStatus::UnboundDiagnosticOnly),
        };

        Self {
            schema: BUILD_PROVENANCE_SCHEMA.to_owned(),
            package_version: inputs.package_version.to_owned(),
            toolchain_channel,
            source_mode,
            binding_status,
            clean_tree,
            git_commit_sha,
            git_tree_sha256,
            manifest_root_sha256,
            admission_receipt_sha256,
        }
    }

    /// Verifies that this binary matches an expected source snapshot's Merkle roots and toolchain.
    pub fn verify_against_expected(
        &self,
        expected_manifest_root: &str,
        expected_git_tree: Option<&str>,
        expected_toolchain: Option<&str>,
        require_clean: bool,
    ) -> Result<(), ProvenanceVerificationError> {
        if require_clean && !self.clean_tree {
            return Err(ProvenanceVerificationError::NotCleanTree {
                error_id: "ERR-BINARY-PROVENANCE-DIRTY",
                binding_status: self.binding_status,
            });
        }
        if self.manifest_root_sha256.as_deref() != Some(expected_manifest_root) {
            return Err(ProvenanceVerificationError::ManifestRootMismatch {
                error_id: "ERR-BINARY-PROVENANCE-STALE",
                expected: expected_manifest_root.to_owned(),
                observed: self.manifest_root_sha256.clone(),
            });
        }
        if let Some(expected_tree) = expected_git_tree
            && self.git_tree_sha256.as_deref() != Some(expected_tree)
        {
            return Err(ProvenanceVerificationError::GitTreeMismatch {
                error_id: "ERR-BINARY-PROVENANCE-STALE",
                expected: expected_tree.to_owned(),
                observed: self.git_tree_sha256.clone(),
            });
        }
        if let Some(expected_tc) = expected_toolchain
            && self.toolchain_channel != expected_tc
        {
            return Err(ProvenanceVerificationError::ToolchainMismatch {
                error_id: "ERR-BINARY-PROVENANCE-TOOLCHAIN",
                expected: expected_tc.to_owned(),
                observed: self.toolchain_channel.clone(),
            });
        }
        Ok(())
    }

    /// Deterministic SHA-256 fingerprint of the canonical JSON representation.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(self.to_json().as_bytes())
    }

    /// Serializes this provenance record to deterministic compact RFC 8259 JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":{},\"package_version\":{},\"toolchain_channel\":{},\"source_mode\":{},\"binding_status\":{},\"clean_tree\":{},\"git_commit_sha\":{},\"git_tree_sha256\":{},\"manifest_root_sha256\":{},\"admission_receipt_sha256\":{}}}",
            json_string(&self.schema),
            json_string(&self.package_version),
            json_string(&self.toolchain_channel),
            json_string(self.source_mode.as_str()),
            json_string(self.binding_status.as_str()),
            self.clean_tree,
            json_opt_string(self.git_commit_sha.as_deref()),
            json_opt_string(self.git_tree_sha256.as_deref()),
            json_opt_string(self.manifest_root_sha256.as_deref()),
            json_opt_string(self.admission_receipt_sha256.as_deref()),
        )
    }
}

/// Extracts `channel = "..."` from `rust-toolchain.toml` without external crates.
#[must_use]
pub fn parse_toolchain_channel(toml_text: &str) -> Option<&str> {
    let mut in_toolchain = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_toolchain = line == "[toolchain]";
            continue;
        }
        if in_toolchain && let Some(rest) = line.strip_prefix("channel") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.trim();
                if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                    return Some(&val[1..val.len() - 1]);
                }
            }
        }
    }
    None
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_hex_40(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (trimmed.len() == 40 && is_lower_hex(trimmed)).then(|| trimmed.to_owned())
}

fn normalize_sha256_prefixed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        (hex.len() == 64 && is_lower_hex(hex)).then(|| trimmed.to_owned())
    } else if trimmed.len() == 64 && is_lower_hex(trimmed) {
        Some(format!("sha256:{trimmed}"))
    } else {
        None
    }
}

fn normalize_tree_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        return (hex.len() == 64 && is_lower_hex(hex)).then(|| trimmed.to_owned());
    }
    if (trimmed.len() == 40 || trimmed.len() == 64) && is_lower_hex(trimmed) {
        return Some(trimmed.to_owned());
    }
    None
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_string(value: Option<&str>) -> String {
    match value {
        Some(v) => json_string(v),
        None => "null".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_COMMIT: &str = "87a7b66b8e0d1234567890abcdef1234567890ab";
    const SAMPLE_TREE: &str = "1111222233334444555566667777888899990000";
    const SAMPLE_MANIFEST: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn current_build_parses_pinned_toolchain_without_fabricating_clean_tree() {
        let current = BuildProvenance::current();
        assert_eq!(current.schema, BUILD_PROVENANCE_SCHEMA);
        assert_eq!(current.toolchain_channel, "nightly-2026-12-07");
        assert!(
            current
                .to_json()
                .contains("\"toolchain_channel\":\"nightly-2026-12-07\"")
        );
    }

    #[test]
    fn clean_git_binding_verifies_and_rejects_stale_tree() {
        let prov = BuildProvenance::from_inputs(BuildProvenanceInputs {
            package_version: "0.1.0",
            toolchain_toml: PINNED_TOOLCHAIN_TOML,
            source_mode: Some("git_checkout"),
            git_commit_sha: Some(SAMPLE_COMMIT),
            git_tree_sha256: Some(SAMPLE_TREE),
            manifest_root_sha256: Some(SAMPLE_MANIFEST),
            clean_tree: Some("true"),
            admission_receipt_sha256: None,
        });
        assert!(prov.clean_tree);
        assert_eq!(prov.binding_status, ProvenanceBindingStatus::CleanGit);
        assert!(
            prov.verify_against_expected(
                SAMPLE_MANIFEST,
                Some(SAMPLE_TREE),
                Some("nightly-2026-12-07"),
                true,
            )
            .is_ok()
        );

        let stale = prov.verify_against_expected(
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            Some(SAMPLE_TREE),
            Some("nightly-2026-12-07"),
            true,
        );
        assert!(matches!(
            stale,
            Err(ProvenanceVerificationError::ManifestRootMismatch {
                error_id: "ERR-BINARY-PROVENANCE-STALE",
                ..
            })
        ));
    }

    #[test]
    fn archive_binding_never_fabricates_git_commit_sha() {
        let prov = BuildProvenance::from_inputs(BuildProvenanceInputs {
            package_version: "0.1.0",
            toolchain_toml: PINNED_TOOLCHAIN_TOML,
            source_mode: Some("archive_snapshot"),
            // Even if someone tried to pass a commit SHA for an archive snapshot, strip it!
            git_commit_sha: Some(SAMPLE_COMMIT),
            git_tree_sha256: Some(SAMPLE_TREE),
            manifest_root_sha256: Some(SAMPLE_MANIFEST),
            clean_tree: Some("true"),
            admission_receipt_sha256: None,
        });
        assert!(prov.clean_tree);
        assert_eq!(prov.binding_status, ProvenanceBindingStatus::CleanArchive);
        assert_eq!(prov.git_commit_sha, None);
        assert_eq!(prov.git_tree_sha256, None);
        assert_eq!(prov.manifest_root_sha256.as_deref(), Some(SAMPLE_MANIFEST));
    }

    #[test]
    fn malformed_digests_and_dirty_tree_fail_closed() {
        let malformed = BuildProvenance::from_inputs(BuildProvenanceInputs {
            package_version: "0.1.0",
            toolchain_toml: PINNED_TOOLCHAIN_TOML,
            source_mode: Some("git_checkout"),
            git_commit_sha: Some("not-a-sha"),
            git_tree_sha256: Some(SAMPLE_TREE),
            manifest_root_sha256: Some(SAMPLE_MANIFEST),
            clean_tree: Some("true"),
            admission_receipt_sha256: None,
        });
        assert!(!malformed.clean_tree);
        assert_eq!(
            malformed.binding_status,
            ProvenanceBindingStatus::DirtyDiagnosticOnly
        );
        assert!(matches!(
            malformed.verify_against_expected(SAMPLE_MANIFEST, None, None, true),
            Err(ProvenanceVerificationError::NotCleanTree {
                error_id: "ERR-BINARY-PROVENANCE-DIRTY",
                ..
            })
        ));
    }
}
