#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Qualification simulators (`*slo_*.rs`), held-out model quality proof family, and multi-surface
//! transcript-equivalence harnesses for Franken Surveillance System.
//!
//! Extracted from production crates under `RC-10` so zero qualification simulator code links into
//! `fss`, `fss-daemon`, or `fss-mcp` and `fss-core` contains zero ambient `std::time` leaks.

use std::path::{Path, PathBuf};

fn harness_profile(dir: &Path) -> &Path {
    if dir.ends_with("deps") {
        return dir.parent().unwrap_or(dir);
    }
    // Cargo's artifact layout may put the harness in build/<package>/<hash>/out.
    if dir.ends_with("out")
        && let Some(build) = dir.ancestors().nth(3)
        && build.ends_with("build")
        && let Some(profile) = build.parent()
    {
        return profile;
    }
    dir
}

/// Resolves a compiled workspace binary (or multicall shim) beside the current test executable's
/// target profile directory (`target/<profile>/<name>`), honoring an optional explicit
/// `FSS_BIN_<UPPER_SNAKE>` override for sealed replay runners.
#[must_use]
pub fn resolve_workspace_bin(bin_name: &str) -> PathBuf {
    let env_key = format!(
        "FSS_BIN_{}",
        bin_name.to_ascii_uppercase().replace('-', "_")
    );
    if let Some(explicit) = std::env::var_os(&env_key)
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    // Never run a different installation from PATH when a workspace build is absent.
    let Ok(exe) = std::env::current_exe() else {
        return PathBuf::new();
    };
    let Some(dir) = exe.parent() else {
        return PathBuf::new();
    };
    let profile = harness_profile(dir);
    let suffix = std::env::consts::EXE_SUFFIX;
    if fss_cli::multicall::is_legacy_multicall_bin(bin_name) {
        // Standalone companions from a pre-consolidation build can still exist here.
        let main = profile.join(format!("fss{suffix}"));
        if !main.is_file() {
            return PathBuf::new();
        }
        return fss_cli::multicall::ensure_shim_path(&main, bin_name).unwrap_or_default();
    }
    profile.join(format!("{bin_name}{suffix}"))
}

#[cfg(test)]
mod binary_resolution_tests {
    use super::*;

    #[test]
    fn profile_tracks_the_cargo_harness_layout() {
        let profile = Path::new("target/custom/release");
        for subdir in ["deps", "build/fss-qual-sim/01234567/out"] {
            assert_eq!(harness_profile(&profile.join(subdir)), profile);
        }
        for other in ["out", "build/other/out", "unrelated/fss-qual-sim/hash/out"] {
            let other = profile.join(other);
            assert_eq!(harness_profile(&other), other);
        }
    }
}

/// A1–A10 timescale-separation & multi-controller non-interference harness (`RC-99`, `RC-T92`).
pub mod composition_interference;
/// Extracted qualification simulator / harness module `model_quality_proof`.
pub mod model_quality_proof;
/// Extracted qualification simulator / harness module `slo_accounting_001`.
pub mod slo_accounting_001;
/// Extracted qualification simulator / harness module `slo_agent_001`.
pub mod slo_agent_001;
/// Extracted qualification simulator / harness module `slo_agent_accretion_001`.
pub mod slo_agent_accretion_001;
/// Extracted qualification simulator / harness module `slo_agent_compression_001`.
pub mod slo_agent_compression_001;
/// Extracted qualification simulator / harness module `slo_agent_decision_001`.
pub mod slo_agent_decision_001;
/// Extracted qualification simulator / harness module `slo_agent_follow_001`.
pub mod slo_agent_follow_001;
/// Extracted qualification simulator / harness module `slo_agent_handoff_001`.
pub mod slo_agent_handoff_001;
/// Extracted qualification simulator / harness module `slo_agent_obligation_001`.
pub mod slo_agent_obligation_001;
/// Extracted qualification simulator / harness module `slo_agent_orient_001`.
pub mod slo_agent_orient_001;
/// Extracted qualification simulator / harness module `slo_agent_resume_001`.
pub mod slo_agent_resume_001;
/// Extracted qualification simulator / harness module `slo_agent_robustness_001`.
pub mod slo_agent_robustness_001;
/// Extracted qualification simulator / harness module `slo_alert_001`.
pub mod slo_alert_001;
/// Extracted qualification simulator / harness module `slo_archive_001`.
pub mod slo_archive_001;
/// Extracted qualification simulator / harness module `slo_cal_001`.
pub mod slo_cal_001;
/// Extracted qualification simulator / harness module `slo_continuity_001`.
pub mod slo_continuity_001;
/// Extracted qualification simulator / harness module `slo_cost_001`.
pub mod slo_cost_001;
/// Extracted qualification simulator / harness module `slo_cost_002`.
pub mod slo_cost_002;
/// Extracted qualification simulator / harness module `slo_delete_001`.
pub mod slo_delete_001;
/// Extracted qualification simulator / harness module `slo_detect_001`.
pub mod slo_detect_001;
/// Extracted qualification simulator / harness module `slo_false_alert_001`.
pub mod slo_false_alert_001;
/// Extracted qualification simulator / harness module `slo_ingest_001`.
pub mod slo_ingest_001;
/// Extracted qualification simulator / harness module `slo_live_001`.
pub mod slo_live_001;
/// Extracted qualification simulator / harness module `slo_model_001`.
pub mod slo_model_001;
/// Extracted qualification simulator / harness module `slo_quality_001`.
pub mod slo_quality_001;
/// Extracted qualification simulator / harness module `slo_query_001`.
pub mod slo_query_001;
/// Extracted qualification simulator / harness module `slo_quiescence_001`.
pub mod slo_quiescence_001;
/// Extracted qualification simulator / harness module `slo_recall_001`.
pub mod slo_recall_001;
/// Extracted qualification simulator / harness module `slo_recovery_001`.
pub mod slo_recovery_001;
/// Extracted qualification simulator / harness module `slo_release_001`.
pub mod slo_release_001;
/// Extracted qualification simulator / harness module `transcript_equivalence`.
pub mod transcript_equivalence;
/// Extracted qualification simulator / harness module `universal_dispatcher`.
pub mod universal_dispatcher;
