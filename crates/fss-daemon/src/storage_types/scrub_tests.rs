#![forbid(unsafe_code)]
//! A completed frozen cohort does not certify packs sealed during that sweep.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::TimestampNs;
use fss_pack::{
    BackgroundScrubber, PACK_KIND_RAW_PAYLOAD, PackConfig, PackObjectInput, PackStore, ScrubBudget,
};

use super::*;

struct TestDirectory(PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn live_sealing_keeps_ipc_running_until_current_inventory_is_verified()
-> Result<(), Box<dyn std::error::Error>> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = TestDirectory(std::env::temp_dir().join(format!(
        "fss-daemon-scrub-cohort-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    )));
    let store = PackStore::open(&directory.0, PackConfig::default())?;
    store.append_batch(&[PackObjectInput::new(PACK_KIND_RAW_PAYLOAD, 0, &[7; 512])])?;
    store.seal_active_pack()?;
    let budget = ScrubBudget {
        max_bytes: 17,
        max_objects: 1,
        max_packs: 1,
    };
    let mut scrubber = BackgroundScrubber::new();
    let first = scrubber.scrub_pass(&store, budget, TimestampNs(1))?;
    assert!(matches!(
        scrub_report_to_ipc_status(&first),
        ActiveScrubStatus::Running { .. }
    ));
    store.append_batch(&[PackObjectInput::new(
        PACK_KIND_RAW_PAYLOAD,
        0,
        b"new footage",
    )])?;
    store.seal_active_pack()?;

    let mut saw_partial_completion = false;
    for tick in 2..200 {
        let report = scrubber.scrub_pass(&store, budget, TimestampNs(tick))?;
        assert!(scrubber.last_pass_work().charged_bytes <= budget.max_bytes);
        let status = scrub_report_to_ipc_status(&report);
        if report.cycle_completed && report.verdict == PackScrubVerdict::Degraded {
            assert!(report.verified_fraction_ppm < 1_000_000);
            assert!(matches!(status, ActiveScrubStatus::Running { .. }));
            saw_partial_completion = true;
        } else if report.verdict == PackScrubVerdict::Clean {
            assert!(saw_partial_completion);
            assert!(matches!(status, ActiveScrubStatus::Completed { .. }));
            return Ok(());
        } else {
            assert!(matches!(status, ActiveScrubStatus::Running { .. }));
        }
    }
    Err("scrubber did not complete the enlarged cohort".into())
}
