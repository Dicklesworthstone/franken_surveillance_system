#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
// Legacy companion binaries historically shared helper files via relative `#[path = "../..."]`
// before consolidation into the single `fss` multicall executable (`RC-10`).
#![allow(clippy::duplicate_mod)]
//! In-process multicall dispatch table for all 46 legacy `fss-*` companion executables.
//!
//! Compiled strictly inside the consolidated `fss` binary (`src/main.rs`), never into
//! `fss-mcp` or library-only consumers.

use std::process::ExitCode;

#[path = "bin/fss-alert.rs"]
pub(crate) mod fss_alert;
#[path = "bin/fss-archive.rs"]
pub(crate) mod fss_archive;
#[path = "bin/fss-backup.rs"]
pub(crate) mod fss_backup;
#[path = "bin/fss-capture.rs"]
pub(crate) mod fss_capture;
#[path = "bin/fss-capture-onvif.rs"]
pub(crate) mod fss_capture_onvif;
#[path = "bin/fss-capture-reconnect.rs"]
pub(crate) mod fss_capture_reconnect;
#[path = "bin/fss-capture-rtsp.rs"]
pub(crate) mod fss_capture_rtsp;
#[path = "bin/fss-capture-tutk.rs"]
pub(crate) mod fss_capture_tutk;
#[path = "bin/fss-capture-tuya.rs"]
pub(crate) mod fss_capture_tuya;
#[path = "bin/fss-clock-align.rs"]
pub(crate) mod fss_clock_align;
#[path = "bin/fss-cover.rs"]
pub(crate) mod fss_cover;
#[path = "bin/fss-custody.rs"]
pub(crate) mod fss_custody;
#[path = "bin/fss-dashboard.rs"]
pub(crate) mod fss_dashboard;
#[path = "bin/fss-decode-rtp.rs"]
pub(crate) mod fss_decode_rtp;
#[path = "bin/fss-discover.rs"]
pub(crate) mod fss_discover;
#[path = "bin/fss-evaluate.rs"]
pub(crate) mod fss_evaluate;
#[path = "bin/fss-event.rs"]
pub(crate) mod fss_event;
#[path = "bin/fss-evidence.rs"]
pub(crate) mod fss_evidence;
#[path = "bin/fss-export.rs"]
pub(crate) mod fss_export;
#[path = "bin/fss-export-package.rs"]
pub(crate) mod fss_export_package;
#[path = "bin/fss-file.rs"]
pub(crate) mod fss_file;
#[path = "bin/fss-fuse.rs"]
pub(crate) mod fss_fuse;
#[path = "bin/fss-fusion-profile.rs"]
pub(crate) mod fss_fusion_profile;
#[path = "bin/fss-hold.rs"]
pub(crate) mod fss_hold;
#[path = "bin/fss-hydration-rehearsal.rs"]
pub(crate) mod fss_hydration_rehearsal;
#[path = "bin/fss-import-http.rs"]
pub(crate) mod fss_import_http;
#[path = "bin/fss-import-rtsp.rs"]
pub(crate) mod fss_import_rtsp;
#[path = "bin/fss-import-s3.rs"]
pub(crate) mod fss_import_s3;
#[path = "bin/fss-infer.rs"]
pub(crate) mod fss_infer;
#[path = "bin/fss-lab/main.rs"]
pub(crate) mod fss_lab;
#[path = "bin/fss-onvif.rs"]
pub(crate) mod fss_onvif;
#[path = "bin/fss-onvif-metadata.rs"]
pub(crate) mod fss_onvif_metadata;
#[path = "bin/fss-probe.rs"]
pub(crate) mod fss_probe;
#[path = "bin/fss-provision.rs"]
pub(crate) mod fss_provision;
#[path = "bin/fss-recover-http.rs"]
pub(crate) mod fss_recover_http;
#[path = "bin/fss-replay.rs"]
pub(crate) mod fss_replay;
#[path = "bin/fss-replay-dwell.rs"]
pub(crate) mod fss_replay_dwell;
#[path = "bin/fss-review.rs"]
pub(crate) mod fss_review;
#[path = "bin/fss-scene-fuse.rs"]
pub(crate) mod fss_scene_fuse;
#[path = "bin/fss-sentinel-http-history.rs"]
pub(crate) mod fss_sentinel_http_history;
#[path = "bin/fss-sentinel-rtsp-campaign.rs"]
pub(crate) mod fss_sentinel_rtsp_campaign;
#[path = "bin/fss-unifi-discover.rs"]
pub(crate) mod fss_unifi_discover;
#[path = "bin/fss-video.rs"]
pub(crate) mod fss_video;
#[path = "bin/fss-watch-http-history.rs"]
pub(crate) mod fss_watch_http_history;
#[path = "bin/fss-watch-rtsp-campaign.rs"]
pub(crate) mod fss_watch_rtsp_campaign;
#[path = "bin/fss-watch-rtsp-selected.rs"]
pub(crate) mod fss_watch_rtsp_selected;

/// Dispatches a legacy `argv[0]` basename directly to its consolidated entry point.
pub(crate) fn dispatch(name: &str) -> Option<ExitCode> {
    match name {
        "fss-alert" => Some(fss_alert::main()),
        "fss-archive" => Some(fss_archive::main()),
        "fss-backup" => Some(fss_backup::main()),
        "fss-capture" => Some(fss_capture::main()),
        "fss-capture-onvif" => Some(fss_capture_onvif::main()),
        "fss-capture-reconnect" => Some(fss_capture_reconnect::main()),
        "fss-capture-rtsp" => Some(fss_capture_rtsp::main()),
        "fss-capture-tutk" => Some(fss_capture_tutk::main()),
        "fss-capture-tuya" => Some(fss_capture_tuya::main()),
        "fss-clock-align" => Some(fss_clock_align::main()),
        "fss-cover" => Some(fss_cover::main()),
        "fss-custody" => Some(fss_custody::main()),
        "fss-dashboard" => Some(fss_dashboard::main()),
        "fss-decode-rtp" => Some(fss_decode_rtp::main()),
        "fss-discover" => Some(fss_discover::main()),
        "fss-evaluate" => Some(fss_evaluate::main()),
        "fss-event" => Some(fss_event::main()),
        "fss-evidence" => Some(fss_evidence::main()),
        "fss-export" => Some(fss_export::main()),
        "fss-export-package" => Some(fss_export_package::main()),
        "fss-file" => Some(fss_file::main()),
        "fss-fuse" => Some(fss_fuse::main()),
        "fss-fusion-profile" => Some(fss_fusion_profile::main()),
        "fss-hold" => Some(fss_hold::main()),
        "fss-hydration-rehearsal" => Some(fss_hydration_rehearsal::main()),
        "fss-import-http" => Some(fss_import_http::main()),
        "fss-import-rtsp" => Some(fss_import_rtsp::main()),
        "fss-import-s3" => Some(fss_import_s3::main()),
        "fss-infer" => Some(fss_infer::main()),
        "fss-lab" => Some(fss_lab::main()),
        "fss-onvif" => Some(fss_onvif::main()),
        "fss-onvif-metadata" => Some(fss_onvif_metadata::main()),
        "fss-probe" => Some(fss_probe::main()),
        "fss-provision" => Some(fss_provision::main()),
        "fss-recover-http" => Some(fss_recover_http::main()),
        "fss-replay" => Some(fss_replay::main()),
        "fss-replay-dwell" => Some(fss_replay_dwell::main()),
        "fss-review" => Some(fss_review::main()),
        "fss-scene-fuse" => Some(fss_scene_fuse::main()),
        "fss-sentinel-http-history" => Some(fss_sentinel_http_history::main()),
        "fss-sentinel-rtsp-campaign" => Some(fss_sentinel_rtsp_campaign::main()),
        "fss-unifi-discover" => Some(fss_unifi_discover::main()),
        "fss-video" => Some(fss_video::main()),
        "fss-watch-http-history" => Some(fss_watch_http_history::main()),
        "fss-watch-rtsp-campaign" => Some(fss_watch_rtsp_campaign::main()),
        "fss-watch-rtsp-selected" => Some(fss_watch_rtsp_selected::main()),
        _ => None,
    }
}
