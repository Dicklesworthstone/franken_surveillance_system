#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Operator utility for importing, verifying, decoding and analyzing retained camera files.
//! Uses canonical source custody and the production JPEG codec; it is not an alternate agent
//! protocol, a calibrated threat classifier, or a production camera/model service.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;

use fss_cli::{
    ERR_CLI_DUPLICATE_OPTION, ERR_CLI_INVALID_UNICODE, ERR_CLI_MALFORMED_VALUE,
    ERR_CLI_MISSING_VALUE, ERR_CLI_RUNTIME_FAILURE, ERR_CLI_UNKNOWN_COMMAND,
    ERR_CLI_UNKNOWN_OPTION, ExitIdentity,
};
use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{BudgetVector, ContentDigest, OperationId, SensorId, StreamId, TimestampNs};
use fss_reference::ingest::retained::{MAX_RETAINED_ENTRIES, MAX_RETAINED_PAYLOAD_BYTES};
use fss_reference::ingest::rtpdump::import::{ImportEnd, RtpFileImportReceipt, load_rtp_import};
use fss_reference::ingest::rtpdump::replay::{H264Mode, RtpReplayConfig};
use fss_reference::ingest::rtsp_transcript::{RtspTranscriptReceipt, rtcp_mode_str};
use fss_reference::ingest::{
    CaptureHint, FileFormatHint, FileImport, FileIngestAdapter, FileIngestLimits,
    FileIngestRequest, RetainedFileImport, RetainedReadLimits,
};
use fss_reference::retained_source::ImmutableRetainedReadLimits;
use fss_reference::{ReferenceDeployment, ReplayCx};

#[path = "fss-file/localization_replay.rs"]
mod localization_replay;
#[path = "fss-file/localize.rs"]
mod localize;
#[path = "fss-file/matroska.rs"]
mod matroska;
#[path = "fss-file/media.rs"]
mod media;
#[path = "fss-file/movie.rs"]
mod movie;
#[path = "fss-file/mpeg_ts.rs"]
mod mpeg_ts;
#[path = "fss-file/replay_origin.rs"]
mod replay_origin;
#[path = "fss-file/replay_time.rs"]
mod replay_time;
#[path = "fss-file/rtp_fragments.rs"]
mod rtp_fragments;
#[path = "fss-file/source_read.rs"]
mod source_read;

const HELP: &str = "fss-file <import|import-ts|inspect|verify|extract|select-movie|select-matroska|export-movie|decode|read-decoded|verify-decoded|motion|localize|localize-native|read-localization|verify-localization> [options]\n\
  All commands: --root DIR --site SITE [--principal ID]\n\
  Query retained recorder timestamps without the archive: fss-file query-replay-utc --help.\n\
  Source commands also accept --manifest-out FILE.\n\
  import: --input FILE --sensor ID --stream ID --receive-time-ns N\n\
          [--media-format auto|mjpeg|avimjpeg|annexb|hevc|mp4avc|mp4hevc|mkvavc|mkvhevc|flvavc|rtpplay|rtsp-transcript]\n\
          (annexb is H.264, hevc is H.265, mp4avc/mp4hevc an MP4/MOV with one H.264 avc1 /\n\
          H.265 hvc1 track, mkvavc/mkvhevc a Matroska/WebM file with one H.264 / H.265 track;\n\
          flvavc is strict standard AVC FLV with one immutable configuration and observed\n\
          millisecond timestamps, without inferred UTC or a final-frame duration;\n\
          auto reads the container's video track and refuses an Annex-B stream whose first NAL\n\
          header fits both codecs)\n\
          [--capture-start-ns N --capture-uncertainty-ns N --assumed-fps F]\n\
  import-ts: --input FILE --sensor ID --stream ID --receive-time-ns N\n\
          Finite MPEG-TS with one AVC/HEVC program/video PID; originals are retained.\n\
          [--ts-framing ts188|m2ts192|dvb204] (default ts188); DVB parity is retained unverified\n\
          per 192-byte packet. Framing is explicit; prefix timestamps remain untrusted.\n\
          [--ts-program N (1..65535)] [--ts-video-pid N (16..8190)]; omitted selection must\n\
          be unambiguous. Same explicit capture hint as import; PTS/DTS are media ticks,\n\
          never UTC or trusted capture time. Segments are native Annex-B access units,\n\
          not decoded frames. No --media-format or RTP binding options.\n\
          --max-source-bytes and --max-elementary-bytes each default/max 64 MiB.\n\
          [--max-ts-packets N --max-ts-psi-sections N --max-ts-pes N]\n\
          [--max-ts-pes-bytes N --max-ts-spans N]; all retain native hard ceilings.\n\
          [--work-units N] (default 1 GiB, max 4 GiB) shares cancellable byte-work admission\n\
          through import and reopened source verification. Zero refuses work.\n\
          Reports import/root/manifest/origin digests, original and elementary sizes,\n\
          selected codec/program/PID and segment count only after retained verification.\n\
  rtpplay (rtpdump #!rtpplay1.0) also requires the owner's stream binding, never read from\n\
          the capture: --rtp-generation N (>= 1) --rtp-ssrc N --rtp-payload-type N (96..127)\n\
          --rtp-mode single-nal|non-interleaved; capsules are per recorded access unit;\n\
          no capture hint; the import is re-read and verified before it is reported\n\
  inspect/verify: --import-id sha256:HEX\n\
          Recorder imports expose verified retained replay metadata, including requested and\n\
          acknowledged UTC ranges; verify also reconstructs every original recording.\n\
          inspect/verify/extract/select-movie/select-matroska use immutable custody alongside an open writer.\n\
          [--max-read-bytes N] [--max-read-objects N] bound metadata, payload and final rereads\n\
          together (defaults 1 GiB/1,000,000 attempts; maxima 4 GiB/4,000,000).\n\
          For the same read, set --max-read-objects to at least the larger of\n\
          payload_read_attempts and custody_objects (distinct objects checked for deletion).\n\
          No journal recovery; no stdout or export before final validation; a cooperative\n\
          60-second deadline is checked at read boundaries, without preempting bounded work.\n\
          Payload loss refuses verify/extract/select-movie/select-matroska, not metadata-only inspection.\n\
  extract: --import-id sha256:HEX --segment N --output FILE\n\
  select-matroska: --import-id sha256:HEX --start-presentation-ns N --end-presentation-ns N\n\
          Selects retained MKV Segment presentation nanoseconds, independent of capture time.\n\
          Reports source-linked frames, gaps, unknown final duration and bounded decode preroll.\n\
          Uses immutable custody and shared read limits; preserves all capture-time uncertainty.\n\
          [--selection-work-units N] [--max-selection-rows N]\n\
          [--max-decode-samples N] [--max-decode-bytes N]\n\
  select-movie: --import-id sha256:HEX --start-movie-tick N --end-movie-tick N\n\
          Selects a half-open retained AVC/HEVC interval: MP4/MOV movie ticks or\n\
          MKV/WebM nanoseconds. Neither is UTC; Matroska requires explicit durations.\n\
          Verifies retained source bytes; reports exact rational presentation intervals,\n\
          empty/unrepresented gaps and required decode ranges, without returning media.\n\
          The shared --max-read-bytes/--max-read-objects allowances above also apply.\n\
          Original files and completed native RTSP window/catalog/page imports are admitted;\n\
          packet/index reconstruction must verify the entire MP4 before selection.\n\
          [--selection-work-units N --max-selection-rows N --max-decode-samples N]\n\
          [--max-decode-bytes N --max-annex-b-bytes N]; source read bounds also apply.\n\
          [--max-origin-read-bytes N] (default/max 132 MiB) separately bounds native origin\n\
          replay before I/O, including catalog proof reservation. Archive decode ticks and\n\
          movie presentation ticks are distinct; windows/pages never rebase the clock.\n\
  export-movie: --import-id sha256:HEX --start-movie-tick N --end-movie-tick N\n\
          --interpretation ycbcr --output FILE [--output-format pgm|mjpeg|gray-mkv]\n\
          Natively decodes verified MP4/MOV or MKV/WebM prerequisite spans, then exports selected\n\
          masked pictures in movie presentation order, including repeated/backward edits.\n\
          Shared selection/decode/source-read/output bounds; at most 1024 coded samples and\n\
          1024 output occurrences. Selected luma is cached only until complete native EOF.\n\
          [--max-cached-luma-bytes N] (default 64 MiB, max 256 MiB)\n\
          [--max-decode-read-bytes N] (default 512 MiB, max 4 GiB), cumulative across spans,\n\
          separate from the complete original-source verification read. Decode work, pixels,\n\
          selection, output and encode options above/below apply. gray-mkv accepts either\n\
          --output-rate NUM/DEN (uniform retiming) or --output-timing movie (source intervals).\n\
          Movie timing preserves clipped frame durations and the full query duration, including\n\
          gaps, at 1 ns resolution. It requires duration <=2^53 ns (about 104 days); endpoints\n\
          are floored independently. Gaps add no pictures; their display is player-dependent.\n\
  decode/read-decoded/verify-decoded: --import-id sha256:HEX --segment N [--segment-count M]\n\
          --interpretation gray|ycbcr [--output FILE] [--receipt-out FILE]\n\
          Output defaults to pgm; --output-format pgm|mjpeg|gray-mkv requires --output.\n\
          MJPEG is a lossy grayscale JPEG frame stream, with no embedded rate or UTC.\n\
          [--jpeg-quality 1..100] (default 85) and [--encode-work-units N] (default 2B)\n\
          require mjpeg; encode work is cumulative and separate from decode work.\n\
          --max-output-bytes N caps the whole MJPEG stream (default 64 MiB, max 256 MiB);\n\
          it also caps native video/JPEG range PGM and lossless gray-mkv output. New private files only.\n\
          gray-mkv requires --output-rate NUM/DEN (positive components <=1000000).\n\
          It stores exact screened luma in Matroska with explicit uniform presentation timing;\n\
          selected frames are retimed, not a preservation of capture times or gaps. No overwrite.\n\
          [--output-window-ns START:EXCLUSIVE_END --output-clock-basis BASIS] requires --output.\n\
          Selects only fully contained retained capture intervals on that exact clock basis;\n\
          unknown timing, uncertain boundaries and empty results are refused. No UTC conversion.\n\
          File timing remains an operator assumption; codec preroll is decoded but never exported.\n\
  JPEG/MJPEG ranges: --segment-count M (1..1024) reads N..N+M in source order on all three\n\
          commands, with one cumulative decode/replay budget and one bounded output stream.\n\
          Every requested frame is checked, including frames excluded by an output window;\n\
          decode retains/reuses each frame's own receipt. A late refusal cannot complete a clip.\n\
          --receipt-out requires one frame; use per-frame receipt/root report fields for ranges.\n\
  decode of an H.264 (annexb/mp4avc/mkvavc/flvavc) or H.265 (hevc/mp4hevc/mkvhevc) import:\n\
          --segment N must be an IDR access unit (H.265: IDR,\n\
          CRA or BLA) and [--segment-count M] (1..1024) decodes N..N+M in display order;\n\
          RASL pictures of a leading CRA/BLA are skipped and listed; --interpretation ycbcr;\n\
          --output writes PGM/JPEG images or a lossless gray-mkv video in display order;\n\
          the output is a local derivation; nothing is published\n\
  motion: --import-id sha256:HEX --start-segment N --frame-count N\n\
          --interpretation gray|ycbcr --pixel-delta N --minimum-changed-pixels N\n\
          --report-out FILE [--minimum-changed-ppm N] [--max-comparisons N]\n\
  Codec bounds: --max-pixels N --max-dimension N --max-markers N\n\
          --work-units N (decode, verify-decoded, motion; cumulative over a motion scan)\n\
  Source bounds: --max-source-bytes N --chunk-bytes N --max-segment-bytes N\n\
  localize: --import-id sha256:HEX --segment N --interpretation gray|ycbcr\n\
          --twin FILE --twin-sha256 sha256:HEX --scene-sha256 sha256:HEX\n\
          --property N --revision N --atlas FILE --atlas-sha256 sha256:HEX\n\
          --atlas-provenance-sha256 sha256:HEX --image-mode pinhole|raw\n\
          --camera WIDTH,HEIGHT,FX,FY,CX,CY --image-domain sha256:HEX\n\
          --report-out FILE.json [--receipt-out FILE] [--geometry-work-units N]\n\
          Video additionally requires --range-start N --range-count N (IDR/IRAP start,\n\
          count 1..1024); selection is by original coding segment, not display order.\n\
          raw additionally requires --source-camera WIDTH,HEIGHT,FX,FY,CX,CY\n\
          --distortion pinhole|brown,k1,k2,k3,p1,p2|fisheye,k1,k2,k3,k4\n\
          --maximum-radius N --calibration-sha256 sha256:HEX --luma-range full|video\n\
          [--feature-threshold N --maximum-features N --ransac-trials N].\n\
          Produces current-privacy-screened pose proposals; never activates calibration.\n\
          [--retain-result yes] publishes exact twin/atlas archives, source linkage, recipe\n\
          and candidate receipt as one immutable localization package. V1 requires a flat\n\
          source import; partitioned imports are refused before native work or publication.\n\
  localize-native: --import-id sha256:HEX --frame-index N\n\
          Reads one exact zero-based frame from native daemon recording custody.\n\
          Uses the same pinned twin/atlas, image-mode, camera, raw lens and geometry\n\
          options as localize, with --report-out FILE.json [--receipt-out FILE].\n\
          [--max-dimension N --max-pixels N --work-units N] bound native decoding.\n\
          --max-read-bytes and --max-read-objects bound metadata, prediction sources and\n\
          final rereads together; a cooperative 60-second deadline bounds the preview.\n\
          Derives privacy-screened luma and pose candidates without publisher ownership,\n\
          calibration activation or coverage certification. Reports are new private files\n\
          outside the deployment; the complete JSON report is capped at 512 KiB.\n\
          No file-import interpretation, manual range or retain option.\n\
  read-localization/verify-localization: --localization-id sha256:HEX\n\
          --expected-root sha256:HEX --expected-receipt sha256:HEX\n\
          [--geometry-work-units N] [--receipt-out FILE]\n\
          Reopens only retained deployment bytes; no external twin, atlas or image options.\n\
          read-localization checks full archive custody and current privacy without perception,\n\
          writer locks, recovery or deployment writes; it works while ingestion is active.\n\
          [--max-read-bytes N] (default/max 256 MiB) [--max-read-objects N] (default/max 65536)\n\
          share one allowance through final metadata, payload, publication and head revalidation.\n\
          Inspection has a 60-second cooperative deadline; complete status/export or refusal.\n\
          verify-localization requires --execute-perception yes and natively decodes original\n\
          retained JPEG/AVC/HEVC, reruns localization, and compares the whole candidate receipt.\n\
          [--work-units N] [--report-out FILE.json]; neither command changes authority.\n\
          The 2B default geometry budget includes conservative bounded archive reads;\n\
          total_geometry_work_units includes those admissions, geometry_work_units does not.\n\
  Options use separate values. Paths accept native OS strings. Outputs must be new files\n\
  outside the deployment. Recorded media uses a separate V1 root. Keep native V2 sites\n\
  intact. Import requires explicit receive time. No host clock is inferred.\n\
  decode uses the canonical JPEG codec, retains source-linked luma and publishes a receipt.\n\
  Privacy: every decode applies the sensor's current retained privacy mask (fss-event\n\
  privacy-mask declare) before any consumer or export, and prints its binding\n\
  (privacy_mask_binding, privacy_mask_policy, applied_redaction_transform). A policy change\n\
  starts a new decode lineage; a decode retained under no or another policy is refused\n\
  (ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001), as is extract of raw source for a masked sensor.\n\
  read-decoded reopens it; verify-decoded reproduces the decode without changing authority.\n\
  MJPEG encodes these already screened pixels; lossy edges need not retain exact mask values.\n\
  --receipt-out still exports the retained JPEG decode receipt, not MJPEG custody.\n\
  motion measures pixel changes across at most 128 frames, resetting on source gaps.\n\
  None certifies coverage, absence, capture precision, person identity or threat severity.\n";

type Values = BTreeMap<String, OsString>;
type ParseResult<T> = Result<T, (&'static str, String)>;
type RunResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
enum Action {
    Import(Box<FileIngestRequest>),
    ImportTs(Box<mpeg_ts::Action>),
    Inspect(ContentDigest),
    Verify(ContentDigest),
    Extract {
        identity: ContentDigest,
        segment: usize,
        output: PathBuf,
    },
    Media(media::Action),
    Movie(movie::Action),
    Matroska(matroska::Action),
    Localize(Box<localize::Action>),
    NativeLocalize(Box<localize::NativeAction>),
    LocalizationReplay(localization_replay::Action),
}

#[derive(Debug)]
struct Options {
    root: PathBuf,
    site: String,
    principal: String,
    manifest_output: Option<PathBuf>,
    limits: RetainedReadLimits,
    read_limits: ImmutableRetainedReadLimits,
    json: bool,
    action: Action,
}

fn is_valid_subcommand(command: &str) -> bool {
    matches!(
        command,
        "import"
            | "import-ts"
            | "inspect"
            | "verify"
            | "extract"
            | "select-movie"
            | "select-matroska"
    ) || media::is_command(command)
        || matches!(command, "localize" | "localize-native")
        || localization_replay::is_command(command)
}

fn subcommand_help(args: &[OsString]) -> Option<String> {
    let command = args.first()?.to_str()?;
    if !is_valid_subcommand(command) {
        return None;
    }
    if !args[1..]
        .iter()
        .any(|a| matches!(a.to_str(), Some("--help" | "-h")))
    {
        return None;
    }
    let detail = match command {
        "import" => {
            "--root <dir> --site <site-id> --input <file> --sensor <id> --stream <id> --receive-time-ns <n> [--media-format auto|mjpeg|avimjpeg|annexb|hevc|mp4avc|mp4hevc|mkvavc|mkvhevc|flvavc|rtpplay|rtsp-transcript] [--capture-start-ns <n> --capture-uncertainty-ns <n> --assumed-fps <f>] [--manifest-out <file>] [--principal <id>] [--json] [--help]"
        }
        "import-ts" => {
            "--root <dir> --site <site-id> --input <file> --sensor <id> --stream <id> --receive-time-ns <n> [--ts-framing ts188|m2ts192] [--ts-program <n>] [--ts-video-pid <n>] [--principal <id>] [--json] [--help]"
        }
        "inspect" | "verify" => {
            "--root <dir> --site <site-id> --import-id <sha256> [--max-read-bytes <n>] [--max-read-objects <n>] [--manifest-out <file>] [--principal <id>] [--json] [--help]"
        }
        "extract" => {
            "--root <dir> --site <site-id> --import-id <sha256> --segment <n> --output <file> [--principal <id>] [--json] [--help]"
        }
        "decode" | "read-decoded" | "verify-decoded" => {
            "--root <dir> --site <site-id> --import-id <sha256> --segment <n> [--segment-count <m>] --interpretation gray|ycbcr [--output <file>] [--output-format pgm|mjpeg|gray-mkv] [--principal <id>] [--json] [--help]"
        }
        "localize-native" => {
            "--root <dir> --site <site-id> --import-id <sha256> --frame-index <n> --twin <file> --twin-sha256 <sha256> --scene-sha256 <sha256> --property <n> --revision <n> --atlas <file> --atlas-sha256 <sha256> --atlas-provenance-sha256 <sha256> --image-mode pinhole|raw --camera W,H,FX,FY,CX,CY --image-domain <sha256> --report-out <file> [--receipt-out <file>] [--max-read-bytes <n>] [--max-read-objects <n>] [--principal <id>] [--json] [--help]"
        }
        _ => "--root <dir> --site <site-id> [options...] [--principal <id>] [--json] [--help]",
    };
    Some(format!(
        "fss-file {command}\n\nUSAGE:\n  fss-file {command} {detail}\n\n\
         Default output emits legacy `key=value` lines; pass `--json` for structured JSON (`fss.file_cli.v1`).\n\
         Use `fss-file --help` for full option bounds and custody semantics.\n"
    ))
}

fn format_kv_as_json(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && fss_cli::json_input::parse(trimmed).is_ok() {
        return trimmed.to_owned();
    }
    let mut keys: Vec<String> = Vec::new();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if !grouped.contains_key(key) {
                keys.push(key.to_owned());
            }
            grouped
                .entry(key.to_owned())
                .or_default()
                .push(value.to_owned());
        }
    }
    let mut fields: Vec<(String, String)> = Vec::with_capacity(keys.len() + 1);
    if !grouped.contains_key("schema") {
        fields.push((
            "schema".to_owned(),
            fss_cli::json_output::string("fss.file_cli.v1"),
        ));
    }
    for key in keys {
        if let Some(values) = grouped.get(&key) {
            let rendered = if values.len() == 1 {
                render_scalar_kv(&values[0])
            } else {
                fss_cli::json_output::strings(values)
            };
            fields.push((key, rendered));
        }
    }
    let borrowed: Vec<(&str, String)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    fss_cli::json_output::object(&borrowed)
}

fn render_scalar_kv(val: &str) -> String {
    if val == "true" || val == "false" {
        return val.to_owned();
    }
    let is_safe_decimal = !val.is_empty()
        && val.len() <= 15
        && val.bytes().all(|b| b.is_ascii_digit())
        && (val.len() == 1 || !val.starts_with('0'));
    if is_safe_decimal {
        val.to_owned()
    } else {
        fss_cli::json_output::string(val)
    }
}

fn value<'a>(values: &'a Values, key: &str) -> ParseResult<&'a OsStr> {
    values
        .get(key)
        .map(OsString::as_os_str)
        .ok_or_else(|| (ERR_CLI_MISSING_VALUE, format!("required option {key}")))
}

fn text<'a>(values: &'a Values, key: &str) -> ParseResult<&'a str> {
    value(values, key)?
        .to_str()
        .ok_or_else(|| (ERR_CLI_INVALID_UNICODE, format!("{key} must be UTF-8")))
}

fn number<T: FromStr>(values: &Values, key: &str, default: Option<T>) -> ParseResult<T> {
    if !values.contains_key(key) {
        return default.ok_or_else(|| (ERR_CLI_MISSING_VALUE, format!("required option {key}")));
    }
    text(values, key)?.parse().map_err(|_| {
        (
            ERR_CLI_MALFORMED_VALUE,
            format!("invalid numeric value for {key}"),
        )
    })
}

fn malformed(reason: &str) -> (&'static str, String) {
    (ERR_CLI_MALFORMED_VALUE, reason.to_owned())
}

fn parse(args: &[OsString]) -> ParseResult<Option<Options>> {
    if args.is_empty() {
        return Ok(None);
    }
    let command = args[0]
        .to_str()
        .ok_or_else(|| (ERR_CLI_INVALID_UNICODE, "command must be UTF-8".to_owned()))?;
    if matches!(command, "help" | "--help" | "-h") {
        if args.len() != 1 {
            return Err(malformed("help accepts no additional arguments"));
        }
        return Ok(None);
    }
    if !is_valid_subcommand(command) {
        return Err((
            ERR_CLI_UNKNOWN_COMMAND,
            "expected import, import-ts, inspect, verify, extract, select-movie, select-matroska, export-movie or a decoded-media command"
                .to_owned(),
        ));
    }
    if args[1..]
        .iter()
        .any(|arg| matches!(arg.to_str(), Some("--help" | "-h")))
    {
        return Ok(None);
    }
    let common = [
        "--root",
        "--site",
        "--principal",
        "--manifest-out",
        "--max-source-bytes",
        "--chunk-bytes",
        "--max-segment-bytes",
    ];
    let import = [
        "--input",
        "--sensor",
        "--stream",
        "--receive-time-ns",
        "--media-format",
        "--capture-start-ns",
        "--capture-uncertainty-ns",
        "--assumed-fps",
        "--rtp-generation",
        "--rtp-ssrc",
        "--rtp-payload-type",
        "--rtp-mode",
    ];
    let mut values = Values::new();
    let mut json = false;
    let mut index = 1;
    while index < args.len() {
        let key = args[index].to_str().ok_or_else(|| {
            (
                ERR_CLI_INVALID_UNICODE,
                "option names must be UTF-8".to_owned(),
            )
        })?;
        if key == "--json" {
            if json {
                return Err((ERR_CLI_DUPLICATE_OPTION, "duplicate --json".to_owned()));
            }
            json = true;
            index += 1;
            continue;
        }
        let replay = localization_replay::is_command(command);
        let allowed = (common.contains(&key)
            && !((replay || command == "export-movie") && key == "--manifest-out")
            && !(command == "localize-native"
                && matches!(
                    key,
                    "--manifest-out"
                        | "--max-source-bytes"
                        | "--chunk-bytes"
                        | "--max-segment-bytes"
                )))
            || (command == "import" && import.contains(&key))
            || mpeg_ts::accepts_option(command, key)
            || (!matches!(command, "import" | "import-ts") && !replay && key == "--import-id")
            || (command == "extract" && matches!(key, "--segment" | "--output"))
            || (source_read::is_command(command)
                && matches!(key, "--max-read-bytes" | "--max-read-objects"))
            || media::accepts_option(command, key)
            || movie::accepts_option(command, key)
            || matroska::accepts_option(command, key)
            || localize::accepts_option(command, key)
            || localization_replay::accepts_option(command, key);
        if !allowed {
            return Err((
                ERR_CLI_UNKNOWN_OPTION,
                "unknown or inapplicable option".to_owned(),
            ));
        }
        if values.contains_key(key) {
            return Err((ERR_CLI_DUPLICATE_OPTION, format!("duplicate {key}")));
        }
        let argument = args
            .get(index + 1)
            .ok_or_else(|| (ERR_CLI_MISSING_VALUE, format!("missing value for {key}")))?;
        if argument.is_empty() || argument.to_str().is_some_and(|s| s.starts_with("--")) {
            return Err((ERR_CLI_MISSING_VALUE, format!("missing value for {key}")));
        }
        values.insert(key.to_owned(), argument.clone());
        index += 2;
    }
    let root = PathBuf::from(value(&values, "--root")?);
    let site = text(&values, "--site")?.to_owned();
    fss_reference::reference_deployment::validate_site_lineage(&site)
        .map_err(|_| malformed("invalid site lineage"))?;
    let principal = if values.contains_key("--principal") {
        text(&values, "--principal")?.to_owned()
    } else {
        "principal:local-operator".to_owned()
    };
    fss_core::PrincipalId::parse(&principal).map_err(|_| malformed("invalid principal ID"))?;
    let defaults = RetainedReadLimits::default();
    let limits = RetainedReadLimits {
        max_source_bytes: number(
            &values,
            "--max-source-bytes",
            Some(if command == "import-ts" {
                mpeg_ts::MAX_SOURCE_BYTES
            } else {
                defaults.max_source_bytes
            }),
        )?,
        max_chunk_bytes: number(&values, "--chunk-bytes", Some(defaults.max_chunk_bytes))?,
        max_segment_bytes: number(
            &values,
            "--max-segment-bytes",
            Some(defaults.max_segment_bytes),
        )?,
    };
    if limits.max_source_bytes == 0
        || limits.max_chunk_bytes == 0
        || limits.max_segment_bytes == 0
        || limits.max_chunk_bytes > MAX_RETAINED_PAYLOAD_BYTES
        || limits.max_segment_bytes > MAX_RETAINED_PAYLOAD_BYTES
    {
        return Err(malformed(
            "positive limits required; chunks and returned segments are capped at 64 MiB",
        ));
    }
    let action = if matches!(command, "import" | "import-ts") {
        let sensor = SensorId::parse(text(&values, "--sensor")?)
            .map_err(|_| malformed("invalid sensor ID"))?;
        let stream = StreamId::parse(text(&values, "--stream")?)
            .map_err(|_| malformed("invalid stream ID"))?;
        let receive: i128 = number(&values, "--receive-time-ns", None)?;
        if receive < 0 {
            return Err(malformed("receive time must be nonnegative"));
        }
        let mut request =
            FileIngestRequest::new(PathBuf::from(value(&values, "--input")?), sensor, stream)
                .with_receive_time(TimestampNs(receive));
        request.limits = FileIngestLimits {
            max_file_bytes: limits.max_source_bytes,
            chunk_bytes: limits.max_chunk_bytes,
            ..FileIngestLimits::standard()
        };
        if values.contains_key("--media-format") {
            request.format_hint = match text(&values, "--media-format")? {
                "auto" => None,
                "mjpeg" => Some(FileFormatHint::JpegStream),
                "avimjpeg" => Some(FileFormatHint::AviMjpeg),
                "annexb" => Some(FileFormatHint::AnnexB),
                "hevc" => Some(FileFormatHint::Hevc),
                "rtpplay" => Some(FileFormatHint::RtpPlay),
                "rtsp-transcript" => Some(FileFormatHint::RtspTranscript),
                "mp4avc" => Some(FileFormatHint::Mp4Avc),
                "mp4hevc" => Some(FileFormatHint::Mp4Hevc),
                "mkvavc" => Some(FileFormatHint::MkvAvc),
                "mkvhevc" => Some(FileFormatHint::MkvHevc),
                "flvavc" => Some(FileFormatHint::FlvAvc),
                _ => {
                    return Err(malformed(
                        "media format must be auto, mjpeg, avimjpeg, annexb, hevc, mp4avc, mp4hevc, mkvavc, mkvhevc, flvavc, rtpplay or rtsp-transcript",
                    ));
                }
            };
        }
        let rtp_keys = [
            "--rtp-generation",
            "--rtp-ssrc",
            "--rtp-payload-type",
            "--rtp-mode",
        ];
        let rtp_supplied = rtp_keys.iter().filter(|k| values.contains_key(**k)).count();
        if request.format_hint == Some(FileFormatHint::RtpPlay) {
            if rtp_supplied != rtp_keys.len() {
                return Err(malformed(
                    "rtpplay requires --rtp-generation, --rtp-ssrc, --rtp-payload-type and \
                     --rtp-mode; the stream binding is never guessed from the capture",
                ));
            }
            let generation: u64 = number(&values, "--rtp-generation", None)?;
            if generation == 0 {
                return Err(malformed("rtp generation must be at least 1"));
            }
            let payload_type: u8 = number(&values, "--rtp-payload-type", None)?;
            if !(96..=127).contains(&payload_type) {
                return Err(malformed("rtp payload type must be dynamic (96..127)"));
            }
            let mode = match text(&values, "--rtp-mode")? {
                "single-nal" => H264Mode::SingleNal,
                "non-interleaved" => H264Mode::NonInterleaved,
                _ => return Err(malformed("rtp mode must be single-nal or non-interleaved")),
            };
            let binding = RtpReplayConfig::owner_binding(
                &request.stream_id,
                generation,
                number(&values, "--rtp-ssrc", None)?,
                payload_type,
                mode,
            )
            .map_err(|_| malformed("rtp stream binding refused by the packet kernel"))?;
            request.rtp_binding = Some(binding);
        } else if rtp_supplied != 0 {
            return Err(malformed(
                "rtp binding options require --media-format rtpplay",
            ));
        }
        let hint_keys = [
            "--capture-start-ns",
            "--capture-uncertainty-ns",
            "--assumed-fps",
        ];
        let supplied = hint_keys
            .iter()
            .filter(|k| values.contains_key(**k))
            .count();
        if supplied != 0
            && matches!(
                request.format_hint,
                Some(FileFormatHint::RtpPlay | FileFormatHint::RtspTranscript)
            )
        {
            return Err(malformed(
                "recorded RTP/RTSP has no per-frame capture hint: its capture time stays unknown",
            ));
        }
        if supplied != 0 && supplied != hint_keys.len() {
            return Err(malformed(
                "capture start, uncertainty and assumed fps must be supplied together",
            ));
        }
        if supplied != 0 {
            let start: i128 = number(&values, "--capture-start-ns", None)?;
            if start < 0 || start > receive {
                return Err(malformed(
                    "capture start must lie between zero and receive time",
                ));
            }
            request.capture_hint = Some(
                CaptureHint::new(
                    TimestampNs(start),
                    number(&values, "--capture-uncertainty-ns", None)?,
                    number(&values, "--assumed-fps", None)?,
                )
                .map_err(|_| malformed("assumed fps must be finite and positive"))?,
            );
        }
        if command == "import-ts" {
            Action::ImportTs(Box::new(mpeg_ts::parse(request, &values)?))
        } else {
            Action::Import(Box::new(request))
        }
    } else if localization_replay::is_command(command) {
        Action::LocalizationReplay(localization_replay::parse(command, &values)?)
    } else {
        let identity = ContentDigest::parse(text(&values, "--import-id")?)
            .map_err(|_| malformed("invalid import digest"))?;
        if identity.algorithm() != fss_core::DigestAlgorithm::Sha256 {
            return Err(malformed("import ID must use SHA-256"));
        }
        match command {
            "inspect" => Action::Inspect(identity),
            "verify" => Action::Verify(identity),
            "extract" => Action::Extract {
                identity,
                segment: number(&values, "--segment", None)?,
                output: PathBuf::from(value(&values, "--output")?),
            },
            "select-movie" => Action::Movie(movie::parse(identity, &values)?),
            "select-matroska" => Action::Matroska(matroska::parse(identity, &values)?),
            "localize" => Action::Localize(Box::new(localize::parse(identity, limits, &values)?)),
            "localize-native" => {
                Action::NativeLocalize(Box::new(localize::parse_native(identity, limits, &values)?))
            }
            _ => Action::Media(media::parse(command, identity, limits, &values)?),
        }
    };
    Ok(Some(Options {
        root,
        site,
        principal,
        manifest_output: values.get("--manifest-out").map(PathBuf::from),
        limits,
        read_limits: source_read::parse_limits(&values)?,
        json,
        action,
    }))
}

fn write_new(path: &Path, bytes: &[u8], deployment_root: &Path, cx: &ReplayCx) -> RunResult<()> {
    cx.checkpoint("file_cli:export")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if fs::canonicalize(parent)?.starts_with(fs::canonicalize(deployment_root)?) {
        return Err(io::Error::other("exports must be outside the deployment").into());
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    // Existing destinations are never overwritten. On I/O failure, an incomplete destination
    // may remain for inspection; it is not imported into the evidence graph or reported complete.
    cx.checkpoint_post_commit("file_cli:export_complete");
    Ok(())
}

fn run(options: Options, out: &mut impl Write) -> RunResult<()> {
    if options.json {
        let mut buffer = Vec::new();
        run_inner(options, &mut buffer)?;
        let raw = String::from_utf8(buffer)?;
        let rendered = format_kv_as_json(&raw);
        writeln!(out, "{rendered}")?;
        return Ok(());
    }
    run_inner(options, out)
}

fn run_inner(options: Options, out: &mut impl Write) -> RunResult<()> {
    if let Action::NativeLocalize(action) = &options.action {
        return localize::run_native(action, &options, out);
    }
    if matches!(
        &options.action,
        Action::Inspect(_)
            | Action::Verify(_)
            | Action::Extract { .. }
            | Action::Movie(_)
            | Action::Matroska(_)
    ) {
        return source_read::run(&options, out);
    }
    if let Action::LocalizationReplay(action) = &options.action
        && action.is_read_only()
    {
        return localization_replay::read_only(
            action,
            options.limits,
            &options.root,
            &options.site,
            &options.principal,
            out,
        );
    }
    let importing = matches!(&options.action, Action::Import(_) | Action::ImportTs(_));
    if !importing {
        let layout = fs::symlink_metadata(options.root.join("LAYOUT"))?;
        if !layout.file_type().is_file() {
            return Err(io::Error::other("not an existing deployment layout").into());
        }
    }
    if let Ok(metadata) = fs::symlink_metadata(&options.root)
        && (metadata.file_type().is_symlink() || !metadata.file_type().is_dir())
    {
        return Err(io::Error::other("deployment root must be a directory, not a symlink").into());
    }
    // The local operator process is the trust boundary. The principal is an audit label, not
    // remote authentication. Codec work and pixel comparisons have separate explicit ceilings.
    // No network, trained-model or external-effect grants are issued.
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:file-cli".to_owned(),
        operation_id: OperationId::parse("operation:file-cli")?,
        principal: options.principal,
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(options.limits.max_source_bytes)
            .storage_operations(MAX_RETAINED_ENTRIES as u64)
            .build()?,
        privacy_scope: "privacy:local-authorized-files".to_owned(),
        retention_scope: "retention:existing-deployment-policy".to_owned(),
        anchor_universe: ContentDigest::sha256(options.site.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    let cx = ReplayCx::from_context_authority(&authority, options.root.clone())?;
    let result = (|| -> RunResult<()> {
        let mut deployment = ReferenceDeployment::open(&options.root, &options.site, &cx)?;
        let (identity, operation) = match &options.action {
            Action::ImportTs(action) => {
                return mpeg_ts::run(
                    action,
                    &mut deployment,
                    options.limits,
                    &options.root,
                    options.manifest_output.as_deref(),
                    &cx,
                    out,
                );
            }
            Action::Import(request) => {
                match FileIngestAdapter::ingest_file((**request).clone(), &cx, &mut deployment)? {
                    FileImport::Media(receipt) => {
                        (receipt.import_identity, receipt.outcome.as_str())
                    }
                    FileImport::RecordedRtp(receipt) => {
                        return report_rtp_import(
                            &receipt,
                            &deployment,
                            options.manifest_output.as_deref(),
                            &options.root,
                            &cx,
                            out,
                        );
                    }
                    FileImport::RtspTranscript(receipt) => {
                        return report_rtsp_transcript_import(
                            &receipt,
                            &deployment,
                            options.manifest_output.as_deref(),
                            &options.root,
                            &cx,
                            out,
                        );
                    }
                }
            }
            Action::Inspect(_)
            | Action::Verify(_)
            | Action::Extract { .. }
            | Action::Movie(_)
            | Action::Matroska(_)
            | Action::NativeLocalize(_) => {
                return Err("source reads require the immutable inspection path".into());
            }
            Action::Media(action) => (action.identity(), action.name()),
            Action::Localize(action) => (action.identity(), "localize"),
            Action::LocalizationReplay(action) => {
                return localization_replay::run(
                    action,
                    &mut deployment,
                    options.limits,
                    &options.root,
                    &cx,
                    out,
                );
            }
        };
        let retained = RetainedFileImport::open(&deployment, identity, options.limits, &cx)?;
        source_read::metadata(&deployment, &retained, identity, operation, out)?;
        let manifest = retained.manifest();
        match &options.action {
            Action::ImportTs(_) => {
                return Err("MPEG-TS imports require the verified transport path".into());
            }
            Action::Import(_) => {
                let verified = retained.verify_source(&deployment, options.limits, &cx)?;
                writeln!(out, "verified_source_sha256={verified}")?;
            }
            Action::Inspect(_)
            | Action::Verify(_)
            | Action::Extract { .. }
            | Action::Movie(_)
            | Action::Matroska(_)
            | Action::NativeLocalize(_) => {
                return Err("source reads require the immutable inspection path".into());
            }
            Action::Media(action) => {
                media::run(action, &retained, &mut deployment, &options.root, &cx, out)?
            }
            Action::Localize(action) => {
                localize::run(action, &retained, &mut deployment, &options.root, &cx, out)?
            }
            Action::LocalizationReplay(_) => {}
        }
        if let Some(path) = &options.manifest_output {
            write_new(path, &manifest.canonical_bytes(), &options.root, &cx)?;
            writeln!(out, "canonical_manifest_written=true")?;
        }
        Ok(())
    })();
    cx.drain_and_finalize();
    result
}

/// Prints a recorded-RTP import after re-reading and re-verifying all of it (original chunks,
/// packet-kernel replay, every NAL derivative, access-unit source envelope and capsule object).
fn report_rtp_import(
    receipt: &RtpFileImportReceipt,
    deployment: &ReferenceDeployment,
    report_output: Option<&Path>,
    deployment_root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    let verified = load_rtp_import(receipt, cx, deployment)?;
    let report = verified.report();
    writeln!(out, "operation=rtp_import")?;
    writeln!(out, "media_format=rtpplay")?;
    writeln!(out, "import_root={}", receipt.root())?;
    writeln!(out, "import_slot={}", receipt.slot().as_str())?;
    writeln!(
        out,
        "authority_sequence={}",
        receipt.anchor().commit_sequence
    )?;
    writeln!(out, "input_sha256={}", report.input_digest())?;
    writeln!(out, "input_bytes={}", report.input_bytes())?;
    writeln!(out, "record_count={}", report.records().len())?;
    writeln!(out, "nal_count={}", report.nals().len())?;
    let units = report.access_units();
    writeln!(out, "access_unit_count={}", units.len())?;
    writeln!(out, "capsule_count={}", units.len())?;
    let gapped = units.iter().filter(|u| u.capsule.gap_before).count();
    writeln!(out, "gap_before_capsules={gapped}")?;
    let mut generations: Vec<u64> = report.records().iter().map(|r| r.generation).collect();
    generations.dedup();
    writeln!(out, "stream_generations={}", generations.len())?;
    let stats = report.stats();
    writeln!(out, "sequence_missing={}", stats.missing)?;
    let end = match report.end() {
        ImportEnd::Ended => "ended",
        ImportEnd::FramingRefused(_) => "framing_refused",
    };
    writeln!(out, "container_end={end}")?;
    writeln!(out, "retired_fragment={}", report.final_discard().is_some())?;
    rtp_fragments::write_report(report, None, out)?;
    for (index, unit) in units.iter().enumerate() {
        writeln!(
            out,
            "access_unit={index} capsule={} nals={} generation={} end={} gap_before={} source_sha256={}",
            unit.capsule.capsule_id.as_str(),
            unit.nals.len(),
            unit.generation,
            unit.end.as_str(),
            unit.capsule.gap_before,
            unit.capsule.source_digest
        )?;
    }
    writeln!(out, "clock_basis=estimated")?;
    writeln!(out, "capture_time_class=unknown")?;
    writeln!(out, "decoded_frames=0")?;
    writeln!(out, "absence_certifiable=false")?;
    writeln!(
        out,
        "verified_source_sha256={}",
        ContentDigest::sha256(verified.source())
    )?;
    if let Some(path) = report_output {
        write_new(path, receipt.report_bytes(), deployment_root, cx)?;
        writeln!(out, "canonical_report_written=true")?;
    }
    Ok(())
}

/// Prints a recorded RTSP transcript import after re-reading and re-verifying the published RTP
/// archive, along with the RTSP state trace, SDP/RTCP summary, SR presence, RTCP findings,
/// acquisition history, and continuity verdict.
fn report_rtsp_transcript_import(
    receipt: &RtspTranscriptReceipt,
    deployment: &ReferenceDeployment,
    report_output: Option<&Path>,
    deployment_root: &Path,
    cx: &ReplayCx,
    out: &mut impl Write,
) -> RunResult<()> {
    let verified = load_rtp_import(&receipt.rtp_receipt, cx, deployment)?;
    let report = verified.report();
    let session = &receipt.session;
    writeln!(out, "operation=rtsp_transcript_import")?;
    writeln!(out, "media_format=rtsp-transcript")?;
    writeln!(out, "format=rtsp-transcript")?;
    writeln!(out, "input_sha256={}", receipt.transcript_sha256)?;
    writeln!(out, "input_bytes={}", receipt.transcript_bytes)?;
    writeln!(out, "rtp_stream_sha256={}", report.input_digest())?;
    writeln!(out, "rtp_stream_bytes={}", report.input_bytes())?;
    writeln!(out, "import_root={}", receipt.rtp_receipt.root())?;
    writeln!(out, "import_slot={}", receipt.rtp_receipt.slot().as_str())?;
    writeln!(
        out,
        "authority_sequence={}",
        receipt.rtp_receipt.anchor().commit_sequence
    )?;
    let state_trace = session
        .state_trace
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",");
    writeln!(out, "rtsp_state_trace={state_trace}")?;
    writeln!(
        out,
        "rtsp_terminal_state={}",
        session.terminal_state.as_str()
    )?;
    match session.session_timeout_seconds {
        Some(secs) => writeln!(out, "rtsp_session_timeout_seconds={secs}")?,
        None => writeln!(out, "rtsp_session_timeout_seconds=none")?,
    }
    writeln!(
        out,
        "rtsp_keepalive_obligation={}",
        session.keepalive_obligation
    )?;
    writeln!(
        out,
        "rtsp_keepalive_requests={}",
        session.keepalive_requests
    )?;
    writeln!(out, "rtsp_keepalive_acked={}", session.keepalive_acked)?;
    writeln!(out, "rtsp_sdp_codec={}", session.sdp.codec)?;
    writeln!(out, "rtsp_sdp_payload_type={}", session.sdp.payload_type)?;
    writeln!(out, "rtsp_sdp_clock_rate_hz={}", session.sdp.clock_rate_hz)?;
    writeln!(
        out,
        "rtsp_sdp_packetization_mode={}",
        session.sdp.packetization_mode
    )?;
    writeln!(out, "rtsp_sdp_has_sps={}", session.sdp.has_sps)?;
    writeln!(out, "rtsp_sdp_has_pps={}", session.sdp.has_pps)?;
    writeln!(out, "rtsp_rtp_channel={}", session.rtp_channel)?;
    writeln!(out, "rtsp_rtcp_channel={}", session.rtcp_channel)?;
    writeln!(out, "rtsp_ssrc={:08x}", session.ssrc)?;
    writeln!(out, "rtsp_rtcp_mode={}", rtcp_mode_str(session.rtcp_mode))?;
    writeln!(out, "rtsp_rtcp_packet_count={}", session.rtcp_packet_count)?;
    writeln!(out, "rtsp_sr_count={}", session.sr_count)?;
    writeln!(out, "rtsp_sr_present={}", session.sr_present)?;
    writeln!(out, "rtsp_sr_clock_bound={}", session.sr_clock_bound)?;
    writeln!(
        out,
        "rtsp_rtcp_finding_count={}",
        session.rtcp_findings.len()
    )?;
    for (idx, finding) in session.rtcp_findings.iter().enumerate() {
        writeln!(
            out,
            "rtsp_rtcp_finding={idx} kind={} span={}..{} offset_ms={}",
            finding.kind, finding.byte_span.start, finding.byte_span.end, finding.offset_ms
        )?;
    }
    writeln!(out, "rtp_packet_count={}", session.rtp_packet_count)?;
    writeln!(out, "record_count={}", report.records().len())?;
    writeln!(out, "nal_count={}", report.nals().len())?;
    let units = report.access_units();
    writeln!(out, "access_unit_count={}", units.len())?;
    writeln!(out, "capsule_count={}", units.len())?;
    let gapped = units.iter().filter(|u| u.capsule.gap_before).count();
    writeln!(out, "gap_before_capsules={gapped}")?;
    let mut generations: Vec<u64> = report.records().iter().map(|r| r.generation).collect();
    generations.dedup();
    writeln!(out, "stream_generations={}", generations.len())?;
    writeln!(out, "sequence_missing={}", report.stats().missing)?;
    let acq_kinds = receipt.continuity.kinds();
    let acq_states = acq_kinds
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let acq_terminal = acq_kinds.last().map_or("none", |k| k.as_str());
    writeln!(out, "acquisition_states={acq_states}")?;
    writeln!(out, "acquisition_terminal={acq_terminal}")?;
    writeln!(out, "continuity={}", receipt.continuity_verdict)?;
    writeln!(
        out,
        "continuity_verified_windows={}",
        receipt.verified_windows
    )?;
    writeln!(
        out,
        "continuity_degraded_windows={}",
        receipt.degraded_windows
    )?;
    match receipt.continuity_witness_digest {
        Some(digest) => writeln!(out, "continuity_witness_digest={digest}")?,
        None => writeln!(out, "continuity_witness_digest=none")?,
    }
    writeln!(out, "first_frame_verified={}", receipt.first_frame_verified)?;
    for (index, unit) in units.iter().enumerate() {
        writeln!(
            out,
            "access_unit={index} capsule={} nals={} generation={} end={} gap_before={} source_sha256={}",
            unit.capsule.capsule_id.as_str(),
            unit.nals.len(),
            unit.generation,
            unit.end.as_str(),
            unit.capsule.gap_before,
            unit.capsule.source_digest
        )?;
    }
    writeln!(out, "clock_basis=estimated")?;
    writeln!(out, "capture_time_class=unknown")?;
    writeln!(out, "decoded_frames=0")?;
    writeln!(out, "absence_certifiable={}", receipt.absence_certifiable)?;
    writeln!(
        out,
        "verified_source_sha256={}",
        ContentDigest::sha256(verified.source())
    )?;
    writeln!(
        out,
        "verified_transcript_sha256={}",
        receipt.transcript_sha256
    )?;
    if let Some(path) = report_output {
        write_new(
            path,
            receipt.rtp_receipt.report_bytes(),
            deployment_root,
            cx,
        )?;
        writeln!(out, "canonical_report_written=true")?;
    }
    Ok(())
}

pub(crate) fn main() -> ExitCode {
    let mut input = std::env::args_os().skip(1);
    let first = input.next();
    if first.as_deref() == Some(OsStr::new("query-replay-utc")) {
        let args: Vec<_> = input.take(replay_time::MAX_ARGUMENTS + 1).collect();
        return replay_time::dispatch(&args);
    }
    let args: Vec<OsString> = first.into_iter().chain(input).collect();
    if let Some(help) = subcommand_help(&args) {
        return match io::stdout().lock().write_all(help.as_bytes()) {
            Ok(()) => ExitCode::from(ExitIdentity::SUCCESS.code),
            Err(_) => ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code),
        };
    }
    match parse(&args) {
        Ok(None) => match io::stdout().lock().write_all(HELP.as_bytes()) {
            Ok(()) => ExitCode::from(ExitIdentity::SUCCESS.code),
            Err(_) => ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code),
        },
        Ok(Some(options)) => {
            let json = options.json;
            let mut stdout = io::stdout().lock();
            match run(options, &mut stdout) {
                Ok(()) => ExitCode::from(ExitIdentity::SUCCESS.code),
                Err(error)
                    if matches!(
                        error.downcast_ref::<fss_reference::ReferenceError>(),
                        Some(fss_reference::ReferenceError::NativeDeploymentLayout)
                    ) =>
                {
                    if json {
                        let _ =
                            writeln!(stdout, "{}", fss_cli::diagnostic::recorded_layout_refusal());
                    } else {
                        eprintln!("{ERR_CLI_RUNTIME_FAILURE}: {error}");
                        eprintln!(
                            "refusal_id={}",
                            fss_reference::ReferenceError::ERR_INGEST_RECORDED_LAYOUT
                        );
                    }
                    ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
                }
                Err(error) => {
                    eprintln!("{ERR_CLI_RUNTIME_FAILURE}: {error}");
                    if let Some(refusal) = error
                        .downcast_ref::<fss_reference::ingest::mpeg_ts_import::MpegTsImportError>(
                    ) {
                        eprintln!("refusal_id={}", refusal.stable_id());
                    }
                    if let Some(refusal) = error.downcast_ref::<fss_reference::ingest::twin_localization::RecordedLocalizationError>() {
                        eprintln!("refusal_id={}", refusal.stable_id());
                    }
                    if let Some(refusal) = error.downcast_ref::<fss_reference::ingest::recorded_decode::RecordedDecodeError>() {
                    eprintln!("refusal_id={}", refusal.stable_id());
                }
                    if let Some(refusal) = error
                        .downcast_ref::<fss_reference::ingest::privacy_mask::PrivacyMaskError>(
                    ) {
                        eprintln!("refusal_id={}", refusal.stable_id());
                    }
                    if let Some(refusal) = error
                        .downcast_ref::<fss_reference::ingest::FileIngestError>()
                        .and_then(|e| e.stable_id())
                    {
                        eprintln!("refusal_id={refusal}");
                    }
                    if let Some(fss_reference::ingest::FileIngestError::RtpBindingRequired {}) =
                        error.downcast_ref::<fss_reference::ingest::FileIngestError>()
                    {
                        eprintln!("refusal=rtp_binding_required");
                    }
                    eprintln!(
                        "Completed imports and decoded frames are not rolled back by later analysis/export failure. An incomplete export may remain."
                    );
                    ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
                }
            }
        }
        Err((code, reason)) => {
            eprintln!("{code}: {reason}; use fss-file help");
            ExitCode::from(ExitIdentity::MALFORMED_VALUE.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Vec<OsString> {
        [
            "import",
            "--root",
            "/unused",
            "--site",
            "site:test",
            "--input",
            "camera.h264",
            "--sensor",
            "sensor:test",
            "--stream",
            "stream:test",
            "--receive-time-ns",
            "1000000000",
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn strict_arguments_require_explicit_time_and_reject_silent_options() {
        assert!(parse(&args(&[])).is_ok());
        for extra in [
            vec!["--unknown", "x"],
            vec!["--site", "site:other"],
            vec!["--chunk-bytes", "0"],
            vec!["--max-segment-bytes", "67108865"],
            vec!["--capture-start-ns", "0"],
            vec!["--media-format", "rtpplay"],
            vec!["--media-format", "rtpplay", "--rtp-ssrc", "7"],
            vec!["--rtp-generation", "1"],
            vec![
                "--media-format",
                "rtpplay",
                "--rtp-generation",
                "0",
                "--rtp-ssrc",
                "7",
                "--rtp-payload-type",
                "96",
                "--rtp-mode",
                "non-interleaved",
            ],
            vec![
                "--media-format",
                "rtpplay",
                "--rtp-generation",
                "1",
                "--rtp-ssrc",
                "7",
                "--rtp-payload-type",
                "96",
                "--rtp-mode",
                "guess",
            ],
        ] {
            assert!(parse(&args(&extra)).is_err());
        }
        assert!(
            parse(&args(&[
                "--media-format",
                "rtpplay",
                "--rtp-generation",
                "1",
                "--rtp-ssrc",
                "7",
                "--rtp-payload-type",
                "96",
                "--rtp-mode",
                "non-interleaved",
            ]))
            .is_ok()
        );
        assert!(parse(&args(&["--media-format", "rtsp-transcript"])).is_ok());
        assert!(
            parse(&args(&[
                "--media-format",
                "rtsp-transcript",
                "--capture-start-ns",
                "0",
                "--capture-uncertainty-ns",
                "1000",
                "--assumed-fps",
                "30",
            ]))
            .is_err()
        );
        let mut missing_time = args(&[]);
        missing_time.truncate(missing_time.len() - 2);
        assert!(parse(&missing_time).is_err());
    }

    #[test]
    fn explicit_capture_assumptions_require_all_parameters() {
        assert!(
            parse(&args(&[
                "--capture-start-ns",
                "0",
                "--capture-uncertainty-ns",
                "1000",
                "--assumed-fps",
                "30"
            ]))
            .is_ok()
        );
        assert!(
            parse(&args(&[
                "--capture-start-ns",
                "0",
                "--capture-uncertainty-ns",
                "1000",
                "--assumed-fps",
                "NaN"
            ]))
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn native_source_paths_are_not_forced_through_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let mut argv = args(&[]);
        argv[6] = OsString::from_vec(b"camera-\xff.h264".to_vec());
        assert!(parse(&argv).is_ok());
    }

    fn media_args(command: &str, extra: &[&str]) -> Vec<OsString> {
        let identity = ContentDigest::sha256(b"parser-only import").to_text();
        [
            command,
            "--root",
            "/unused",
            "--site",
            "site:test",
            "--import-id",
            &identity,
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .map(OsString::from)
        .collect()
    }
    #[test]
    fn movie_selection_requires_an_explicit_half_open_interval_and_bounded_work() {
        let valid = ["--start-movie-tick", "1000", "--end-movie-tick", "2000"];
        assert!(matches!(
            parse(&media_args("select-movie", &valid)),
            Ok(Some(Options {
                action: Action::Movie(_),
                ..
            }))
        ));
        for extra in [
            vec!["--start-movie-tick", "0"],
            vec!["--start-movie-tick", "7", "--end-movie-tick", "7"],
            vec!["--start-movie-tick", "8", "--end-movie-tick", "7"],
            vec!["--start-movie-tick", "-1", "--end-movie-tick", "7"],
            vec!["--start-movie-tick", "0.5", "--end-movie-tick", "7"],
        ] {
            assert!(parse(&media_args("select-movie", &extra)).is_err());
        }
        for key in [
            "--selection-work-units",
            "--max-selection-rows",
            "--max-decode-samples",
            "--max-decode-bytes",
            "--max-annex-b-bytes",
            "--max-origin-read-bytes",
        ] {
            for bad in ["0", "18446744073709551615"] {
                let mut extra = valid.to_vec();
                extra.extend([key, bad]);
                assert!(parse(&media_args("select-movie", &extra)).is_err());
            }
        }
        for key in ["--output", "--interpretation", "--segment", "--from-ns"] {
            let mut extra = valid.to_vec();
            extra.extend([key, "1"]);
            assert!(parse(&media_args("select-movie", &extra)).is_err());
        }
        assert!(parse(&media_args("inspect", &valid)).is_err());
    }
    #[test]
    fn movie_export_requires_destination_and_separate_bounded_decode_options()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = [
            "--start-movie-tick",
            "400",
            "--end-movie-tick",
            "800",
            "--interpretation",
            "ycbcr",
            "--output",
            "/unused-output.pgm",
        ];
        let parsed = parse(&media_args("export-movie", &valid))
            .map_err(|(code, msg)| format!("{code}: {msg}"))?
            .ok_or("export-movie options")?;
        assert!(
            matches!(parsed.action, Action::Media(ref action) if action.name() == "export-movie")
        );
        assert!(parse(&media_args("export-movie", &valid[..6])).is_err());
        for (key, bad) in [
            ("--max-decode-samples", "1025"),
            ("--max-cached-luma-bytes", "0"),
            ("--max-cached-luma-bytes", "268435457"),
            ("--max-decode-read-bytes", "0"),
            ("--max-decode-read-bytes", "4294967297"),
            ("--max-origin-read-bytes", "0"),
            ("--max-origin-read-bytes", "18446744073709551615"),
            ("--segment", "0"),
            ("--segment-count", "1"),
            ("--receipt-out", "/unused-receipt"),
            ("--manifest-out", "/unused-manifest"),
            ("--output-window-ns", "0:1"),
            ("--output-clock-basis", "estimated"),
        ] {
            let mut extra = valid.to_vec();
            extra.extend([key, bad]);
            assert!(parse(&media_args("export-movie", &extra)).is_err(), "{key}");
        }
        let mut gray = valid;
        gray[5] = "gray";
        assert!(parse(&media_args("export-movie", &gray)).is_err());
        let mut matroska = valid.to_vec();
        matroska.extend(["--output-format", "gray-mkv"]);
        assert!(parse(&media_args("export-movie", &matroska)).is_err());
        matroska.extend(["--output-rate", "30000/1001"]);
        assert!(parse(&media_args("export-movie", &matroska)).is_ok());
        let mut source_timed = valid.to_vec();
        source_timed.extend(["--output-format", "gray-mkv", "--output-timing", "movie"]);
        assert!(parse(&media_args("export-movie", &source_timed)).is_ok());
        source_timed.extend(["--output-rate", "30/1"]);
        assert!(parse(&media_args("export-movie", &source_timed)).is_err());
        for mode in ["movie", "uniform", "capture"] {
            let mut pgm = valid.to_vec();
            pgm.extend(["--output-timing", mode]);
            assert!(parse(&media_args("export-movie", &pgm)).is_err());
        }
        Ok(())
    }

    #[test]
    fn decode_commands_require_explicit_interpretation_and_bound_every_axis() {
        for command in ["decode", "read-decoded", "verify-decoded"] {
            assert!(
                parse(&media_args(
                    command,
                    &["--segment", "0", "--interpretation", "gray"]
                ))
                .is_ok()
            );
            assert!(parse(&media_args(command, &["--segment", "0"])).is_err());
            assert!(
                parse(&media_args(
                    command,
                    &["--segment", "0", "--interpretation", "guess"]
                ))
                .is_err()
            );
            assert!(
                parse(&media_args(
                    command,
                    &[
                        "--segment",
                        "0",
                        "--interpretation",
                        "gray",
                        "--max-pixels",
                        "4194305"
                    ]
                ))
                .is_err()
            );
        }
        assert!(
            parse(&media_args(
                "read-decoded",
                &[
                    "--segment",
                    "0",
                    "--interpretation",
                    "gray",
                    "--work-units",
                    "10"
                ]
            ))
            .is_err()
        );
    }
    #[test]
    fn jpeg_ranges_are_bounded_on_every_frame_command_and_refuse_single_receipt_output() {
        for command in ["decode", "read-decoded", "verify-decoded"] {
            let base = ["--segment", "0", "--interpretation", "gray"];
            for count in ["1", "2", "1024"] {
                let mut arguments = base.to_vec();
                arguments.extend(["--segment-count", count]);
                assert!(parse(&media_args(command, &arguments)).is_ok());
            }
            for count in ["0", "1025", "18446744073709551615"] {
                let mut arguments = base.to_vec();
                arguments.extend(["--segment-count", count]);
                assert!(parse(&media_args(command, &arguments)).is_err());
            }
            assert!(
                parse(&media_args(
                    command,
                    &[
                        "--segment",
                        "18446744073709551615",
                        "--interpretation",
                        "gray",
                        "--segment-count",
                        "2",
                    ]
                ))
                .is_err()
            );
            let mut arguments = base.to_vec();
            arguments.extend(["--segment-count", "2", "--receipt-out", "ambiguous.receipt"]);
            assert!(parse(&media_args(command, &arguments)).is_err());
            let mut arguments = base.to_vec();
            arguments.extend([
                "--segment-count",
                "2",
                "--output",
                "range.pgm",
                "--max-output-bytes",
                "1",
            ]);
            assert!(parse(&media_args(command, &arguments)).is_ok());
        }
        for command in ["inspect", "verify", "extract", "motion", "select-movie"] {
            assert!(parse(&media_args(command, &["--segment-count", "2"])).is_err());
        }
    }
    #[test]
    fn motion_requires_bounded_range_thresholds_and_explicit_report() {
        let valid = [
            "--start-segment",
            "0",
            "--frame-count",
            "2",
            "--interpretation",
            "gray",
            "--pixel-delta",
            "16",
            "--minimum-changed-pixels",
            "4",
            "--report-out",
            "report.json",
        ];
        assert!(parse(&media_args("motion", &valid)).is_ok());
        for (index, value) in [(3, "0"), (3, "129"), (7, "0"), (9, "0")] {
            let mut invalid = valid;
            invalid[index] = value;
            assert!(parse(&media_args("motion", &invalid)).is_err());
        }
        assert!(parse(&media_args("motion", &valid[..10])).is_err());
        let mut bad = valid.to_vec();
        bad.extend(["--minimum-changed-ppm", "1000001"]);
        assert!(parse(&media_args("motion", &bad)).is_err());
    }

    #[test]
    fn mjpeg_export_options_are_explicit_bounded_and_command_scoped() {
        let base = [
            "--segment",
            "0",
            "--interpretation",
            "gray",
            "--output",
            "frames.mjpeg",
        ];
        for command in ["decode", "read-decoded", "verify-decoded"] {
            for quality in ["1", "85", "100"] {
                let mut args = base.to_vec();
                args.extend([
                    "--output-format",
                    "mjpeg",
                    "--jpeg-quality",
                    quality,
                    "--encode-work-units",
                    "0",
                    "--max-output-bytes",
                    "1",
                ]);
                assert!(parse(&media_args(command, &args)).is_ok());
            }
            for extra in [
                vec!["--output-format", "jpeg"],
                vec!["--output-format", "mjpeg", "--jpeg-quality", "0"],
                vec!["--output-format", "mjpeg", "--jpeg-quality", "101"],
                vec!["--output-format", "mjpeg", "--jpeg-quality", "256"],
                vec![
                    "--output-format",
                    "mjpeg",
                    "--encode-work-units",
                    "18446744073709551616",
                ],
                vec!["--output-format", "mjpeg", "--max-output-bytes", "0"],
                vec![
                    "--output-format",
                    "mjpeg",
                    "--max-output-bytes",
                    "268435457",
                ],
                vec!["--jpeg-quality", "85"],
                vec!["--encode-work-units", "1000"],
                vec!["--output-format", "pgm", "--jpeg-quality", "85"],
            ] {
                let mut args = base.to_vec();
                args.extend(extra);
                assert!(parse(&media_args(command, &args)).is_err());
            }
            assert!(
                parse(&media_args(
                    command,
                    &[
                        "--segment",
                        "0",
                        "--interpretation",
                        "gray",
                        "--output-format",
                        "mjpeg",
                    ]
                ))
                .is_err()
            );
        }
        for command in ["inspect", "verify", "extract", "motion", "select-movie"] {
            assert!(parse(&media_args(command, &["--output-format", "mjpeg"])).is_err());
        }
    }

    #[test]
    fn output_windows_require_paired_clock_and_output_and_exact_signed_bounds() {
        let base = [
            "--segment",
            "0",
            "--interpretation",
            "gray",
            "--output",
            "selected.pgm",
        ];
        for command in ["decode", "read-decoded", "verify-decoded"] {
            for interval in ["0:1", "-20:-10", "100000000:200000000"] {
                let mut args = base.to_vec();
                args.extend([
                    "--output-window-ns",
                    interval,
                    "--output-clock-basis",
                    "estimated",
                ]);
                assert!(parse(&media_args(command, &args)).is_ok());
            }
            for interval in [
                "",
                "1",
                "1:1",
                "2:1",
                "1:2:3",
                "+1:2",
                "1.0:2",
                " 1:2",
                "0:170141183460469231731687303715884105728",
                "-170141183460469231731687303715884105728:170141183460469231731687303715884105727",
            ] {
                let mut args = base.to_vec();
                args.extend([
                    "--output-window-ns",
                    interval,
                    "--output-clock-basis",
                    "estimated",
                ]);
                assert!(parse(&media_args(command, &args)).is_err());
            }
            for extra in [
                vec!["--output-window-ns", "0:1"],
                vec!["--output-clock-basis", "estimated"],
                vec!["--output-window-ns", "0:1", "--output-clock-basis", "utc"],
            ] {
                let mut args = base.to_vec();
                args.extend(extra);
                assert!(parse(&media_args(command, &args)).is_err());
            }
            assert!(
                parse(&media_args(
                    command,
                    &[
                        "--segment",
                        "0",
                        "--interpretation",
                        "gray",
                        "--output-window-ns",
                        "0:1",
                        "--output-clock-basis",
                        "estimated",
                    ]
                ))
                .is_err()
            );
        }
        for command in ["inspect", "verify", "extract", "motion", "select-movie"] {
            assert!(
                parse(&media_args(
                    command,
                    &[
                        "--output-window-ns",
                        "0:1",
                        "--output-clock-basis",
                        "estimated",
                    ]
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn lossless_matroska_requires_explicit_bounded_presentation_rate() {
        for command in ["decode", "read-decoded", "verify-decoded"] {
            let base = [
                "--segment",
                "0",
                "--interpretation",
                "gray",
                "--output",
                "clip.mkv",
            ];
            for rate in [
                "1/1",
                "30/1",
                "30000/1001",
                "1000000/1",
                "1/1000000",
                "20/2",
            ] {
                let mut arguments = base.to_vec();
                arguments.extend([
                    "--output-format",
                    "gray-mkv",
                    "--output-rate",
                    rate,
                    "--max-output-bytes",
                    "1",
                ]);
                assert!(parse(&media_args(command, &arguments)).is_ok(), "{rate}");
            }
            for rate in [
                "",
                "30",
                "0/1",
                "1/0",
                "1/1/1",
                "+1/1",
                "-1/1",
                "1.0/1",
                " 1/1",
                "1000001/1",
                "1/1000001",
                "4294967296/1",
                "0000000000000001/1",
            ] {
                let mut arguments = base.to_vec();
                arguments.extend(["--output-format", "gray-mkv", "--output-rate", rate]);
                assert!(parse(&media_args(command, &arguments)).is_err(), "{rate}");
            }
            for extra in [
                vec!["--output-format", "gray-mkv"],
                vec!["--output-rate", "30/1"],
                vec!["--output-format", "pgm", "--output-rate", "30/1"],
                vec!["--output-format", "mjpeg", "--output-rate", "30/1"],
                vec![
                    "--output-format",
                    "gray-mkv",
                    "--output-rate",
                    "30/1",
                    "--jpeg-quality",
                    "85",
                ],
                vec![
                    "--output-format",
                    "gray-mkv",
                    "--output-rate",
                    "30/1",
                    "--encode-work-units",
                    "1",
                ],
            ] {
                let mut arguments = base.to_vec();
                arguments.extend(extra);
                assert!(parse(&media_args(command, &arguments)).is_err());
            }
            assert!(
                parse(&media_args(
                    command,
                    &[
                        "--segment",
                        "0",
                        "--interpretation",
                        "gray",
                        "--output-format",
                        "gray-mkv",
                        "--output-rate",
                        "30/1",
                    ]
                ))
                .is_err()
            );
        }
        for command in ["inspect", "verify", "extract", "motion", "select-movie"] {
            assert!(
                parse(&media_args(
                    command,
                    &["--output-format", "gray-mkv", "--output-rate", "30/1",]
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn subcommand_help_and_json_flag_work_cleanly() {
        for sub in [
            "import",
            "import-ts",
            "inspect",
            "verify",
            "extract",
            "decode",
            "read-decoded",
            "verify-decoded",
            "motion",
        ] {
            let help_args = [OsString::from(sub), OsString::from("--help")];
            assert!(subcommand_help(&help_args).is_some(), "help for {sub}");
            assert!(matches!(parse(&help_args), Ok(None)));
        }
        let parsed = parse(&args(&["--json"]))
            .expect("import --json parses")
            .expect("options");
        assert!(parsed.json);
        assert!(parse(&args(&["--json", "--json"])).is_err());

        let json = format_kv_as_json(
            "operation=created\nimport_identity=sha256:1111\ninput_bytes=256\nabsence_certifiable=false\n",
        );
        let doc = fss_cli::json_input::parse(&json).expect("valid JSON");
        let obj = doc.object().expect("JSON object");
        assert_eq!(
            obj.get("schema").and_then(fss_cli::json_input::Value::text),
            Some("fss.file_cli.v1")
        );
        assert_eq!(
            obj.get("operation")
                .and_then(fss_cli::json_input::Value::text),
            Some("created")
        );
        assert_eq!(
            obj.get("input_bytes")
                .and_then(fss_cli::json_input::Value::integer),
            Some(256)
        );
        assert_eq!(
            obj.get("absence_certifiable")
                .and_then(fss_cli::json_input::Value::boolean),
            Some(false)
        );
    }
}
