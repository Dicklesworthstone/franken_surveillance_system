#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Owner-approved, source-preserving import of an exact native RTSP recording window or complete catalog.

use std::io::{self, Write};
use std::process::ExitCode;

use fss_cli::ExitIdentity;

#[path = "fss-import-rtsp/batch.rs"]
mod batch;
#[path = "fss-import-rtsp/driver.rs"]
mod driver;
#[path = "fss-import-rtsp/jpeg.rs"]
mod jpeg;
#[path = "fss-import-rtsp/plan.rs"]
mod plan;
#[path = "fss-import-rtsp/query.rs"]
mod query;
#[path = "fss-import-rtsp/query_utc.rs"]
mod query_utc;
#[path = "fss-import-rtsp/replay.rs"]
mod replay;

use plan::{MAX_ARGUMENTS, Options};

const HELP: &str = "fss-import-rtsp --archive EXISTING_ABSOLUTE_ARCHIVE --root ABSOLUTE_DEPLOYMENT --site SITE\n\
  --codec avc|hevc\n\
  Select a window: --window-slot SLOT --window-root sha256:HEX\n\
  Or a whole catalog: --catalog-slot SLOT --catalog-root sha256:HEX\n\
  Or exact whole pages: --catalog-pages SLOT@sha256:HEX,SLOT@sha256:HEX [--max-pages 64]\n\
  Both catalog selections: --decode-clock sha256:HEX --time-scale N [--max-windows 64]\n\
  Optional catalog timeline: --decode-gaps reject|preserve (default reject).\n\
  --sensor-id ID --stream-id ID --generation N --anchor sha256:HEX --receive-clock sha256:HEX\n\
  --receive-time-ns N --owner-authorized yes --read-originals yes --retain-originals yes\n\
  [--approve sha256:PLAN] [--principal ID]\n\
  Optional timing: --capture-start-ns N --capture-uncertainty-ns N (both required).\n\
  MP4 presentation timestamps determine frame offsets. Capture origin is an operator assumption;\n\
  RTP ticks and receive clocks do not establish a capture origin.\n\
  Bounds: --max-frames 256 --max-original-bytes 33554432 --max-media-bytes 33554432\n\
          --max-work 1000000000000 --timeout-ms 30000.\n\
  Catalog bounds cover the entire selection: 64 windows, 16384 frames, 134217728 original\n\
  bytes and 67108864 reconstructed media bytes. Page lists admit at most 64 complete pages\n\
  in exact decode order. Duplicate, oversized, overlapping or reconfigured selections refuse.\n\
  Gaps refuse by default. Explicit preserve uses a separately approved native profile: original\n\
  timestamps and every decode gap survive import, cold replay and movie review. Gap boundaries\n\
  remain source discontinuities; no camera continuity or physical absence is certified.\n\
  Without --approve: exact plan preview without filesystem, clock or network I/O.\n\
  Approved execution verifies the original RTP-to-NAL-to-MP4 mapping and retains the\n\
  original recording root, RTP source pack, index, initialization and media fragment.\n\
  Catalog imports additionally retain the catalog and every original native window. Identical\n\
  initialization bytes form one MP4; the default profile requires adjacent decode intervals.\n\
  Native decode, motion, watch and corroboration consume the returned retained import identity.\n\
  Exact retries reconcile completed or partial imports; they still require the selected archive.\n\
  Destination analysis needs only retained destination custody after the import completes.\n\
  Current destination sensor privacy masks apply when decoding. Originals remain local unencrypted.\n\
  Source and destination must be distinct, non-nested stores. No network connection is opened.\n\
  Opening the archive uses its exclusive publisher lock and can complete publication recovery.\n\
  The timeout is cooperative at custody boundaries; one bounded native verifier is not preempted.\n\
  Acquire only queried windows: fss-import-rtsp query --help.\n\
  Acquire conditional UTC candidates: fss-import-rtsp query-utc --help.\n\
  Import independent epochs together: fss-import-rtsp batch --help.\n\
  Import retained RTP/JPEG originals: fss-import-rtsp jpeg --help.\n\
  Preserve complete recorder replay provenance: fss-import-rtsp replay --help.\n";

fn emit(text: &str) -> io::Result<()> {
    // A full 64-page plan includes every exact slot/root plus bounded paths and JSON escaping.
    emit_bounded(text, 64 * 1024)
}

fn emit_bounded(text: &str, maximum: usize) -> io::Result<()> {
    if text.len() > maximum {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut out = io::stdout().lock();
    for mut bytes in [text.as_bytes(), b"\n".as_slice()] {
        let mut interrupted = 0;
        while !bytes.is_empty() {
            let chunk = &bytes[..bytes.len().min(4096)];
            match out.write(chunk) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) if n <= chunk.len() => {
                    bytes = &bytes[n..];
                    interrupted = 0;
                }
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 7 => {
                    interrupted += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }
    out.flush()
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .take(
            MAX_ARGUMENTS
                .max(jpeg::MAX_ARGUMENTS)
                .max(query::MAX_ARGUMENTS)
                .max(query_utc::MAX_ARGUMENTS)
                .max(replay::MAX_ARGUMENTS)
                + 2,
        )
        .collect();
    if args.first().and_then(|arg| arg.to_str()) == Some("jpeg") {
        return jpeg::main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("replay") {
        return replay::main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("query") {
        return query::main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("query-utc") {
        return query_utc::main(&args[1..]);
    }
    if args.first().and_then(|arg| arg.to_str()) == Some("batch") {
        return batch::main(&args[1..]);
    }
    if args.len() == 1 && matches!(args[0].to_str(), Some("help" | "--help")) {
        return ExitCode::from(if emit(HELP).is_ok() {
            ExitIdentity::SUCCESS.code
        } else {
            ExitIdentity::RUNTIME_FAILURE.code
        });
    }
    let options = match Options::parse(&args) {
        Ok(value) => value,
        Err(reason) => {
            eprintln!("ERR-CLI-MALFORMED-VALUE-001: {reason}. Use fss-import-rtsp --help.");
            return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
        }
    };
    let result = if options.approve.is_none() {
        options.preview()
    } else {
        driver::execute(&options)
    };
    match result {
        Ok(report) if emit(&report).is_ok() => ExitCode::from(ExitIdentity::SUCCESS.code),
        Ok(_) => {
            eprintln!(
                "ERR-CLI-RUNTIME-FAILURE-001: output failed; the approved import may already be durable. Retry the exact plan to reconcile."
            );
            ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
        }
        Err(code) => {
            eprintln!(
                "{code}: this attempt did not confirm the import; retain the exact approved plan for reconciliation."
            );
            ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
        }
    }
}

#[cfg(test)]
#[path = "fss-import-rtsp/tests.rs"]
mod tests;
