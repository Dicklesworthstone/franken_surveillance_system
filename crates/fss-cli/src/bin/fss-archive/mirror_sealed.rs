#![forbid(unsafe_code)]
//! Local transfer of a pinned ciphertext archive to an operator-selected offline directory.

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use fss_cli::ExitIdentity;
use fss_core::ContentDigest;
use fss_pack::PackError;
use fss_pack::archive::mirror::mirror_sealed_pack;

pub(super) const HELP: &str = "fss-archive mirror-sealed --manifest FILE --expected-manifest sha256:HEX --ciphertext FILE --to-dir EXISTING_PRIVATE_DIRECTORY";

pub(super) fn handles(args: &[OsString]) -> bool {
    args.first().and_then(|arg| arg.to_str()) == Some("mirror-sealed")
}

struct Inputs<'a> {
    manifest: &'a Path,
    pin: ContentDigest,
    ciphertext: &'a Path,
    destination: &'a Path,
}

fn parse(args: &[OsString]) -> Option<Inputs<'_>> {
    if args.len() != 9 {
        return None;
    }
    let mut manifest = None;
    let mut pin = None;
    let mut ciphertext = None;
    let mut destination = None;
    for pair in args[1..].as_chunks::<2>().0 {
        match pair[0].to_str()? {
            "--manifest" if manifest.is_none() => manifest = Some(Path::new(&pair[1])),
            "--expected-manifest" if pin.is_none() => {
                pin = Some(ContentDigest::parse(pair[1].to_str()?).ok()?)
            }
            "--ciphertext" if ciphertext.is_none() => ciphertext = Some(Path::new(&pair[1])),
            "--to-dir" if destination.is_none() => destination = Some(Path::new(&pair[1])),
            _ => return None,
        }
    }
    Some(Inputs {
        manifest: manifest?,
        pin: pin?,
        ciphertext: ciphertext?,
        destination: destination?,
    })
}

pub(super) fn dispatch(args: &[OsString]) -> ExitCode {
    let Some(input) = parse(args) else {
        eprintln!("{HELP}");
        return ExitCode::from(ExitIdentity::MALFORMED_VALUE.code);
    };
    let started = Instant::now();
    let result = mirror_sealed_pack(
        input.manifest,
        input.pin,
        input.ciphertext,
        input.destination,
        || {
            if started.elapsed() >= Duration::from_secs(300) {
                Err(PackError::Cancelled)
            } else {
                Ok(())
            }
        },
    );
    match result {
        Ok(receipt) => {
            let line = format!(
                r#"{{"manifest_digest":"{}","ciphertext_digest":"{}","ciphertext_bytes":{},"ciphertext_file":"{}","manifest_file":"{}","state":"ciphertext_mirrored"}}"#,
                receipt.manifest_digest,
                receipt.ciphertext_digest,
                receipt.ciphertext_bytes,
                receipt.ciphertext_name,
                receipt.manifest_name
            );
            if super::emit(&mut io::stdout().lock(), line.as_bytes()).is_ok() {
                ExitCode::from(ExitIdentity::SUCCESS.code)
            } else {
                ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
            }
        }
        Err(error) => {
            eprintln!("mirror-sealed: {error}");
            ExitCode::from(ExitIdentity::RUNTIME_FAILURE.code)
        }
    }
}
