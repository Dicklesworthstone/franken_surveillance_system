#![forbid(unsafe_code)]
//! Offline pure-Rust builder converting pinned `squeezenet1_1_Opset17.onnx` into
//! `models/squeezenet11-verifier/squeezenet11_verifier_v1.fmpk` (`RC-95`).

use std::env;
use std::fs;
use std::path::PathBuf;

use fss_reference::squeezenet_verifier_package::build_squeezenet11_package_from_onnx;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 5 {
        return Err(
            "usage: build_squeezenet_fmpk <onnx_path> <license_path> <notice_path> <out_fmpk_path>"
                .into(),
        );
    }
    let onnx = fs::read(&args[1])?;
    let license = fs::read(&args[2])?;
    let notice = fs::read(&args[3])?;
    let out_path = PathBuf::from(&args[4]);

    let built = build_squeezenet11_package_from_onnx(&onnx, &license, &notice)?;
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_path, &built.archive_bytes)?;

    println!(
        "Wrote {} ({} bytes)",
        out_path.display(),
        built.archive_bytes.len()
    );
    println!("archive_digest={}", built.archive_digest.to_text());
    println!("source_onnx_digest={}", built.source_onnx_digest.to_text());
    println!("graph_digest={}", built.graph_digest.to_text());
    println!("weights_digest={}", built.weights_digest.to_text());
    println!("importer_identity={}", built.importer_identity.to_text());
    Ok(())
}
