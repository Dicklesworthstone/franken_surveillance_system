#![forbid(unsafe_code)]
//! Bind all records to the private lane invocation and the actual test executable.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use fss_core::build_provenance::BuildProvenance;
use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher};

fn source_binding(build: &BuildProvenance, expected: Option<&str>) -> super::TestResult<String> {
    if let Some(expected) = expected
        && build.admission_receipt_sha256.as_deref() != Some(expected)
    {
        return Err(
            "ERR-BINARY-PROVENANCE-STALE: scale worker disagrees with tree admission".into(),
        );
    }
    Ok(build
        .admission_receipt_sha256
        .as_ref()
        .map_or_else(|| "null".to_owned(), |digest| format!("\"{digest}\"")))
}

#[derive(Clone)]
pub struct Producer {
    binding: String,
    pub directory: PathBuf,
}

impl Producer {
    pub fn new(base: PathBuf) -> super::TestResult<Self> {
        let campaign = std::env::var_os("FSS_SCALE_RUN_ID");
        let expected = campaign
            .as_ref()
            .map(|_| {
                std::env::var("FSS_BUILD_ADMISSION_DIGEST")
                    .map_err(|_| "ERR-BINARY-PROVENANCE-STALE: missing scale source binding")
            })
            .transpose()?;
        let source = source_binding(&BuildProvenance::current(), expected.as_deref())?;
        let mut stream = File::open(std::env::current_exe()?)?;
        let mut hasher = Sha256Hasher::new();
        let mut buf = [0; 8192];
        loop {
            let n = stream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let binary = ContentDigest::new(DigestAlgorithm::Sha256, hasher.finalize()?);
        let (id, directory) = if let Some(id) = campaign {
            let id = id.to_str().ok_or("non-text campaign ID")?;
            if !id.strip_prefix("run.").is_some_and(|suffix| {
                suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            }) || base.file_name().and_then(|name| name.to_str()) != Some(id)
            {
                return Err("campaign ID does not name this invocation".into());
            }
            (id.to_owned(), base)
        } else {
            // Individual Cargo diagnostics cannot be mistaken for a qualified
            // campaign. They also must not replace the previous worker's rows.
            let id = format!(
                "direct-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            );
            let dir = if std::env::var_os("FSS_SCALE_LOG_DIR").is_some() {
                base
            } else {
                base.join(&id)
            };
            (id, dir)
        };
        std::fs::create_dir_all(&directory)?;
        Ok(Self {
            binding: format!(
                "\"run_id\":\"{id}\",\"producer_digest\":\"{binary}\",\"admission_digest\":{source}"
            ),
            directory,
        })
    }

    pub fn bind(&self, record: &str) -> String {
        format!("{{{},{}", self.binding, &record[1..])
    }
}

#[test]
fn a_worker_cannot_report_the_callers_admission_in_place_of_its_own() -> super::TestResult {
    let mut build = BuildProvenance::current();
    let wanted = ContentDigest::sha256(b"current").to_string();
    build.admission_receipt_sha256 = None;
    assert_eq!(source_binding(&build, None)?, "null");
    assert!(source_binding(&build, Some(&wanted)).is_err());
    build.admission_receipt_sha256 = Some(ContentDigest::sha256(b"prior").to_string());
    assert!(source_binding(&build, Some(&wanted)).is_err());
    build.admission_receipt_sha256 = Some(wanted.clone());
    assert_eq!(
        source_binding(&build, Some(&wanted))?,
        format!("\"{wanted}\"")
    );
    Ok(())
}
