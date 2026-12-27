#![forbid(unsafe_code)]
//! Bind all records to the private lane invocation and the actual test executable.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher};

#[derive(Clone)]
pub struct Producer {
    binding: String,
    pub directory: PathBuf,
}

impl Producer {
    pub fn new(base: PathBuf) -> super::TestResult<Self> {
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
        let (id, directory) = if let Some(id) = std::env::var_os("FSS_SCALE_RUN_ID") {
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
            binding: format!("\"run_id\":\"{id}\",\"producer_digest\":\"{binary}\""),
            directory,
        })
    }

    pub fn bind(&self, record: &str) -> String {
        format!("{{{},{}", self.binding, &record[1..])
    }
}
