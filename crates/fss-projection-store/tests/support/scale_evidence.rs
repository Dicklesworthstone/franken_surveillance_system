#![forbid(unsafe_code)]
//! One durable sequence per cut. A failed open, assertion or interrupted
//! parent cannot turn a missing observation into zero or a passing cut.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use fss_core::ContentDigest;

use super::{TestResult, scale_run::Producer};

pub struct Campaign {
    producer: Producer,
    attempts: File,
    results: File,
}

fn persist(out: &mut File, row: &str) -> TestResult {
    writeln!(out, "{row}")?;
    out.sync_data()?;
    Ok(())
}

impl Campaign {
    pub fn new(producer: Producer, name: &str) -> TestResult<Self> {
        let results = File::create_new(producer.directory.join(format!("{name}.jsonl")))?;
        let attempts = File::create_new(producer.directory.join(format!("{name}_attempts.jsonl")))?;
        #[cfg(unix)]
        File::open(&producer.directory)?.sync_all()?;
        Ok(Self {
            producer,
            attempts,
            results,
        })
    }

    pub fn begin(
        &mut self,
        index: usize,
        phase: &'static str,
        delay_us: u64,
        source: ContentDigest,
    ) -> TestResult<Attempt<'_>> {
        let mut cut = Attempt {
            campaign: self,
            index,
            phase,
            started: Instant::now(),
            pending: "launch",
        };
        cut.log(
            "scheduled",
            &format!("\"delay_us\":{delay_us},\"source\":\"{source}\""),
        )?;
        Ok(cut)
    }

    pub fn summary(&mut self, row: &str) -> TestResult {
        persist(&mut self.results, &self.producer.bind(row))
    }
}

pub struct Attempt<'a> {
    campaign: &'a mut Campaign,
    index: usize,
    phase: &'static str,
    started: Instant,
    pending: &'static str,
}

pub struct Interruption {
    pub signal: Option<i32>,
    pub ack_lines: Vec<String>,
}

impl Attempt<'_> {
    pub(super) fn log(&mut self, event: &str, fields: &str) -> TestResult {
        let row = format!(
            "{{\"schema\":\"fss.scale_cut_attempt.v1\",\"cut_index\":{},\"phase\":\"{}\",\"event\":\"{event}\",\"elapsed_us\":{},{fields}}}",
            self.index,
            self.phase,
            self.started.elapsed().as_micros()
        );
        persist(
            &mut self.campaign.attempts,
            &self.campaign.producer.bind(&row),
        )
    }

    /// Drain the fixed worker protocol before recording any outcome. Even on
    /// an early child exit or failed kill, wait and join before propagating it.
    pub fn run(
        &mut self,
        command: &mut Command,
        marker: &str,
        timeout: Duration,
        jitter: Duration,
    ) -> TestResult<Interruption> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child.stdout.take();
        let (send, recv) = sync_channel(1);
        let (ready, kill, status, rows) = std::thread::scope(|scope| {
            let reader = std::thread::Builder::new().spawn_scoped(
                scope,
                move || -> std::io::Result<Vec<_>> {
                    let Some(stdout) = stdout else {
                        return Err(std::io::Error::other("worker pipe unavailable"));
                    };
                    let mut lines = BufReader::new(stdout);
                    let mut row = String::new();
                    let mut acks = Vec::new();
                    while lines.read_line(&mut row)? > 0 {
                        // SIGKILL can fall inside a write. Only newline-terminated
                        // records are complete acknowledgments.
                        if !row.ends_with('\n') {
                            break;
                        }
                        let line = row.trim();
                        if line == marker {
                            let _ = send.try_send(());
                        }
                        if line.starts_with("ACK_") || line.starts_with("KILL_NOW:") {
                            if acks.len() >= 200_000 || line.len() > 256 {
                                return Err(std::io::Error::other("worker protocol limit"));
                            }
                            acks.push(line.to_owned());
                        }
                        row.clear();
                    }
                    Ok(acks)
                },
            );
            let ready = reader.is_ok() && recv.recv_timeout(timeout).is_ok();
            if ready && !jitter.is_zero() {
                std::thread::sleep(jitter);
            }
            let kill = child.kill();
            let status = child.wait();
            let rows = reader.and_then(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("worker output reader panicked")))
            });
            (ready, kill, status, rows)
        });
        let status = status?;
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        #[cfg(not(unix))]
        let signal = {
            let _ = status;
            None
        };
        let ack_lines = rows?;
        self.interrupted(ready, signal, &ack_lines)?;
        kill?;
        Ok(Interruption { signal, ack_lines })
    }

    fn interrupted(&mut self, ready: bool, signal: Option<i32>, acks: &[String]) -> TestResult {
        self.pending = "interrupt";
        // Only the fixed synthetic worker protocol belongs in an evidence file.
        // Never copy process diagnostics, paths or arbitrary stdout.
        if !acks.iter().all(|s| {
            s.len() <= 256
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-:".contains(&b))
        }) {
            return Err("unexpected worker acknowledgment".into());
        }
        let raw = acks
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(",");
        self.log(
            "interrupted",
            &format!(
                "\"ready\":{ready},\"signal\":{},\"acks\":[{raw}]",
                signal.map_or_else(|| "null".to_owned(), |s| s.to_string())
            ),
        )?;
        if !ready || signal != Some(9) || acks.is_empty() {
            return Err("missing pre-cut progress or SIGKILL".into());
        }
        self.pending = "reopen";
        Ok(())
    }

    pub fn recovered(&mut self, prefix: u64) -> TestResult {
        if self.pending != "reopen" {
            return Err("cut has no observed interruption".into());
        }
        self.log("recovered", &format!("\"prefix\":{prefix}"))?;
        self.pending = "verification";
        Ok(())
    }

    pub fn finish(mut self, row: &str) -> TestResult {
        if self.pending != "verification" {
            return Err("cut has no recovered prefix".into());
        }
        let result = self.campaign.producer.bind(row);
        persist(&mut self.campaign.results, &result)?;
        let digest = ContentDigest::sha256(result.as_bytes());
        self.log("verified", &format!("\"result\":\"{digest}\""))?;
        self.pending = "";
        Ok(())
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.pending.is_empty() {
            // The parent may already be unwinding. Earlier observations are
            // independently durable even if recording this disposition fails.
            let _ = self.log(
                "failed",
                &format!("\"failure_disposition\":\"{}\"", self.pending),
            );
        }
    }
}
