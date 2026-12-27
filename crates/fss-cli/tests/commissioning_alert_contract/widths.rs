#![forbid(unsafe_code)]
//! Optional extended RC-T73 lab on the same stopped evidence as RC-T104.
//! Both cold readers must authorize the quote before the child buys any reply.

use super::{
    AgentView, DeploymentHistory, DeploymentSnapshot, OrientLimits, OrientRequest, Path,
    PrincipalId, TestResult, orient_deployment_with_advisories,
};
use fss_cli::compact_wire_client::{
    CompactWireError, ParsedAgentWireReply, WireClientPolicy, classify_and_validate_agent_reply,
};
use fss_core::{ContentDigest, json_input::Value, reference_contract_basis};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};

pub(super) struct Probe<'a> {
    repo: &'a Path,
    bins: &'a Path,
    directory: &'a Path,
    programs: ContentDigest,
}

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Never print a wire document, receiver input or child failure.
fn line(reader: &mut impl BufRead, maximum: u64) -> TestResult<String> {
    let mut text = String::new();
    reader.take(maximum + 1).read_line(&mut text)?;
    if text.pop() != Some('\n') || text.is_empty() {
        return Err("missing or oversized Pulse observation".into());
    }
    Ok(text)
}

impl<'a> Probe<'a> {
    pub(super) fn requested(
        repo: &'a Path,
        bins: &'a Path,
        directory: &'a Path,
        site: &Value,
    ) -> TestResult<Option<Self>> {
        match std::env::var_os("FSS_RC_T73_WIDTHS") {
            None => Ok(None),
            Some(value) if value == "1" => {
                let programs = site
                    .object()
                    .and_then(|obj| obj.get("binaries"))
                    .and_then(Value::object)
                    .ok_or("no executable identities")?;
                let mut hashes = String::new();
                for name in ["fss", "fss-daemon", "fss-mcp"] {
                    hashes.push_str(
                        programs
                            .get(name)
                            .and_then(Value::text)
                            .ok_or("missing program")?,
                    );
                }
                Ok(Some(Self {
                    repo,
                    bins,
                    directory,
                    programs: ContentDigest::sha256(hashes.as_bytes()),
                }))
            }
            _ => Err("expected FSS_RC_T73_WIDTHS=1".into()),
        }
    }

    fn command(&self, phase: &str) -> Command {
        let mut cmd = Command::new("python3");
        cmd.current_dir(self.repo)
            .args(["-B", "scripts/e2e/rc_pulse_widths.py", phase])
            .arg(self.bins)
            .arg(self.directory);
        cmd
    }

    pub(super) fn disconnected(&self) -> TestResult {
        if !self.command("commission").status()?.success() {
            return Err("failed to restart disconnected fixture".into());
        }
        let history =
            DeploymentHistory::read(&self.directory.join("lost"), &OrientLimits::default())?;
        let snapshot = history.snapshot_at(history.head())?;
        assert!(snapshot.operations.is_empty() && snapshot.open_obligations().is_empty());
        self.observe("disconnected", &snapshot, &[])?;
        Ok(())
    }

    pub(super) fn observe(
        &self,
        phase: &str,
        snapshot: &DeploymentSnapshot,
        prior: &[String],
    ) -> TestResult<Vec<String>> {
        // The minimum semantic grant and the price actually paid at 300
        // differ when terminal history leaves room for optional context.
        let path = self.directory.join(if phase == "disconnected" {
            "lost"
        } else {
            "site"
        });
        let limits = OrientLimits::default();
        let history = DeploymentHistory::read_orientation_cancellable(&path, &limits, &|| false)?;
        let oriented = history.snapshot_at(history.head())?;
        assert_eq!(oriented.anchor, snapshot.anchor);
        assert_eq!(oriented.effect_journal_root, snapshot.effect_journal_root);
        let mut actual = None;
        let mut peer = Peer(
            self.command(phase)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut input = peer.0.stdin.take().ok_or("no price channel")?;
        let mut output = BufReader::new(peer.0.stdout.take().ok_or("no quote channel")?);
        let duties = snapshot
            .open_obligations()
            .iter()
            .map(|debt| debt.obligation_id.as_str())
            .collect::<Vec<_>>();
        let receipt = match snapshot.operations.as_slice() {
            [op] => {
                let digest = op.receipt_digest().to_text();
                writeln!(input, "{} {digest}", op.intent.operation_id.as_str())?;
                digest
            }
            [] if phase == "disconnected" => {
                writeln!(input, "- -")?;
                String::from("-")
            }
            _ => return Err("unexpected commissioning operations".into()),
        };
        if ContentDigest::parse(line(&mut output, 71)?)? != self.programs {
            return Err("mixed commissioning executables".into());
        }
        let bundle = ContentDigest::parse(line(&mut output, 71)?)?;
        let mut quotes = Vec::new();
        let mut rows = String::new();
        for width in 11..=128 {
            let who = format!("principal:{}", "p".repeat(width - 10));
            let policy = WireClientPolicy {
                expected_principal: Some(who.clone()),
                expected_basis_digest: Some(reference_contract_basis().basis_digest()),
                allow_legacy_v1_compact_fallback: false,
            };
            let wire = line(&mut output, 1536)?;
            let ParsedAgentWireReply::CompactPulse(q) =
                classify_and_validate_agent_reply(&wire, &policy)?
            else {
                return Err("expected compact Pulse".into());
            };
            assert_eq!(q.cost.wire_bytes, wire.len());
            assert_eq!(q.anchor_site, snapshot.site_lineage);
            assert_eq!(q.anchor_seq, snapshot.position.commit_sequence);
            assert_eq!(q.anchor_root, snapshot.anchor.state_root);
            assert_eq!(q.anchor_epoch, snapshot.anchor.ledger_epoch);
            assert_eq!(q.obligation_ids, duties);
            assert_eq!(q.protected_world_ids, ["world:site:unobserved-activity"]);
            assert!(!q.absence_certified);
            let refusal = q.is_wire_budget_refusal();
            assert_eq!(q.coverage_gaps.len(), usize::from(!refusal));
            assert_eq!(q.outcome, if refusal { "refused" } else { "ok" });
            let price = q.receipt_full_bytes;
            assert!(price > 1 && price <= 4 * 1024 * 1024);
            assert!(matches!(
                q.check_hydration_budget(price - 1),
                Err(CompactWireError::HydrationOverBudget { .. })
            ));
            writeln!(input, "{}", q.check_hydration_budget(price)?)?;
            if phase == "verified" {
                writeln!(
                    input,
                    "{}",
                    prior.get(width - 11).ok_or("missing pending quote")?
                )?;
            }
            let paid = line(&mut output, u64::try_from(price)?)?;
            q.verify_hydrated_full_reply(&paid)?;
            let expected = orient_deployment_with_advisories(
                &oriented,
                &OrientRequest {
                    view: AgentView::Pulse,
                    principal: PrincipalId::parse(who)?,
                    budget_tokens: Some(300),
                },
                &limits,
                Some(&[]),
            )?;
            expected.publication.verify()?;
            let pack = &expected.publication.context_pack;
            assert_eq!(q.compression_receipt_digest, pack.pack_digest);
            let costs = [
                expected.consumed.tokens,
                pack.items
                    .iter()
                    .map(fss_core::ContextItem::reference_token_bytes)
                    .sum(),
                oriented.bytes_read,
                oriented.files_read,
            ];
            assert_eq!(actual.get_or_insert(costs), &costs);
            let metrics = line(&mut output, 1024)?
                .split_ascii_whitespace()
                .map(str::parse::<u64>)
                .collect::<Result<Vec<_>, _>>()?;
            if metrics.len() != 24
                || metrics[0] != u64::try_from(wire.len())?
                || metrics[1] != u64::try_from(price)?
                || metrics[2..6] != costs
            {
                return Err("invalid width measurements".into());
            }
            // Only typed identities, registered labels and counts leave this lab.
            let row = format!(
                "{{\"phase\":\"{phase}\",\"width\":{width},\"seq\":{},\"root\":\"{}\",\"journal\":\"{}\",\"receipt\":\"{receipt}\",\"quote\":\"{}\",\"answer\":\"{}\",\"pack\":\"{}\",\"refused\":{refusal},\"metrics\":{metrics:?}}}",
                q.anchor_seq,
                q.anchor_root,
                snapshot.effect_journal_root,
                ContentDigest::sha256(wire.as_bytes()),
                q.full_response_digest,
                q.compression_receipt_digest,
            );
            rows.push_str(&row);
            rows.push('\n');
            quotes.push(wire);
        }
        drop(input);
        if !output.fill_buf()?.is_empty() || !peer.0.wait()?.success() {
            return Err("incomplete or drifting commissioning reader".into());
        }
        for row in rows.lines() {
            println!("RC_T73_WIDTH {row}");
        }
        let [tokens, bytes, read, files] = actual.ok_or("no price")?;
        println!(
            "RC_T73_ROWS {phase} {} {bundle} {tokens} {bytes} {read} {files} {}",
            self.programs,
            ContentDigest::sha256(rows.as_bytes())
        );
        Ok(quotes)
    }
}
