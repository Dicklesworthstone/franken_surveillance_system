#![forbid(unsafe_code)]
//! Retain the original samples even if a tail assertion fails. Re-read the
//! transcript only after shutdown and the canary scan, outside the timed loop.
//! Emit no application strings or previews, including on a refusal.
use super::TestResult;
use super::harness::{TranscriptEntry, array, field, json_stringify, text};
use fss_cli::agent_json::{object, string};
use fss_core::ContentDigest;
use fss_core::json_input::{Value, parse_mcp_reply};

fn hash(raw: &str) -> String {
    string(&ContentDigest::sha256(raw.as_bytes()).to_text())
}

fn pin(body: &Value, path: &[&str]) -> String {
    text(body, path)
        .ok()
        .and_then(|s| ContentDigest::parse(s).ok())
        .map_or_else(|| "null".to_owned(), |digest| string(&digest.to_text()))
}

fn record(row: &TranscriptEntry, agent: usize, kind: &str) -> TestResult {
    let id = row.rpc_id.ok_or("missing read id")?;
    let request = parse_mcp_reply(&row.request_json)?;
    let reply = parse_mcp_reply(&row.response_json)?;
    for wire in [&request, &reply] {
        if field(wire, &["id"])?.integer() != Some(i128::from(id)) {
            return Err("read request/reply id changed".into());
        }
    }
    let args = field(&request, &["params", "arguments"])?;
    let operation = match text(&request, &["params", "name"])? {
        "session_orient" => "orient",
        "query" => match text(args, &["target"])? {
            "events" => "events",
            "cameras" => "cameras",
            "evidence-hydration" if text(args, &["level"])? == "H3" => "h3",
            _ => return Err("unknown read query".into()),
        },
        "session_follow" => "follow",
        _ => return Err("unknown read tool".into()),
    };
    let block = array(&reply, &["result", "content"])?
        .first()
        .ok_or("empty read reply")?;
    let body = parse_mcp_reply(text(block, &["text"])?)?;
    let packet = object(&[
        ("group", string(kind)),
        ("agent", agent.to_string()),
        ("rpc", id.to_string()),
        ("op", string(operation)),
        ("us", row.latency_us.to_string()),
        ("error", row.is_error.to_string()),
        ("requestBytes", row.request_json.len().to_string()),
        ("responseBytes", row.response_json.len().to_string()),
        ("args", hash(&json_stringify(args))),
        ("request", hash(&row.request_json)),
        ("response", hash(&row.response_json)),
        ("anchor", pin(&body, &["inputAnchor", "authorityRoot"])),
        ("decision", pin(&body, &["decisionFingerprint"])),
        ("payload", pin(&body, &["payloadDigest"])),
    ]);
    eprintln!("MCP_READ_SAMPLE {packet}");
    Ok(())
}

pub(super) fn warm(rows: &[TranscriptEntry], first: u64, timings: &[u64]) -> TestResult {
    let mut measured = rows
        .iter()
        .filter(|r| r.client == "s1-ops-agent" && r.rpc_id.is_some_and(|id| id >= first));
    for (offset, &original) in timings.iter().enumerate() {
        let row = measured.next().ok_or("missing warm read")?;
        if row.rpc_id != Some(first + u64::try_from(offset)?)
            || row.latency_us != original
            || row.tool.as_deref() != Some("session_orient")
            || row.is_error
        {
            return Err("warm read transcript differs from original samples".into());
        }
        record(row, 0, "warm")?;
    }
    Ok(())
}

pub(super) fn concurrent(rows: &[TranscriptEntry], read_us: &[u64], h3_us: &[u64]) -> TestResult {
    let mut reads = Vec::new();
    let mut media = Vec::new();
    for row in rows.iter().filter(|r| r.method == "tools/call") {
        let agent = row
            .client
            .strip_prefix("s3-agent-")
            .ok_or("invalid reader")?
            .parse::<usize>()?;
        let id = row.rpc_id.ok_or("missing reader id")?;
        // The first call after initialize is the per-reader orient warmup.
        if id == 2 {
            record(row, agent, "first")?;
            continue;
        }
        if row.tool.as_deref() == Some("query")
            && text(
                &parse_mcp_reply(&row.request_json)?,
                &["params", "arguments", "target"],
            )? == "evidence-hydration"
        {
            media.push(row.latency_us);
        } else {
            reads.push(row.latency_us);
        }
        record(row, agent, "concurrent")?;
    }
    if reads != read_us || media != h3_us {
        return Err("RPC transcript differs from original latency samples".into());
    }
    Ok(())
}
