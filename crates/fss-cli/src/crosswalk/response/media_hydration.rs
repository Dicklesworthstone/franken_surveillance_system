#![forbid(unsafe_code)]
//! Current media admission and the explicit offline reader for archived evidence.
use super::{
    AgentResponseEnvelope, ContentDigest, ContractBasis, MediaRoute, Object, OperationalReply,
    Value, field, reference_contract_basis,
};
use crate::envelope_dispatch::parse_evidence_anchor_json;
use fss_core::{
    AgentView, LedgerAnchor, contract_basis::media_hydration::MediaIdentity, json_input,
};

fn anchor(root: &Object, render: fn(&LedgerAnchor) -> String) -> Option<LedgerAnchor> {
    let privacy = root.get("effectivePrivacyProjection")?.object()?;
    let epoch = field(privacy, "policyGenerationId")?
        .strip_prefix("privacy-epoch:")?
        .parse::<u64>()
        .ok()?;
    let raw = root.get("inputAnchor")?;
    let recovered = parse_evidence_anchor_json(raw, Some(epoch)).ok()?;
    let expected = json_input::parse(&render(&recovered)).ok()?;
    (expected == *raw).then_some(recovered)
}

fn identity<'a>(root: &'a Object, anchor: &'a LedgerAnchor) -> Option<MediaIdentity<'a>> {
    Some(MediaIdentity {
        view: AgentView::from_id(field(root, "effectiveViewId")?).ok()?,
        anchor,
        principal: field(root, "principalId")?,
        fingerprint: field(root, "decisionFingerprint")?,
        refusal_reason: match root.get("warnings")?.array()? {
            [reason] => Some(reason.text()?),
            _ => None,
        },
    })
}

pub(super) fn validate(
    root: &Object,
    route: MediaRoute,
    reply: &OperationalReply<'_>,
) -> Option<()> {
    let input = anchor(root, crate::agent_json::exact_anchor)?;
    let id = identity(root, &input)?;
    if field(root, "completeness")?
        != if reply.outcome == "ok" {
            "bounded"
        } else {
            "partial"
        }
        || field(root, "epistemicState")? != "unknown"
        || field(root, "taskState")? != "none"
        || root.get("resnapshotRequired")?.boolean()?
        || !root.get("affordances")?.array()?.is_empty()
        || [
            "outputAnchor",
            "taskId",
            "continuation",
            "compressionReceiptId",
        ]
        .iter()
        .any(|key| !matches!(root.get(*key), Some(Value::Null)))
        || (route == MediaRoute::NativeH2 && !matches!(root.get("sessionId"), Some(Value::Null)))
    {
        return None;
    }
    if route == MediaRoute::VisualH3 && reply.outcome == "ok" {
        let frames = reply.payload.object()?.get("frames")?.array()?;
        let missing = frames.iter().any(|frame| {
            frame
                .object()
                .and_then(|f| f.get("receipt"))
                .and_then(Value::object)
                .and_then(|r| field(r, "privacyMaskBinding"))
                == Some("no_policy_declared")
        });
        let warned =
            root.get("warnings")?.array()?.iter().any(|w| {
                w.text() == Some(fss_core::contract_basis::media_hydration::NO_MASK_NOTICE)
            });
        if missing != warned {
            return None;
        }
    }
    route.valid_reply(reply, &id).then_some(())
}

/// Verify the receipt inside an original, reference-basis media reply against
/// its retained file digest. Returns an evidence identity only. In particular,
/// a historical token quote is never a current cost or a grant to read a frame.
pub fn read_historical_media_receipt(
    raw: &str,
    retained: ContentDigest,
) -> Result<ContentDigest, &'static str> {
    read_saved(raw, retained).ok_or("historical media receipt does not match the retained evidence")
}

fn read_saved(raw: &str, retained: ContentDigest) -> Option<ContentDigest> {
    if raw.len() > 1024 * 1024 + 1 || ContentDigest::sha256(raw.as_bytes()) != retained {
        return None;
    }
    let parsed = json_input::parse_mcp_reply(raw).ok()?;
    let root = parsed.object()?;
    let route = MediaRoute::for_payload(field(root, "payloadSchema")?)?;
    let cap = root.get("effectiveCapabilities")?.array()?;
    if raw.trim().len() > route.max_bytes()
        || field(root, "schema")? != AgentResponseEnvelope::SCHEMA
        || field(root, "operationId")? != "AOP-005"
        || ContractBasis::from_json_value(root.get("contractBasis")?).ok()?
            != reference_contract_basis()
        || field(root, "outcome")? != "ok"
        || root.get("errorId")? != &Value::Null
        || !cap
            .iter()
            .map(Value::text)
            .eq(route.capabilities().iter().copied().map(Some))
    {
        return None;
    }
    // The archived renderer hashed the emitted member order, before JSON parsing.
    let (_, rest) = raw.split_once(r#""payload":"#)?;
    let (original, _) = rest.rsplit_once(r#","payloadDigest":"#)?;
    let payload = root.get("payload")?;
    if json_input::parse_mcp_reply(original).ok()? != *payload
        || ContentDigest::sha256(original.as_bytes()).to_text() != field(root, "payloadDigest")?
    {
        return None;
    }
    let proofs = root.get("proofPointers")?.array()?;
    if proofs.len() > 4096 {
        return None;
    }
    let pointers = proofs.iter().map(Value::text).collect::<Option<Vec<_>>>()?;
    let input = anchor(root, crate::agent_json::evidence_anchor)?;
    route.replay_receipt(payload, &pointers, &identity(root, &input)?)
}
