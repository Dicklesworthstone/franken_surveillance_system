#![forbid(unsafe_code)]
//! Validate the closed payload and recompute independent receipt and cost bindings.
//! The evidence owner remains responsible for granting access and verifying source custody.

use super::{MediaRoute, PAYLOAD, shape};
use crate::contract_basis::operations::OperationalReply;
use crate::json_input::Value;
use crate::{
    AgentOperation, AgentView, CanonicalEncode, CanonicalEncoder, ContentDigest, LedgerAnchor,
};
use std::collections::BTreeMap;

mod analytic;
mod visual;

type Object = BTreeMap<String, Value>;
/// Transport-independent bindings outside the shared operation fields.
pub struct MediaIdentity<'a> {
    /// Effective registered view.
    pub view: AgentView,
    /// Original evidence coordinate, recovered with the privacy epoch.
    pub anchor: &'a LedgerAnchor,
    /// Owner's decision digest.
    pub fingerprint: &'a str,
    /// Caller bound into a refused decision.
    pub principal: &'a str,
    /// The single preserved cause of a payload-free refusal.
    pub refusal_reason: Option<&'a str>,
}

fn text<'a>(obj: &'a Object, key: &str) -> Option<&'a str> {
    obj.get(key)?.text()
}
fn array<'a>(obj: &'a Object, key: &str) -> Option<&'a [Value]> {
    obj.get(key)?.array()
}
fn object<'a>(obj: &'a Object, key: &str) -> Option<&'a Object> {
    obj.get(key)?.object()
}
fn amount(obj: &Object, key: &str) -> Option<u64> {
    let Value::Number(raw) = obj.get(key)? else {
        return None;
    };
    raw.parse().ok()
}
fn digest(obj: &Object, key: &str) -> Option<ContentDigest> {
    ContentDigest::parse(text(obj, key)?).ok()
}
fn matches_list(obj: &Object, key: &str, names: &[&str]) -> bool {
    array(obj, key).is_some_and(|items| {
        items
            .iter()
            .map(Value::text)
            .eq(names.iter().copied().map(Some))
    })
}
fn check(ok: bool) -> Option<()> {
    ok.then_some(())
}

const READ_BYTES: u64 = 128 * 1024 * 1024;
const READ_OPS: u64 = 65536;
const ZERO: [&str; 7] = [
    "latencyMs",
    "modelCalls",
    "cpuMillis",
    "acceleratorMillis",
    "energyMilliJoules",
    "networkBytes",
    "operatorAttentionSeconds",
];

fn vector(obj: &Object, privacy: &str) -> Option<()> {
    check(
        obj.len() == 11
            && ZERO.iter().all(|field| amount(obj, field) == Some(0))
            && matches!(obj.get("privacyExposure"),Some(Value::Number(n)) if n==privacy),
    )
}

impl MediaRoute {
    /// Verify the receipt, payload, proof identities, privacy and priced read as a unit.
    /// The wrapper checks the exact payload digest over canonical JSON.
    #[must_use]
    pub fn valid_reply(self, reply: &OperationalReply<'_>, identity: &MediaIdentity<'_>) -> bool {
        self.check_reply(reply, identity).is_some()
    }

    fn check_reply(self, a: &OperationalReply<'_>, id: &MediaIdentity<'_>) -> Option<()> {
        check(
            a.operation == AgentOperation::Query
                && self.schemas().contains(&a.schema)
                && a.key.is_none()
                && id.view == AgentView::Forensic
                && a.payload_bytes <= self.max_bytes()
                && a.proof.len() <= 4096
                && a.authority_root == id.anchor.state_root.to_text()
                && a.lineage == id.anchor.site_lineage,
        )?;
        let privacy = a.privacy.object()?;
        check(
            privacy.len() == 4
                && text(privacy, "policyGenerationId")?
                    == format!("privacy-epoch:{}", id.anchor.privacy_epoch),
        )?;
        if a.outcome == "refused" {
            check(
                matches!(a.payload, Value::Null)
                    && a.payload_bytes == 4
                    && a.grants.is_empty()
                    && a.proof.is_empty()
                    && a.recovery == "operator_action_required"
                    && a.retry == "no"
                    && *id.anchor == LedgerAnchor::genesis("site:hydration-refusal")
                    && text(privacy, "purpose")? == "payload-free fail-closed hydration refusal"
                    && matches_list(privacy, "allowedDomains", &[])
                    && matches_list(
                        privacy,
                        "redactedDomains",
                        &["all-requested-hydration-data"],
                    ),
            )?;
            let error = a.error?;
            check(matches!(
                error,
                "ERR-AGENT-CONTEXT-INCOMPLETE-001"
                    | "ERR-AGENT-EVENT-NOT-FOUND-001"
                    | "ERR-AGENT-RESNAPSHOT-001"
                    | "ERR-CAPABILITY-DENIED-001"
                    | "ERR-CLI-MALFORMED-VALUE-001"
                    | "ERR-DECODE-001"
                    | "ERR-HYDRATION-BOUNDS-001"
                    | "ERR-EVIDENCE-DELETED-001"
                    | "ERR-PRIVACY-MASK-001"
                    | "ERR-PRIVACY-MASK-POLICY-001"
                    | "ERR-PRIVACY-MASK-RESOLUTION-001"
                    | "ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001"
            ))?;
            let mut enc = CanonicalEncoder::new();
            enc.text(self.receipt_domain());
            enc.text("refusal");
            enc.text(id.principal);
            enc.text(error);
            enc.text(id.refusal_reason?);
            check(ContentDigest::sha256(&enc.finish_checked().ok()?).to_text() == id.fingerprint)?;
            return self.cost(a, None);
        }
        let purpose = match self {
            Self::RecordedH2 | Self::NativeH2 => {
                "capability-gated H2 structured analytic hydration"
            }
            Self::VisualH3 => "dual-gated privacy-checked H3 visual keyframe hydration",
        };
        check(
            a.outcome == "ok"
                && a.error.is_none()
                && a.recovery == "safe_read_retry"
                && a.retry == "yes_same_request"
                && a.grants == self.capabilities()
                && text(privacy, "purpose")? == purpose
                && matches_list(privacy, "allowedDomains", self.allowed())
                && matches_list(privacy, "redactedDomains", self.redacted())
                && a.proof.contains(&id.fingerprint)
                && a.proof.iter().all(|s| ContentDigest::parse(s).is_ok()),
        )?;
        check(shape::valid_in(
            PAYLOAD,
            "fss.agent_media_hydration_payload.v1",
            a.schema,
            a.payload,
        ))?;
        let body = a.payload.object()?;
        self.cost(a, Some(object(body, "budget")?))?;
        self.receipt(body, a.proof, id)
    }

    /// Recheck the original media evidence identity alone, without validating or
    /// promoting a historical quote or authorizing a replay of its request.
    /// Call only after confirming the stored envelope and original schema.
    pub fn replay_receipt(
        self,
        payload: &Value,
        proof: &[&str],
        identity: &MediaIdentity<'_>,
    ) -> Option<ContentDigest> {
        let body = payload.object()?;
        check(
            self.schemas().contains(&text(body, "schema")?)
                && text(body, "level")? == self.level().as_str()
                && identity.view == AgentView::Forensic
                && proof.len() <= 4096
                && proof.contains(&identity.fingerprint)
                && body.get("effectAuthority")?.boolean() == Some(false),
        )?;
        self.receipt(body, proof, identity)?;
        ContentDigest::parse(identity.fingerprint).ok()
    }

    fn receipt(self, body: &Object, proof: &[&str], id: &MediaIdentity<'_>) -> Option<()> {
        Self::token(text(body, "anchorToken")?, id.anchor)?;
        match self {
            Self::VisualH3 => visual::validate(body, proof, id),
            _ => analytic::validate(self, body, proof, id),
        }
    }

    pub(super) const fn receipt_domain(self) -> &'static str {
        match self {
            Self::RecordedH2 => "fss.hydration.h2_receipt.v1",
            Self::NativeH2 => "fss.hydration.native_h2_receipt.v1",
            Self::VisualH3 => "fss.hydration.h3_receipt.v1",
        }
    }

    fn token(token: &str, anchor: &LedgerAnchor) -> Option<()> {
        // The last digest also covers private ledger and effect roots, available only to the owner.
        let mut parts = token.split(':');
        let site = ContentDigest::sha256(anchor.site_lineage.as_bytes()).to_text();
        check(
            parts.next()? == "anchor"
                && parts.next()? == site.strip_prefix("sha256:")?.get(..16)?
                && parts.next()? == anchor.commit_sequence.to_string(),
        )?;
        let effects = parts.next()?;
        check(
            effects == "none"
                || effects
                    .strip_prefix('e')
                    .is_some_and(|n| n.parse::<u64>().is_ok_and(|v| v.to_string() == n)),
        )?;
        let hash = parts.next()?;
        check(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                && parts.next().is_none(),
        )
    }

    fn cost(self, a: &OperationalReply<'_>, quote: Option<&Object>) -> Option<()> {
        let budgets = a.budgets.object()?;
        let req = object(budgets, "requested")?;
        let spent = object(budgets, "consumed")?;
        let left = object(budgets, "remaining")?;
        let privacy = match (quote, self) {
            (None, _) => "0",
            (_, Self::VisualH3) => "0.5",
            _ => "0.25",
        };
        vector(req, privacy)?;
        vector(spent, privacy)?;
        vector(left, "0")?;
        check(
            budgets.len() == 3
                && (1..=READ_BYTES + self.max_bytes() as u64).contains(&amount(req, "bytes")?)
                && (1..=READ_OPS).contains(&amount(req, "storageOperations")?),
        )?;
        for k in ["bytes", "tokens", "storageOperations"] {
            check(amount(req, k)?.checked_sub(amount(spent, k)?)? == amount(left, k)?)?;
        }
        let Some(q) = quote else {
            return check(amount(spent, "tokens")? == 0 && amount(spent, "bytes")? <= READ_BYTES);
        };
        let size = u64::try_from(a.payload_bytes).ok()?;
        let reads = amount(q, "retainedReadBytes")?;
        check(
            spent == object(q, "budgetVector")?
                && reads <= READ_BYTES
                && amount(q, "mediaBytesRead")? <= reads
                && amount(q, "serializedBytes")? == size
                && amount(spent, "bytes")? == size.checked_add(reads)?
                && amount(q, "payloadTokens")? == size.div_ceil(4)
                && amount(spent, "tokens")? == size.div_ceil(4)
                && amount(spent, "storageOperations")? == amount(q, "storageOperations")?,
        )?;
        let decode = amount(q, "decodeWorkUnits")?;
        let encode = amount(q, "encodeWorkUnits")?;
        if self == Self::VisualH3 {
            check(amount(q, "mediaBytesRead")? > 0 && decode > 0 && encode > 0)
        } else {
            check(amount(q, "mediaBytesRead")? == 0 && decode == 0 && encode == 0)
        }
    }
}
