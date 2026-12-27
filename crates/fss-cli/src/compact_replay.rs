#![forbid(unsafe_code)]
//! A compact response selects an exact, independently authorized AOP-003 read.
//! Only the view and its original token allowance are request inputs. Neither
//! authority nor commands are ever taken from a client-supplied projection.

use crate::json_output::{object, render_canonical_json_value, string};
use fss_core::json_input::{MAX_MCP_TOOL_OUTPUT_BYTES, Value, parse};
use fss_core::{AgentView, ContentDigest};

const REPLAY_ARGUMENTS: &str = "--hydrate-compact --max-hydration-bytes";
const REPLAY_WITH_CONTEXT: &str = "--root --principal --hydrate-compact --max-hydration-bytes";

/// Bind the price and identity once, before trying different compact layouts.
#[derive(Clone, Copy)]
pub(crate) struct FullAnswer {
    bytes: usize,
    pub(crate) digest: ContentDigest,
}

impl From<&str> for FullAnswer {
    fn from(full: &str) -> Self {
        Self {
            bytes: full.len(),
            digest: ContentDigest::sha256(full.as_bytes()),
        }
    }
}

/// Price the exact native JSON envelope, excluding transport framing. The full
/// envelope contains both /contractBasis and /payload in one admission.
fn offer(full: FullAnswer, tokens: Option<u64>, durable: bool, requires: &str) -> String {
    if durable {
        // A live session read can persist a clock watermark. Neither a second
        // open nor a current workspace projection recovers an immutable opening.
        return resnapshot("session_clock_admission");
    }
    if full.bytes > MAX_MCP_TOOL_OUTPUT_BYTES {
        return resnapshot("answer_exceeds_output_bound");
    }
    // The enclosing op/operationId already identifies AOP-003. Preserve the
    // default negotiation by omitting budgetTokens unless supplied explicitly.
    let mut fields = vec![
        ("v", "2".into()),
        ("requires", string(requires)),
        ("fullBytes", full.bytes.to_string()),
        ("estimatedTokens", full.bytes.div_ceil(4).to_string()),
        ("answer", string(&full.digest.to_text())),
    ];
    if let Some(limit) = tokens {
        fields.push(("budgetTokens", limit.to_string()));
    }
    object(&fields)
}

fn resnapshot(reason: &str) -> String {
    object(&[
        ("v", "2".into()),
        ("status", string("resnapshot_required")),
        ("reason", string(reason)),
        ("operation", string("session.orient")),
    ])
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Profile {
    Pulse,
    Open,
    Orient,
}

impl Profile {
    fn describe(self, handle: String) -> (&'static str, String) {
        if self == Self::Pulse {
            return ("hydration", handle);
        }
        let mut handles = vec![("fullCapsule", handle)];
        if self == Self::Orient {
            handles.push((
                "contractBasis",
                object(&[
                    ("via", string("fullCapsule")),
                    ("pointer", string("/contractBasis")),
                ]),
            ));
        }
        ("hydrationHandles", object(&handles))
    }

    /// The cold reader compares the full warnings and contradictions against
    /// the compact document. A price would promise an unverifiable replay.
    pub(crate) fn require_full_view(self, mut fields: Vec<(&str, String)>) -> String {
        fields.push(self.describe(resnapshot("safety_context_requires_full_view")));
        object(&fields)
    }
}

/// Preserve critical context even if the projection itself cannot be submitted
/// as a single native argument. Never advertise an unreachable read.
pub(crate) fn projection(
    mut fields: Vec<(&str, String)>,
    full: FullAnswer,
    tokens: Option<u64>,
    durable: bool,
    profile: Profile,
) -> String {
    let durable = durable || profile == Profile::Open;
    fields.push(profile.describe(offer(full, tokens, durable, REPLAY_WITH_CONTEXT)));
    let wire = object(&fields);
    // A deployment-only reader already supplied the root and principal. When
    // repeating those two flag names would force a Pulse refusal, list just the
    // additional replay options. The same caller context is still mandatory.
    let excess = wire
        .len()
        .saturating_sub(crate::compact_envelope::COMPACT_PULSE_MAX_BYTES);
    if profile == Profile::Pulse
        && !durable
        && full.bytes <= MAX_MCP_TOOL_OUTPUT_BYTES
        && (1..=REPLAY_WITH_CONTEXT.len() - REPLAY_ARGUMENTS.len()).contains(&excess)
    {
        fields.pop();
        fields.push(profile.describe(offer(full, tokens, durable, REPLAY_ARGUMENTS)));
        return object(&fields);
    }
    if wire.len() <= crate::MAX_ARG_TOKEN_BYTES || durable {
        return wire;
    }
    fields.pop();
    fields.push(profile.describe(resnapshot("projection_exceeds_input_bound")));
    object(&fields)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Resnapshot,
    Budget,
}

/// The four public anchor fields suffice to detect a moved deployment before
/// suggesting a larger grant. Matching them does not prove a replay is current.
#[derive(Clone, Debug, Eq, PartialEq)]
struct QuotedAnswer {
    site_digest: ContentDigest,
    epoch: u64,
    sequence: u64,
    root: ContentDigest,
    digest: ContentDigest,
}

/// Store fingerprints and counters, never the supplied projection text.
/// The regenerated projection binds the full answer digest, principal,
/// anchor, basis, protected worlds, omissions, warnings and exact wire price.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Replay {
    pub(crate) view: AgentView,
    pub(crate) tokens: Option<u64>,
    pub(crate) document: ContentDigest,
    pub(crate) maximum: usize,
    answer: Option<Box<QuotedAnswer>>,
    refusal: Option<Refusal>,
}

fn digest(value: &Value) -> ContentDigest {
    ContentDigest::sha256(render_canonical_json_value(value).as_bytes())
}

impl Replay {
    pub(crate) fn parse(wire: &str, maximum: usize, principal: &str) -> Option<Self> {
        use crate::compact_wire_client::{
            CompactHydrationState, CompactWireError, ParsedAgentWireReply, WireClientPolicy,
            classify_parsed, native_document,
        };
        // Keep the input parser's stricter request bounds. A replay is a
        // compact quote, never a multi-megabyte paid response.
        let wire = native_document(wire);
        let parsed = parse(wire).ok()?;
        let fields = parsed.object()?;
        let schema = fields.get("schema")?.text()?;
        if schema != crate::compact_envelope::COMPACT_RESPONSE_ENVELOPE_SCHEMA
            && schema != fss_core::AgentResponseEnvelope::SCHEMA
        {
            return None;
        }
        let view_key = match fields.get("wireProfile")?.text()? {
            "compact_pulse" => "view",
            "compact" => "effectiveViewId",
            _ => return None,
        };
        let view = AgentView::from_id(fields.get(view_key)?.text()?).ok()?;
        if !matches!(
            view,
            AgentView::Pulse | AgentView::Brief | AgentView::EpistemicMap
        ) {
            return None;
        }
        let mut replay = Self {
            view,
            tokens: None,
            document: digest(&parsed),
            maximum,
            answer: None,
            refusal: Some(Refusal::Resnapshot),
        };
        // A recognizable but obsolete or malformed projection gets the same
        // anchored refresh guidance as a changed answer. Never use its price
        // to ask for more bytes. Only a strict caller-bound offer can select
        // a projection to regenerate, and check() still verifies both digests.
        let policy = WireClientPolicy {
            expected_principal: Some(principal.to_owned()),
            expected_basis_digest: Some(fss_core::reference_contract_basis().basis_digest()),
            ..WireClientPolicy::default()
        };
        let quote = match classify_parsed(wire, &parsed, &policy) {
            Ok(ParsedAgentWireReply::CompactPulse(q) | ParsedAgentWireReply::CompactOrient(q)) => q,
            Err(CompactWireError::MissingOrInvalidField("budgetTokens")) => return None,
            _ => return Some(replay),
        };
        let CompactHydrationState::PricedOffer {
            full_bytes,
            answer_digest,
            budget_tokens,
            ..
        } = quote.hydration
        else {
            return Some(replay);
        };
        replay.tokens = budget_tokens;
        replay.answer = Some(Box::new(QuotedAnswer {
            site_digest: ContentDigest::sha256(quote.anchor_site.as_bytes()),
            epoch: quote.anchor_epoch,
            sequence: quote.anchor_seq,
            root: quote.anchor_root,
            digest: answer_digest,
        }));
        replay.refusal = (full_bytes > maximum).then_some(Refusal::Budget);
        Some(replay)
    }

    pub(crate) fn refusal_at(&self, anchor: &fss_core::LedgerAnchor) -> Option<Refusal> {
        if self.answer.as_ref().is_none_or(|answer| {
            answer.epoch != anchor.ledger_epoch
                || answer.sequence != anchor.commit_sequence
                || answer.root != anchor.state_root
                || answer.site_digest != ContentDigest::sha256(anchor.site_lineage.as_bytes())
        }) {
            return Some(Refusal::Resnapshot);
        }
        self.refusal
    }

    pub(crate) fn check(&self, compact: &str, full: &str) -> Result<(), Refusal> {
        if let Some(reason) = self.refusal {
            return Err(reason);
        }
        // Admission already accepted the original quote. Any expansion past
        // the cap now means the answer changed. Never suggest spending more
        // to recover a different answer.
        if full.len() > self.maximum {
            return Err(Refusal::Resnapshot);
        }
        let regenerated = parse(compact).map_err(|_| Refusal::Resnapshot)?;
        if digest(&regenerated) != self.document
            || self.answer.as_ref().map(|a| a.digest)
                != Some(ContentDigest::sha256(full.as_bytes()))
        {
            return Err(Refusal::Resnapshot);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: &str = "principal:test";

    fn pulse(answer: &str, durable: bool) -> String {
        let digest = string(&ContentDigest::sha256(b"fixture").to_text());
        object(&[
            (
                "schema",
                string(crate::compact_envelope::COMPACT_RESPONSE_ENVELOPE_SCHEMA),
            ),
            ("wireProfile", string("compact_pulse")),
            ("op", string("AOP-003")),
            ("outcome", string("ok")),
            ("principalId", string(CALLER)),
            ("view", string("AVIEW-001")),
            (
                "contractBasisDigest",
                string(
                    &fss_core::reference_contract_basis()
                        .basis_digest()
                        .to_text(),
                ),
            ),
            (
                "anchor",
                object(&[
                    ("site", string("site:test")),
                    ("epoch", "0".into()),
                    ("seq", "0".into()),
                    ("root", digest.clone()),
                ]),
            ),
            ("epistemicState", string("not_observable")),
            ("completeness", string("partial")),
            ("decisionFingerprint", digest.clone()),
            ("payloadDigest", digest.clone()),
            ("coverageStatus", string("uncertified")),
            ("absenceCertified", "false".into()),
            ("coverageGaps", "[]".into()),
            ("protectedWorlds", r#"["must-keep"]"#.into()),
            ("contradictions", "[]".into()),
            ("obligations", "[]".into()),
            ("indeterminate", "[]".into()),
            ("warnings", "[]".into()),
            ("affordances", "[]".into()),
            (
                "compressionReceipt",
                object(&[
                    ("digest", digest),
                    ("stop", string("target_budget")),
                    ("fullBytes", answer.len().to_string()),
                    ("protectedWorlds", "1".into()),
                    ("contradictions", "0".into()),
                    ("coverageGaps", "0".into()),
                    ("obligations", "0".into()),
                    ("warnings", "0".into()),
                    ("omittedClasses", "3".into()),
                ]),
            ),
            (
                "hydration",
                offer(answer.into(), Some(120), durable, REPLAY_WITH_CONTEXT),
            ),
        ])
    }

    #[test]
    fn pins_exact_projection_and_full_answer() -> Result<(), &'static str> {
        let original = pulse("first", false);
        let replay = Replay::parse(&original, 5, CALLER).ok_or("valid replay")?;
        assert_eq!(replay.view, AgentView::Pulse);
        assert_eq!(replay.tokens, Some(120));
        assert_eq!(replay.check(&original, "first"), Ok(()));
        assert_eq!(replay.check(&original, "other"), Err(Refusal::Resnapshot));
        assert_eq!(
            replay.check(&pulse("other", false), "other"),
            Err(Refusal::Resnapshot)
        );
        let altered = original.replace("must-keep", "relabelled");
        assert_eq!(
            Replay::parse(&altered, 5, CALLER)
                .ok_or("mutated")?
                .check(&original, "first"),
            Err(Refusal::Resnapshot)
        );
        assert_eq!(
            Replay::parse(&original, 4, CALLER)
                .ok_or("limited")?
                .refusal,
            Some(Refusal::Budget)
        );
        assert_eq!(replay.check(&original, "longer"), Err(Refusal::Resnapshot));
        assert_eq!(
            replay.check(&pulse("longer", false), "longer"),
            Err(Refusal::Resnapshot)
        );
        Ok(())
    }

    #[test]
    fn session_and_unrecognized_versions_never_become_fresh_reads() -> Result<(), &'static str> {
        let valid = pulse("answer", false);
        for document in [
            pulse("answer", true),
            valid.replace(r#""v":2"#, r#""v":3"#),
            valid.replace("AOP-003", "AOP-001"),
            valid.replace("hydration", "oldHandle"),
            valid.replace(
                "fss.agent_response_compact_envelope.v1",
                fss_core::AgentResponseEnvelope::SCHEMA,
            ),
            valid.replace(r#""must-keep""#, ""),
            valid.replace("estimatedTokens", "estimate"),
            valid.replace(CALLER, "principal:other"),
            format!(
                "{valid}{}",
                " ".repeat(crate::compact_envelope::COMPACT_PULSE_MAX_BYTES)
            ),
        ] {
            assert_ne!(document, valid);
            for cap in [1, 100] {
                let replay = Replay::parse(&document, cap, CALLER).ok_or("projection")?;
                assert_eq!(replay.refusal, Some(Refusal::Resnapshot));
                assert_eq!((replay.answer, replay.tokens), (None, None));
            }
        }
        assert!(Replay::parse(&valid.replace("schema", "oldSchema"), 100, CALLER).is_none());
        assert!(Replay::parse(&valid.replace("120", "99999"), 100, CALLER).is_none());
        assert!(Replay::parse(&valid.replace(r#""v":2"#, r#""v":2,"v":2"#), 100, CALLER).is_none());
        Ok(())
    }

    #[test]
    fn pulse_preserves_the_price_and_authority_at_the_exact_wire_limit() {
        use crate::compact_envelope::COMPACT_PULSE_MAX_BYTES;

        let answer = FullAnswer::from("an immutable full answer");
        let project = |principal: &str, durable| {
            projection(
                vec![("principalId", string(principal))],
                answer,
                Some(300),
                durable,
                Profile::Pulse,
            )
        };
        let ordinary = project("α", false);
        assert!(ordinary.contains(REPLAY_WITH_CONTEXT));
        let room = COMPACT_PULSE_MAX_BYTES - ordinary.len();
        let exact = format!("α{}", "p".repeat(room));
        assert_eq!(project(&exact, false).len(), COMPACT_PULSE_MAX_BYTES);
        assert!(project(&exact, false).contains(REPLAY_WITH_CONTEXT));
        let savings = REPLAY_WITH_CONTEXT.len() - REPLAY_ARGUMENTS.len();
        let tight = format!("{exact}{}", "q".repeat(savings));
        let wire = project(&tight, false);
        assert_eq!(wire.len(), COMPACT_PULSE_MAX_BYTES);
        assert!(wire.contains(&tight));
        assert!(wire.contains(&offer(answer, Some(300), false, REPLAY_ARGUMENTS)));
        assert!(project(&format!("{tight}x"), false).len() > COMPACT_PULSE_MAX_BYTES);
        assert!(project(&tight, true).contains("session_clock_admission"));
    }

    #[test]
    fn unavailable_replay_preserves_warnings_without_offering_commands() {
        let warning = "x".repeat(crate::MAX_ARG_TOKEN_BYTES);
        let fields = vec![("warnings", string(&warning))];
        let answer = FullAnswer::from("answer");
        let oversized = projection(fields.clone(), answer, None, false, Profile::Orient);
        assert!(oversized.contains(&warning));
        assert!(oversized.contains("projection_exceeds_input_bound"));
        assert!(!oversized.contains("requires"));
        let opening = projection(fields, answer, None, false, Profile::Open);
        assert!(opening.contains("session_clock_admission"));
        assert!(!opening.contains("requires"));
        assert!(!opening.contains("session open"));
    }
}
