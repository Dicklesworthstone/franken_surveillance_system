#![forbid(unsafe_code)]
//! Historical standing admission for one immutable review revision. Never a send receipt.
//! Semantic plane: "authority".

use std::collections::BTreeSet;

use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest};
use fss_ipc::NotificationAdmission;
use fss_runtime::effect_journal::EffectPersistenceError;

use super::{NotificationCandidate, codec::digest_valid, invalid};
use crate::standing_alerts::{
    MAX_PENDING_STANDING_ALERTS, MAX_STANDING_ALERT_RULES, StandingAlertDecision,
    StandingAlertRule, SuppressionReason,
};
use crate::supervisor_notifications::StandingAdmission;

// Append-only wire order. Tag 0 is queued. The IPC and cold projections share
// the same reason names and attention policy. Urgency does not imply severity.
pub(super) const REASONS: [(SuppressionReason, &str, bool); 15] = {
    use SuppressionReason::*;
    [
        (Disabled, "disabled", false),
        (Revoked, "revoked", false),
        (ApprovalMismatch, "approval_mismatch", true),
        (InvalidRetainedEvidence, "invalid_evidence", true),
        (RequiresCorroboration, "needs_corroboration", false),
        (TerminalOrRejectedState, "terminal_or_rejected", false),
        (BenignRoutineExcluded, "benign_excluded", false),
        (KindFiltered, "kind_filtered", false),
        (ZoneFiltered, "zone_filtered", false),
        (AlreadyDispatched, "duplicate_or_indeterminate", false),
        (CooldownActive, "cooldown", true),
        (RateLimited, "rate_limited", true),
        (CircuitOpen, "circuit_open", true),
        (QueueFull, "queue_full", true),
        (
            IndeterminateCapacityExhausted,
            "unresolved_at_capacity",
            true,
        ),
    ]
};

pub(super) fn needs_attention(decision: NotificationAdmission) -> bool {
    matches!(decision, NotificationAdmission::Evaluated(counts)
        if REASONS.iter().zip(&counts[1..]).any(|((_, _, urgent), n)| *urgent && *n != 0))
}

impl SuppressionReason {
    pub(crate) fn review_label(self) -> (&'static str, bool) {
        REASONS
            .iter()
            .find(|row| row.0 == self)
            .map_or(("unknown", true), |row| (row.1, row.2))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Disposition {
    Queued,
    Held(SuppressionReason),
}

impl Disposition {
    fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Held(reason) => reason.review_label().0,
        }
    }

    fn tag(self) -> Result<u8, EffectPersistenceError> {
        match self {
            Self::Queued => Ok(0),
            Self::Held(reason) => REASONS
                .iter()
                .position(|row| row.0 == reason)
                .map(|index| (index + 1) as u8)
                .ok_or_else(|| invalid("unregistered standing reason")),
        }
    }

    fn from_tag(tag: u8) -> Result<Self, EffectPersistenceError> {
        if tag == 0 {
            return Ok(Self::Queued);
        }
        REASONS
            .get(usize::from(tag) - 1)
            .map(|row| Self::Held(row.0))
            .ok_or_else(|| invalid("invalid standing reason"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RuleReview {
    commitment: ContentDigest,
    enabled: bool,
    revoked: bool,
    disposition: Disposition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ReviewState {
    Evaluated {
        rows: Vec<RuleReview>,
        attention: bool,
    },
    SnapshotUnavailable,
    MissingEvent,
    Superseded(u64),
}

impl ReviewState {
    fn evaluated(rows: Vec<RuleReview>) -> Self {
        // Compute once per publication or replay. Status polling must not
        // walk every rule of every incident on every camera tick.
        let attention = rows.iter().any(|row| {
            matches!(
                row.disposition, Disposition::Held(reason) if reason.review_label().1
            )
        });
        Self::Evaluated { rows, attention }
    }
}

/// Bounded, inert explanation of the standing decision at original publication.
/// The containing record supplies event, revision, policy fingerprint and commit roots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandingReview {
    manifest: ContentDigest,
    pending_before: u32,
    state: ReviewState,
}

impl StandingReview {
    /// Checks the optional status-only suffix on a hypothesis delta. This
    /// validates its grammar, never the existence or custody of a review.
    #[must_use]
    pub fn valid_live_annotation(text: &str, revision: u64) -> bool {
        let mut fields = text.split_ascii_whitespace();
        let Some(first) = fields.next() else {
            return false;
        };
        let Some(review) = fields
            .next_back()
            .and_then(|s| s.strip_prefix("retained_review="))
        else {
            return false;
        };
        if let Some(later) = first.strip_prefix("standing_superseded_by_rev=") {
            return review == "see_latest"
                && fields.next().is_none()
                && later
                    .parse::<u64>()
                    .is_ok_and(|n| n > revision && n.to_string() == later);
        }
        if review != "unconfirmed"
            && !ContentDigest::parse(review).is_ok_and(|d| digest_valid(d) && d.to_text() == review)
        {
            return false;
        }
        if matches!(
            first,
            "standing_unknown=snapshot_unavailable" | "standing_unknown=event_unavailable"
        ) {
            return fields.next().is_none();
        }
        let count = |word: &str| word.parse::<u8>().ok().filter(|n| n.to_string() == word);
        let Some(queued) = first.strip_prefix("standing_queued=").and_then(count) else {
            return false;
        };
        let mut total = usize::from(queued);
        let mut previous = "";
        for field in fields {
            let Some((name, value)) = field.split_once('=') else {
                return false;
            };
            // The producer emits each nonzero reason once in sorted order.
            if name <= previous || !REASONS.iter().any(|(_, label, _)| *label == name) {
                return false;
            }
            let Some(n) = count(value).filter(|n| *n != 0) else {
                return false;
            };
            previous = name;
            total += usize::from(n);
        }
        (1..=MAX_STANDING_ALERT_RULES).contains(&total)
    }

    /// True only when every rule queued this observation. An enqueue
    /// still supplies no evidence about subsequent delivery.
    pub(super) fn all_queued(&self) -> bool {
        matches!(&self.state, ReviewState::Evaluated { rows, .. }
            if !rows.is_empty() && rows.iter().all(|row| row.disposition == Disposition::Queued))
    }

    /// Status readers receive the same bounded outcome counts as a live
    /// announcement. The historical rule and manifest identities stay private.
    pub(crate) fn live_counts(&self) -> Result<NotificationAdmission, EffectPersistenceError> {
        Ok(match &self.state {
            ReviewState::SnapshotUnavailable => NotificationAdmission::SnapshotUnavailable,
            ReviewState::MissingEvent => NotificationAdmission::MissingEvent,
            ReviewState::Superseded(revision) => NotificationAdmission::Superseded(*revision),
            ReviewState::Evaluated { rows, .. } => {
                let mut counts = [0; REASONS.len() + 1];
                for row in rows {
                    // Validated records have at most 32 rules and only registered tags.
                    counts[usize::from(row.disposition.tag()?)] += 1;
                }
                NotificationAdmission::Evaluated(counts)
            }
        })
    }

    pub(crate) fn capture(
        candidate: &NotificationCandidate,
        manifest: ContentDigest,
        pending_before: usize,
        rules: &[StandingAlertRule],
        admission: &StandingAdmission,
    ) -> Result<Self, EffectPersistenceError> {
        let state = match admission {
            StandingAdmission::SnapshotUnavailable => ReviewState::SnapshotUnavailable,
            StandingAdmission::MissingEvent => ReviewState::MissingEvent,
            StandingAdmission::Superseded(revision) => ReviewState::Superseded(*revision),
            StandingAdmission::Evaluated(decisions) => {
                if rules.is_empty()
                    || rules.len() > MAX_STANDING_ALERT_RULES
                    || decisions.len() != rules.len()
                {
                    return Err(invalid("incomplete standing rule decisions"));
                }
                let mut rows = Vec::with_capacity(rules.len());
                for (rule, decision) in rules.iter().zip(decisions) {
                    let commitment = rule.commitment_digest();
                    let disposition = match decision {
                        StandingAlertDecision::Dispatch(intent)
                            if intent.rule_id == rule.rule_id
                                && intent.rule_approval_digest == commitment
                                && rule.approval_digest == commitment
                                && intent.event_id == candidate.event_id
                                && intent.event_revision == candidate.event_revision
                                && intent.event_root == candidate.state_root
                                && intent.event_revision_digest == candidate.event_digest =>
                        {
                            Disposition::Queued
                        }
                        StandingAlertDecision::Suppressed { rule_id, reason }
                            if rule_id == &rule.rule_id =>
                        {
                            Disposition::Held(*reason)
                        }
                        _ => return Err(invalid("standing decision binding mismatch")),
                    };
                    rows.push(RuleReview {
                        commitment,
                        enabled: rule.enabled,
                        revoked: rule.revoked,
                        disposition,
                    });
                }
                ReviewState::evaluated(rows)
            }
        };
        let pending_before =
            u32::try_from(pending_before).map_err(|_| EffectPersistenceError::Capacity)?;
        Ok(Self {
            manifest,
            pending_before,
            state,
        })
    }

    /// Human review hint only. The full per-rule history remains in the pinned journal.
    #[must_use]
    pub fn status(&self) -> &'static str {
        match &self.state {
            ReviewState::SnapshotUnavailable => "snapshot_unavailable",
            ReviewState::MissingEvent => "event_unavailable",
            ReviewState::Superseded(_) => "superseded",
            ReviewState::Evaluated {
                attention: true, ..
            } => "attention_required",
            ReviewState::Evaluated { rows, .. }
                if rows.iter().any(|r| r.disposition == Disposition::Queued) =>
            {
                "queued"
            }
            ReviewState::Evaluated { .. } => "held",
        }
    }

    pub(super) fn observed_attention(&self) -> Option<bool> {
        match &self.state {
            ReviewState::Evaluated { attention, .. } => Some(*attention),
            _ => None,
        }
    }

    pub(super) fn encode(
        &self,
        enc: &mut CanonicalEncoder,
        candidate: &NotificationCandidate,
    ) -> Result<(), EffectPersistenceError> {
        if !digest_valid(self.manifest)
            || self.pending_before as usize > MAX_PENDING_STANDING_ALERTS
        {
            return Err(invalid("invalid standing admission basis"));
        }
        enc.digest(self.manifest);
        enc.u32(self.pending_before);
        match &self.state {
            ReviewState::SnapshotUnavailable => enc.tag(1),
            ReviewState::MissingEvent => enc.tag(2),
            ReviewState::Superseded(newer) => {
                if *newer <= candidate.event_revision {
                    return Err(invalid("standing supersession does not advance revision"));
                }
                enc.tag(3);
                enc.u64(*newer);
            }
            ReviewState::Evaluated { rows, .. } => {
                if rows.is_empty() || rows.len() > MAX_STANDING_ALERT_RULES {
                    return Err(invalid("invalid standing admission count"));
                }
                enc.tag(0);
                enc.u32(rows.len() as u32);
                let mut pending = self.pending_before as usize;
                let mut seen = BTreeSet::new();
                let mut counts = [0; REASONS.len() + 1];
                for row in rows {
                    if !digest_valid(row.commitment) || !seen.insert(row.commitment) {
                        return Err(invalid("invalid or repeated standing commitment"));
                    }
                    // Match check_admission's predicate order. A failed proof
                    // precedes every rule. Sticky revocation can also refuse
                    // a rule whose manifest does not mark it revoked.
                    use SuppressionReason::*;
                    match row.disposition {
                        Disposition::Held(InvalidRetainedEvidence | Revoked) => {}
                        _ if row.revoked => {
                            return Err(invalid("standing result bypasses revocation"));
                        }
                        Disposition::Held(Disabled) if !row.enabled => {}
                        Disposition::Held(Disabled) => {
                            return Err(invalid("enabled standing rule reported disabled"));
                        }
                        _ if !row.enabled => {
                            return Err(invalid("standing result bypasses disabled rule"));
                        }
                        Disposition::Queued => {
                            if pending >= MAX_PENDING_STANDING_ALERTS {
                                return Err(invalid("impossible standing enqueue"));
                            }
                            pending += 1;
                        }
                        Disposition::Held(QueueFull) if pending != MAX_PENDING_STANDING_ALERTS => {
                            return Err(invalid("standing queue had free capacity"));
                        }
                        Disposition::Held(CooldownActive | RateLimited | CircuitOpen)
                            if pending == MAX_PENDING_STANDING_ALERTS =>
                        {
                            return Err(invalid("standing result bypasses queue capacity"));
                        }
                        Disposition::Held(_) => {}
                    }
                    enc.digest(row.commitment);
                    enc.bool(row.enabled);
                    enc.bool(row.revoked);
                    let tag = row.disposition.tag()?;
                    counts[usize::from(tag)] += 1;
                    enc.tag(tag);
                }
                NotificationAdmission::Evaluated(counts)
                    .validate_for(candidate.state, candidate.event_revision)
                    .map_err(|_| invalid("standing results contradict evidence or event state"))?;
            }
        }
        Ok(())
    }

    pub(super) fn decode(dec: &mut CanonicalDecoder<'_>) -> Result<Self, EffectPersistenceError> {
        let bad = |_| invalid("malformed standing admission");
        let manifest = dec.digest().map_err(bad)?;
        let pending_before = dec.u32().map_err(bad)?;
        let state = match dec.tag().map_err(bad)? {
            0 => {
                let count = dec.u32().map_err(bad)? as usize;
                if count == 0 || count > MAX_STANDING_ALERT_RULES {
                    return Err(invalid("invalid standing rule count"));
                }
                let mut rows = Vec::with_capacity(count);
                for _ in 0..count {
                    rows.push(RuleReview {
                        commitment: dec.digest().map_err(bad)?,
                        enabled: dec.bool().map_err(bad)?,
                        revoked: dec.bool().map_err(bad)?,
                        disposition: Disposition::from_tag(dec.tag().map_err(bad)?)?,
                    });
                }
                ReviewState::evaluated(rows)
            }
            1 => ReviewState::SnapshotUnavailable,
            2 => ReviewState::MissingEvent,
            3 => ReviewState::Superseded(dec.u64().map_err(bad)?),
            _ => return Err(invalid("invalid standing admission state")),
        };
        // The enclosing canonical round trip validates all cross-field constraints.
        Ok(Self {
            manifest,
            pending_before,
            state,
        })
    }

    pub(super) fn to_json(&self) -> String {
        let detail = match &self.state {
            ReviewState::Evaluated { rows, .. } => {
                let rules = rows
                    .iter()
                    .map(|r| {
                        format!(
                            r#"{{"commitment":"{}","enabled":{},"revoked":{},"outcome":"{}"}}"#,
                            r.commitment.to_text(),
                            r.enabled,
                            r.revoked,
                            r.disposition.label()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!(r#","rules":[{rules}]"#)
            }
            ReviewState::Superseded(revision) => format!(r#","newer_revision":{revision}"#),
            _ => String::new(),
        };
        format!(
            r#"{{"status":"{}","severity":"unknown","manifest_digest":"{}","pending_before":{},"queue_limit":{},"delivery":"unknown"{detail}}}"#,
            self.status(),
            self.manifest.to_text(),
            self.pending_before,
            MAX_PENDING_STANDING_ALERTS
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        MAX_NOTIFICATION_RECORD_BYTES, codec,
        tests::{candidate, scope},
    };
    use super::*;
    use fss_core::EventState;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn evaluated(count: usize, disposition: Disposition, pending: usize) -> StandingReview {
        let rows = (0..count)
            .map(|i| RuleReview {
                commitment: ContentDigest::sha256(format!("rule-{i}").as_bytes()),
                enabled: true,
                revoked: false,
                disposition,
            })
            .collect();
        StandingReview {
            manifest: ContentDigest::sha256(b"manifest"),
            pending_before: pending as u32,
            state: ReviewState::evaluated(rows),
        }
    }

    #[test]
    fn maximum_rule_set_fits_one_record_and_invalid_binds_fail_closed() -> Test {
        let scope = scope();
        let event = candidate(&"e".repeat(128), 2, EventState::Corroborated)?;
        let encode = |review: &StandingReview| codec::encode_record(&scope, &event, Some(review));
        let max = MAX_STANDING_ALERT_RULES;
        let review = evaluated(max, Disposition::Queued, MAX_PENDING_STANDING_ALERTS - max);
        let legacy = codec::encode(&scope, &event)?;
        let bytes = encode(&review)?;
        assert_eq!(bytes.len() - legacy.len(), 42 + 36 * max);
        assert!(bytes.len() <= MAX_NOTIFICATION_RECORD_BYTES);
        assert_eq!(
            codec::decode(&scope, &bytes)?,
            (event.clone(), Some(review.clone()))
        );
        for end in 0..bytes.len() {
            assert!(
                codec::decode(&scope, &bytes[..end]).is_err(),
                "accepted prefix {end}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(codec::decode(&scope, &trailing).is_err());
        let mut invalid_count = bytes.clone();
        let begin = legacy.len() + 38;
        invalid_count[begin..begin + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(codec::decode(&scope, &invalid_count).is_err());
        let mut invalid_reason = bytes;
        *invalid_reason.last_mut().ok_or("empty observation")? = 255;
        assert!(codec::decode(&scope, &invalid_reason).is_err());
        assert!(encode(&evaluated(0, Disposition::Queued, 0)).is_err());
        assert!(encode(&evaluated(max + 1, Disposition::Queued, 0)).is_err());
        assert!(
            encode(&evaluated(
                max,
                Disposition::Queued,
                MAX_PENDING_STANDING_ALERTS - max + 1
            ))
            .is_err()
        );
        let mut changed = review.clone();
        if let ReviewState::Evaluated { rows, .. } = &mut changed.state {
            rows[1].commitment = rows[0].commitment;
        }
        assert!(encode(&changed).is_err());
        let mut changed = review;
        if let ReviewState::Evaluated { rows, .. } = &mut changed.state {
            rows[0].revoked = true;
        }
        assert!(encode(&changed).is_err());
        changed.state = ReviewState::Superseded(2);
        assert!(encode(&changed).is_err());
        changed.state = ReviewState::Superseded(3);
        assert_eq!(codec::decode(&scope, &encode(&changed)?)?.1, Some(changed));
        Ok(())
    }

    #[test]
    fn replay_rejects_conflicting_rule_flags_evidence_and_event_state() -> Test {
        use SuppressionReason::*;
        let scope = scope();
        let event = candidate("event:contradiction", 2, EventState::Corroborated)?;
        let held = evaluated(1, Disposition::Held(CooldownActive), 0);
        let bytes = codec::encode_record(&scope, &event, Some(&held))?;
        let end = bytes.len();
        for (index, value) in [
            (end - 3, 0), // disabled rule past the enabled check
            (end - 2, 1), // revoked rule past revocation
            (end - 1, 1), // enabled rule reporting disabled
            (end - 1, 6), // terminal disposition on a corroborated event
        ] {
            let mut bad = bytes.clone();
            bad[index] = value;
            assert!(
                codec::decode(&scope, &bad).is_err(),
                "accepted {index} = {value}"
            );
        }
        let terminal = candidate("event:contradiction", 3, EventState::Resolved)?;
        for disposition in [Disposition::Queued, Disposition::Held(QueueFull)] {
            let pending = if disposition == Disposition::Queued {
                0
            } else {
                MAX_PENDING_STANDING_ALERTS
            };
            let review = evaluated(1, disposition, pending);
            assert!(codec::encode_record(&scope, &terminal, Some(&review)).is_err());
        }
        for reason in [
            InvalidRetainedEvidence,
            IndeterminateCapacityExhausted,
            CooldownActive,
            RateLimited,
            CircuitOpen,
        ] {
            let mut review = evaluated(
                2,
                Disposition::Held(reason),
                MAX_PENDING_STANDING_ALERTS - 1,
            );
            if let ReviewState::Evaluated { rows, .. } = &mut review.state {
                rows[0].disposition = Disposition::Queued;
            }
            assert!(codec::encode_record(&scope, &event, Some(&review)).is_err());
        }
        // Invalid proof and sticky engine revocation precede the static enabled flag.
        for reason in [InvalidRetainedEvidence, Revoked] {
            let mut review = evaluated(1, Disposition::Held(reason), 0);
            if let ReviewState::Evaluated { rows, .. } = &mut review.state {
                rows[0].enabled = false;
            }
            let bytes = codec::encode_record(&scope, &terminal, Some(&review))?;
            assert_eq!(codec::decode(&scope, &bytes)?.1, Some(review));
        }
        Ok(())
    }

    #[test]
    fn pressure_evidence_keeps_every_reason_and_the_last_available_slot() -> Test {
        let scope = scope();
        let event = candidate("event:pressure", 1, EventState::Corroborated)?;
        let encode = |review: &StandingReview| codec::encode_record(&scope, &event, Some(review));
        for (index, (reason, label, attention)) in REASONS.into_iter().enumerate() {
            let pending = if reason == SuppressionReason::QueueFull {
                MAX_PENDING_STANDING_ALERTS
            } else {
                0
            };
            let mut review = evaluated(1, Disposition::Held(reason), pending);
            if let ReviewState::Evaluated { rows, .. } = &mut review.state {
                rows[0].enabled = reason != SuppressionReason::Disabled;
            }
            let mut observed = event.clone();
            if reason == SuppressionReason::TerminalOrRejectedState {
                observed.state = EventState::Resolved;
                observed.prepare_alert = false;
            }
            let bytes = codec::encode_record(&scope, &observed, Some(&review))?;
            assert_eq!(bytes.last().copied(), Some((index + 1) as u8));
            let decoded = codec::decode(&scope, &bytes)?.1.ok_or("lost decision")?;
            assert_eq!(decoded, review);
            assert!(
                decoded
                    .to_json()
                    .contains(&format!(r#""outcome":"{label}""#))
            );
            assert_eq!(decoded.observed_attention(), Some(attention));
            let mut expected = [0; 16];
            expected[index + 1] = 1;
            assert_eq!(
                decoded.live_counts()?,
                NotificationAdmission::Evaluated(expected)
            );
        }
        let full = Disposition::Held(SuppressionReason::QueueFull);
        assert!(encode(&evaluated(1, full, MAX_PENDING_STANDING_ALERTS - 1)).is_err());
        assert!(encode(&evaluated(1, full, MAX_PENDING_STANDING_ALERTS + 1)).is_err());
        let mut mixed = evaluated(2, full, MAX_PENDING_STANDING_ALERTS - 1);
        if let ReviewState::Evaluated { rows, .. } = &mut mixed.state {
            rows[0].disposition = Disposition::Queued;
        }
        let decoded = codec::decode(&scope, &encode(&mixed)?)?
            .1
            .ok_or("missing mixed decision")?;
        assert_eq!(decoded.status(), "attention_required");
        let mut expected = [0; 16];
        expected[0] = 1;
        expected[14] = 1;
        assert_eq!(
            decoded.live_counts()?,
            NotificationAdmission::Evaluated(expected)
        );
        assert_eq!(decoded, mixed);
        Ok(())
    }
}
