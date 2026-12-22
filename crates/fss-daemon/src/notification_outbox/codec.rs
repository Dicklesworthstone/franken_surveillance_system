#![forbid(unsafe_code)]
//! Bounded canonical review references. Decoding creates no live grant or dispatch permit.

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, DigestAlgorithm, EventId, EventState,
};
use fss_runtime::effect_journal::EffectPersistenceError;

use super::{
    MAX_NOTIFICATION_RECORD_BYTES, NOTIFICATION_OUTBOX_DOMAIN, NotificationCandidate, Scope,
    StandingReview, invalid,
};

fn text_valid(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.bytes().any(|byte| byte.is_ascii_control())
}

pub(super) fn digest_valid(value: ContentDigest) -> bool {
    value.algorithm() == DigestAlgorithm::Sha256
        && !value.is_laboratory()
        && value.bytes() != [0; 32]
}

pub(super) fn header(scope: &Scope) -> Result<Vec<u8>, EffectPersistenceError> {
    if !text_valid(&scope.deployment_id)
        || !digest_valid(scope.root_digest)
        || !digest_valid(scope.basis_digest)
    {
        return Err(invalid("invalid notification outbox scope"));
    }
    let mut enc = CanonicalEncoder::new();
    enc.text(NOTIFICATION_OUTBOX_DOMAIN);
    enc.tag(0);
    enc.text(&scope.deployment_id);
    enc.digest(scope.root_digest);
    enc.digest(scope.basis_digest);
    enc.finish_checked()
        .map_err(|_| invalid("notification scope encoding"))
}

pub(super) fn scope_digest(scope: &Scope) -> Result<ContentDigest, EffectPersistenceError> {
    Ok(ContentDigest::sha256(&header(scope)?))
}

pub(super) fn candidate_id(
    scope: &Scope,
    event_id: &EventId,
) -> Result<ContentDigest, EffectPersistenceError> {
    if !text_valid(event_id.as_str()) {
        return Err(invalid("invalid notification event identity"));
    }
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.daemon.notification_candidate.v1");
    enc.digest(scope_digest(scope)?);
    enc.text(event_id.as_str());
    let bytes = enc
        .finish_checked()
        .map_err(|_| invalid("notification candidate identity encoding"))?;
    Ok(ContentDigest::sha256(&bytes))
}

pub(super) fn encode(
    scope: &Scope,
    candidate: &NotificationCandidate,
) -> Result<Vec<u8>, EffectPersistenceError> {
    encode_record(scope, candidate, None)
}

pub(super) fn encode_record(
    scope: &Scope,
    candidate: &NotificationCandidate,
    admission: Option<&StandingReview>,
) -> Result<Vec<u8>, EffectPersistenceError> {
    if !text_valid(candidate.event_id.as_str())
        || candidate.event_revision == 0
        || candidate.commit_sequence == 0
        || !digest_valid(candidate.event_digest)
        || !digest_valid(candidate.decision_fingerprint)
        || !digest_valid(candidate.history_root)
        || !digest_valid(candidate.state_root)
    {
        return Err(invalid("invalid notification event observation"));
    }
    let mut enc = CanonicalEncoder::new();
    enc.text(NOTIFICATION_OUTBOX_DOMAIN);
    enc.digest(scope_digest(scope)?);
    enc.tag(if admission.is_some() { 2 } else { 1 });
    enc.text(candidate.event_id.as_str());
    enc.u64(candidate.event_revision);
    enc.digest(candidate.event_digest);
    enc.digest(candidate.decision_fingerprint);
    enc.tag(candidate.state.to_u8());
    enc.bool(candidate.prepare_alert);
    enc.u64(candidate.commit_sequence);
    enc.digest(candidate.history_root);
    enc.digest(candidate.state_root);
    if let Some(review) = admission {
        review.encode(&mut enc, candidate)?;
    }
    let bytes = enc
        .finish_checked()
        .map_err(|_| invalid("notification record encoding"))?;
    if bytes.len() > MAX_NOTIFICATION_RECORD_BYTES {
        return Err(EffectPersistenceError::Capacity);
    }
    Ok(bytes)
}

// A prefix is a promise to close with these exact tag-1 bytes. Neither
// embedded observation is a standing evaluation or a fresh dispatch grant.
pub(super) fn encode_recovery_start(
    scope: &Scope,
    first: &NotificationCandidate,
    withdrawn: &NotificationCandidate,
) -> Result<Vec<u8>, EffectPersistenceError> {
    if !first.is_review_required()
        || withdrawn.is_review_required()
        || first.event_id != withdrawn.event_id
        || first.event_revision >= withdrawn.event_revision
        || first.commit_sequence >= withdrawn.commit_sequence
    {
        return Err(invalid("invalid missed notification recovery pair"));
    }
    let mut enc = CanonicalEncoder::new();
    enc.text(NOTIFICATION_OUTBOX_DOMAIN);
    enc.digest(scope_digest(scope)?);
    enc.tag(3);
    enc.bytes(&encode(scope, first)?);
    enc.bytes(&encode(scope, withdrawn)?);
    let bytes = enc
        .finish_checked()
        .map_err(|_| invalid("notification recovery encoding"))?;
    if bytes.len() > MAX_NOTIFICATION_RECORD_BYTES {
        return Err(EffectPersistenceError::Capacity);
    }
    Ok(bytes)
}

fn record_header<'a>(
    scope: &Scope,
    bytes: &'a [u8],
) -> Result<(u8, CanonicalDecoder<'a>), EffectPersistenceError> {
    if bytes.len() > MAX_NOTIFICATION_RECORD_BYTES {
        return Err(EffectPersistenceError::Capacity);
    }
    let malformed = |_| invalid("notification record decoding");
    let mut dec = CanonicalDecoder::new(bytes);
    if dec.text().map_err(malformed)? != NOTIFICATION_OUTBOX_DOMAIN
        || dec.digest().map_err(malformed)? != scope_digest(scope)?
    {
        return Err(invalid(
            "notification record domain, scope, or version mismatch",
        ));
    }
    let tag = dec.tag().map_err(malformed)?;
    Ok((tag, dec))
}

pub(super) struct ReplayRecord<'a> {
    pub candidate: NotificationCandidate,
    pub admission: Option<StandingReview>,
    // An exact retry compares the original observation, not the two-record wrapper.
    pub observation_bytes: &'a [u8],
    pub required_next: Option<NotificationCandidate>,
}

pub(super) fn decode_record<'a>(
    scope: &Scope,
    bytes: &'a [u8],
) -> Result<ReplayRecord<'a>, EffectPersistenceError> {
    let (tag, mut dec) = record_header(scope, bytes)?;
    if tag != 3 {
        let (candidate, admission) = decode_observation(scope, bytes, tag, dec)?;
        return Ok(ReplayRecord {
            candidate,
            admission,
            observation_bytes: bytes,
            required_next: None,
        });
    }
    let malformed = |_| invalid("invalid notification recovery prefix");
    let first_bytes = dec.bytes().map_err(malformed)?;
    let last_bytes = dec.bytes().map_err(malformed)?;
    dec.ensure_finished().map_err(malformed)?;
    // decode accepts ordinary records only. A nested recovery prefix cannot recurse.
    let (first, initial) = decode(scope, first_bytes)?;
    let (last, final_review) = decode(scope, last_bytes)?;
    if initial.is_some()
        || final_review.is_some()
        || encode_recovery_start(scope, &first, &last)? != bytes
    {
        return Err(invalid("noncanonical notification recovery prefix"));
    }
    Ok(ReplayRecord {
        candidate: first,
        admission: None,
        observation_bytes: first_bytes,
        required_next: Some(last),
    })
}

pub(super) fn decode(
    scope: &Scope,
    bytes: &[u8],
) -> Result<(NotificationCandidate, Option<StandingReview>), EffectPersistenceError> {
    let (tag, dec) = record_header(scope, bytes)?;
    decode_observation(scope, bytes, tag, dec)
}

fn decode_observation(
    scope: &Scope,
    bytes: &[u8],
    tag: u8,
    mut dec: CanonicalDecoder<'_>,
) -> Result<(NotificationCandidate, Option<StandingReview>), EffectPersistenceError> {
    let malformed = |_| invalid("notification record decoding");
    if !matches!(tag, 1 | 2) {
        return Err(invalid("unknown notification record tag"));
    }
    let candidate = NotificationCandidate {
        event_id: EventId::parse(dec.text().map_err(malformed)?).map_err(malformed)?,
        event_revision: dec.u64().map_err(malformed)?,
        event_digest: dec.digest().map_err(malformed)?,
        decision_fingerprint: dec.digest().map_err(malformed)?,
        state: EventState::from_u8(dec.tag().map_err(malformed)?)
            .map_err(|_| invalid("invalid notification event state"))?,
        prepare_alert: dec.bool().map_err(malformed)?,
        commit_sequence: dec.u64().map_err(malformed)?,
        history_root: dec.digest().map_err(malformed)?,
        state_root: dec.digest().map_err(malformed)?,
    };
    let admission = (tag == 2)
        .then(|| StandingReview::decode(&mut dec))
        .transpose()?;
    dec.ensure_finished().map_err(malformed)?;
    if encode_record(scope, &candidate, admission.as_ref())? != bytes {
        return Err(invalid("noncanonical notification record"));
    }
    Ok((candidate, admission))
}
