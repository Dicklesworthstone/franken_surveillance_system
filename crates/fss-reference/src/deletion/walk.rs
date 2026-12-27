#![forbid(unsafe_code)]
//! Read-only closure walk: every retained derivative reachable from one import, or from every
//! member import of a sensor, event or verified retention scope at once.
//!
//! The deployment is modelled as *units* that hold objects: every authority batch of the ledger
//! (its children, delta payloads and witnesses, expanded through every manifest they contain) and
//! every visible publication root (its manifest, expanded the same way). Root-reachability and
//! deletion batches are not units: the first are summaries of roots, the second are this
//! module's own records.
//!
//! A unit *references* a digest when it holds it, names it as a payload/witness identity, or when
//! one of its objects embeds it, either as raw SHA-256 bytes or as 64 lowercase hex digits. The
//! walk scans every retained object once for embedded digests of the candidate universe (all spool
//! objects, all unit identities, all import identities).
//!
//! Starting from the member imports' own units and their identities as the only keys (one
//! import for an import scope), the walk adds
//! every unit that references a key, then makes keys of every identity and object that only
//! closure content units publish or hold, until nothing changes. Objects some unit
//! outside the closure also holds are retained (`shared_with_retained_authority`); objects held by
//! authority-history units (event revisions, tamper status, alert outcomes) are retained
//! (`authority_history`). Verified deletion audit bytes shared with content are explicitly kept
//! (`deletion_audit_metadata`). Spool objects no unit holds are attributed when they reference a key or
//! are referenced by deletable content; the rest are counted as unattributed, never deleted.
//!
//! Scope membership: a sensor scope's members are the retained imports whose capsules name the
//! sensor (an import whose capsules cannot be read is a `scope_member_unresolved` blocker, never
//! guessed); an event scope's members are the retained imports whose own single-import closure
//! reaches one of the event's committed revisions. Both are computed from this one scan.
//! Retention selections are revalidated by `plan_scope_deletion` before entering this walker;
//! their exact eligible member list seeds the same union closure, without special unlink rules.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CaptureInterval, ContentDigest, DigestAlgorithm,
    EffectState, EventHypothesis, EventId, EvidenceDeltaBatch, LedgerAnchor, ObjectId,
    OperationReceipt, Plane, SensorCapsule, SensorId,
};
use fss_object::ObjectManifest;
use fss_publication::{ROOT_REACHABILITY_FAMILY, ROOT_RETRACTION_FAMILY, SlotName};

use super::index::DeletionIndex;
use super::plan::{
    ClosureUnit, DeletableObject, DeletionCompletion, DeletionPlan, EventReference, Finding,
    ObjectTombstone, RetainedObject, RootRetraction, Unattributed,
};
use super::scope::DeletionScope;
use super::{DeletionError, STAGE_DELETION_SCAN};
use crate::reference_deployment::{
    FAMILY_ALERT_EFFECT_OUTCOME, FAMILY_DELETION_COMPLETION, FAMILY_DELETION_RECORD,
    FAMILY_DELETION_TOMBSTONE, FAMILY_EVENT_REVISION, FAMILY_PRIVACY_MASK_POLICY,
    FAMILY_SENSOR_CAPSULE, FAMILY_SENSOR_TAMPER_STATUS,
};
use crate::{ReferenceDeployment, ReplayCx};

mod observer;
pub(super) use observer::revalidate_journal;

/// Families whose batches are authority history: kept, never deleted, never a source of keys.
const AUTHORITY_HISTORY_FAMILIES: &[&str] = &[
    FAMILY_EVENT_REVISION,
    FAMILY_SENSOR_TAMPER_STATUS,
    FAMILY_ALERT_EFFECT_OUTCOME,
    FAMILY_PRIVACY_MASK_POLICY,
    crate::reference_deployment::FAMILY_EVIDENCE_HOLD,
    crate::reference_deployment::FAMILY_RETENTION_POLICY,
    crate::reference_deployment::FAMILY_TWIN_LOCALIZATION_RECEIPT,
    crate::reference_deployment::FAMILY_CALIBRATION_INVALIDATION,
    crate::review_media::delivery::FAMILY_REVIEW_DELIVERY_STARTED,
    crate::review_media::delivery::FAMILY_REVIEW_DELIVERY_VERIFIED,
];
/// Families this module owns; their batches are never units.
const DELETION_FAMILIES: &[&str] = &[
    FAMILY_DELETION_RECORD,
    FAMILY_DELETION_TOMBSTONE,
    FAMILY_DELETION_COMPLETION,
    ROOT_RETRACTION_FAMILY,
];
const IMPORT_BATCH_PREFIX: &str = "batch:file-import:";
const IMPORT_SLOT_PREFIX: &str = "slot:fi-";
const EVENT_OBJECT_PREFIX: &str = "object:event:";
const HOLD_EXPANSION_LIMIT: usize = 1 << 20;
const MAX_CACHED_AUDIT_PROPOSALS: usize = 64;
const MAX_AUDIT_PROPOSAL_BYTES: u64 = 64 * 1024 * 1024;

fn sha(bytes: [u8; 32]) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Sha256, bytes)
}

fn hex(digest: ContentDigest) -> String {
    digest
        .bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn parse_hex(text: &str) -> Option<ContentDigest> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (index, pair) in text.as_bytes().chunks(2).enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        out[index] = (high << 4) | low;
    }
    Some(sha(out))
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Stable derivative kind of a unit, from its registered identity prefix.
fn unit_kind(id: &str) -> &'static str {
    const KINDS: &[(&str, &str)] = &[
        ("batch:file-import:", "import_custody"),
        ("slot:fi-", "import_custody"),
        ("batch:rtp:", "import_custody"),
        ("slot:rtp-", "import_custody"),
        ("slot:onvif-metadata-", "import_custody"),
        ("slot:onvif-rtp-metadata-", "import_custody"),
        ("slot:onvif-create-intent-", "import_custody"),
        ("slot:onvif-subscription-", "import_custody"),
        ("batch:recorded-decode:", "decoded_frames"),
        ("slot:fd-", "decoded_frames"),
        ("batch:coverage:", "coverage_record"),
        ("batch:package-detection:", "package_detection_record"),
        ("slot:pd-", "package_detection_record"),
        ("batch:model-run:", "model_run"),
        ("slot:mi-", "model_run"),
        ("slot:rw-", "event_provenance"),
        ("slot:rc-", "event_provenance"),
        ("slot:pe-", "event_provenance"),
        ("batch:event:", "event_revision"),
        ("batch:alert-outcome:", "alert_outcome"),
        ("slot:rgbe1-", "rgb_evidence"),
        ("batch:review-media:", "review_media"),
        ("batch:review-delivery:", "review_delivery_audit"),
        ("slot:review-", "review_media"),
    ];
    KINDS
        .iter()
        .find(|(prefix, _)| id.starts_with(prefix))
        .map_or(
            if id.starts_with("slot:") {
                "other_root"
            } else {
                "other_derived"
            },
            |(_, kind)| *kind,
        )
}

/// One holder of objects.
#[derive(Debug)]
struct Unit {
    id: String,
    authority: bool,
    /// Objects held (spool objects only), expanded through contained manifests.
    members: BTreeSet<ContentDigest>,
    /// Payload/witness/root identities the unit publishes (objects or not).
    identities: BTreeSet<ContentDigest>,
    /// Everything the unit references (sorted; the smallest match is the recorded `via`).
    refs: BTreeSet<ContentDigest>,
    batch: Option<usize>,
    slot: Option<(SlotName, ContentDigest)>,
}

/// Who wrote one ledger object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Writer {
    /// A unit of this scan.
    Unit(usize),
    /// A unit an earlier committed deletion already removed.
    Deleted,
    /// A batch that is not a unit (root reachability, deletion records).
    Other,
}

#[derive(Debug, Default)]
struct ObjectInfo {
    bytes: u64,
    refs: BTreeSet<ContentDigest>,
    manifest_children: Vec<ContentDigest>,
}

#[derive(Debug)]
struct EventRevision {
    unit: usize,
    object_id: String,
    root: ContentDigest,
    revision_digest: ContentDigest,
    anchor: LedgerAnchor,
}

/// The scanned deployment, reusable for the closure of every import.
#[derive(Debug)]
pub(super) struct Universe {
    site_lineage: String,
    anchor: LedgerAnchor,
    effect_journal_root: ContentDigest,
    units: Vec<Unit>,
    objects: BTreeMap<ContentDigest, ObjectInfo>,
    /// Verified deletion/expiry audit identities, protected even when content also holds them.
    protected_audit: BTreeSet<ContentDigest>,
    /// Unowned canonical proposals are content until a requested operation rederives them.
    proposed_plans: BTreeMap<ContentDigest, DeletionPlan>,
    proposed_policies: BTreeMap<ContentDigest, super::retention::policy::RetentionPolicyRecord>,
    holders: BTreeMap<ContentDigest, Vec<usize>>,
    /// Units whose `refs` (embedded custody references) contain the digest.
    /// A digest a unit outside the closure merely references is shared
    /// content: it must never become a deletion key that absorbs that unit.
    ref_holders: BTreeMap<ContentDigest, Vec<usize>>,
    /// Units that publish each identity (payload, witness or root).
    identity_holders: BTreeMap<ContentDigest, Vec<usize>>,
    unheld: BTreeSet<ContentDigest>,
    staging: (u64, u64),
    broken_slots: Vec<String>,
    /// Completed imports (manifest batch present) and their seed units.
    imports: BTreeMap<ContentDigest, Vec<usize>>,
    /// RTP membership comes from full source/recipe/terminal verification, not a name prefix.
    rtp_imports: BTreeMap<ContentDigest, super::rtp::RtpImport>,
    /// ONVIF metadata membership requires exact retained source/projection/publication replay.
    onvif_imports: BTreeMap<ContentDigest, super::onvif::OnvifImport>,
    /// Ledger object id -> who wrote it.
    writers: BTreeMap<String, Vec<Writer>>,
    /// Committed deletions whose completion record is not durable yet.
    incomplete_deletions: Vec<ContentDigest>,
    current: BTreeMap<String, (u64, String, Plane, CaptureInterval, ContentDigest)>,
    events: Vec<EventRevision>,
    observers: BTreeMap<usize, observer::Group>,
    observer_journal: observer::Journal,
    batch_digests: Vec<ContentDigest>,
    operations: Vec<OperationReceipt>,
    batch_entries_max: usize,
    /// Sensor -> retained imports whose capsules name it, plus imports whose capsules cannot be
    /// read (computed on first use).
    sensors: OnceCell<SensorMembers>,
    /// Event object -> retained imports whose own closure reaches one of its revisions
    /// (computed on first use).
    event_reach: OnceCell<BTreeMap<String, BTreeSet<ContentDigest>>>,
}

/// Sensor -> member imports, and the imports whose capsules cannot be read.
type SensorMembers = (
    BTreeMap<SensorId, BTreeSet<ContentDigest>>,
    Vec<ContentDigest>,
);

/// The closure of a set of member imports: for every unit, the reference that reached it.
struct Closure {
    via: Vec<Option<ContentDigest>>,
    keys: HashSet<ContentDigest>,
}

/// Scans `bytes` for embedded SHA-256 digests of the universe (raw or lowercase hex).
pub(super) fn embedded(
    bytes: &[u8],
    universe: &HashSet<[u8; 32]>,
    prefix: &[u64],
    out: &mut BTreeSet<ContentDigest>,
) {
    if bytes.len() >= 32 {
        for start in 0..=bytes.len() - 32 {
            let key = (usize::from(bytes[start]) << 16)
                | (usize::from(bytes[start + 1]) << 8)
                | usize::from(bytes[start + 2]);
            if prefix[key >> 6] & (1_u64 << (key & 63)) == 0 {
                continue;
            }
            let mut window = [0_u8; 32];
            window.copy_from_slice(&bytes[start..start + 32]);
            if universe.contains(&window) {
                out.insert(sha(window));
            }
        }
    }
    let mut run = 0_usize;
    for index in 0..=bytes.len() {
        let is_hex = bytes.get(index).is_some_and(|b| hex_value(*b).is_some());
        if is_hex {
            run += 1;
            continue;
        }
        if run >= 64 {
            let start = index - run;
            for offset in start..=index - 64 {
                let window = &bytes[offset..offset + 64];
                if let Some(digest) = std::str::from_utf8(window).ok().and_then(parse_hex)
                    && universe.contains(&digest.bytes())
                {
                    out.insert(digest);
                }
            }
        }
        run = 0;
    }
}

fn checkpoint(cx: &ReplayCx, stage: &'static str) -> Result<(), DeletionError> {
    cx.checkpoint(stage)
        .map_err(|_| DeletionError::Cancelled { stage })
}

/// Framing and canonical decoding identify candidates, never their custody role.
#[allow(clippy::large_enum_variant)]
enum UnheldAudit {
    Plan(Box<DeletionPlan>),
    Completion,
    Policy(Box<super::retention::policy::RetentionPolicyRecord>),
    Other,
}

fn unheld_audit_record(
    deployment: &ReferenceDeployment,
    index: &DeletionIndex,
    bytes: &[u8],
    digest: ContentDigest,
) -> Result<UnheldAudit, DeletionError> {
    let retained_basis = |basis: &LedgerAnchor| {
        basis == deployment.current_anchor()
            || deployment
                .ledger()
                .batches()
                .iter()
                .any(|batch| basis == &batch.basis_anchor || basis == &batch.new_anchor)
    };
    if DeletionPlan::is_plan_bytes(bytes) {
        let plan = DeletionPlan::decode(bytes, digest)?;
        if plan.site_lineage != deployment.site_lineage() || !retained_basis(&plan.basis_anchor) {
            return Err(DeletionError::RecordMismatch);
        }
        return Ok(UnheldAudit::Plan(Box::new(plan)));
    }
    if DeletionCompletion::is_completion_bytes(bytes) {
        let completion = DeletionCompletion::decode(bytes, digest)?;
        // Completion staging has an independent identity: the exact deterministic completion
        // of a fully verified, already authoritative deletion plan.
        let entry = index
            .plan(completion.plan_digest)
            .ok_or(DeletionError::RecordMismatch)?;
        if completion != DeletionCompletion::of(&entry.plan)? {
            return Err(DeletionError::RecordMismatch);
        }
        return Ok(UnheldAudit::Completion);
    }
    if super::retention::policy::is_policy_record_bytes(bytes, digest)? {
        let record = super::retention::policy::RetentionPolicyRecord::from_bytes(bytes, digest)?;
        if record.site() != deployment.site_lineage() || !retained_basis(record.basis()) {
            return Err(DeletionError::RecordMismatch);
        }
        return Ok(UnheldAudit::Policy(Box::new(record)));
    }
    Ok(UnheldAudit::Other)
}

impl Universe {
    /// Reads and scans the whole deployment once. Writes nothing.
    pub(super) fn scan(
        deployment: &ReferenceDeployment,
        index: &DeletionIndex,
        cx: &ReplayCx,
    ) -> Result<Self, DeletionError> {
        let ledger = deployment.ledger();
        let publisher = deployment.publisher();
        let spool = publisher.spool();
        let batches: &[EvidenceDeltaBatch] = ledger.batches();

        let mut units: Vec<Unit> = Vec::new();
        let mut writers: BTreeMap<String, Vec<Writer>> = BTreeMap::new();
        let mut events = Vec::new();
        let mut declarations = BTreeMap::new();
        for (position, batch) in batches.iter().enumerate() {
            let excluded = batch.deltas.iter().any(|delta| {
                DELETION_FAMILIES.contains(&delta.family.as_str())
                    || delta.family == ROOT_REACHABILITY_FAMILY
            });
            let deleted = !excluded && index.unit_deleted(batch.batch_id.as_str());
            let writer = if deleted {
                Writer::Deleted
            } else if excluded {
                Writer::Other
            } else {
                Writer::Unit(units.len())
            };
            for delta in &batch.deltas {
                writers
                    .entry(delta.object_id.as_str().to_owned())
                    .or_default()
                    .push(writer);
            }
            if excluded || deleted {
                continue;
            }
            let mut identities = BTreeSet::new();
            let mut direct: BTreeSet<ContentDigest> = batch.children.iter().copied().collect();
            for delta in &batch.deltas {
                if observer::candidate(delta)
                    && (!crate::observer_cognition::retained::valid_declaration(batch, delta)
                        || ledger.current().objects.get(&delta.object_id)
                            != Some(&fss_core::ObjectRevision::from(delta))
                        || declarations
                            .insert(delta.payload_digest, (units.len(), batch, delta))
                            .is_some())
                {
                    return Err(DeletionError::RecordMismatch);
                }
                identities.insert(delta.payload_digest);
                direct.insert(delta.payload_digest);
                if let Some(witness) = delta.witness_digest {
                    identities.insert(witness);
                    direct.insert(witness);
                }
                if delta.family == FAMILY_EVENT_REVISION
                    && let Some(witness) = delta.witness_digest
                {
                    events.push(EventRevision {
                        unit: units.len(),
                        object_id: delta.object_id.as_str().to_owned(),
                        root: delta.payload_digest,
                        revision_digest: witness,
                        anchor: batch.new_anchor.clone(),
                    });
                }
            }
            let authority = batch
                .deltas
                .iter()
                .any(|delta| AUTHORITY_HISTORY_FAMILIES.contains(&delta.family.as_str()));
            units.push(Unit {
                id: batch.batch_id.as_str().to_owned(),
                authority,
                members: direct,
                identities,
                refs: BTreeSet::new(),
                batch: Some(position),
                slot: None,
            });
        }
        let mut broken_slots: Vec<String> = publisher
            .broken_slots()
            .map(|slot| slot.as_str().to_owned())
            .collect();
        broken_slots.sort();
        let mut visible: Vec<(SlotName, ContentDigest)> = publisher
            .visible_roots()
            .map(|root| (root.slot.clone(), root.root))
            .collect();
        visible.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
        for (slot, root) in visible {
            if index.unit_deleted(&format!("slot:{}", slot.as_str())) {
                continue;
            }
            let mut direct: BTreeSet<ContentDigest> = publisher
                .root_children(&slot)
                .map(|children| children.iter().copied().collect())
                .unwrap_or_default();
            direct.insert(root);
            units.push(Unit {
                id: format!("slot:{}", slot.as_str()),
                authority: false,
                members: direct,
                identities: BTreeSet::from([root]),
                refs: BTreeSet::new(),
                batch: None,
                slot: Some((slot, root)),
            });
        }

        // Completed imports: the manifest batch names the identity.
        let mut imports: BTreeMap<ContentDigest, Vec<usize>> = BTreeMap::new();
        for unit in &units {
            if let Some(rest) = unit.id.strip_prefix(IMPORT_BATCH_PREFIX)
                && let Some(identity) = rest.strip_suffix(":manifest").and_then(parse_hex)
            {
                imports.entry(identity).or_default();
            }
        }
        for (identity, seeds) in &mut imports {
            let hex_id = hex(*identity);
            let batch_prefix = format!("{IMPORT_BATCH_PREFIX}{hex_id}:");
            let slot_id = format!("{IMPORT_SLOT_PREFIX}{hex_id}");
            for (index, unit) in units.iter().enumerate() {
                if unit.id.starts_with(&batch_prefix) || unit.id == slot_id {
                    seeds.push(index);
                }
            }
        }

        // RTP imports use their exact published root as the lifecycle identity. A terminal
        // looking name is only a discovery hint: replay verifies the report, source capsules,
        // and completion batch before any seed or sensor membership is admitted.
        let mut rtp_imports = BTreeMap::new();
        for unit in &units {
            let Some(identity) = unit.id.strip_prefix("batch:rtp:").and_then(parse_hex) else {
                continue;
            };
            if imports.contains_key(&identity) {
                return Err(DeletionError::RecordMismatch);
            }
            let admitted = super::rtp::inspect(deployment, identity, cx)?;
            let seeds = units
                .iter()
                .enumerate()
                .filter_map(|(at, unit)| admitted.owns(&unit.id).then_some(at))
                .collect();
            imports.insert(identity, seeds);
            rtp_imports.insert(identity, admitted);
        }

        // ONVIF imports publish custody through one immutable local root. The reachability
        // batch is not a deletion unit, so discover from committed history and seed only the
        // exact root that its source owner verifies. Already-deleted imports are not reopened.
        let mut onvif_imports = BTreeMap::new();
        for batch in batches {
            let Some((kind, identity)) = super::onvif::identity(batch.batch_id.as_str()) else {
                continue;
            };
            if index.import(identity).is_some()
                || index.unit_deleted(&super::onvif::slot_unit(kind, identity))
            {
                continue;
            }
            if imports.contains_key(&identity) {
                return Err(DeletionError::RecordMismatch);
            }
            let admitted = super::onvif::inspect(deployment, identity, cx)?;
            let seeds: Vec<_> = units
                .iter()
                .enumerate()
                .filter_map(|(at, unit)| admitted.owns(&unit.id).then_some(at))
                .collect();
            if seeds.len() != 1 {
                return Err(DeletionError::RecordMismatch);
            }
            imports.insert(identity, seeds);
            onvif_imports.insert(identity, admitted);
        }

        // Candidate universe of embedded references.
        let spool_digests: Vec<ContentDigest> = spool.digests().collect();
        let mut universe: HashSet<[u8; 32]> = HashSet::new();
        for digest in spool_digests
            .iter()
            .chain(units.iter().flat_map(|unit| unit.identities.iter()))
            .chain(imports.keys())
        {
            if digest.algorithm() == DigestAlgorithm::Sha256 {
                universe.insert(digest.bytes());
            }
        }
        let mut prefix = vec![0_u64; (1 << 24) / 64];
        for bytes in &universe {
            let key = (usize::from(bytes[0]) << 16)
                | (usize::from(bytes[1]) << 8)
                | usize::from(bytes[2]);
            prefix[key >> 6] |= 1_u64 << (key & 63);
        }

        let mut objects: BTreeMap<ContentDigest, ObjectInfo> = BTreeMap::new();
        // A committed audit identity comes from verified ledger history, never byte framing.
        // Keep it protected if a later content publication happens to hold the same bytes.
        let mut protected_audit = BTreeSet::new();
        for entry in index.entries() {
            protected_audit.insert(entry.plan_digest);
            protected_audit.extend(entry.completion_digest);
            // Expiry retains bounded issuance metadata as audit history. Its historical media
            // references cannot keep bytes live, nor may cleanup classify it as an orphan.
            if let DeletionScope::ReviewExpiry(selection) = &entry.plan.scope {
                protected_audit.extend(
                    selection
                        .candidates()
                        .iter()
                        .filter(|candidate| {
                            candidate.disposition()
                                == super::review_expiry::ReviewExpiryDisposition::Expired
                        })
                        .map(|candidate| candidate.record_digest()),
                );
            }
        }
        let prefixes = if declarations.is_empty() {
            BTreeMap::new()
        } else {
            crate::observer_cognition::retained::evidence_prefixes(
                deployment.site_lineage(),
                batches,
            )
            .ok_or(DeletionError::RecordMismatch)?
        };
        let mut observers = BTreeMap::<usize, observer::Group>::new();
        let mut audit_candidates = BTreeMap::new();
        for digest in &spool_digests {
            checkpoint(cx, STAGE_DELETION_SCAN)?;
            // Unreadable bytes have unknown references, not an empty reference set. Even an
            // apparently unrelated object may hold the only edge into this closure. Refuse the
            // scan with its custody error rather than authorize a smaller, incomplete deletion.
            let bytes = spool.read(*digest)?;
            if let Some((unit, batch, delta)) = declarations.remove(digest) {
                let event =
                    crate::observer_cognition::retained::RetainedObserverEvent::verified_payload(
                        &bytes,
                        deployment.site_lineage(),
                        batch,
                        delta,
                        &prefixes,
                    )
                    .ok_or(DeletionError::RecordMismatch)?;
                observers
                    .entry(unit)
                    .or_default()
                    .record(batch, *digest, &event)?;
            }
            let proposal = DeletionPlan::is_plan_bytes(&bytes)
                || CanonicalDecoder::new(&bytes)
                    .text()
                    .is_ok_and(|domain| domain == super::retention::policy::POLICY_DOMAIN);
            if proposal || DeletionCompletion::is_completion_bytes(&bytes) {
                audit_candidates.insert(*digest, proposal);
            }
            let mut info = ObjectInfo {
                bytes: bytes.len() as u64,
                ..ObjectInfo::default()
            };
            embedded(&bytes, &universe, &prefix, &mut info.refs);
            info.refs.remove(digest);
            if let Ok(manifest) = ObjectManifest::from_canonical_bytes(&bytes) {
                info.manifest_children = manifest.children().to_vec();
            }
            objects.insert(*digest, info);
        }
        if !declarations.is_empty() {
            return Err(DeletionError::RecordMismatch);
        }

        // Expand every direct and transitive holder before considering staging exceptions.
        // Media may contain either a forged audit prefix or a complete canonical audit record.
        // Neither spelling changes content ownership, even several manifests below a root.
        let mut holders: BTreeMap<ContentDigest, Vec<usize>> = BTreeMap::new();
        let mut identity_holders: BTreeMap<ContentDigest, Vec<usize>> = BTreeMap::new();
        for (index, unit) in units.iter_mut().enumerate() {
            for identity in &unit.identities {
                identity_holders.entry(*identity).or_default().push(index);
            }
            let mut pending: Vec<ContentDigest> = unit.members.iter().copied().collect();
            let mut members = BTreeSet::new();
            while let Some(digest) = pending.pop() {
                if members.len() > HOLD_EXPANSION_LIMIT {
                    return Err(DeletionError::Bound {
                        limit: "unit_members",
                    });
                }
                let Some(info) = objects.get(&digest) else {
                    continue;
                };
                if members.insert(digest) {
                    pending.extend(info.manifest_children.iter().copied());
                }
            }
            for member in &members {
                holders.entry(*member).or_default().push(index);
            }
            unit.members = members;
        }

        // Only verified history and independently derived completions have an audit role
        // here. Canonical proposals remain in the object graph and byte accounting. Their
        // requester may later prove one exact interrupted staging identity by recomputation.
        let mut records = protected_audit.clone();
        let mut proposed_plans = BTreeMap::new();
        let mut proposed_policies = BTreeMap::new();
        let mut proposal_bytes = 0_u64;
        for (digest, proposal) in audit_candidates {
            if holders.contains_key(&digest) || records.contains(&digest) {
                continue;
            }
            if proposal {
                // Ownership is settled before these limits. A source containing canonical
                // audit bytes consumes ordinary custody capacity, never the retry cache.
                if proposed_plans.len() + proposed_policies.len() == MAX_CACHED_AUDIT_PROPOSALS {
                    return Err(DeletionError::Bound {
                        limit: "audit_retry_metadata_records",
                    });
                }
                let bytes = objects
                    .get(&digest)
                    .ok_or(DeletionError::RecordMismatch)?
                    .bytes;
                proposal_bytes = proposal_bytes
                    .checked_add(bytes)
                    .filter(|bytes| *bytes <= MAX_AUDIT_PROPOSAL_BYTES)
                    .ok_or(DeletionError::Bound {
                        limit: "audit_retry_metadata_bytes",
                    })?;
            }
            checkpoint(cx, STAGE_DELETION_SCAN)?;
            let bytes = spool.read_bounded(digest, super::MAX_DELETION_RECORD_BYTES)?;
            match unheld_audit_record(deployment, index, &bytes, digest)? {
                UnheldAudit::Plan(plan) => {
                    proposed_plans.insert(digest, *plan);
                }
                UnheldAudit::Policy(record) => {
                    proposed_policies.insert(digest, *record);
                }
                UnheldAudit::Completion => {
                    records.insert(digest);
                }
                UnheldAudit::Other => {}
            }
        }
        for digest in &records {
            if holders.contains_key(digest) {
                // Audit provenance is history, not a new edge that can absorb surviving data.
                // The shared object itself remains a visible retained member of the closure.
                if let Some(info) = objects.get_mut(digest) {
                    info.refs.clear();
                }
            } else {
                objects.remove(digest);
            }
        }
        for unit in &mut units {
            let mut refs: BTreeSet<ContentDigest> = unit.identities.clone();
            for member in &unit.members {
                refs.insert(*member);
                if let Some(info) = objects.get(member) {
                    refs.extend(info.refs.iter().copied());
                }
            }
            unit.refs = refs;
        }
        let mut ref_holders: BTreeMap<ContentDigest, Vec<usize>> = BTreeMap::new();
        for (index, unit) in units.iter().enumerate() {
            for digest in &unit.refs {
                ref_holders.entry(*digest).or_default().push(index);
            }
        }
        let unheld: BTreeSet<ContentDigest> = objects
            .keys()
            .filter(|digest| !holders.contains_key(digest) && !records.contains(digest))
            .copied()
            .collect();
        let staging = spool
            .orphaned_staging()
            .fold((0_u64, 0_u64), |(n, b), orphan| {
                (n.saturating_add(1), b.saturating_add(orphan.bytes))
            });
        let current = ledger
            .current()
            .objects
            .iter()
            .map(|(id, revision)| {
                (
                    id.as_str().to_owned(),
                    (
                        revision.generation,
                        revision.family.clone(),
                        revision.plane,
                        revision.validity,
                        revision.payload_digest,
                    ),
                )
            })
            .collect();
        Ok(Self {
            site_lineage: deployment.site_lineage().to_owned(),
            anchor: ledger.current().anchor.clone(),
            effect_journal_root: deployment.effects().last_root(),
            units,
            observers,
            observer_journal: observer::Journal::read(deployment, cx)?,
            objects,
            protected_audit,
            proposed_plans,
            proposed_policies,
            holders,
            ref_holders,
            identity_holders,
            unheld,
            staging,
            broken_slots,
            imports,
            rtp_imports,
            onvif_imports,
            writers,
            incomplete_deletions: index
                .entries()
                .iter()
                .filter(|entry| !entry.is_complete())
                .map(|entry| entry.plan_digest)
                .collect(),
            current,
            events,
            batch_digests: batches.iter().map(|batch| batch.batch_digest).collect(),
            operations: deployment.effects().operations().cloned().collect(),
            batch_entries_max: deployment.limits().batch_entries_max,
            sensors: OnceCell::new(),
            event_reach: OnceCell::new(),
        })
    }

    /// Current-basis candidates only. Historical proposals remain ordinary accounted content.
    pub(super) fn proposed_plans(&self) -> impl Iterator<Item = (ContentDigest, &DeletionPlan)> {
        self.proposed_plans.iter().filter_map(|(digest, plan)| {
            (plan.basis_anchor == self.anchor
                && plan.effect_journal_root == self.effect_journal_root)
                .then_some((*digest, plan))
        })
    }

    pub(super) fn proposed_policies(
        &self,
    ) -> impl Iterator<
        Item = (
            ContentDigest,
            &super::retention::policy::RetentionPolicyRecord,
        ),
    > {
        self.proposed_policies
            .iter()
            .filter_map(|(digest, record)| {
                (record.basis() == &self.anchor).then_some((*digest, record))
            })
    }

    /// Provisional omission for independent semantic rederivation, never a caller exemption.
    /// The owner must compare the complete derived plan/record identities before returning a
    /// result. Nothing is written, source ownership cannot be omitted, and every trial restores
    /// the same scanned graph even when evaluation returns an error or cancellation.
    pub(super) fn with_proposals_omitted<T, E: From<DeletionError>>(
        &mut self,
        digests: &[ContentDigest],
        evaluate: impl FnOnce(&Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let unique: BTreeSet<_> = digests.iter().copied().collect();
        if unique.len() != digests.len()
            || digests.iter().any(|digest| {
                !self.unheld.contains(digest)
                    || self.holders.contains_key(digest)
                    || (!self.proposed_plans.contains_key(digest)
                        && !self.proposed_policies.contains_key(digest))
                    || !self.objects.contains_key(digest)
            })
        {
            return Err(DeletionError::RecordMismatch.into());
        }
        let mut removed = Vec::with_capacity(digests.len());
        for digest in digests {
            if let Some(info) = self.objects.remove(digest) {
                self.unheld.remove(digest);
                removed.push((*digest, info));
            }
        }
        self.event_reach.take();
        let result = evaluate(self);
        for (digest, info) in removed {
            self.objects.insert(digest, info);
            self.unheld.insert(digest);
        }
        self.event_reach.take();
        result
    }

    /// Every scope the current head admits, in commit-lookup order: each retained import
    /// (ascending), each sensor a retained import's capsules name (ascending), each committed
    /// event (ascending object identity). Retention requests are supplied explicitly rather than
    /// attempting to enumerate all possible durations and owner time assertions.
    pub(super) fn scopes(&self, deployment: &ReferenceDeployment) -> Vec<DeletionScope> {
        let mut scopes: Vec<DeletionScope> = self
            .imports
            .keys()
            .map(|import| DeletionScope::Import(*import))
            .collect();
        scopes.extend(
            self.sensor_members(deployment)
                .0
                .keys()
                .map(|sensor| DeletionScope::Sensor(sensor.clone())),
        );
        scopes.extend(self.current.keys().filter_map(|object| {
            object
                .strip_prefix(EVENT_OBJECT_PREFIX)
                .and_then(|id| EventId::parse(id).ok())
                .map(DeletionScope::Event)
        }));
        scopes
    }

    fn sensor_members(&self, deployment: &ReferenceDeployment) -> &SensorMembers {
        self.sensors.get_or_init(|| {
            let mut sensors: BTreeMap<SensorId, BTreeSet<ContentDigest>> = BTreeMap::new();
            let mut unresolved = Vec::new();
            for import in self.imports.keys() {
                let named = self
                    .rtp_imports
                    .get(import)
                    .map(|rtp| BTreeSet::from([rtp.sensor.clone()]))
                    .or_else(|| {
                        self.onvif_imports
                            .get(import)
                            .map(|metadata| BTreeSet::from([metadata.sensor.clone()]))
                    })
                    .or_else(|| import_sensors(deployment, *import));
                match named {
                    Some(named) => {
                        for sensor in named {
                            sensors.entry(sensor).or_default().insert(*import);
                        }
                    }
                    None => unresolved.push(*import),
                }
            }
            (sensors, unresolved)
        })
    }

    fn event_members(&self) -> &BTreeMap<String, BTreeSet<ContentDigest>> {
        self.event_reach.get_or_init(|| {
            let mut reach: BTreeMap<String, BTreeSet<ContentDigest>> = BTreeMap::new();
            for import in self.imports.keys() {
                let closure = self.closure(&[*import]);
                for revision in &self.events {
                    if closure.via[revision.unit].is_some() {
                        reach
                            .entry(revision.object_id.clone())
                            .or_default()
                            .insert(*import);
                    }
                }
            }
            reach
        })
    }

    /// Member imports of `scope` (strictly ascending) and the membership blockers.
    fn members(
        &self,
        deployment: &ReferenceDeployment,
        scope: &DeletionScope,
    ) -> Result<(Vec<ContentDigest>, Vec<Finding>), DeletionError> {
        let empty = || DeletionError::ScopeEmpty(scope.text());
        match scope {
            DeletionScope::Import(import) => {
                if !self.imports.contains_key(import) {
                    return Err(DeletionError::UnknownImport(*import));
                }
                Ok((vec![*import], Vec::new()))
            }
            DeletionScope::Sensor(sensor) => {
                let (sensors, unresolved) = self.sensor_members(deployment);
                let members: Vec<ContentDigest> = sensors
                    .get(sensor)
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                if members.is_empty() && unresolved.is_empty() {
                    return Err(empty());
                }
                let blockers = unresolved
                    .iter()
                    .map(|import| Finding {
                        kind: "scope_member_unresolved".to_owned(),
                        subject: import.to_text(),
                        detail: format!(
                            "the sensor capsules of this retained import cannot be read, so \
                             whether it belongs to {} cannot be decided; repair custody first",
                            scope.text()
                        ),
                    })
                    .collect();
                if members.is_empty() {
                    // Only undecidable imports: the plan is blocked, never proven empty.
                    return Ok((unresolved.clone(), blockers));
                }
                Ok((members, blockers))
            }
            DeletionScope::Event(event) => {
                let object = format!("{EVENT_OBJECT_PREFIX}{}", event.as_str());
                let members: Vec<ContentDigest> = self
                    .event_members()
                    .get(&object)
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                if members.is_empty() {
                    return Err(empty());
                }
                Ok((members, Vec::new()))
            }
            DeletionScope::Retention(selection) => {
                // The public planner revalidates the complete selection before this scan.
                // Never widen to every recording of the sensor, or drop an unknown member.
                let members = selection.imports();
                if members.is_empty() {
                    return Err(empty());
                }
                for import in &members {
                    if !self.imports.contains_key(import) {
                        return Err(DeletionError::UnknownImport(*import));
                    }
                }
                Ok((members, Vec::new()))
            }
            DeletionScope::ReviewExpiry(selection) => {
                if selection.roots().is_empty() {
                    return Err(empty());
                }
                // Source identities are provenance, never members of this deletion scope.
                Ok((Vec::new(), Vec::new()))
            }
        }
    }

    /// The union closure of `members`: seeded by each member's own units, keyed by every member
    /// identity, grown until nothing changes.
    fn closure(&self, members: &[ContentDigest]) -> Closure {
        let mut via: Vec<Option<ContentDigest>> = vec![None; self.units.len()];
        let mut keys: HashSet<ContentDigest> = HashSet::new();
        for member in members {
            keys.insert(*member);
            for seed in self.imports.get(member).into_iter().flatten() {
                via[*seed] = Some(*member);
            }
        }
        self.grow_closure(via, keys)
    }

    /// Review deletion starts at exact derivative units, never at a source or its ancestors.
    fn review_closure(
        &self,
        selection: &super::review_expiry::ReviewExpirySelection,
    ) -> Result<Closure, DeletionError> {
        let mut via = vec![None; self.units.len()];
        let mut keys = HashSet::new();
        let roots: BTreeSet<_> = selection.roots().into_iter().collect();
        for candidate in selection
            .candidates()
            .iter()
            .filter(|c| roots.contains(&c.root()))
        {
            if !self.imports.contains_key(&candidate.import_identity()) {
                return Err(DeletionError::UnknownImport(candidate.import_identity()));
            }
            let identity = hex(candidate.identity());
            let slot = format!("slot:review-{identity}");
            let publish = format!("batch:review-media:{identity}:publish");
            let revoke = format!("batch:review-media:{identity}:revoke");
            let mut seeded_slot = false;
            let mut seeded_publish = false;
            for (position, unit) in self.units.iter().enumerate() {
                if unit.id == slot || unit.id == publish || unit.id == revoke {
                    if unit.authority || !unit.members.contains(&candidate.root()) {
                        return Err(DeletionError::RecordMismatch);
                    }
                    seeded_slot |= unit.id == slot;
                    seeded_publish |= unit.id == publish;
                    via[position] = Some(candidate.root());
                }
            }
            if !seeded_slot || !seeded_publish {
                return Err(DeletionError::RecordMismatch);
            }
            keys.insert(candidate.root());
        }
        let closure = self.grow_closure(via, keys);
        if self
            .imports
            .values()
            .flatten()
            .any(|seed| closure.via[*seed].is_some())
            || self.units.iter().enumerate().any(|(position, unit)| {
                closure.via[position].is_some()
                    && unit.id.starts_with("slot:review-")
                    && unit
                        .slot
                        .as_ref()
                        .is_none_or(|(_, root)| !roots.contains(root))
            })
        {
            return Err(DeletionError::RecordMismatch);
        }
        Ok(closure)
    }

    fn grow_closure(
        &self,
        mut via: Vec<Option<ContentDigest>>,
        mut keys: HashSet<ContentDigest>,
    ) -> Closure {
        loop {
            for (index, unit) in self.units.iter().enumerate() {
                if via[index].is_none() || unit.authority {
                    continue;
                }
                // An identity another retained unit also publishes or holds (two imports of the
                // same file share their custody manifest) never becomes a key.
                for identity in &unit.identities {
                    if self.exclusive_identity(*identity, &via) {
                        keys.insert(*identity);
                    }
                }
                for member in &unit.members {
                    if self.exclusive(*member, &via) {
                        keys.insert(*member);
                    }
                }
            }
            let mut changed = false;
            for (index, unit) in self.units.iter().enumerate() {
                if via[index].is_some() {
                    continue;
                }
                // A pure observer batch only points at its source. Wait for every
                // source holder to join before following these downstream edges.
                let edge = if let Some(group) = self.observers.get(&index) {
                    group.edge(|source| self.owned_source(source, &via))
                } else {
                    unit.refs.iter().find(|r| keys.contains(r)).copied()
                };
                if let Some(key) = edge {
                    via[index] = Some(key);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Closure { via, keys }
    }

    /// The sealed plan of `scope` against this scan. Reads event revisions from `deployment`.
    pub(super) fn plan(
        &self,
        deployment: &ReferenceDeployment,
        scope: &DeletionScope,
    ) -> Result<DeletionPlan, DeletionError> {
        let (imports, membership_blockers) = self.members(deployment, scope)?;
        let Closure { via, keys } = match scope {
            DeletionScope::ReviewExpiry(selection) => self.review_closure(selection)?,
            _ => self.closure(&imports),
        };
        let subject = match scope {
            DeletionScope::Import(import) => import.to_text(),
            DeletionScope::Sensor(_)
            | DeletionScope::Event(_)
            | DeletionScope::Retention(_)
            | DeletionScope::ReviewExpiry(_) => scope.text(),
        };

        let in_closure = |index: usize| via[index].is_some();
        let mut deletable: BTreeSet<ContentDigest> = BTreeSet::new();
        let mut retained: BTreeMap<ContentDigest, &'static str> = BTreeMap::new();
        for (index, unit) in self.units.iter().enumerate() {
            if !in_closure(index) {
                continue;
            }
            for member in &unit.members {
                if !unit.authority && self.exclusive(*member, &via) {
                    deletable.insert(*member);
                } else {
                    let authority = self.holders.get(member).is_some_and(|holders| {
                        holders
                            .iter()
                            .any(|h| in_closure(*h) && self.units[*h].authority)
                    });
                    retained.insert(
                        *member,
                        if self.protected_audit.contains(member) {
                            "deletion_audit_metadata"
                        } else if authority {
                            "authority_history"
                        } else {
                            "shared_with_retained_authority"
                        },
                    );
                }
            }
        }
        for digest in &deletable {
            retained.remove(digest);
        }

        // Unheld spool objects: attributed through references, never guessed.
        let mut attributed: BTreeMap<ContentDigest, ContentDigest> = BTreeMap::new();
        loop {
            let mut changed = false;
            for digest in &self.unheld {
                if attributed.contains_key(digest) {
                    continue;
                }
                let Some(info) = self.objects.get(digest) else {
                    continue;
                };
                let referrer = info
                    .refs
                    .iter()
                    .find(|r| keys.contains(r) || attributed.contains_key(r))
                    .copied()
                    .or_else(|| {
                        // Derivative expiry follows downstream references only. An unheld
                        // original named by review provenance is an ancestor, not a review
                        // leftover. Owned media/receipt children already came through the root.
                        if matches!(scope, DeletionScope::ReviewExpiry(_)) {
                            return None;
                        }
                        deletable
                            .iter()
                            .chain(attributed.keys())
                            .find(|holder| {
                                // Receipt metadata names prior inputs, never owned children.
                                if self.holders.get(holder).is_some_and(|units| {
                                    units.iter().any(|i| {
                                        self.observers
                                            .get(i)
                                            .is_some_and(|g| g.beats.contains_key(holder))
                                    })
                                }) {
                                    return false;
                                }
                                self.objects
                                    .get(holder)
                                    .is_some_and(|holder_info| holder_info.refs.contains(digest))
                            })
                            .copied()
                    });
                if let Some(referrer) = referrer {
                    attributed.insert(*digest, referrer);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut units: Vec<ClosureUnit> = Vec::new();
        for (index, unit) in self.units.iter().enumerate() {
            if let Some(key) = via[index] {
                units.push(ClosureUnit {
                    id: unit.id.clone(),
                    kind: if self.observers.contains_key(&index) {
                        "observer_beat".to_owned()
                    } else {
                        unit_kind(&unit.id).to_owned()
                    },
                    class: if unit.authority {
                        "authority_history".to_owned()
                    } else {
                        "deletable_content".to_owned()
                    },
                    via: key,
                });
            }
        }
        for (digest, referrer) in &attributed {
            deletable.insert(*digest);
            units.push(ClosureUnit {
                id: format!("object:{digest}"),
                kind: "staging_leftover".to_owned(),
                class: "deletable_content".to_owned(),
                via: *referrer,
            });
        }
        if let DeletionScope::ReviewExpiry(selection) = scope {
            for candidate in selection.candidates().iter().filter(|c| {
                c.disposition() == super::review_expiry::ReviewExpiryDisposition::Expired
            }) {
                deletable.remove(&candidate.record_digest());
                retained.insert(candidate.record_digest(), "review_expiry_audit_metadata");
            }
            // A malformed forward reference must never turn a derivative cleanup into
            // source deletion, including orphan attribution after the unit-closure walk.
            if self.imports.values().flatten().any(|seed| {
                self.units[*seed]
                    .members
                    .iter()
                    .any(|digest| deletable.contains(digest))
            }) {
                return Err(DeletionError::RecordMismatch);
            }
        }
        units.sort();

        let unattributed = self
            .unheld
            .iter()
            .filter(|digest| !attributed.contains_key(digest))
            .fold(
                Unattributed {
                    staging_files: self.staging.0,
                    staging_bytes: self.staging.1,
                    ..Unattributed::default()
                },
                |mut total, digest| {
                    total.objects = total.objects.saturating_add(1);
                    total.object_bytes = total
                        .object_bytes
                        .saturating_add(self.objects.get(digest).map_or(0, |info| info.bytes));
                    total
                },
            );

        // Ledger tombstones: objects whose every writer is closure content.
        let mut tombstones = Vec::new();
        let mut candidates: BTreeSet<&str> = BTreeSet::new();
        for (index, unit) in self.units.iter().enumerate() {
            if in_closure(index)
                && !unit.authority
                && let Some(batch) = unit.batch
                && let Some(batch) = deployment.ledger().batches().get(batch)
            {
                candidates.extend(batch.deltas.iter().map(|delta| delta.object_id.as_str()));
            }
        }
        for object_id in candidates {
            let exclusive = self.writers.get(object_id).is_some_and(|writers| {
                writers.iter().all(|writer| match writer {
                    Writer::Unit(w) => in_closure(*w) && !self.units[*w].authority,
                    Writer::Deleted => true,
                    Writer::Other => false,
                })
            });
            if !exclusive {
                continue;
            }
            if let Some((generation, family, plane, validity, _)) = self.current.get(object_id)
                && family != FAMILY_DELETION_TOMBSTONE
            {
                tombstones.push(ObjectTombstone {
                    object_id: object_id.to_owned(),
                    prior_generation: *generation,
                    plane: *plane,
                    validity: *validity,
                });
            }
        }

        let mut hull: Option<CaptureInterval> = None;
        for import in &imports {
            let import_object = self
                .rtp_imports
                .get(import)
                .map(|rtp| rtp.object_id.clone())
                .or_else(|| {
                    self.onvif_imports
                        .get(import)
                        .map(|metadata| metadata.object_id.clone())
                })
                .unwrap_or_else(|| format!("object:file-import:{}", hex(*import)));
            let own = self
                .current
                .get(&import_object)
                .map(|(_, _, _, validity, _)| *validity)
                .ok_or(DeletionError::UnknownImport(*import))?;
            hull = Some(hull.map_or(own, |hull| hull.hull(own)));
        }
        let validity = match scope {
            DeletionScope::ReviewExpiry(selection) => selection.request().attested_now(),
            _ => hull.ok_or_else(|| DeletionError::ScopeEmpty(scope.text()))?,
        };

        let mut blockers: Vec<Finding> = self
            .broken_slots
            .iter()
            .map(|slot| Finding {
                kind: "broken_root_unclassified".to_owned(),
                subject: format!("slot:{slot}"),
                detail: "a root record failed verification on open; its closure cannot be \
                         classified, so no deletion can prove completeness"
                    .to_owned(),
            })
            .collect();
        blockers.extend(self.incomplete_deletions.iter().map(|plan| {
            Finding {
                kind: "incomplete_deletion".to_owned(),
                subject: plan.to_text(),
                detail:
                    "an earlier deletion record is durable but its completion is not; rerun its \
                     commit first"
                        .to_owned(),
            }
        }));
        blockers.extend(membership_blockers);
        let mut retractions = Vec::new();
        for (index, unit) in self.units.iter().enumerate() {
            let (true, Some((slot, root))) = (in_closure(index), &unit.slot) else {
                continue;
            };
            let object_id = fss_publication::root_reachability_object_id(slot).map_err(|_| {
                DeletionError::Bound {
                    limit: "slot_ledger_identity",
                }
            })?;
            let current = self.current.get(object_id.as_str());
            let prior_generation = match current {
                None => None,
                Some((generation, family, _, _, payload))
                    if family == ROOT_REACHABILITY_FAMILY && payload == root =>
                {
                    Some(*generation)
                }
                Some(_) => {
                    blockers.push(Finding {
                        kind: "root_claim_conflict".to_owned(),
                        subject: format!("slot:{}", slot.as_str()),
                        detail: "the ledger names a different root or family for this slot"
                            .to_owned(),
                    });
                    continue;
                }
            };
            retractions.push(RootRetraction {
                slot: slot.as_str().to_owned(),
                root: *root,
                prior_generation,
                validity: current.map_or(validity, |(_, _, _, validity, _)| *validity),
            });
        }

        // Events whose history is retained; effects that reference them.
        let mut events: BTreeMap<String, u64> = BTreeMap::new();
        let mut unknown_copies = Vec::new();
        self.observer_findings(
            &via,
            &deletable,
            &retained,
            &mut blockers,
            &mut unknown_copies,
        );
        self.observer_journal.project(
            |source| deletable.contains(&source) || retained.contains_key(&source),
            &mut blockers,
            &mut unknown_copies,
        );
        if let DeletionScope::ReviewExpiry(selection) = scope {
            for root in selection.roots() {
                unknown_copies.push(Finding {
                    kind: "delivered_review_copies".to_owned(),
                    subject: root.to_text(),
                    detail: "previously delivered review bytes and operator copies outside this \
                             deployment cannot be enumerated, recalled or deleted"
                        .to_owned(),
                });
            }
        }
        for import in &imports {
            unknown_copies.push(Finding {
                kind: "original_input_file".to_owned(),
                subject: import.to_text(),
                detail: "the file this import was read from lies outside the deployment, which \
                         never owned it; it is not deleted"
                    .to_owned(),
            });
            unknown_copies.push(Finding {
                kind: "unrecorded_operator_exports".to_owned(),
                subject: import.to_text(),
                detail: "report, event, receipt, image and segment exports written by operator \
                         commands are not recorded by the deployment and cannot be enumerated \
                         or deleted"
                    .to_owned(),
            });
        }
        let mut matched: BTreeSet<(String, String)> = BTreeSet::new();
        for revision in &self.events {
            if !in_closure(revision.unit) {
                continue;
            }
            let latest = self
                .current
                .get(&revision.object_id)
                .map_or(0, |(generation, _, _, _, _)| *generation);
            events.insert(revision.object_id.clone(), latest);
            let Some(hypothesis) = read_event(deployment, revision.root) else {
                continue;
            };
            for operation in &self.operations {
                if operation.intent.effect_class != "alert.dispatch" {
                    continue;
                }
                let bound = self.batch_digests.iter().enumerate().any(|(index, head)| {
                    crate::alert::alert_precondition_digest_parts(
                        revision.revision_digest,
                        &revision.anchor,
                        hypothesis.state,
                        hypothesis.decision_path.fingerprint,
                        index as u64 + 1,
                        *head,
                    ) == operation.intent.precondition_digest
                });
                if bound {
                    matched.insert((
                        operation.intent.operation_id.as_str().to_owned(),
                        revision.object_id.clone(),
                    ));
                }
            }
        }
        for (operation_id, event) in &matched {
            let Some(operation) = self
                .operations
                .iter()
                .find(|op| op.intent.operation_id.as_str() == operation_id)
            else {
                continue;
            };
            let state = operation.state;
            // Adapter acceptance and observation still have outstanding terminal-proof
            // obligations. Only the core lifecycle's terminal states release evidence.
            if !state.is_terminal() {
                blockers.push(Finding {
                    kind: "open_effect".to_owned(),
                    subject: operation_id.clone(),
                    detail: format!(
                        "alert.dispatch in state {} references {event}; reconcile or cancel it \
                         before deleting its evidence",
                        state.as_str()
                    ),
                });
            }
            if !matches!(state, EffectState::Prepared | EffectState::Cancelled) {
                unknown_copies.push(Finding {
                    kind: "alert_dispatch".to_owned(),
                    subject: operation_id.clone(),
                    detail: format!(
                        "an alert about {event} may have been transmitted to an external relay \
                         (state {}); copies there cannot be enumerated or deleted",
                        state.as_str()
                    ),
                });
            }
        }
        if tombstones.len() + retractions.len() + 1 > self.batch_entries_max {
            blockers.push(Finding {
                kind: "tombstone_batch_bound".to_owned(),
                subject,
                detail: "the tombstone batch would exceed the deployment's batch entry bound"
                    .to_owned(),
            });
        }
        // One hold (or one unreadable hold object) covering several members is one blocker.
        blockers.sort();
        blockers.dedup();
        unknown_copies.sort();

        let deletable: Vec<DeletableObject> = deletable
            .iter()
            .map(|digest| DeletableObject {
                digest: *digest,
                bytes: self.objects.get(digest).map_or(0, |info| info.bytes),
            })
            .collect();
        let retained: Vec<RetainedObject> = retained
            .into_iter()
            .map(|(digest, reason)| RetainedObject {
                digest,
                reason: reason.to_owned(),
            })
            .collect();
        tombstones.sort_by(|left, right| left.object_id.cmp(&right.object_id));
        retractions.sort_by(|left, right| left.slot.cmp(&right.slot));
        let (scanned_objects, scanned_bytes) =
            self.objects.values().fold((0_u64, 0_u64), |(n, b), info| {
                (n.saturating_add(1), b.saturating_add(info.bytes))
            });
        if let DeletionScope::Import(import) = scope {
            let _ = ObjectId::parse(DeletionPlan::record_object_id(*import))?;
        }
        Ok(DeletionPlan {
            site_lineage: self.site_lineage.clone(),
            scope: scope.clone(),
            imports,
            basis_anchor: self.anchor.clone(),
            effect_journal_root: self.effect_journal_root,
            validity,
            scanned_objects,
            scanned_bytes,
            units,
            deletable,
            retained,
            tombstones,
            retractions,
            events: events
                .into_iter()
                .map(|(object_id, latest_revision)| EventReference {
                    object_id,
                    latest_revision,
                })
                .collect(),
            blockers,
            unknown_copies,
            unattributed,
        })
    }

    /// Whether every unit publishing or holding `digest` is closure content.
    fn exclusive_identity(&self, digest: ContentDigest, via: &[Option<ContentDigest>]) -> bool {
        let holders_ok = self
            .identity_holders
            .get(&digest)
            .into_iter()
            .flatten()
            .chain(self.holders.get(&digest).into_iter().flatten())
            .all(|h| via[*h].is_some() && !self.units[*h].authority);
        !self.protected_audit.contains(&digest) && holders_ok && self.foreign_refs_ok(digest, via)
    }

    /// A digest referenced only through embedded custody refs of a unit
    /// outside the closure is shared content: an out-of-closure NON-AUTHORITY
    /// ref-holder blocks key promotion (its import must not be absorbed and
    /// deleted through a shared-content key). Authority units are exempt —
    /// referencing a deletion subject is exactly how authority history is
    /// pulled into the closure and retained.
    fn foreign_refs_ok(&self, digest: ContentDigest, via: &[Option<ContentDigest>]) -> bool {
        self.ref_holders.get(&digest).is_none_or(|refs| {
            refs.iter()
                .all(|h| via[*h].is_some() || self.units[*h].authority)
        })
    }

    /// Whether every unit holding `digest` is closure content.
    fn exclusive(&self, digest: ContentDigest, via: &[Option<ContentDigest>]) -> bool {
        self.owned_source(digest, via) && self.foreign_refs_ok(digest, via)
    }
}

/// Sensors named by the capsules of `import` (its `file_import` batches), or `None` when a
/// capsule cannot be read or does not hash to its identity.
fn import_sensors(
    deployment: &ReferenceDeployment,
    import: ContentDigest,
) -> Option<BTreeSet<SensorId>> {
    let prefix = format!("{IMPORT_BATCH_PREFIX}{}:", hex(import));
    let spool = deployment.publisher().spool();
    let mut sensors = BTreeSet::new();
    for batch in deployment
        .ledger()
        .batches()
        .iter()
        .filter(|batch| batch.batch_id.as_str().starts_with(&prefix))
    {
        for delta in batch
            .deltas
            .iter()
            .filter(|delta| delta.family == FAMILY_SENSOR_CAPSULE)
        {
            let bytes = spool.read(delta.payload_digest).ok()?;
            if ContentDigest::sha256(&bytes) != delta.payload_digest {
                return None;
            }
            sensors.insert(SensorCapsule::from_canonical_bytes(&bytes).ok()?.sensor_id);
        }
    }
    Some(sensors)
}

/// The retained event revision behind `root` (a manifest whose metadata is the event bytes).
fn read_event(deployment: &ReferenceDeployment, root: ContentDigest) -> Option<EventHypothesis> {
    let spool = deployment.publisher().spool();
    let manifest = ObjectManifest::from_canonical_bytes(&spool.read(root).ok()?).ok()?;
    let payload = manifest
        .metadata_digest()
        .or_else(|| manifest.children().first().copied())?;
    EventHypothesis::from_canonical_bytes(&spool.read(payload).ok()?).ok()
}
