#![forbid(unsafe_code)]
//! Decode precisely the old JSONL writer's bytes, or a linked v2 row.
//! The v1 note digest omits decay, confidence and the inversion. Keep it
//! as a compatibility identifier only. Each new head includes the entire
//! preceding chain and every field, including the creation-clock source.

use super::{Fault, Note, Result};
use crate::json_output::{object, string};
use fss_core::{
    CanonicalEncoder, ContentDigest, ProvenanceClass,
    json_input::{Value, parse_mcp_reply},
};
use fss_search::memory::validate_memory_text;

const FORMAT: &str = "fss-operational-memory-entry/v2";

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(in crate::search_memory_cmd) enum Origin {
    Legacy,
    Host,
    Supplied,
}

impl Origin {
    pub(in crate::search_memory_cmd) const fn name(self) -> &'static str {
        match self {
            Self::Legacy => "legacy_unspecified",
            Self::Host => "host",
            Self::Supplied => "supplied",
        }
    }
}

pub(in crate::search_memory_cmd) fn identity(
    id: &str,
    subject: &str,
    claim: &str,
    time: i128,
) -> ContentDigest {
    ContentDigest::sha256(format!("mem:{id}:{subject}:{claim}:{time}").as_bytes())
}

pub(super) fn validate(note: &Note) -> Result<()> {
    if note.provenance != ProvenanceClass::Remembered
        || note.inverted_antipattern != note.inversion_reason.is_some()
        || note.base_confidence.is_sign_negative()
        || !(0.0..=1.0).contains(&note.base_confidence)
        || !(1.0..=3650.0).contains(&note.half_life_days)
        || note.digest
            != identity(
                &note.memory_id,
                &note.subject,
                &note.claim,
                note.created_at_ns,
            )
    {
        return Err(Fault::Invalid);
    }
    for text in [&note.memory_id, &note.subject]
        .into_iter()
        .chain(note.inversion_reason.as_ref())
    {
        validate_memory_text(text).map_err(|_| Fault::Invalid)?;
    }
    note.to_canonical_memory_row(super::SITE)
        .map_err(|_| Fault::Invalid)?;
    Ok(())
}

fn fields(note: &Note) -> Vec<(&'static str, String)> {
    vec![
        ("memoryId", string(&note.memory_id)),
        ("subject", string(&note.subject)),
        ("claim", string(&note.claim)),
        ("provenance", string(note.provenance.as_str())),
        ("baseConfidence", format!("{:.6}", note.base_confidence)),
        ("halfLifeDays", format!("{:.3}", note.half_life_days)),
        ("createdAtNs", note.created_at_ns.to_string()),
        ("invertedAntipattern", note.inverted_antipattern.to_string()),
        (
            "inversionReason",
            note.inversion_reason
                .as_deref()
                .map_or_else(|| "null".into(), string),
        ),
        ("digest", string(&note.digest.to_text())),
    ]
}

pub(super) fn render(
    note: &Note,
    origin: Origin,
    previous: Option<ContentDigest>,
    legacy: bool,
) -> Result<(String, ContentDigest)> {
    let mut row = fields(note);
    let body = object(&row);
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.cli_memory_entry.v2");
    enc.bool(previous.is_some());
    if let Some(digest) = previous {
        enc.bytes(&digest.bytes());
    }
    enc.bool(legacy);
    enc.text(origin.name());
    enc.bytes(body.as_bytes());
    let head = ContentDigest::sha256(&enc.finish_checked().map_err(|_| Fault::Limit)?);
    if legacy {
        return Ok((body, head));
    }
    row.extend([
        ("format", string(FORMAT)),
        ("clockSource", string(origin.name())),
        (
            "previousHead",
            previous.map_or_else(|| "null".into(), |h| string(&h.to_text())),
        ),
        ("entryDigest", string(&head.to_text())),
    ]);
    Ok((object(&row), head))
}

pub(super) struct Entry {
    pub note: Note,
    pub origin: Origin,
    pub legacy: bool,
    pub head: ContentDigest,
}

pub(super) fn decode(line: &str, previous: Option<ContentDigest>) -> Result<Entry> {
    let doc = parse_mcp_reply(line).map_err(|_| Fault::Read)?;
    let obj = doc.object().ok_or(Fault::Read)?;
    let field = |name: &str| obj.get(name).ok_or(Fault::Read);
    let text = |name| field(name)?.text().ok_or(Fault::Read);
    let number = |name| match field(name)? {
        Value::Number(s) => s.parse::<f64>().map_err(|_| Fault::Read),
        _ => Err(Fault::Read),
    };
    let legacy = !obj.contains_key("format");
    let origin = if legacy {
        Origin::Legacy
    } else {
        match text("clockSource")? {
            "legacy_unspecified" => Origin::Legacy,
            "host" => Origin::Host,
            "supplied" => Origin::Supplied,
            _ => return Err(Fault::Read),
        }
    };
    if text("provenance")? != ProvenanceClass::Remembered.as_str() {
        return Err(Fault::Read);
    }
    let note = Note {
        memory_id: text("memoryId")?.into(),
        subject: text("subject")?.into(),
        claim: text("claim")?.into(),
        provenance: ProvenanceClass::Remembered,
        base_confidence: number("baseConfidence")?,
        half_life_days: number("halfLifeDays")?,
        created_at_ns: field("createdAtNs")?.integer().ok_or(Fault::Read)?,
        inverted_antipattern: field("invertedAntipattern")?.boolean().ok_or(Fault::Read)?,
        inversion_reason: match field("inversionReason")? {
            Value::Null => None,
            Value::Text(value) => Some(value.clone()),
            _ => return Err(Fault::Read),
        },
        digest: ContentDigest::parse(text("digest")?).map_err(|_| Fault::Read)?,
    };
    validate(&note).map_err(|_| Fault::Read)?;
    // Also checks the exact version, key set, fixed-point numbers, digest
    // spelling, parent binding and all bytes of the original writer format.
    let (canonical, head) = render(&note, origin, previous, legacy)?;
    if canonical != line {
        return Err(Fault::Read);
    }
    Ok(Entry {
        note,
        origin,
        legacy,
        head,
    })
}
