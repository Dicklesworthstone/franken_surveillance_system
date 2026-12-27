#![forbid(unsafe_code)]
//! Ordered replay. Identity is the complete original note, never just a digest.

use super::record::{self, Entry, Origin};
use super::{Fault, Mutation, Note, Receipt, Result, check};
use crate::RequestControl;
use fss_core::ContentDigest;
use fss_search::memory::{MAX_MEMORY_ROWS, MAX_SINGLE_RECORD_WIRE_BYTES, MAX_SNAPSHOT_WIRE_BYTES};
use std::collections::BTreeMap;

const ROW_LIMIT: usize = MAX_MEMORY_ROWS * 2;

#[derive(Default)]
pub(crate) struct History {
    // Keep first-appearance order stable for CLI clients.
    pub notes: Vec<Note>,
    pub head: Option<ContentDigest>,
    pub legacy_rows: usize,
    by_id: BTreeMap<String, Position>,
    pub rows: usize,
    pub(super) bytes: usize,
}

struct Position {
    index: usize,
    origin: Origin,
    sequence: u64,
    head: ContentDigest,
}

fn same_original(left: &Note, right: &Note) -> bool {
    left.memory_id == right.memory_id
        && left.subject == right.subject
        && left.claim == right.claim
        && left.provenance == right.provenance
        && left.base_confidence.to_bits() == right.base_confidence.to_bits()
        && left.half_life_days.to_bits() == right.half_life_days.to_bits()
        && left.created_at_ns == right.created_at_ns
        && left.digest == right.digest
}

impl History {
    pub fn position(&self, id: &str) -> Option<(u64, ContentDigest)> {
        self.by_id.get(id).map(|p| (p.sequence, p.head))
    }

    pub(super) fn replay(bytes: &[u8], control: &RequestControl<'_>) -> Result<Self> {
        if bytes.len() > MAX_SNAPSHOT_WIRE_BYTES {
            return Err(Fault::Limit);
        }
        let mut history = Self::default();
        for raw in bytes.split_inclusive(|b| *b == b'\n') {
            check(control)?;
            if raw.len() > MAX_SINGLE_RECORD_WIRE_BYTES || history.rows >= ROW_LIMIT {
                return Err(Fault::Limit);
            }
            let line = std::str::from_utf8(raw.strip_suffix(b"\n").ok_or(Fault::Read)?)
                .map_err(|_| Fault::Read)?;
            history.accept(record::decode(line, history.head)?)?;
        }
        history.bytes = bytes.len();
        check(control)?;
        Ok(history)
    }

    fn accept(&mut self, entry: Entry) -> Result<()> {
        if entry.legacy {
            // An old process appending after the linked format began would
            // silently bypass the predecessor check.
            if self.rows != self.legacy_rows {
                return Err(Fault::Read);
            }
            self.legacy_rows += 1;
        }
        let note = entry.note;
        if let Some(position) = self.by_id.get_mut(&note.memory_id) {
            let current = &mut self.notes[position.index];
            if position.origin != entry.origin || !same_original(current, &note) {
                return Err(Fault::Read);
            }
            if note.inverted_antipattern && !current.inverted_antipattern {
                position.sequence = self.rows as u64 + 1;
                position.head = entry.head;
                *current = note;
            } else if !entry.legacy || (note.inverted_antipattern && note != *current) {
                // Old writers physically repeated equivalent operations.
                // A store retry never clears a recorded inversion.
                return Err(Fault::Read);
            }
        } else {
            if note.inverted_antipattern || (!entry.legacy && entry.origin == Origin::Legacy) {
                return Err(Fault::Read);
            }
            if self.notes.len() >= MAX_MEMORY_ROWS {
                return Err(Fault::Limit);
            }
            self.by_id.insert(
                note.memory_id.clone(),
                Position {
                    index: self.notes.len(),
                    origin: entry.origin,
                    sequence: self.rows as u64 + 1,
                    head: entry.head,
                },
            );
            self.notes.push(note);
        }
        self.rows += 1;
        self.head = Some(entry.head);
        Ok(())
    }
}

impl History {
    /// The caller holds one exclusive file lease across replay, this choice,
    /// and the append. No bytes are emitted on a conflict or equivalent retry.
    pub(super) fn plan(&self, command: Mutation<'_>) -> Result<(Receipt, Option<String>)> {
        let prior = self
            .by_id
            .get(command.id())
            .map(|p| (&self.notes[p.index], p.origin));
        let (mut note, mut origin) = match command {
            Mutation::Note(note, source) => (note.clone(), source),
            Mutation::Invert { reason, .. } => {
                let (current, source) = prior.ok_or(Fault::Missing)?;
                let mut inverted = current.clone();
                inverted.inverted_antipattern = true;
                inverted.inversion_reason = Some(reason.into());
                (inverted, source)
            }
        };
        if let Some((current, source)) = prior {
            // An omitted time on a retry means the originally assigned time.
            // Compare all other fields. Never silently change a supplied clock.
            if origin == Origin::Host && source == Origin::Host {
                note.created_at_ns = current.created_at_ns;
                note.digest = record::identity(
                    &note.memory_id,
                    &note.subject,
                    &note.claim,
                    note.created_at_ns,
                );
            }
            if (source != Origin::Legacy && source != origin) || !same_original(current, &note) {
                return Err(Fault::Conflict);
            }
            origin = source;
            if !note.inverted_antipattern || current.inverted_antipattern {
                if note.inverted_antipattern && note.inversion_reason != current.inversion_reason {
                    return Err(Fault::Conflict);
                }
                return Ok((
                    Receipt {
                        note: current.clone(),
                        source: origin.name(),
                        head: self.head.ok_or(Fault::Read)?,
                        legacy_rows: self.legacy_rows,
                        already_recorded: true,
                    },
                    None,
                ));
            }
        } else if note.inverted_antipattern {
            return Err(Fault::Missing);
        } else if self.notes.len() >= MAX_MEMORY_ROWS {
            return Err(Fault::Limit);
        }
        record::validate(&note)?;
        let (mut row, head) = record::render(&note, origin, self.head, false)?;
        // A public caller may supply fractional days or confidence with more
        // precision than the fixed-point legacy fields can represent.
        let decoded = record::decode(&row, self.head)?;
        if decoded.note != note || decoded.origin != origin {
            return Err(Fault::Invalid);
        }
        row.push('\n');
        if self.rows >= ROW_LIMIT
            || row.len() > MAX_SINGLE_RECORD_WIRE_BYTES
            || self.bytes.saturating_add(row.len()) > MAX_SNAPSHOT_WIRE_BYTES
        {
            return Err(Fault::Limit);
        }
        Ok((
            Receipt {
                note,
                source: origin.name(),
                head,
                legacy_rows: self.legacy_rows,
                already_recorded: false,
            },
            Some(row),
        ))
    }
}
