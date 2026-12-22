#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical JSON and binary wire helpers for
//! `SCHEMA-AGENT-CONTRACT-BASIS-001` (`fss.agent_contract_basis.v1`).
//!
//! Strictly enforces `schemas/agent_contract_basis.v1.json`:
//! - `additionalProperties: false` over the exact 12 root properties;
//! - exact `schema == "fss.agent_contract_basis.v1"` and `semanticProtocol == "fss/1"`;
//! - exact `sha256:<64 lower-hex>` digest syntax for all six registry pins;
//! - `ontologyGenerationId` and `producerReleaseId` match `^[A-Za-z0-9][A-Za-z0-9:._+/-]*$` (`1..=256`);
//! - optional `acceptedNightly` (`null` or `1..=128` control/whitespace/bidi-free string);
//! - optional `compatibilityNotes` (`0..=64` strings, each `1..=1024`, control/bidi-free);
//! - deterministic sorted-key compact JSON emission.

use std::collections::BTreeMap;

use crate::agent::ContractBasis;
use crate::contract::ContractError;
use crate::contract_basis::{
    CANONICAL_SEMANTIC_PROTOCOL, ContractBasisError, MAX_ACCEPTED_NIGHTLY_LEN, MAX_NOTE_LEN,
    MAX_NOTES_COUNT, decode_canonical_binary, encode_canonical_binary, has_forbidden_char,
    valid_accepted_nightly, valid_basis_identifier, validate_contract_basis,
};
use crate::digest::ContentDigest;
use crate::json_input::{self, Value};

const ALLOWED_KEYS: &[&str] = &[
    "schema",
    "semanticProtocol",
    "schemaCatalogDigest",
    "ontologyGenerationId",
    "operationRegistryDigest",
    "viewRegistryDigest",
    "capabilityRegistryDigest",
    "errorRegistryDigest",
    "costRegistryDigest",
    "producerReleaseId",
    "acceptedNightly",
    "compatibilityNotes",
];

impl ContractBasis {
    /// Encodes this contract basis into its self-describing checksummed `FSSBAS01` binary envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, ContractBasisError> {
        encode_canonical_binary(self)
    }

    /// Decodes a contract basis from its self-describing checksummed `FSSBAS01` binary envelope.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, ContractBasisError> {
        decode_canonical_binary(bytes)
    }

    /// Emits deterministic sorted-key compact JSON conforming to
    /// `schemas/agent_contract_basis.v1.json` (`SCHEMA-AGENT-CONTRACT-BASIS-001`).
    pub fn to_canonical_json(&self) -> Result<String, ContractBasisError> {
        self.to_canonical_json_with_notes(&[])
    }

    /// Emits deterministic sorted-key compact JSON conforming to
    /// `schemas/agent_contract_basis.v1.json`, including bounded `compatibilityNotes` when non-empty.
    pub fn to_canonical_json_with_notes(
        &self,
        compatibility_notes: &[String],
    ) -> Result<String, ContractBasisError> {
        let mut out = String::with_capacity(640);
        self.write_canonical_json_with_notes(&mut out, compatibility_notes)?;
        Ok(out)
    }

    /// Writes deterministic sorted-key compact JSON into `out` without `compatibilityNotes`.
    pub fn write_canonical_json(&self, out: &mut String) -> Result<(), ContractBasisError> {
        self.write_canonical_json_with_notes(out, &[])
    }

    /// Validates this basis and writes deterministic sorted-key compact JSON into `out`.
    pub fn write_canonical_json_with_notes(
        &self,
        out: &mut String,
        compatibility_notes: &[String],
    ) -> Result<(), ContractBasisError> {
        validate_contract_basis(self)?;
        validate_compatibility_notes(compatibility_notes)?;

        out.push('{');
        if let Some(nightly) = &self.accepted_nightly {
            push_kv_str(out, "acceptedNightly", nightly);
            out.push(',');
        }
        push_kv_str(
            out,
            "capabilityRegistryDigest",
            &self.capability_registry_digest.to_text(),
        );
        out.push(',');
        if !compatibility_notes.is_empty() {
            push_key(out, "compatibilityNotes");
            out.push('[');
            for (idx, note) in compatibility_notes.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_escaped_str(out, note);
            }
            out.push(']');
            out.push(',');
        }
        push_kv_str(
            out,
            "costRegistryDigest",
            &self.cost_registry_digest.to_text(),
        );
        out.push(',');
        push_kv_str(
            out,
            "errorRegistryDigest",
            &self.error_registry_digest.to_text(),
        );
        out.push(',');
        push_kv_str(out, "ontologyGenerationId", &self.ontology_generation_id);
        out.push(',');
        push_kv_str(
            out,
            "operationRegistryDigest",
            &self.operation_registry_digest.to_text(),
        );
        out.push(',');
        push_kv_str(out, "producerReleaseId", &self.producer_release_id);
        out.push(',');
        push_kv_str(out, "schema", Self::SCHEMA);
        out.push(',');
        push_kv_str(
            out,
            "schemaCatalogDigest",
            &self.schema_catalog_digest.to_text(),
        );
        out.push(',');
        push_kv_str(out, "semanticProtocol", &self.semantic_protocol);
        out.push(',');
        push_kv_str(
            out,
            "viewRegistryDigest",
            &self.view_registry_digest.to_text(),
        );
        out.push('}');
        Ok(())
    }

    /// Strictly parses a `ContractBasis` from JSON text conforming to
    /// `schemas/agent_contract_basis.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, ContractBasisError> {
        let (basis, _) = Self::from_json_with_notes(text)?;
        Ok(basis)
    }

    /// Strictly parses a `ContractBasis` and any optional `compatibilityNotes` from JSON text.
    pub fn from_json_with_notes(text: &str) -> Result<(Self, Vec<String>), ContractBasisError> {
        let value = json_input::parse(text)
            .map_err(|e| ContractBasisError::MalformedPayload(e.to_string()))?;
        Self::from_json_value_with_notes(&value)
    }

    /// Strictly decodes a `ContractBasis` from a parsed [`json_input::Value`].
    pub fn from_json_value(value: &Value) -> Result<Self, ContractBasisError> {
        let (basis, _) = Self::from_json_value_with_notes(value)?;
        Ok(basis)
    }

    /// Strictly decodes a `ContractBasis` and any optional `compatibilityNotes` from a parsed
    /// [`json_input::Value`].
    pub fn from_json_value_with_notes(
        value: &Value,
    ) -> Result<(Self, Vec<String>), ContractBasisError> {
        let obj = value.object().ok_or_else(|| {
            ContractBasisError::MalformedPayload("contractBasis must be a JSON object".to_owned())
        })?;
        for key in obj.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(ContractBasisError::MalformedPayload(format!(
                    "unknown property '{key}' in contractBasis (additionalProperties: false)"
                )));
            }
        }

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(ContractBasisError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }

        let semantic_protocol = req_str(obj, "semanticProtocol")?.to_owned();
        if semantic_protocol != CANONICAL_SEMANTIC_PROTOCOL {
            return Err(ContractBasisError::IncompatibleProtocol {
                expected: CANONICAL_SEMANTIC_PROTOCOL.to_owned(),
                actual: semantic_protocol,
            });
        }

        let ontology_generation_id = req_str(obj, "ontologyGenerationId")?.to_owned();
        if !valid_basis_identifier(&ontology_generation_id) {
            return Err(ContractBasisError::InvalidIdentifier {
                field: "ontology_generation_id",
            });
        }

        let producer_release_id = req_str(obj, "producerReleaseId")?.to_owned();
        if !valid_basis_identifier(&producer_release_id) {
            return Err(ContractBasisError::InvalidIdentifier {
                field: "producer_release_id",
            });
        }

        let accepted_nightly = match obj.get("acceptedNightly") {
            None | Some(Value::Null) => None,
            Some(Value::Text(s)) => {
                if s.len() > MAX_ACCEPTED_NIGHTLY_LEN || !valid_accepted_nightly(s) {
                    return Err(ContractBasisError::InvalidIdentifier {
                        field: "accepted_nightly",
                    });
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(ContractBasisError::MalformedPayload(
                    "contractBasis.acceptedNightly must be string or null".to_owned(),
                ));
            }
        };

        let mut notes = Vec::new();
        if let Some(notes_val) = obj.get("compatibilityNotes") {
            let arr = notes_val.array().ok_or_else(|| {
                ContractBasisError::MalformedPayload(
                    "contractBasis.compatibilityNotes must be a JSON array".to_owned(),
                )
            })?;
            if arr.len() > MAX_NOTES_COUNT {
                return Err(ContractBasisError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            notes.reserve(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.text().ok_or_else(|| {
                    ContractBasisError::MalformedPayload(format!(
                        "contractBasis.compatibilityNotes[{idx}] must be a string"
                    ))
                })?;
                if !valid_compatibility_note(s) {
                    return Err(ContractBasisError::MalformedPayload(format!(
                        "contractBasis.compatibilityNotes[{idx}] violates length (1..={MAX_NOTE_LEN}) or character bounds"
                    )));
                }
                notes.push(s.to_owned());
            }
        }

        let basis = Self {
            semantic_protocol,
            schema_catalog_digest: req_digest(obj, "schemaCatalogDigest")?,
            ontology_generation_id,
            operation_registry_digest: req_digest(obj, "operationRegistryDigest")?,
            view_registry_digest: req_digest(obj, "viewRegistryDigest")?,
            capability_registry_digest: req_digest(obj, "capabilityRegistryDigest")?,
            error_registry_digest: req_digest(obj, "errorRegistryDigest")?,
            cost_registry_digest: req_digest(obj, "costRegistryDigest")?,
            producer_release_id,
            accepted_nightly,
        };
        validate_contract_basis(&basis)?;
        Ok((basis, notes))
    }
}

fn valid_compatibility_note(note: &str) -> bool {
    // JSON Schema maxLength counts Unicode scalar values. Stop at the first excess one.
    !note.is_empty() && note.chars().nth(MAX_NOTE_LEN).is_none() && !has_forbidden_char(note)
}

fn validate_compatibility_notes(notes: &[String]) -> Result<(), ContractBasisError> {
    if notes.len() > MAX_NOTES_COUNT {
        return Err(ContractBasisError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    for (idx, note) in notes.iter().enumerate() {
        if !valid_compatibility_note(note) {
            return Err(ContractBasisError::MalformedPayload(format!(
                "compatibilityNotes[{idx}] violates length (1..={MAX_NOTE_LEN}) or character bounds"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(obj: &'a BTreeMap<String, Value>, key: &str) -> Result<&'a str, ContractBasisError> {
    obj.get(key)
        .ok_or_else(|| {
            ContractBasisError::MalformedPayload(format!("missing contractBasis.{key}"))
        })?
        .text()
        .ok_or_else(|| {
            ContractBasisError::MalformedPayload(format!("contractBasis.{key} must be a string"))
        })
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<ContentDigest, ContractBasisError> {
    let raw = req_str(obj, key)?;
    ContentDigest::parse(raw).map_err(|err| match err {
        ContractError::UnsupportedDigestAlgorithm => ContractBasisError::Contract(err),
        _ => ContractBasisError::MalformedPayload(format!(
            "contractBasis.{key} must be a canonical sha256:<64 lower-hex> digest"
        )),
    })
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_key(out: &mut String, key: &str) {
    push_escaped_str(out, key);
    out.push(':');
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    push_key(out, key);
    push_escaped_str(out, val);
}
