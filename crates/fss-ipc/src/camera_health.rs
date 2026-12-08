#![forbid(unsafe_code)]
//! Bounded, read-only snapshot from one completed camera supervision assessment.

use crate::status::MAX_CAMERA_ID_BYTES;
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError,
};

/// Maximum finding labels admitted per visual screen snapshot (`conservative-optical-v1`
/// can report up to 7 co-occurring findings).
const MAX_VISUAL_SCREEN_FINDINGS: u32 = 7;

/// Last published camera assessment. Acquisition and visual screening are independent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CameraHealthSnapshot {
    /// Configured camera identifier.
    pub camera_id: String,
    /// Supervisor host time of this snapshot (not the time of a new measurement).
    pub assessed_at_ns: i128,
    /// Ledger head observed by the publishing supervisor.
    pub head_commit_sequence: u64,
    /// Current upstream session generation.
    pub stream_generation: u64,
    /// Canonical acquisition state.
    pub transport_state: String,
    /// Optional independent visual screen; absent when disabled.
    pub screen: Option<VisualScreenSnapshot>,
}

/// Local visual degradation screen. A clear screen only releases its own hold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisualScreenSnapshot {
    /// Immutable policy name.
    pub policy: String,
    /// Warming, held, or clear.
    pub state: String,
    /// Number of clear observations in sequence after a hold or reset.
    pub consecutive_clear_frames: u8,
    /// Stable finding labels. No image statistics or pixels are returned.
    pub findings: Vec<String>,
    /// Stable refusal code on an unavailable measurement.
    pub refusal: Option<String>,
    /// Most recent successful observation identity, absent on reset or refusal.
    pub observation_digest: Option<ContentDigest>,
}

impl CanonicalEncode for CameraHealthSnapshot {
    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.text(&self.camera_id);
        e.i128(self.assessed_at_ns);
        e.u64(self.head_commit_sequence);
        e.u64(self.stream_generation);
        e.text(&self.transport_state);
        e.bool(self.screen.is_some());
        if let Some(s) = &self.screen {
            e.text(&s.policy);
            e.text(&s.state);
            e.u8(s.consecutive_clear_frames);
            e.u32(s.findings.len() as u32);
            for finding in &s.findings {
                e.text(finding);
            }
            e.bool(s.refusal.is_some());
            if let Some(reason) = &s.refusal {
                e.text(reason);
            }
            e.bool(s.observation_digest.is_some());
            if let Some(digest) = s.observation_digest {
                e.digest(digest);
            }
        }
    }
}

fn label(d: &mut CanonicalDecoder<'_>) -> Result<String, ContractError> {
    let value = d.text()?;
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(value.to_owned())
}

impl CanonicalDecode for CameraHealthSnapshot {
    fn decode_canonical(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let camera_id = d.text()?;
        if camera_id.is_empty() || camera_id.len() > MAX_CAMERA_ID_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let camera_id = camera_id.to_owned();
        let assessed_at_ns = d.i128()?;
        let head_commit_sequence = d.u64()?;
        let stream_generation = d.u64()?;
        let transport_state = label(d)?;
        if !matches!(
            transport_state.as_str(),
            "connecting" | "streaming" | "gap_backoff" | "stopped" | "draining"
        ) {
            return Err(ContractError::InvalidIdentifier);
        }
        let screen = if d.bool()? {
            let policy = label(d)?;
            let state = label(d)?;
            if !matches!(state.as_str(), "warming" | "held" | "clear") {
                return Err(ContractError::InvalidIdentifier);
            }
            let consecutive_clear_frames = d.u8()?;
            let count = d.u32()?;
            if count > MAX_VISUAL_SCREEN_FINDINGS {
                return Err(ContractError::InvalidIdentifier);
            }
            let findings = (0..count)
                .map(|_| label(d))
                .collect::<Result<Vec<_>, _>>()?;
            let refusal = if d.bool()? { Some(label(d)?) } else { None };
            let observation_digest = if d.bool()? { Some(d.digest()?) } else { None };
            Some(VisualScreenSnapshot {
                policy,
                state,
                consecutive_clear_frames,
                findings,
                refusal,
                observation_digest,
            })
        } else {
            None
        };
        Ok(Self {
            camera_id,
            assessed_at_ns,
            head_commit_sequence,
            stream_generation,
            transport_state,
            screen,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_with_findings(count: usize) -> CameraHealthSnapshot {
        CameraHealthSnapshot {
            camera_id: "cam-1".to_owned(),
            assessed_at_ns: 1_700_000_000_000_000_000,
            head_commit_sequence: 42,
            stream_generation: 1,
            transport_state: "streaming".to_owned(),
            screen: Some(VisualScreenSnapshot {
                policy: "conservative-optical-v1".to_owned(),
                state: "held".to_owned(),
                consecutive_clear_frames: 0,
                findings: (0..count).map(|i| format!("finding_{i}")).collect(),
                refusal: None,
                observation_digest: None,
            }),
        }
    }

    #[test]
    fn camera_health_findings_cap_allows_seven_and_rejects_eight() {
        let ok = snapshot_with_findings(7);
        let bytes = ok.canonical_bytes();
        let decoded = CameraHealthSnapshot::from_canonical_bytes(&bytes);
        assert_eq!(decoded, Ok(ok));

        let too_many = snapshot_with_findings(8);
        let bytes = too_many.canonical_bytes();
        assert_eq!(
            CameraHealthSnapshot::from_canonical_bytes(&bytes),
            Err(ContractError::InvalidIdentifier)
        );
    }
}
