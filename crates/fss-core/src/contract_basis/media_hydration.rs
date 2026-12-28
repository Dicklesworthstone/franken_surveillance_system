#![forbid(unsafe_code)]
//! Explicit read-only media profiles. A received selector, registry row or historical
//! session names a capability. Only a launcher and the evidence owner can grant it.

use super::{ContractBasis, operations::shape, parse_reference_digest, reference_contract_basis};
use crate::json_input::Value;
use crate::{AgentView, HydrationLevel};

mod base64;
pub use base64::decode_base64;
mod response;
pub use response::MediaIdentity;
#[cfg(test)]
mod tests;

/// Registered selector document for the three explicit media reads.
pub const REQUEST_SCHEMA: &str = MediaRoute::REQUEST_SCHEMA;
/// Warning required on an authorized visual derivative without a declared mask.
pub const NO_MASK_NOTICE: &str = "At least one frame has no declared privacy mask at this anchor. Its JPEG can show the full visible scene. Check each frame receipt before sharing.";
const REQUEST: &str = include_str!("../../../../schemas/agent_media_hydration_request.v1.json");
const PAYLOAD: &str = include_str!("../../../../schemas/agent_media_hydration_payload.v1.json");
/// Catalog over the reference digest and both ordered path and document digest pairs.
pub const SCHEMA_DIGEST: &str =
    "sha256:7c3b07e51082ed3a69f65d93577a01dbf4432f4a28bb5f62b48056805cf405a0";
/// Separate grant vocabulary. These capabilities are absent from public session defaults.
pub const CAPABILITY_DIGEST: &str =
    "sha256:f4568060cd8b10d20578f5177b816db1347dedcc55c6a5984824aa48e08504b6";

/// One pinned route per response schema. The native H2 explanation cannot be
/// interpreted as a recorded projection, even though both require the H2 grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaRoute {
    /// Recorded trajectories, provenance and calibration.
    RecordedH2,
    /// Live fusion explanation reconstructed from retained native evidence.
    NativeH2,
    /// Bounded privacy-transformed JPEGs. Requires separate launcher consent.
    VisualH3,
}

impl MediaRoute {
    /// Closed request selector for media reads.
    pub const REQUEST_SCHEMA: &'static str = "fss.agent_media_hydration_request.v1";

    /// Exact native frame receipt selected by the disclosed dependency closure.
    #[must_use]
    pub const fn native_receipt_domain(prediction_start: bool, chain: bool) -> &'static str {
        match (prediction_start, chain) {
            (_, true) => "fss.hydration.native_h3_receipt.v3",
            (true, false) => "fss.hydration.native_h3_receipt.v2",
            (false, false) => "fss.hydration.native_h3_receipt.v1",
        }
    }
    /// Exact order of the registered operation rows.
    pub const ALL: [Self; 3] = [Self::RecordedH2, Self::NativeH2, Self::VisualH3];

    /// Branch identifier under the request schema.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecordedH2 => "recorded_h2",
            Self::NativeH2 => "native_h2",
            Self::VisualH3 => "visual_h3",
        }
    }

    /// Exact registered operation generation.
    #[must_use]
    pub const fn generation(self) -> &'static str {
        match self {
            Self::RecordedH2 => "gen:fss1:media-recorded-h2-v1",
            Self::NativeH2 => "gen:fss1:media-native-h2-v1",
            Self::VisualH3 => "gen:fss1:media-visual-h3-v1",
        }
    }

    /// Profile, underlying public operations, exact registry bytes and route name.
    #[must_use]
    pub const fn operation_digest(self) -> &'static str {
        match self {
            Self::RecordedH2 => {
                "sha256:b8b6d943ba5b4dde8ef25ce0ffbe8161071977f5cea9d741c30ad16c31a56db8"
            }
            Self::NativeH2 => {
                "sha256:e552e9dffbad6a225dc6b52cd9f8112a1d47794c8c03dd6310d000d192ef0916"
            }
            Self::VisualH3 => {
                "sha256:7e87ef7265191a6dc19e8e82cbd73974de4627ceb7541bfbd5e856f13c79b8b3"
            }
        }
    }

    /// The full basis selected for this response. No historical journal is upgraded.
    #[must_use]
    pub fn basis(self) -> ContractBasis {
        let mut basis = reference_contract_basis();
        basis.operation_registry_digest = parse_reference_digest(self.operation_digest());
        basis.schema_catalog_digest = parse_reference_digest(SCHEMA_DIGEST);
        basis.capability_registry_digest = parse_reference_digest(CAPABILITY_DIGEST);
        basis
    }

    /// Reject mixed coordinates and unknown versions even with a familiar selector.
    #[must_use]
    pub fn for_basis(basis: &ContractBasis) -> Option<Self> {
        if basis.capability_registry_digest != parse_reference_digest(CAPABILITY_DIGEST) {
            return None;
        }
        Self::ALL.into_iter().find(|route| route.basis() == *basis)
    }

    /// Resolve a payload before constructing its envelope. Verify the basis separately on input.
    #[must_use]
    pub fn for_payload(schema: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|route| route.schemas().contains(&schema))
    }

    /// Resolve a possible route before validating its entire selector. This never admits input.
    #[must_use]
    pub fn selector(value: &Value) -> Option<Self> {
        let fields = value.object()?;
        if fields.get("target")?.text()? != "evidence-hydration" {
            return None;
        }
        match (fields.get("level")?.text()?, fields.get("native_event")) {
            ("H2", None) => Some(Self::RecordedH2),
            ("H2", Some(Value::Bool(true))) => Some(Self::NativeH2),
            ("H3", None) => Some(Self::VisualH3),
            _ => None,
        }
    }

    /// Exact closed selector. Session and anchor matching remain owner checks.
    #[must_use]
    pub fn valid_request(self, value: &Value) -> bool {
        Self::selector(value) == Some(self)
            && shape::valid_in(REQUEST, REQUEST_SCHEMA, self.name(), value)
    }

    /// A media read is always forensic and admits one level, with no automatic promotion.
    #[must_use]
    pub const fn level(self) -> HydrationLevel {
        match self {
            Self::RecordedH2 | Self::NativeH2 => HydrationLevel::H2,
            Self::VisualH3 => HydrationLevel::H3,
        }
    }

    /// No other response schema is legal, including on a refusal.
    #[must_use]
    pub const fn schemas(self) -> &'static [&'static str] {
        match self {
            Self::RecordedH2 => &["fss.agent_hydration_h2.v1"],
            Self::NativeH2 => &["fss.agent_hydration_h2.v2"],
            Self::VisualH3 => &["fss.agent_hydration_h3.v1"],
        }
    }

    /// Exact required grant. There is no implication between levels.
    #[must_use]
    pub const fn capabilities(self) -> &'static [&'static str] {
        match self {
            Self::RecordedH2 | Self::NativeH2 => &["CAP-AGENT-HYDRATE-H2-001"],
            Self::VisualH3 => &["CAP-AGENT-HYDRATE-H3-001"],
        }
    }

    /// Visible domains in the registered order.
    #[must_use]
    pub const fn allowed(self) -> &'static [&'static str] {
        match self {
            Self::RecordedH2 => &[
                "retained-track-trajectories-and-boxes",
                "retained-model-receipt-metadata",
                "failure-domain-support-and-graph-neighborhood",
            ],
            Self::NativeH2 => &[
                "privacy-verified-native-observations",
                "replayed-live-fusion-and-counterfactuals",
                "current-event-and-producing-revision",
                "historical-score-calibration-inputs",
                "certified-graph-neighborhood",
            ],
            Self::VisualH3 => &[
                "policy-checked-jpeg-derivatives",
                "h3-frame-redaction-receipts",
            ],
        }
    }

    /// Withheld domains in the registered order.
    #[must_use]
    pub const fn redacted(self) -> &'static [&'static str] {
        match self {
            Self::RecordedH2 | Self::NativeH2 => &[
                "raw-media-bytes",
                "unredacted-frame-pixels",
                "operator-notes",
            ],
            Self::VisualH3 => &[
                "pixels-protected-by-active-sensor-masks",
                "raw-retained-bitstreams",
            ],
        }
    }

    /// Check both halves of the projection, including order and duplicates.
    #[must_use]
    pub fn admits(
        self,
        view: AgentView,
        level: HydrationLevel,
        allowed: &[String],
        redacted: &[String],
    ) -> bool {
        view == AgentView::Forensic
            && level == self.level()
            && allowed == self.allowed()
            && redacted == self.redacted()
    }

    /// Upper bound on successful complete response bytes, distinct from the retained read allowance.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::RecordedH2 | Self::NativeH2 => 256 * 1024,
            Self::VisualH3 => 1024 * 1024,
        }
    }

    /// Frozen operation row under this explicit profile.
    #[must_use]
    pub const fn row(self) -> &'static str {
        match self {
            Self::RecordedH2 => {
                "AOP-005|query|read_compute|fss-query-plan|AVIEW-004|fss.agent_media_hydration_request.v1|fss.agent_hydration_h2.v1|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|0|0|QL-AGENT-001|CAP-AGENT-HYDRATE-H2-001|safe_read_retry;operator_action_required"
            }
            Self::NativeH2 => {
                "AOP-005|query|read_compute|fss-query-plan|AVIEW-004|fss.agent_media_hydration_request.v1|fss.agent_hydration_h2.v2|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|0|0|QL-AGENT-001|CAP-AGENT-HYDRATE-H2-001|safe_read_retry;operator_action_required"
            }
            Self::VisualH3 => {
                "AOP-005|query|read_compute|fss-query-plan|AVIEW-004|fss.agent_media_hydration_request.v1|fss.agent_hydration_h3.v1|fss.agent_request_envelope.v1|fss.agent_response_envelope.v1|0|0|QL-AGENT-001|CAP-AGENT-HYDRATE-H3-001|safe_read_retry;operator_action_required"
            }
        }
    }
}
