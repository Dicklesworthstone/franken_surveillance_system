#![forbid(unsafe_code)]
//! Universal dispatch admits media profiles before opening a site. The immutable
//! owner checks live pins and charges the reads, including final verification.

use super::*;
use crate::query_cmd::hydration::{MAX_HYDRATION_READ_OBJECTS, ReadPins};

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().copied().map(str::to_owned).collect()
}
pub(super) fn grant_names(route: MediaRoute) -> Vec<String> {
    owned(route.capabilities())
}

pub(super) fn select(spec: &mut RequestEnvelopeSpec, input: &Value) {
    let Some(route) = MediaRoute::selector(input) else {
        return;
    };
    spec.view = AgentView::Forensic;
    spec.contract_basis = route.basis();
    spec.payload_schema = fss_core::contract_basis::media_hydration::REQUEST_SCHEMA.to_owned();
    spec.requested_capabilities = grant_names(route);
    spec.requested_privacy_projection = PrivacyProjection {
        purpose: format!(
            "Read {} evidence under the current retained scope",
            route.level().as_str()
        ),
        policy_generation_id: "privacy-epoch:1".to_owned(),
        allowed_domains: owned(route.allowed()),
        redacted_domains: owned(route.redacted()),
    };
    spec.max_hydration_level = route.level();
    spec.session_id = input
        .object()
        .and_then(|o| o.get("session"))
        .and_then(Value::text)
        .and_then(|s| SessionId::parse(s).ok());
}

pub(super) struct Admission<'a> {
    pub(super) route: MediaRoute,
    pub(super) visual_consent: bool,
    pub(super) payload: &'a Value,
    pub(super) view: AgentView,
    pub(super) level: HydrationLevel,
    pub(super) session: Option<&'a SessionId>,
    pub(super) mission: Option<&'a MissionId>,
    pub(super) workspace_revision: Option<u64>,
    pub(super) anchor: Option<&'a LedgerAnchor>,
    pub(super) privacy: &'a PrivacyProjection,
    pub(super) budget: &'a BudgetVector,
}

impl Admission<'_> {
    pub(super) fn validate(self) -> Result<ReadPins, (&'static str, &'static str)> {
        if !self.route.valid_request(self.payload) {
            return Err((
                ERR_AGENT_PROTOCOL,
                "The selector does not match the negotiated media profile.",
            ));
        }
        if self.route == MediaRoute::VisualH3 && !self.visual_consent {
            return Err((
                crate::query_cmd::ops_targets::ERR_CAPABILITY_DENIED,
                "The launcher has not authorized visual hydration.",
            ));
        }
        if !self.route.admits(
            self.view,
            self.level,
            &self.privacy.allowed_domains,
            &self.privacy.redacted_domains,
        ) {
            return Err((
                ERR_AUTH_DENIED,
                "The requested view, hydration level or disclosure scope does not permit this projection.",
            ));
        }
        let epoch = self
            .privacy
            .policy_generation_id
            .strip_prefix("privacy-epoch:")
            .and_then(|s| s.parse::<u64>().ok().filter(|n| n.to_string() == s))
            .ok_or((
                ERR_AGENT_PROTOCOL,
                "Media requests require the exact privacy epoch.",
            ))?;
        let args = self
            .payload
            .object()
            .ok_or((ERR_AGENT_PROTOCOL, "Missing media selector."))?;
        if args.get("session").and_then(Value::text) != self.session.map(SessionId::as_str)
            || (self.session.is_none()
                && (self.mission.is_some() || self.workspace_revision.is_some()))
        {
            return Err((
                ERR_AGENT_PROTOCOL,
                "Supply the same retained session for all requested preconditions.",
            ));
        }
        if self.budget.tokens > 0
            && args
                .get("budget_tokens")
                .and_then(Value::integer)
                .is_some_and(|n| n > i128::from(self.budget.tokens))
        {
            return Err((
                ERR_BUDGET_EXHAUSTED,
                "The inner payload ceiling exceeds the request token ceiling.",
            ));
        }
        let exposure = self.budget.privacy_exposure();
        if exposure > 0.0
            && exposure
                < if self.route == MediaRoute::VisualH3 {
                    0.5
                } else {
                    0.25
                }
        {
            return Err((
                ERR_BUDGET_EXHAUSTED,
                "The privacy exposure allowance cannot cover the requested evidence.",
            ));
        }
        let max_reads = match self.budget.storage_operations {
            0 => MAX_HYDRATION_READ_OBJECTS,
            n => n.min(MAX_HYDRATION_READ_OBJECTS as u64) as usize,
        };
        Ok(ReadPins {
            route: self.route,
            mission: self.mission.cloned(),
            anchor: self.anchor.cloned(),
            privacy_epoch: Some(epoch),
            workspace_revision: self.workspace_revision,
            max_reads,
            max_total_bytes: (self.budget.bytes != 0).then_some(self.budget.bytes),
        })
    }
}

pub(super) fn compile(
    authority: &DispatchAuthority,
    request: &ValidatedRequest,
    pins: &ReadPins,
) -> Result<FssCommand, &'static str> {
    let mut args = request.payload_obj.clone();
    if request.budget.tokens != 0 {
        args.entry("budget_tokens".to_owned())
            .or_insert_with(|| Value::Number(request.budget.tokens.min(1_000_000).to_string()));
    }
    let base = vec![
        "query".into(),
        "--json".into(),
        "--root".into(),
        authority.root.as_os_str().to_owned(),
        format!("--principal={}", authority.principal.as_str()).into(),
    ];
    // Both the consent and the exact grant were proven by admission. The
    // command receives only the selected capability, never the launcher's set.
    let argv = crate::event_hydration_query_cmd::input::media_arguments(
        &args,
        pins.route == MediaRoute::VisualH3,
        &grant_names(pins.route),
        base,
    )?;
    match parse_fss_args(argv) {
        Ok(FssCommand::EventHydrationQuery(query))
            if query.extended.is_some()
                && query.request.is_none()
                && query.native_event_h2 == (pins.route == MediaRoute::NativeH2) =>
        {
            Ok(FssCommand::EventHydrationQuery(query))
        }
        _ => Err("Invalid media arguments or mismatched production owner."),
    }
}
