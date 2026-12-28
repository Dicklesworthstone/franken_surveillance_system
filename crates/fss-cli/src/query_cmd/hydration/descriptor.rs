#![forbid(unsafe_code)]
//! Admitted session authority and exact H0 descriptor pins for H2/H3 projections.
//!
//! Every supplied session is admitted by its native owner before its grants are trusted.
//! A supplied descriptor is reconstructed from that session's expiry and complete anchor;
//! an import identity, media hash, or event revision is never substituted.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fss_core::{ContentDigest, PrincipalId, SessionId, TimestampNs};
use fss_reference::agent_event_hydration::build_event_hydration_catalog;
use fss_reference::agent_follow::snapshot_anchor_token;
use fss_reference::retained_source::{
    ImmutableRetainedSource, RetainedSessionObservation, RetainedSource,
};

use super::{HydrationError, HydrationTarget, is_valid_sha256};

/// Borrowed request scope; caller-provided session identifiers grant no authority.
pub(super) struct DescriptorScope<'a> {
    pub(super) pins: Option<&'a super::ReadPins>,
    pub(super) principal: &'a PrincipalId,
    pub(super) target: &'a HydrationTarget,
    pub(super) expected_descriptor: Option<ContentDigest>,
    pub(super) session_id: Option<&'a SessionId>,
    pub(super) session_generation: Option<u64>,
    pub(super) required_capability: &'a str,
    pub(super) explicit_capabilities: &'a BTreeSet<String>,
}

/// Retain every admitted session, even when the caller supplied no descriptor pin.
pub(super) struct DescriptorGuard {
    session: Option<PinnedSession>,
}

struct PinnedSession {
    root: PathBuf,
    principal: PrincipalId,
    target: HydrationTarget,
    expected_descriptor: Option<ContentDigest>,
    observed: RetainedSessionObservation,
}

fn verify_observation(
    owner: &ImmutableRetainedSource<'_>,
    target: &HydrationTarget,
    expected_descriptor: Option<ContentDigest>,
    observation: &RetainedSessionObservation,
) -> Result<(), HydrationError> {
    let snapshot = owner.snapshot();
    if observation.anchor_moved
        || observation.session.current_anchor != snapshot.anchor
        || observation.orientation.anchor_token != snapshot_anchor_token(snapshot)
    {
        return Err(HydrationError::AnchorMismatch(
            "hydration session and retained source require the same current anchor".into(),
        ));
    }
    let Some(expected) = expected_descriptor else {
        return Ok(());
    };
    let HydrationTarget::Event {
        event_id,
        revision_digest,
    } = target
    else {
        return Err(HydrationError::InvalidRequest(
            "import targets have no H0 descriptor; pin their exact import identity".into(),
        ));
    };
    let built = build_event_hydration_catalog(
        snapshot,
        &observation.orientation,
        event_id,
        *revision_digest,
        TimestampNs(observation.session.expires_at_ns),
    )
    .map_err(|_| {
        HydrationError::CustodyFailure(
            "the native H0 descriptor could not be reconstructed from admitted metadata".into(),
        )
    })?;
    if built.descriptor.descriptor_digest != expected {
        return Err(HydrationError::AnchorMismatch(
            "H0 descriptor differs from the current event revision, session expiry or anchor"
                .into(),
        ));
    }
    Ok(())
}

fn session_refusal() -> HydrationError {
    HydrationError::CustodyFailure(
        "existing session could not be admitted from its pinned journal, grants and evidence clock; \
         runtime-only sessions require their native runtime admission, which this read-only H2/H3 \
         path does not provide; imports can use explicit operator grants without a session"
            .into(),
    )
}

/// Admit actual session grants and verify supplied pins before selected provenance or media.
pub(super) fn admit(
    owner: &ImmutableRetainedSource<'_>,
    scope: DescriptorScope<'_>,
) -> Result<DescriptorGuard, HydrationError> {
    if let Some(pins) = scope.pins {
        let actual = &owner.snapshot().anchor;
        if pins.anchor.as_ref().is_some_and(|a| a != actual)
            || pins
                .privacy_epoch
                .is_some_and(|epoch| epoch != actual.privacy_epoch)
        {
            return Err(HydrationError::AnchorMismatch(
                "the requested evidence or privacy epoch moved".into(),
            ));
        }
        if scope.session_id.is_none()
            && (pins.workspace_revision.is_some() || pins.mission.is_some())
        {
            return Err(HydrationError::InvalidRequest(
                "a workspace or mission precondition requires its retained session".into(),
            ));
        }
    }
    if scope.session_id.is_none() && scope.session_generation.is_some() {
        return Err(HydrationError::InvalidRequest(
            "session_generation requires an existing session_id".into(),
        ));
    }
    if let Some(expected) = scope.expected_descriptor {
        if !is_valid_sha256(expected) || expected.is_laboratory() {
            return Err(HydrationError::InvalidRequest(
                "descriptor pin must be a canonical nonzero SHA-256 digest".into(),
            ));
        }
        if matches!(scope.target, HydrationTarget::Import { .. }) {
            return Err(HydrationError::InvalidRequest(
                "import targets have no H0 descriptor; pin their exact import identity".into(),
            ));
        }
        if scope.session_id.is_none() {
            return Err(HydrationError::InvalidRequest(
                "an H0 descriptor pin requires its existing retained session".into(),
            ));
        }
    }
    let Some(session_id) = scope.session_id else {
        if !scope
            .explicit_capabilities
            .contains(scope.required_capability)
        {
            return Err(HydrationError::CapabilityDenied(format!(
                "missing required capability {}",
                scope.required_capability
            )));
        }
        return Ok(DescriptorGuard { session: None });
    };
    let observed = owner
        .observe_session_metadata_at_revision(
            scope.principal,
            session_id,
            scope.pins.and_then(|p| p.workspace_revision),
        )
        .map_err(|e| match e {
            fss_reference::deployment_session::DeploymentSessionError::SessionStale(_)
                if scope.pins.is_some_and(|p| p.workspace_revision.is_some()) =>
            {
                HydrationError::AnchorMismatch(
                    "the retained workspace revision could not be verified".into(),
                )
            }
            _ => session_refusal(),
        })?;
    if scope
        .pins
        .and_then(|pins| pins.mission.as_ref())
        .is_some_and(|mission| mission != &observed.session.mission_id)
    {
        return Err(HydrationError::CapabilityDenied(
            "the session is bound to a different mission".into(),
        ));
    }
    if scope
        .session_generation
        .is_some_and(|generation| generation != observed.session.symbol_table_generation)
    {
        return Err(HydrationError::AnchorMismatch(
            "hydration session symbol-table generation changed".into(),
        ));
    }
    if !scope
        .explicit_capabilities
        .contains(scope.required_capability)
        && !observed
            .session
            .capabilities
            .contains(scope.required_capability)
    {
        return Err(HydrationError::CapabilityDenied(format!(
            "admitted session and explicit grants lack required capability {}",
            scope.required_capability
        )));
    }
    verify_observation(owner, scope.target, scope.expected_descriptor, &observed)?;
    Ok(DescriptorGuard {
        session: Some(PinnedSession {
            root: owner.root().to_owned(),
            principal: scope.principal.clone(),
            target: scope.target.clone(),
            expected_descriptor: scope.expected_descriptor,
            observed,
        }),
    })
}

impl DescriptorGuard {
    /// Re-admit the exact session after final source-custody verification. The native read
    /// checks only retained context cancellation; no arbitrary caller callback runs after
    /// source closure. All session and canonical metadata reads share owner.usage().
    pub(super) fn revalidate(
        &self,
        owner: &ImmutableRetainedSource<'_>,
    ) -> Result<(), HydrationError> {
        let Some(pinned) = &self.session else {
            return Ok(());
        };
        if owner.root() != pinned.root.as_path() {
            return Err(HydrationError::AnchorMismatch(
                "session verification cannot move to another deployment".into(),
            ));
        }
        let current = owner
            .observe_session_metadata(&pinned.principal, &pinned.observed.session.session_id)
            .map_err(|_| session_refusal())?;
        let original = &pinned.observed;
        if current.session != original.session
            || current.journal_root != original.journal_root
            || current.pinned_root != original.pinned_root
            || current.workspace_revision != original.workspace_revision
        {
            return Err(HydrationError::AnchorMismatch(
                "session, grants or pinned journal changed during hydration".into(),
            ));
        }
        verify_observation(owner, &pinned.target, pinned.expected_descriptor, &current)
    }
}

#[cfg(test)]
mod tests;
