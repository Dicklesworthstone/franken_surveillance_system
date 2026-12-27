#![forbid(unsafe_code)]
//! A held V1 writer is the independent approval oracle. The preview must not open it again.
use fss_core::ContextAuthority;
use fss_reference::deletion::holds::{HoldError, HoldReceipt, HoldRequest};
use fss_reference::deletion::inspection::{
    RetentionIntent, RetentionRequestOwner, inspection_limits,
};
use fss_reference::retained_source::ImmutableRetainedSource;
use fss_reference::{ReferenceDeployment, ReplayCx};

pub(super) fn agrees(
    site: &ReferenceDeployment,
    request: &HoldRequest,
    authority: &ContextAuthority,
    cx: &ReplayCx,
    expected: &HoldReceipt,
) -> Result<(), HoldError> {
    let before = site.current_anchor().clone();
    let source = ImmutableRetainedSource::open(site.root(), inspection_limits(), cx)?;
    let prior = source.usage();
    let (quote, anchor) = RetentionRequestOwner {
        source: &source,
        authority,
        cx,
        intent: RetentionIntent::Preview,
    }
    .hold(request)?;
    assert_eq!(&quote, expected);
    assert_eq!(quote.record.approval(), expected.record.approval());
    assert_eq!(anchor, before);
    assert_eq!(site.current_anchor(), &before);
    assert!(source.usage().read_bytes > prior.read_bytes);
    Ok(())
}
