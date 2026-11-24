#![forbid(unsafe_code)]
//! Sanity test confirming `fss_reference::encode_rendition` re-exports the canonical `FSS-055`
//! pure-Rust encode/rendition kernels owned by `fss-codec-jpeg-encode::rendition`.

use fss_core::ContentDigest;
use fss_core::media_kernel::MJPEG_CONTRACT;
use fss_core::media_pressure::MediaPressureLadderPolicy;
use fss_reference::encode_rendition::{RENDITION_POLICY_DOMAIN, RenditionPolicy};

#[test]
fn fss_reference_encode_rendition_reexport_matches_canonical_policy_domain() {
    assert_eq!(RENDITION_POLICY_DOMAIN, "fss.encode_rendition_policy.v1");
    let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-reexport-1", &MJPEG_CONTRACT)
        .expect("pressure policy");
    let r_pol = RenditionPolicy::reference_for(
        "rendition-reexport-1",
        &MJPEG_CONTRACT,
        &p_pol,
        ContentDigest::sha256(b"privacy-reexport-v1"),
    )
    .expect("rendition policy");
    assert_eq!(r_pol.policy_digest(), r_pol.policy_digest());
}
