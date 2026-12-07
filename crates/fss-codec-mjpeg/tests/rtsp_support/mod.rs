#![forbid(unsafe_code)]
// This test shim compiles only the JPEG-relevant subset of `fss-reference::rtsp`;
// AVC/HEVC-only items in shared modules (e.g., `SenderBinding`) are unreferenced here.
#![allow(dead_code, unused_imports)]
//! Exact production RTSP modules, compiled natively without the reference runtime closure.

#[path = "../../../fss-reference/src/rtsp/authentication.rs"]
pub mod authentication;
#[allow(dead_code)]
#[path = "../../../fss-reference/src/rtsp/client.rs"]
pub mod client;
#[path = "../../../fss-reference/src/rtsp/framed.rs"]
pub mod framed;
#[path = "../../../fss-reference/src/rtsp/jpeg_client.rs"]
pub mod jpeg_client;
#[path = "../../../fss-reference/src/rtsp/live_jpeg.rs"]
pub mod live_jpeg;
#[path = "../../../fss-reference/src/rtsp/message.rs"]
pub mod message;
#[path = "../../../fss-reference/src/rtsp/sdp.rs"]
pub mod sdp;
#[path = "../../../fss-reference/src/rtsp/selection.rs"]
pub mod selection;
#[allow(dead_code, unused_imports)]
#[path = "../../../fss-reference/src/rtsp/tcp.rs"]
pub mod tcp;
#[path = "../../../fss-reference/src/rtsp/uri.rs"]
pub mod uri;

pub use message::*;
pub use sdp::*;
