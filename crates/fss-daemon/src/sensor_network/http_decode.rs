#![forbid(unsafe_code)]
//! Bounded HTTP transfer decoding before native JPEG acquisition.
//!
//! The admitted codec parsers own HTTP, multipart and JPEG framing. This owner
//! only composes them, retains unread suffixes, and distinguishes a complete
//! image from a complete response. It never scans past malformed framing for a
//! new SOI marker or interprets server text as capture-time evidence.

use fss_codec_mjpeg::DecodeBudget;
use fss_codec_mjpeg::http::{EntityData, HttpError, HttpEvent, HttpLimits, HttpResponseStream};
use fss_codec_mjpeg::http_mjpeg::{HttpJpegFrame, HttpMjpegError, HttpMultipartStream};
use fss_codec_mjpeg::multipart::MultipartLimits;
use fss_codec_mjpeg::stream::{FramedJpeg, FramingError, FramingLimits, JpegStream, StreamBasis};
use fss_core::{CanonicalEncoder, ContentDigest, SensorId};

use super::SensorDisconnectReason;

pub(super) const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_STEPS: usize = 128;
const MAX_PARSE_WORK: u64 = 64 * 1024 * 1024;
const MAX_SOURCE_RUNS: usize = 65536;

/// A framed JPEG payload; transfer and MIME wrappers are never part of it.
/// The driver validates entropy and reconstructs pixels before emitting a frame.
#[allow(clippy::large_enum_variant)]
pub(super) enum HttpSourceFrame {
    Single(FramedJpeg),
    Multipart(HttpJpegFrame),
}

impl HttpSourceFrame {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Single(frame) => frame.bytes(),
            Self::Multipart(frame) => frame.part().bytes(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Body {
    AwaitingHead,
    Single(JpegStream),
    Multipart(HttpMultipartStream),
}

struct PendingEntity {
    data: EntityData,
    consumed: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FramingFailure {
    Http(HttpError),
    Multipart(HttpMjpegError),
    Jpeg(FramingError),
    InvalidRepresentation,
    TrailingBytes,
    MissingImage,
    Closed,
}

impl FramingFailure {
    fn disconnect(self) -> SensorDisconnectReason {
        if matches!(self, Self::Http(HttpError::Status(401 | 403))) {
            return SensorDisconnectReason::AuthFailure;
        }
        let reason = match self {
            Self::Http(_) => "HTTP response transfer framing refused",
            Self::Multipart(_) => "HTTP multipart JPEG framing refused",
            Self::Jpeg(_) => "HTTP single JPEG framing refused",
            Self::InvalidRepresentation => "HTTP camera representation is unsupported",
            Self::TrailingBytes => "HTTP camera response contains trailing bytes",
            Self::MissingImage => "HTTP camera response contains no complete JPEG",
            Self::Closed => "HTTP camera response is closed",
        };
        SensorDisconnectReason::DriverError(reason.to_owned())
    }
}

pub(super) struct HttpDecodeStep {
    /// Exact wire prefix consumed; the socket owner retains the entire suffix.
    pub(super) consumed: usize,
    pub(super) frame: Option<HttpSourceFrame>,
    /// HTTP and representation termination both passed; never inferred from EOI.
    pub(super) finished: bool,
}

/// One explicit response generation, abandoned on disconnect or cancellation.
pub(super) struct HttpSourceDecoder {
    http: HttpResponseStream,
    body: Body,
    pending: Option<PendingEntity>,
    final_frame: Option<HttpSourceFrame>,
    finished: bool,
    failure: Option<FramingFailure>,
}

impl HttpSourceDecoder {
    pub(super) fn new(sensor: &SensorId, generation: u64) -> Result<Self, SensorDisconnectReason> {
        let mut identity = CanonicalEncoder::new();
        identity.text("fss.daemon.http-response.v1");
        identity.text(sensor.as_str());
        identity.u64(generation);
        let basis = StreamBasis {
            source: ContentDigest::sha256(&identity.finish()).bytes(),
            generation,
        };
        let http = HttpResponseStream::new(
            basis,
            HttpLimits {
                header_bytes: 16 * 1024,
                fragment_bytes: 16 * 1024,
                // A chunk can contain several independently bounded JPEG parts.
                // The existing parser also caps total entity/wire bytes and chunks.
                ..HttpLimits::default()
            },
        )
        .map_err(|error| FramingFailure::Http(error).disconnect())?;
        Ok(Self {
            http,
            body: Body::AwaitingHead,
            pending: None,
            final_frame: None,
            finished: false,
            failure: None,
        })
    }

    pub(super) fn advance(
        &mut self,
        wire: &[u8],
        eof: bool,
    ) -> Result<HttpDecodeStep, SensorDisconnectReason> {
        if let Some(failure) = self.failure {
            return Err(failure.disconnect());
        }
        let mut budget = DecodeBudget::new(MAX_PARSE_WORK);
        match self.advance_inner(wire, eof, &mut budget) {
            Ok(step) => Ok(step),
            Err(failure) => {
                self.failure = Some(failure);
                Err(failure.disconnect())
            }
        }
    }

    fn advance_inner(
        &mut self,
        wire: &[u8],
        eof: bool,
        budget: &mut DecodeBudget<'_>,
    ) -> Result<HttpDecodeStep, FramingFailure> {
        if self.finished {
            return Err(FramingFailure::Closed);
        }
        let mut consumed = 0;
        for _ in 0..MAX_PARSE_STEPS {
            if self.pending.is_some() {
                if let Some(frame) = self.advance_entity(budget)? {
                    return Ok(HttpDecodeStep {
                        consumed,
                        frame: Some(frame),
                        finished: false,
                    });
                }
                continue;
            }
            if self.http.body_complete() {
                if consumed != wire.len() {
                    return Err(FramingFailure::TrailingBytes);
                }
                return self.finish(consumed, budget);
            }
            if consumed == wire.len() {
                return if eof {
                    self.finish(consumed, budget)
                } else {
                    Ok(HttpDecodeStep {
                        consumed,
                        frame: None,
                        finished: false,
                    })
                };
            }
            let step = self
                .http
                .push(self.http.next_offset(), &wire[consumed..], budget)
                .map_err(|failure| FramingFailure::Http(failure.error))?;
            consumed += step.consumed;
            match step.event {
                Some(HttpEvent::Head(head)) => {
                    self.body = if head.content_type().eq_ignore_ascii_case("image/jpeg") {
                        Body::Single(
                            JpegStream::new(
                                head.identity().entity,
                                FramingLimits {
                                    maximum_frame_bytes: MAX_FRAME_BYTES,
                                    ..FramingLimits::default()
                                },
                            )
                            .map_err(FramingFailure::Jpeg)?,
                        )
                    } else {
                        Body::Multipart(
                            HttpMultipartStream::new(
                                &head,
                                MultipartLimits {
                                    frame_bytes: MAX_FRAME_BYTES,
                                    ..MultipartLimits::default()
                                },
                                MAX_SOURCE_RUNS,
                                budget,
                            )
                            .map_err(FramingFailure::Multipart)?,
                        )
                    };
                }
                Some(HttpEvent::Data(data)) => {
                    self.pending = Some(PendingEntity { data, consumed: 0 });
                }
                Some(HttpEvent::Control(_)) | None => {}
            }
        }
        // Work exhaustion yields to supervision with all remaining bytes owned.
        Ok(HttpDecodeStep {
            consumed,
            frame: None,
            finished: false,
        })
    }

    fn advance_entity(
        &mut self,
        budget: &mut DecodeBudget<'_>,
    ) -> Result<Option<HttpSourceFrame>, FramingFailure> {
        let Some(pending) = &mut self.pending else {
            return Ok(None);
        };
        let frame = match &mut self.body {
            Body::AwaitingHead => return Err(FramingFailure::InvalidRepresentation),
            Body::Single(parser) => {
                if self.final_frame.is_some() {
                    return Err(FramingFailure::TrailingBytes);
                }
                let step = parser
                    .push(
                        parser.next_offset(),
                        &pending.data.bytes()[pending.consumed..],
                        budget,
                    )
                    .map_err(|failure| FramingFailure::Jpeg(failure.error))?;
                pending.consumed += step.consumed;
                // A snapshot is not released until its complete HTTP body passes.
                self.final_frame = step.frame.map(HttpSourceFrame::Single);
                None
            }
            Body::Multipart(parser) => {
                let step = parser
                    .push(&pending.data, pending.consumed, budget)
                    .map_err(|failure| FramingFailure::Multipart(failure.error))?;
                pending.consumed += step.consumed;
                if let Some(frame) = step.frame {
                    if frame.part().receipt().closes_entity {
                        if self.final_frame.is_some() {
                            return Err(FramingFailure::TrailingBytes);
                        }
                        // Validate final chunk/trailers/length before the final part.
                        self.final_frame = Some(HttpSourceFrame::Multipart(frame));
                        None
                    } else {
                        Some(HttpSourceFrame::Multipart(frame))
                    }
                } else {
                    None
                }
            }
        };
        if pending.consumed == pending.data.bytes().len() {
            self.pending = None;
        }
        Ok(frame)
    }

    fn finish(
        &mut self,
        consumed: usize,
        budget: &mut DecodeBudget<'_>,
    ) -> Result<HttpDecodeStep, FramingFailure> {
        let end = self.http.finish(budget).map_err(FramingFailure::Http)?;
        match &mut self.body {
            Body::AwaitingHead => return Err(FramingFailure::InvalidRepresentation),
            Body::Single(parser) => {
                let end = parser
                    .finish(budget)
                    .map_err(|failure| FramingFailure::Jpeg(failure.error))?;
                if end.frames != 1 || self.final_frame.is_none() {
                    return Err(FramingFailure::MissingImage);
                }
            }
            Body::Multipart(parser) => {
                let end = parser
                    .finish(end, budget)
                    .map_err(FramingFailure::Multipart)?;
                if let Some(frame) = end.final_frame {
                    if self.final_frame.is_some() {
                        return Err(FramingFailure::TrailingBytes);
                    }
                    self.final_frame = Some(HttpSourceFrame::Multipart(frame));
                }
            }
        }
        self.finished = true;
        Ok(HttpDecodeStep {
            consumed,
            frame: self.final_frame.take(),
            finished: true,
        })
    }
}

#[cfg(test)]
mod tests;
