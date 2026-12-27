#![forbid(unsafe_code)]
//! Reconstruct an approved disclosure without opening a deployment. Only
//! names in this module can contribute input to a report.

use super::media::{self, file};
use super::{Failure, ReportRequest, Result};
use crate::RequestControl;
use fss_core::CaptureInterval;
use fss_reference::evidence_export::{EXPORT_PROFILE, EventExportRecord};
use fss_reference::export_package::{MAX_PACKAGE_BYTES, verify_package};
use std::path::Path;

pub(super) type Payload = (&'static str, Vec<u8>);

pub(super) struct Approved {
    pub event: EventExportRecord,
    pub profile: &'static str,
    pub source_interval: Option<CaptureInterval>,
    pub payloads: Vec<Payload>,
}

impl Approved {
    pub fn open(
        request: &ReportRequest,
        input: &Path,
        control: &RequestControl<'_>,
    ) -> Result<Self> {
        control_point(control)?;
        let bound = if request.whole_source {
            let dir = file::Input::open(input).map_err(|_| Failure::Input("media"))?;
            Self::whole(request, &dir, false, control)?
        } else {
            let bytes = file::read_bounded(input, MAX_PACKAGE_BYTES)
                .map_err(|_| Failure::Input("event.fssp"))?;
            Self::redacted(request, bytes)?
        };
        bound.check_event(request, control)
    }

    pub fn from_report(
        request: &ReportRequest,
        dir: &file::Input,
        control: &RequestControl<'_>,
    ) -> Result<Self> {
        control_point(control)?;
        let bound = if request.whole_source {
            Self::whole(request, dir, true, control)?
        } else {
            let bytes = dir
                .read("event.fssp", MAX_PACKAGE_BYTES)
                .map_err(|_| Failure::Input("event.fssp"))?;
            Self::redacted(request, bytes)?
        };
        bound.check_event(request, control)
    }

    fn check_event(self, request: &ReportRequest, control: &RequestControl<'_>) -> Result<Self> {
        control_point(control)?;
        if request
            .event
            .as_ref()
            .is_some_and(|id| id != &self.event.request().event_id)
        {
            return Err(Failure::Input("event_id"));
        }
        Ok(self)
    }

    fn redacted(request: &ReportRequest, bytes: Vec<u8>) -> Result<Self> {
        let verified = verify_package(&bytes, request.root, &request.scope)
            .map_err(|_| Failure::Input("event.fssp"))?;
        Ok(Self {
            event: verified.record().clone(),
            profile: EXPORT_PROFILE,
            source_interval: None,
            payloads: vec![("event.fssp", bytes)],
        })
    }

    fn whole(
        request: &ReportRequest,
        dir: &file::Input,
        embedded: bool,
        control: &RequestControl<'_>,
    ) -> Result<Self> {
        let complete = if embedded {
            "media_complete.json"
        } else {
            "COMPLETE.json"
        };
        let bound = media::verified_copy(
            dir,
            request.root,
            &request.scope.recipient,
            request.scope.attested_now,
            complete,
            control,
        )
        .map_err(|e| e.failure)?;
        let name = bound.record.media_filename();
        if !embedded {
            dir.exact_entries(
                &[
                    name,
                    "record.canonical",
                    "manifest.canonical",
                    "record.json",
                ],
                &bound.complete,
            )
            .map_err(|_| Failure::Input("media"))?;
        }
        Ok(Self {
            event: bound.record.event_summary().clone(),
            profile: bound.record.profile(),
            source_interval: Some(bound.record.source_interval()),
            payloads: vec![
                (name, bound.source),
                ("record.canonical", bound.record.to_bytes()),
                ("manifest.canonical", bound.manifest),
                ("record.json", bound.record.to_json().into_bytes()),
                ("media_complete.json", bound.complete),
            ],
        })
    }
}

pub(super) fn control_point(control: &RequestControl<'_>) -> Result<()> {
    if control.is_cancelled() {
        Err(Failure::Cancelled)
    } else {
        Ok(())
    }
}
