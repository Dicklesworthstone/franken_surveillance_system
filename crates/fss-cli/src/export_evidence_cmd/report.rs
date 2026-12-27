#![forbid(unsafe_code)]
//! Deterministically render only the verified recipient's existing disclosure.
//! File names come from the format. Verification never follows a supplied manifest path.

use super::input::{Approved, Payload, control_point};
use super::media::file;
use super::{
    Failure, REPORT_FORMAT, REPORT_SIG_DOMAIN, ReportRequest, Result, compute_merkle_root,
    encode_hex, merkle_leaf_digest,
};
use crate::RequestControl;
use crate::json_output::{array, object, string};
use fss_core::{CanonicalEncoder, ContentDigest, PrincipalId};
use fss_reference::notify::ed25519::Ed25519SigningKey;
use fss_reference::site::ed25519::ed25519_verify;

const BLOCK: usize = 256 * 1024;
const MAX_DOCUMENT: usize = 512 * 1024;
const MAX_FILES: usize = 14;

pub(super) struct Report {
    files: Vec<Payload>,
    complete: Vec<u8>,
    pub manifest: ContentDigest,
    pub merkle: ContentDigest,
    pub profile: &'static str,
    pub event: String,
    pub revision: ContentDigest,
    pub expires_at: fss_core::TimestampNs,
    pub media_bytes: usize,
    pub bytes: usize,
}

fn lines(doc: String) -> Vec<u8> {
    let mut bytes = doc.into_bytes();
    bytes.push(b'\n');
    bytes
}

fn merkle_tree(
    payloads: &[Payload],
    control: &RequestControl<'_>,
) -> Result<(ContentDigest, Vec<u8>)> {
    let mut hashes = Vec::new();
    let mut entries = Vec::new();
    for (name, bytes) in payloads {
        for (index, block) in bytes.chunks(BLOCK).enumerate() {
            control_point(control)?;
            let leaf = merkle_leaf_digest(block);
            hashes.push(leaf);
            entries.push(object(&[
                ("file", string(name)),
                ("offset", (index * BLOCK).to_string()),
                ("bytes", block.len().to_string()),
                ("leafDigest", string(&leaf.to_text())),
            ]));
        }
    }
    let root = compute_merkle_root(&hashes);
    Ok((
        root,
        lines(object(&[
            ("format", string("fss-disclosure-blocks/v2")),
            ("blockBytes", BLOCK.to_string()),
            ("merkleRoot", string(&root.to_text())),
            ("leaves", array(&entries)),
        ])),
    ))
}

fn timeline(bound: &Approved) -> Vec<u8> {
    let event = bound.event.event_interval();
    let interval = |clock: fss_core::CaptureInterval| {
        object(&[
            ("earliestNs", string(&clock.earliest.0.to_string())),
            ("latestNs", string(&clock.latest.0.to_string())),
        ])
    };
    let mut rows = vec![
        ("format", string("fss-coverage-timeline/v2")),
        ("eventInterval", interval(event)),
        ("coverageStatus", string("not_observable_from_disclosure")),
        ("gaps", string("unknown")),
        ("absenceClaimsCertified", "false".into()),
    ];
    if let Some(source) = bound.source_interval {
        rows.push(("sourceInterval", interval(source)));
    }
    lines(object(&rows))
}

fn privacy(bound: &Approved) -> Vec<u8> {
    let whole = bound.source_interval.is_some();
    lines(object(&[
        ("format", string("fss-disclosure-scope/v2")),
        ("profile", string(bound.profile)),
        ("rawMediaIncluded", whole.to_string()),
        ("contextOutsideEventMayBeIncluded", whole.to_string()),
        (
            "unmaskedAccess",
            string(if whole {
                "approved_whole_source"
            } else {
                "no_source"
            }),
        ),
        ("appliedRedactionTransform", string("none")),
        ("maskApplicationVerified", "false".into()),
        ("currentDeploymentStateChecked", "false".into()),
        ("automaticDeletionAuthorized", "false".into()),
    ]))
}

fn markdown(bound: &Approved, root: ContentDigest, merkle: ContentDigest) -> String {
    let event = &bound.event;
    let scope = if let Some(window) = bound.source_interval {
        format!(
            "This report contains the entire selected original recording, including possible context outside the event. No pixel masking or trimming was performed. The source spans {} to {} ns.",
            window.earliest.0, window.latest.0
        )
    } else {
        "This report contains approved redacted event metadata only. It contains no recording or image.".to_owned()
    };
    let interval = event.event_interval();
    format!(
        "# Event disclosure\n\n\
         Event `{}` revision {} has state **{}** at ledger sequence {}. \
         The revision digest is `{}`. Its reported capture interval runs from {} to {} ns. \
         The record cites {} evidence items. Review the original qualifications in `record.json` before drawing conclusions.\n\n\
         ## Scope\n\n{scope}\n\n\
         This disclosure expires at {} ns. The recording interval cannot establish continuous coverage. \
         Gaps are unknown. No absence claim is certified.\n\n\
         ## Verification\n\n\
         The expected export root is `{root}`. Obtain this identity independently from the sender. \
         The disclosed payload blocks have Merkle root `{merkle}`.\n\n\
         Offline verification checks the approved bytes and this rendering against that root. \
         The reproducible signature checks consistency only. It does not authenticate a signer, \
         prove a physical event, identify the recipient or check current deployment policy.\n",
        event.request().event_id.as_str(),
        event.event_revision(),
        event.event_state().as_str(),
        event.event_anchor().commit_sequence,
        event.request().expected_revision.to_text(),
        interval.earliest.0,
        interval.latest.0,
        event.evidence_count(),
        event.request().expires_at.0,
    )
}

impl Report {
    pub fn render(
        bound: Approved,
        root: ContentDigest,
        control: &RequestControl<'_>,
    ) -> Result<Self> {
        control_point(control)?;
        let (merkle, tree) = merkle_tree(&bound.payloads, control)?;
        let profile = bound.profile;
        let event = bound.event.request().event_id.as_str().to_owned();
        let revision = bound.event.request().expected_revision;
        let disclosure = privacy(&bound);
        let coverage = timeline(&bound);
        let md = markdown(&bound, root, merkle);
        let parsed = crate::markdown_report::parse_markdown(&md);
        let html = crate::markdown_report::render_html_document(&parsed, "FSS event disclosure");
        let pdf = crate::markdown_report::render_pdf_document(&parsed);
        control_point(control)?;
        let mut files = bound.payloads;
        let media_bytes = files
            .iter()
            .find(|(name, _)| matches!(*name, "source.mjpeg" | "source.mp4"))
            .map_or(0, |(_, bytes)| bytes.len());
        if bound.source_interval.is_none() {
            files.push(("record.json", bound.event.to_redacted_json().into_bytes()));
        }
        files.extend([
            ("merkle_tree.json", tree),
            ("privacy_mask_proof.json", disclosure),
            ("coverage_timeline.json", coverage),
            ("report.md", md.into_bytes()),
            ("report.html", html.into_bytes()),
            ("report.pdf", pdf),
        ]);
        let mut entries = Vec::with_capacity(files.len());
        for (name, bytes) in &files {
            control_point(control)?;
            entries.push(object(&[
                ("path", string(name)),
                ("bytes", bytes.len().to_string()),
                ("sha256", string(&ContentDigest::sha256(bytes).to_text())),
            ]));
        }

        // This deterministic signature is reproducible by the reader. Trust
        // comes only from the supplied export root and the canonical re-render.
        let key = Ed25519SigningKey::from_seed(root.bytes());
        let public = key.verifying_key().0;
        let key_hex = encode_hex(&public);
        let doc = lines(object(&[
            ("format", string(REPORT_FORMAT)),
            ("profile", string(profile)),
            ("exportRoot", string(&root.to_text())),
            ("eventRevisionDigest", string(&revision.to_text())),
            ("merkleRoot", string(&merkle.to_text())),
            ("signatureScope", string("reproducible_integrity_only")),
            ("signerAuthenticated", "false".into()),
            ("verifyingKeyHex", string(&key_hex)),
            ("files", array(&entries)),
        ]));
        let manifest = ContentDigest::sha256(&doc);
        let mut message = REPORT_SIG_DOMAIN.to_vec();
        message.extend_from_slice(&doc);
        let signature = key.sign(&message);
        if !ed25519_verify(&public, &message, &signature) {
            return Err(Failure::Render);
        }
        files.extend([
            ("verifying_key.hex", lines(key_hex)),
            ("manifest.json", doc),
            ("signature.ed25519", signature.to_vec()),
        ]);
        let complete = lines(object(&[
            ("format", string(REPORT_FORMAT)),
            ("manifestDigest", string(&manifest.to_text())),
            ("exportRoot", string(&root.to_text())),
            ("profile", string(profile)),
        ]));
        if files.len() > MAX_FILES
            || files.iter().any(|(name, bytes)| {
                let limit = if matches!(*name, "source.mjpeg" | "source.mp4") {
                    super::MAX_BUNDLE_GOP_BYTES
                } else {
                    MAX_DOCUMENT
                };
                bytes.is_empty() || bytes.len() > limit
            })
        {
            return Err(Failure::Render);
        }
        let bytes = complete.len() + files.iter().map(|(_, b)| b.len()).sum::<usize>();
        control_point(control)?;
        Ok(Self {
            files,
            complete,
            manifest,
            merkle,
            profile,
            event,
            revision,
            expires_at: bound.event.request().expires_at,
            media_bytes,
            bytes,
        })
    }

    pub fn count(&self) -> usize {
        self.files.len() + 1
    }

    pub fn includes(&self, bound: &Approved) -> bool {
        self.profile == bound.profile && self.files.starts_with(&bound.payloads)
    }

    pub fn approval(
        &self,
        request: &ReportRequest,
        principal: &PrincipalId,
        target: &file::Target,
    ) -> Result<ContentDigest> {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.evidence_report_approval.v1");
        enc.bytes(&self.manifest.bytes());
        enc.bytes(&request.root.bytes());
        enc.text(principal.as_str());
        enc.text(&request.scope.recipient);
        enc.i128(request.scope.attested_now.earliest.0);
        enc.i128(request.scope.attested_now.latest.0);
        enc.bool(request.whole_source);
        enc.bool(request.event.is_some());
        enc.bytes(
            &target
                .report_binding()
                .map_err(|_| Failure::Destination)?
                .bytes(),
        );
        Ok(ContentDigest::sha256(
            &enc.finish_checked().map_err(|_| Failure::Render)?,
        ))
    }

    pub fn payloads(&self) -> (Vec<(&'static str, &[u8])>, &[u8]) {
        (
            self.files
                .iter()
                .map(|(name, data)| (*name, data.as_slice()))
                .collect(),
            &self.complete,
        )
    }

    pub fn compare(&self, input: &file::Input, control: &RequestControl<'_>) -> Result<()> {
        let mut names = Vec::with_capacity(self.files.len());
        for (name, expected) in &self.files {
            control_point(control)?;
            input
                .matches(name, expected, control)
                .map_err(|_| Failure::Input(name))?;
            names.push(*name);
        }
        input
            .matches("COMPLETE.json", &self.complete, control)
            .map_err(|_| Failure::Input("COMPLETE.json"))?;
        input
            .exact_entries(&names, &self.complete)
            .map_err(|_| Failure::Input("inventory"))?;
        control_point(control)
    }
}
