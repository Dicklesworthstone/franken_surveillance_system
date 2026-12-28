#![forbid(unsafe_code)]
//! Recompute the existing H2 domains from their disclosed preimages.
use super::*;
use std::collections::BTreeSet;

fn counts(enc: &mut CanonicalEncoder, receipt: &Object, expected: [usize; 4]) -> Option<()> {
    for (field, count) in [
        "trackCount",
        "observationCount",
        "modelReceiptCount",
        "failureDomainCount",
    ]
    .iter()
    .zip(expected)
    {
        let value = amount(receipt, field)?;
        check(value == count as u64)?;
        enc.u64(value);
    }
    enc.bool(receipt.get("calibrated")?.boolean()?);
    Some(())
}

pub(super) fn validate(
    route: MediaRoute,
    body: &Object,
    proof: &[&str],
    id: &MediaIdentity<'_>,
) -> Option<()> {
    let receipt = object(body, "receipt")?;
    check(
        text(receipt, "receiptDigest")? == id.fingerprint
            && body.get("calibrated")? == receipt.get("calibrated")?,
    )?;
    let target = text(body, "target")?;
    let graph = object(body, "graphNeighborhood");
    let (target_id, subject) = if let Some(import) = target.strip_prefix("import:") {
        check(
            route == MediaRoute::RecordedH2
                && graph.is_none()
                && proof.len() == 3
                && proof.last() == Some(&id.fingerprint),
        )?;
        (import, ContentDigest::parse(proof.first()?).ok()?)
    } else {
        let (event, revision) = target.strip_prefix("event:")?.rsplit_once(":sha256:")?;
        check(!event.is_empty() && graph.is_some())?;
        (
            event,
            ContentDigest::parse(format!("sha256:{revision}")).ok()?,
        )
    };
    check(graph.and_then(|g| text(g, "subgraphDigest")) == text(receipt, "subgraphDigest"))?;
    let expected = digest(receipt, "projectionDigest")?;
    let mut projection = CanonicalEncoder::new();
    projection.text(text(body, "schema")?);
    let mut seal = CanonicalEncoder::new();
    seal.text(route.receipt_domain());
    id.anchor.encode_canonical(&mut seal);
    if route == MediaRoute::RecordedH2 {
        let tracks = array(body, "trackTrajectories")?;
        let observed = tracks.iter().try_fold(0usize, |n, t| {
            n.checked_add(array(t.object()?, "observations")?.len())
        })?;
        let actual = [
            tracks.len(),
            observed,
            array(body, "modelReceipts")?.len(),
            array(body, "failureDomains")?.len(),
        ];
        check(
            body.get("corroborationSatisfied")?.boolean()?
                == (amount(body, "independentSupportingClusters")? >= 2),
        )?;
        projection.text(target_id);
        projection.digest(subject);
        counts(&mut projection, receipt, actual)?;
        seal.text(target_id);
        seal.digest(subject);
        seal.digest(expected);
        seal.bool(graph.is_some());
        if let Some(g) = graph {
            seal.digest(digest(g, "subgraphDigest")?);
        }
        counts(&mut seal, receipt, actual)?;
    } else {
        let native = object(body, "nativeExplanation")?;
        let pin = digest(native, "projectionDigest")?;
        check(
            subject == digest(native, "currentRevisionDigest")?
                && pin == digest(receipt, "nativeProjectionDigest")?
                && proof.contains(&text(receipt, "projectionDigest")?),
        )?;
        id.anchor.encode_canonical(&mut projection);
        projection.text(target_id);
        projection.digest(subject);
        projection.digest(digest(native, "producingRevisionDigest")?);
        projection.digest(digest(native, "explanationDigest")?);
        projection.digest(pin);
        projection.text(text(native, "currentEventState")?);
        native_fields(body, native, receipt, graph?, &mut projection)?;
        seal.digest(subject);
        seal.digest(expected);
        seal.digest(pin);
    }
    seal.text(text(receipt, "capability")?);
    check(
        ContentDigest::sha256(&projection.finish_checked().ok()?) == expected
            && ContentDigest::sha256(&seal.finish_checked().ok()?).to_text() == id.fingerprint,
    )
}

fn native_fields(
    body: &Object,
    native: &Object,
    receipt: &Object,
    graph: &Object,
    enc: &mut CanonicalEncoder,
) -> Option<()> {
    enc.text(text(graph, "centerEntityId")?);
    for name in ["radiusHops", "nodeCount", "edgeCount"] {
        enc.u32(u32::try_from(amount(graph, name)?).ok()?);
    }
    enc.digest(digest(graph, "subgraphDigest")?);
    enc.digest(digest(graph, "artifactDigest")?);
    let masked = array(graph, "maskedAttributes")?;
    enc.u64(masked.len() as u64);
    for attribute in masked {
        enc.text(attribute.text()?);
    }
    let observations = array(native, "observations")?;
    let mut tracks = BTreeSet::new();
    let mut models = BTreeSet::new();
    for observation in observations {
        let item = observation.object()?;
        tracks.insert((
            text(item, "sensorId")?,
            text(item, "streamId")?,
            amount(item, "cameraLocalTrackId")?,
        ));
        models.insert(text(item, "modelReceiptDigest")?);
    }
    let outcome = object(native, "fusionOutcome")?;
    let policy = object(object(native, "fusionQuery")?, "policy")?;
    let support = amount(outcome, "supportingClusters")?;
    let corroborated = support >= amount(policy, "minIndependentSupport")?.max(2)
        && matches!(
            text(object(outcome, "decision")?, "kind")?,
            "alert" | "alert_degraded_coverage"
        );
    check(
        support == amount(body, "independentSupportingClusters")?
            && body.get("corroborationSatisfied")?.boolean()? == corroborated,
    )?;
    counts(
        enc,
        receipt,
        [
            tracks.len(),
            observations.len(),
            models.len(),
            array(outcome, "clusters")?.len(),
        ],
    )?;
    enc.bool(corroborated);
    Some(())
}
