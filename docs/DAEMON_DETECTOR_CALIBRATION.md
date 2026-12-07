# Measured detector calibration in the daemon

The optional `detector_calibration` object in `site.json` connects measured detector
score bins to the real native perception path. Without an admitted, applicable profile,
classes have no measured numeric calibration and cross-camera decisions remain held
under the existing conservative fusion policy. Source recording remains independent.

## Author a profile for an exact deployment

1. Configure the real RGB `.fmpk`, its SHA-256 digest, camera inventory, topology,
   dimensions, OSD ignore rectangles and desired detector threshold in the site manifest.
2. Inspect the resolved recipe without opening any camera:

   ```sh
   fss-daemon calibration-basis --manifest site.json --json
   ```

   This verifies and imports the configured package locally and reports the actual
   manifest basis, package, execution-profile and effective head-contract digests,
   ordered class vocabulary, camera IDs and sampling settings. The normal daemon
   defaults are 16 keyframes between sentinel sweeps and 8 foreground pixels.
   The command reports the constant no-policy binding identity for reference;
   it does not assert that any camera currently has no privacy policy.
3. Obtain labelled outcomes from that exact detector, sensor/scene configuration
   and sampling pipeline. Preserve the corpus and record its canonical SHA-256
   identity as `corpus_digest`. This field declares provenance; admission does not
   certify the data, labeling quality, independence, or measured false-alert rate.
4. Add a `detector_calibration` object conforming to
   [`daemon_detector_calibration.v1.json`](../schemas/daemon_detector_calibration.v1.json).
   Copy the four basis/recipe digests and sampling settings from the inspection.
   Set `schema` to `fss.daemon.detector_calibration.v1` and add the corpus digest.
5. Supply one `masks` entry for every camera, with its exact native `MaskBinding`
   digest and ledger generation. Use `generation: null` with the no-policy digest
   only when the native authority resolver explicitly returns `MaskBinding::NoPolicy`.
   A retained policy needs its positive generation as well as its digest: identical
   policy bytes republished at a new generation invalidate the old applicability.
6. Supply per-class `class_index`, exact `label`, and measured `bins`. Each bin has
   `lo_ppm`, `positives` and `negatives`. The first lower edge is zero; subsequent
   edges strictly increase through at most 1,000,000 ppm. The existing fusion
   implementation reconstructs conservative likelihood intervals from these counts.
   The profile cannot supply arbitrary probabilities or likelihood values.

The profile permits at most 256 classes, 64 bins per class, 1,024 bins overall and
1,000,000 labelled outcomes per class. Both positive and negative class totals
must be nonzero. Sensor IDs, class indices and labels must be unique. Unknown
fields, numeric strings, malformed digests, missing cameras and invalid counts
refuse the whole profile. Only listed classes acquire calibration; there is no
default or person-class fallback.

`manifest_basis_digest` is the existing manifest commitment with only the profile
omitted. This avoids a circular digest and preserves the identity of every legacy
manifest with no profile. A deployment change that alters that basis requires an
explicitly reissued matching profile. The actual resident execution and complete
head contract are checked independently; configuration overrides cannot bypass
the model, threshold, vocabulary or sampling checks.

## Activation, drift and reload

Startup refuses a malformed or mismatched declaration before any camera starts.
A valid declaration initially remains inactive until the supervisor obtains a
complete verified native privacy snapshot. Applicability changes rebuild the
corroborator, discarding prior observations and incident continuations so they
cannot cross calibration scopes.

When privacy authority changes, calibration becomes inactive while recording and
inference continue. New observations retain uncalibrated uncertainty. Restoring
the exact bound scope enables the profile again only for fresh observations.
Changing the corpus digest, even with identical counts, creates a different
calibration generation and receipt identity.

An explicitly authorized manifest reload can add, replace or remove the profile.
The candidate manifest, actual package, head contract and vocabulary are all
checked before replacing the active engine. Refused candidates preserve the old
active pipeline. Successful reloads require a fresh privacy synchronization.
Detector threshold changes still require a drained restart under the existing
[reload contract](DAEMON_MANIFEST_RELOAD.md). Programmatic raw calibration tables
cannot be mixed with a deployment profile.

## Evidence and practical limits

Each declared-profile epoch retains the canonical profile bytes and a wrapper
binding the underlying inference/privacy digest, profile identity and applicability
flag. This also happens when no masks are present or the profile is inactive.
Masked epochs retain their original privacy proofs under their own hashes.
`DetectorCalibrationProfile::from_bytes` revalidates bounded canonical bytes
without requiring the original JSON. Per-class calibration generations include
the complete profile digest and class index, so fusion evidence resolves to the
exact retained declaration.

The profile does not change source bytes, detector output, common-source rejection,
failure-domain clustering, clock uncertainty, independent-support thresholds or
effect authorization. It calibrates detector observations; it does not establish
incident-level field qualification or deliver alerts. A durable alert outbox and
measured deployment qualification remain separate work.

The regression fixtures use a tiny executable native RGB Model IR package and
synthetic labelled counts. They exercise admission, real inference, privacy drift,
held classes and receipt reconstruction; their counts are not deployment data.

