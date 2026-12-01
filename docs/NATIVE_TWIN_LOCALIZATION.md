# Localize a camera from its retained native recording

`fss-file localize-native` connects the daemon's retained camera recordings to the
existing property-twin localizer. Select one exact native import and frame, supply
the pinned property twin and reference atlas, and declare the camera's image
interpretation. The result is a reproducible pose-candidate report and an optional
canonical receipt.

Add `--json` to return the versioned report directly on stdout as well as in the
requested report file.

The command uses the immutable retained-source reader. It can inspect a recording
alongside the daemon's writer without acquiring its publication or recovery owners.
It does not import a second copy of the footage or open a mutable reference
deployment. Output files are new private files outside the deployment.

## Select the original recording

Use the native media-chunk/import digest and a zero-based `--frame-index`. The index
identifies the original encoded picture in that chunk, including when a video
decoder emits pictures in a different display order. It is not a timestamp or an
index into a newly generated clip.

Native JPEG, AVC/H.264 and HEVC/H.265 use their first-party decoders. The localizer
receives the decoder's actual luma samples before colour conversion. A predicted
video frame may require earlier retained chunks; those dependencies use the same
canonical source, deletion, privacy and continuity checks as native playback.
Missing, retired, deleted, corrupt, ambiguous or over-budget dependencies refuse
the complete operation. See [native visual hydration](NATIVE_VISUAL_HYDRATION.md)
for the shared prediction-chain contract.

The exact sensor, stream, generation, source frame, source bytes and publication
remain visible in the result. Host-monotonic receive time remains host-monotonic;
localization does not invent UTC capture time, a new exposure or a SensorCapsule.

## Supply a pinned twin and atlas

The command accepts the same property archive, atlas and image-model arguments as
the existing file-import localization command. Both archive contents must match
their expected hashes and provenance. The atlas must bind the supplied property
revision and the native descriptor family. A pose candidate does not establish
the physical accuracy of the supplied property model or lens parameters.

`--property` and `--revision` assign the solver's owner-local geometry handles.
Durable model identity comes from the pinned twin and atlas contents; changing
those numeric handles does not turn the same archives into a different property
revision or certify a model update.

For an image already on the declared pinhole grid:

```sh
fss-file localize-native \
  --root "$DEPLOYMENT_ROOT" --site "$SITE_ID" \
  --import-id "$NATIVE_IMPORT_DIGEST" --frame-index 0 \
  --twin property.fsstwin --twin-sha256 "$TWIN_PACKAGE_DIGEST" \
  --scene-sha256 "$SCENE_DIGEST" --property 1 --revision 1 \
  --atlas property.fssatlas --atlas-sha256 "$ATLAS_PACKAGE_DIGEST" \
  --atlas-provenance-sha256 "$ATLAS_PROVENANCE_DIGEST" \
  --image-mode pinhole --camera 1920,1080,1200,1200,960,540 \
  --image-domain "$IMAGE_DOMAIN_DIGEST" \
  --report-out camera-pose.json --receipt-out camera-pose.receipt
```

The dimensions and intrinsic values in this example are illustrative. Supply the
actual declared grid, focal lengths and principal point for the selected source;
the operation refuses mismatched dimensions and image domains. Digest arguments
use the complete `sha256:` form and must be nonzero.

For a raw distorted image, use `--image-mode raw` and also supply:

- `--source-camera WIDTH,HEIGHT,FX,FY,CX,CY` for the native decoded grid.
- `--distortion pinhole`, `brown,k1,k2,k3,p1,p2`, or `fisheye,k1,k2,k3,k4`.
- `--maximum-radius`, `--calibration-sha256` and `--luma-range full|video`.

In raw mode, `--camera` describes the target pinhole grid. The existing native
rectifier retains the source interpretation, sampling map, output image domain,
validity coverage and privacy-support decisions in the result.

## Privacy, source custody and work limits

The current sensor mask is applied to decoded luma. Feature extraction also
excludes the complete descriptor footprint around masked pixels. Rectification
propagates that support through its sampling footprint, so an unmasked feature
centre cannot make masked neighboring samples available to matching.

Source metadata, original media and final custody rereads share the immutable
reader's cumulative `--max-read-bytes` and `--max-read-objects` allowances. Native
codec work is bounded by `--work-units`, `--max-dimension` and `--max-pixels`;
the dimension and pixel limits also apply to video predictors before allocation.
Geometry uses the separate `--geometry-work-units` allowance. Geometry extraction, matching,
pose search and receipt construction are bounded; the CLI has a cooperative
60-second deadline. Cancellation, exhausted work and invalid authority return a
refusal instead of partial candidates.

After computation, the immutable owner revalidates the canonical head, every
source dependency, deletion history and current privacy binding. A source or
policy change during the operation invalidates the result before export. There
is no repair, recovery, publication or effect dispatch in this path.

Native selection does not accept file-import `--segment`, `--range-start`,
`--range-count`, `--interpretation`, `--manifest-out` or source-file chunk options.
It also refuses `--retain-result`: this command produces an explicit preview,
not a retained localization package or an adopted calibration.

## Interpret the report

The report distinguishes pose candidates, insufficient matches and geometric
failure. It retains exact source and decode identities, masked luma and privacy
bindings, property and atlas identities, the declared image interpretation,
selection and matching counts, candidate poses and reprojection error, and
consumed work. The canonical receipt binds the same computation and outcome.

Candidate generation does not activate calibration, widen coverage or create an
absence certificate. Adopted calibration still requires the separate authority
and validation workflow. A successful computation against a synthetic fixture
does not establish field accuracy for a physical camera.

## Verification boundary

The implementation's focused tests and actual execution results are recorded in
`IMPLEMENTATION_STATUS.md`. New source and authored regressions do not inherit
qualification from the existing twin solver or native playback tests. Hardware,
multi-target release and physical-camera validation remain separate requirements.
