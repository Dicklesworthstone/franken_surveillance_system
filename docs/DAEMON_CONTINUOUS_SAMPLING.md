# Continuous decoded-frame motion sampling

The daemon supports an explicit `continuous-v1` sampling recipe. It closes the
quiet-stream gap in which a target could cross the scene entirely between codec
keyframes. It also makes the two-frame post-motion hold request real inference,
so a brief pause does not immediately stop detector/tracker updates.

## Selecting the recipe

```sh
fss-daemon run --manifest site.json --root deployment \
  --motion-sampling continuous-v1 --sentinel-frames 16
```

The default remains `keyframe-v1` for existing deployments and replay identities.
`--sentinel-frames` accepts integers from 1 through 1,000,000; its default is 16.
Unknown recipes and out-of-range intervals refuse configuration.

| Behavior | `keyframe-v1` | `continuous-v1` |
| --- | --- | --- |
| Quiet non-keyframe | Historical keyframe gate | Foreground check on the decoded frame |
| Initial full-frame inference request | No initial sweep by default | First decoded frame, including a non-keyframe |
| Quiet sentinel interval | Quiet keyframes | Quiet decoded frames |
| Motion | Existing foreground-triggered inference | Foreground-triggered inference and two further frame requests after motion stops |
| Renewed motion during the hold | Historical behavior | Resets the two-frame hold |

The hold resets the quiet sentinel counter. With an interval of 16, the next quiet
sentinel follows 16 quiet decoded frames after the last motion/hold request.
Full-frame inference uses the existing fair scheduler, worker limits, and
cancellation path. A budget decline remains an explicit unsampled gap. Selecting
continuous sampling does not turn every decoded frame into a model inference.

This mode costs additional foreground work on quiet non-keyframes and may request
more inference. It does not change camera polling or recording. It does not add
ROI cropping, and no throughput, latency, or field accuracy improvement has been
measured for this implementation.

## Calibration and provenance

Sampling changes the detector's effective recipe. A measured profile for
`keyframe-v1` cannot authorize calibrated inference under `continuous-v1`.
Generate the prospective basis with the same options as the intended run:

```sh
fss-daemon calibration-basis --manifest site.json \
  --motion-sampling continuous-v1 --sentinel-frames 16 --json
```

This command inspects the configured, pinned detector without polling cameras.
It can report a new basis even when the manifest still declares an older profile;
runtime admission continues to require an exact matching profile. Supply measured
counts and a corpus for the requested recipe. Merely changing the sampling field
in an old profile does not measure or qualify the new recipe.

The optional JSON field `motion_sampling_policy` defaults to `keyframe-v1` when
absent. Legacy profiles retain their original canonical v1 bytes. A continuous
profile uses canonical domain `fss.daemon.detector_calibration.v2`, binding the
sampling version as well as the existing model, deployment, privacy, threshold,
sentinel, corpus, and count identities. Unbound programmatic score overrides are
refused in continuous mode.

Each continuous epoch includes a child receipt for retention in domain
`fss.daemon.perception_sampling.v1`. It binds the underlying batch/privacy
identity, recipe, sentinel interval, foreground threshold, fixed two-frame hold,
and whether the epoch is an explicit operator probe. The receipt composes before
the calibration wrapper. Existing C5 receipt bytes and discriminants are unchanged.

Privacy masking still precedes the baseline, foreground check, and model input.
Caller-declared OSD regions still affect only the foreground scratch buffer. An
explicit probe uses isolated sampling state and does not advance the live
baseline, hold, or sentinel counter.

## Regression coverage and remaining qualification

Focused tests cover the first non-keyframe sweep, inter-keyframe motion, the exact
two-frame hold, renewed motion, quiet sentinels, explicit budget gaps and cooperative cancellation,
OSD masking, privacy-only motion, probe isolation, receipt tampering, CLI bounds,
and calibration compatibility.

```sh
cargo +nightly-2026-12-07 test --locked --offline -p fss-reference --lib ingest::model_pool::tests::continuous
cargo +nightly-2026-12-07 test --locked --offline -p fss-daemon --lib continuous
cargo +nightly-2026-12-07 test --locked --offline -p fss-daemon --lib sampling_version_requires
cargo +nightly-2026-12-07 test --locked --offline -p fss-daemon --bin fss-daemon sampling_cli_tests
```

These tests were added and independently reviewed, but were not executed in the
editing environment because it has no Rust toolchain. Run the pinned native
qualification lanes before treating this mode as field-qualified. RC-09 remains
open: ROI work, real detector cost, and end-to-end performance still need evidence.
