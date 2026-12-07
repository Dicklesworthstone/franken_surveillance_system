#![forbid(unsafe_code)]
//! Real atlas matching and frozen-pose monitoring for downstream gate contracts.

use fss_geometry::WorkBudget;
use fss_twin::calibration_monitor::{
    CalibrationDisposition, CalibrationMonitorPolicy, CalibrationMonitorReport, FrozenCalibration,
    monitor_calibration,
};
use fss_twin::localization::{
    AtlasBinding, AtlasLandmark, AtlasReference, BinaryDescriptor, FeatureFrame, ImageFeature,
    ImageIdentity, LocalizationAtlas, LocalizationCamera, MatchOptions,
};
use fss_twin::{PropertyTwin, TrackingCamera};

pub fn report(
    twin: &PropertyTwin,
    camera: TrackingCamera,
    disposition: CalibrationDisposition,
) -> Result<CalibrationMonitorReport, Box<dyn std::error::Error>> {
    let mut budget = WorkBudget::new(10_000_000);
    let dimensions = camera.intrinsics.dimensions();
    let mut features = Vec::new();
    let mut landmarks = Vec::new();
    let mut bindings = Vec::new();
    for y in [0.2, 0.5, 0.8] {
        for x in [0.2, 0.4, 0.6, 0.8] {
            let id = features.len() as u64 + 1;
            let pixel = [x * f64::from(dimensions[0]), y * f64::from(dimensions[1])];
            let world = camera.pose.ray(camera.intrinsics, pixel)?.at(8.0)?;
            features.push(ImageFeature {
                id,
                pixel,
                descriptor: BinaryDescriptor([id, !id, id.rotate_left(17), id * 7919]),
            });
            landmarks.push(AtlasLandmark {
                id,
                physical_group: id,
                feature: 0,
                world,
                evidence: [7; 32],
                error: None,
            });
            bindings.push(AtlasBinding {
                landmark: id,
                reference: 1,
                image_feature: id,
            });
        }
    }
    let identity = |exposure: u8| ImageIdentity {
        exposure: [exposure; 32],
        pixels: [exposure + 10; 32],
        image_domain: [4; 32],
        dimensions,
    };
    let reference = FeatureFrame::new(identity(1), [9; 32], features.clone(), &mut budget)?;
    let atlas = LocalizationAtlas::new(
        twin,
        landmarks,
        vec![AtlasReference {
            id: 1,
            frame: reference,
        }],
        bindings,
        &mut budget,
    )?;
    match disposition {
        CalibrationDisposition::ValidUnderPolicy => {}
        CalibrationDisposition::Invalidate => {
            for feature in &mut features {
                feature.pixel[0] += 0.05 * f64::from(dimensions[0]);
            }
        }
        CalibrationDisposition::Indeterminate => features.truncate(5),
    }
    let query = FeatureFrame::new(identity(2), [9; 32], features, &mut budget)?;
    Ok(monitor_calibration(
        twin,
        &atlas,
        &query,
        FrozenCalibration {
            id: [8; 32],
            camera: LocalizationCamera {
                intrinsics: camera.intrinsics,
                image_domain: [4; 32],
            },
            pose: camera.pose,
        },
        MatchOptions {
            maximum_distance: 0,
            ratio_percent: 80,
        },
        CalibrationMonitorPolicy::default(),
        &mut budget,
    )?)
}
