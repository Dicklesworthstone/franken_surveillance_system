#![forbid(unsafe_code)]

use super::*;
use std::cell::Cell;

#[test]
fn half_open_fractional_coordinates_sample_only_admitted_pixels() -> Result<(), Error> {
    let pixels = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120];
    let pass = || Ok(());
    let whole = sample(17, &pixels, &[1; 4], [2, 2], [0, 0, 512, 512], &pass)?;
    assert_eq!(whole.len(), 3 * 224 * 224);
    for (n, row) in whole.as_chunks::<{ 224 * 3 }>().0.iter().enumerate() {
        for (m, pixel) in row.as_chunks::<3>().0.iter().enumerate() {
            let index = usize::from(n >= 112) * 6 + usize::from(m >= 112) * 3;
            assert_eq!(pixel, &pixels[index..index + 3]);
        }
    }
    let sliver = sample(
        17,
        &pixels,
        &[1, 1, 0, 0],
        [2, 2],
        [255, 0, 257, 256],
        &pass,
    )?;
    assert_eq!(sliver.len(), whole.len());
    for row in sliver.as_chunks::<{ 224 * 3 }>().0 {
        assert_eq!(&row[..3 * 112], pixels[..3].repeat(112));
        assert_eq!(&row[3 * 112..], pixels[3..6].repeat(112));
    }
    let edge = sample(
        17,
        &pixels,
        &[0, 0, 0, 1],
        [2, 2],
        [511, 511, 512, 512],
        &pass,
    )?;
    assert_eq!(edge, pixels[9..].repeat(224 * 224));
    Ok(())
}

#[test]
fn masks_apply_to_the_whole_crop_even_if_the_sampler_skips_the_pixel() {
    let pixels = vec![3; 448 * 3];
    let mut map = vec![1; 448];
    // The first sample center is pixel 1. Pixel 0 is still in the box.
    map[0] = 0;
    let result = sample(17, &pixels, &map, [448, 1], [0, 0, 448 * 256, 256], &|| {
        Ok(())
    });
    assert!(matches!(result, Err(Error::Frame { segment: 17, .. })));
    if let Err(error) = result {
        assert_eq!(error.stable_id(), "ERR-PACKAGE-DETECT-001");
        assert_eq!(
            error.to_string(),
            "package detection refused at segment 17: proposal review unavailable for this segment"
        );
    }
    for bounds in [
        [0, 0, 0, 1],
        [1, 1, 2, 0],
        [128, 0, 127, 256],
        [0, 0, 257, 256],
        [0, 0, 256, 257],
        [0, 0, u32::MAX, u32::MAX],
    ] {
        assert!(matches!(
            sample(17, &[3; 3], &[1], [1, 1], bounds, &|| Ok(())),
            Err(Error::Frame { segment: 17, .. })
        ));
    }
    for (rgb, allowed) in [
        (&[3; 3][..], &[2][..]),
        (&[3; 2], &[1]),
        (&[3; 3], &[]),
        (&[3; 4], &[1]),
    ] {
        assert!(matches!(
            sample(17, rgb, allowed, [1, 1], [0, 0, 256, 256], &|| Ok(())),
            Err(Error::Frame { segment: 17, .. })
        ));
    }
}

#[test]
fn cancellation_during_permission_check_or_resampling_withholds_the_crop() {
    for stop in [1, 2, 3, 100, 226] {
        let calls = Cell::new(0);
        let result = sample(17, &[1; 12], &[1; 4], [2, 2], [0, 0, 512, 512], &|| {
            calls.set(calls.get() + 1);
            if calls.get() == stop {
                Err(Error::Cancelled)
            } else {
                Ok(())
            }
        });
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(calls.get(), stop);
    }
}
