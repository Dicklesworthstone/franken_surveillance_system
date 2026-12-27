#![forbid(unsafe_code)]
//! Synthetic VideoStreaming bytes for the negotiation and lifecycle suites.

use fss_reference::adapter_uvc::UVC_GUID_YUY2;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Frame<'a> = (u16, u16, &'a [u32]);

pub fn descriptors(mjpeg: &[Frame<'_>], yuy2: &[Frame<'_>]) -> TestResult<Vec<u8>> {
    let mut vs = Vec::new();
    for (format, frames) in [(1, mjpeg), (2, yuy2)] {
        if frames.is_empty() {
            continue;
        }
        let count = u8::try_from(frames.len())?;
        if format == 1 {
            vs.extend_from_slice(&[11, 0x24, 6, format, count, 1, 1, 0, 0, 0, 0]);
        } else {
            vs.extend_from_slice(&[27, 0x24, 4, format, count]);
            vs.extend_from_slice(&UVC_GUID_YUY2);
            vs.extend_from_slice(&[16, 1, 0, 0, 0, 0]);
        }
        for (i, &(width, height, intervals)) in frames.iter().enumerate() {
            let default_interval = intervals
                .first()
                .ok_or("missing UVC fixture frame interval")?;
            let interval_count = u8::try_from(intervals.len())?;
            let mut frame = [0; 26];
            frame[0] = u8::try_from(26 + 4 * u16::from(interval_count))?;
            frame[1] = 0x24;
            frame[2] = if format == 1 { 7 } else { 5 };
            frame[3] = u8::try_from(i + 1)?;
            frame[5..7].copy_from_slice(&width.to_le_bytes());
            frame[7..9].copy_from_slice(&height.to_le_bytes());
            frame[21..25].copy_from_slice(&default_interval.to_le_bytes());
            frame[25] = interval_count;
            vs.extend_from_slice(&frame);
            for interval in intervals {
                vs.extend_from_slice(&interval.to_le_bytes());
            }
        }
    }
    Ok(vs)
}
