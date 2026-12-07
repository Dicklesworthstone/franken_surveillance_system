"""Linear-light foreground-only chronophotograph compositor for fss-juniper-strobes-jz7aw.

Lays down `plate-floor.png` EXACTLY ONCE, then composites ONLY pixels with alpha > 0 from
each of the six articulated player and basketball RGBA layers in linear sRGB space.
Verifies mathematically that static courtyard floor control patches remain bit-identical
(`maxAbsChannelDiff === 0`) to the single un-composited static floor plate.
"""

import json
from pathlib import Path
import shutil
import sys
from PIL import Image


def srgb_to_linear_lut() -> list[float]:
    lut = []
    for i in range(256):
        c = i / 255.0
        lut.append(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
    return lut


def linear_to_srgb_u8(v: float) -> int:
    if v <= 0.0:
        return 0
    if v >= 1.0:
        return 255
    s = 12.92 * v if v <= 0.0031308 else 1.055 * (v ** (1.0 / 2.4)) - 0.055
    return max(0, min(255, int(round(s * 255.0))))


def main() -> None:
    spec = json.loads(Path(sys.argv[1]).read_text())
    layers_dir = Path(spec["layersDir"])
    out_dir = Path(spec["outDir"])
    exposures = spec["exposures"]
    patches = spec["floorControlPatches"]

    floor_src = layers_dir / "plate-floor.png"
    floor_dst = out_dir / "plate-floor.png"
    shutil.copyfile(floor_src, floor_dst)

    floor_img = Image.open(floor_src).convert("RGB")
    width, height = floor_img.size
    floor_bytes = floor_img.tobytes()

    s2l = srgb_to_linear_lut()
    n_px = width * height
    # Start directly from the single static floor plate (linear light).
    buf_r = [s2l[floor_bytes[3 * i]] for i in range(n_px)]
    buf_g = [s2l[floor_bytes[3 * i + 1]] for i in range(n_px)]
    buf_b = [s2l[floor_bytes[3 * i + 2]] for i in range(n_px)]
    touched = bytearray(n_px)

    exposure_fg_pixels = {}

    def over_rgba(path: Path, weight: float) -> int:
        img = Image.open(path).convert("RGBA")
        if img.size != (width, height):
            raise ValueError(f"Layer size mismatch for {path}: {img.size} != {(width, height)}")
        raw = img.tobytes()
        count = 0
        for i in range(n_px):
            a_raw = raw[4 * i + 3]
            if a_raw == 0:
                continue
            alpha = (a_raw / 255.0) * weight
            inv = 1.0 - alpha
            sr = s2l[raw[4 * i]]
            sg = s2l[raw[4 * i + 1]]
            sb = s2l[raw[4 * i + 2]]
            buf_r[i] = sr * alpha + buf_r[i] * inv
            buf_g[i] = sg * alpha + buf_g[i] * inv
            buf_b[i] = sb * alpha + buf_b[i] * inv
            touched[i] = 1
            count += 1
        return count

    # Composite in chronological order (1 -> 6): players layer first, then crisp ball layer.
    for exp in exposures:
        frame = exp["frame"]
        p_px = over_rgba(layers_dir / f"fg-players-{frame}.png", float(exp["playerAlpha"]))
        b_px = over_rgba(layers_dir / f"fg-ball-{frame}.png", float(exp["ballAlpha"]))
        exposure_fg_pixels[str(frame)] = {"playerPixels": p_px, "ballPixels": b_px}

    # Preserve untouched static floor pixels verbatim byte-for-byte from plate-floor.png
    # (prevents any +/- 1 sRGB round-trip drift on untouched floor pixels!).
    out_bytes = bytearray(floor_bytes)
    touched_total = 0
    for i in range(n_px):
        if touched[i]:
            touched_total += 1
            out_bytes[3 * i] = linear_to_srgb_u8(buf_r[i])
            out_bytes[3 * i + 1] = linear_to_srgb_u8(buf_g[i])
            out_bytes[3 * i + 2] = linear_to_srgb_u8(buf_b[i])

    chrono_img = Image.frombytes("RGB", (width, height), bytes(out_bytes))
    chrono_img.save(out_dir / "chronophotograph.png", format="PNG", optimize=True)

    # Verify static floor control patches have ZERO pixel delta vs single floor plate!
    patch_results = []
    global_max_diff = 0
    for patch in patches:
        x0, y0, x1, y1 = patch["rect"]
        max_diff = 0
        changed = 0
        total = 0
        for y in range(y0, y1):
            row_off = y * width
            for x in range(x0, x1):
                idx = row_off + x
                total += 1
                dr = abs(out_bytes[3 * idx] - floor_bytes[3 * idx])
                dg = abs(out_bytes[3 * idx + 1] - floor_bytes[3 * idx + 1])
                db = abs(out_bytes[3 * idx + 2] - floor_bytes[3 * idx + 2])
                d = max(dr, dg, db)
                if d > 0:
                    changed += 1
                    if d > max_diff:
                        max_diff = d
        if max_diff > global_max_diff:
            global_max_diff = max_diff
        patch_results.append(
            {
                "id": patch["id"],
                "rect": patch["rect"],
                "pixelCount": total,
                "changedPixels": changed,
                "maxAbsChannelDiff": max_diff,
            }
        )

    proof = {
        "floorCompositeCount": 1,
        "totalPixels": n_px,
        "foregroundPixelsComposited": touched_total,
        "untouchedFloorAndBackgroundPixels": n_px - touched_total,
        "untouchedFraction": round((n_px - touched_total) / n_px, 6),
        "maxAbsChannelDiffAcrossControls": global_max_diff,
        "controlPatches": patch_results,
        "exposureForegroundPixels": exposure_fg_pixels,
    }
    print(json.dumps(proof))


if __name__ == "__main__":
    main()
