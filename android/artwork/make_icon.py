#!/usr/bin/env python3
"""Generate the Rockwork launcher icon (legacy + adaptive layers + mipmaps)."""
import os
import numpy as np
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "app", "src", "main", "res")
ART = os.path.join(ROOT, "artwork")
os.makedirs(ART, exist_ok=True)

W = 1024
SS = 2
S = W * SS


def gradient(size, rounded_radius=None):
    yy, xx = np.mgrid[0:size, 0:size].astype(np.float32) / (size - 1)
    t = np.clip(xx * 0.55 + yy * 0.60, 0, 1)
    c1 = np.array([10, 28, 66], dtype=np.float32)     # deep navy
    c2 = np.array([8, 128, 145], dtype=np.float32)    # teal
    col = c1[None, None, :] * (1 - t[..., None]) + c2[None, None, :] * t[..., None]
    # soft highlight top-right
    d = np.sqrt((xx - 0.68) ** 2 + (yy - 0.20) ** 2)
    glow = np.clip(1 - d / 0.55, 0, 1) ** 2 * 0.30
    col = col + glow[..., None] * np.array([55, 190, 210], dtype=np.float32)
    # soft darkening bottom-left
    d2 = np.sqrt((xx - 0.08) ** 2 + (yy - 0.92) ** 2)
    dark = np.clip(1 - d2 / 0.55, 0, 1) ** 2 * 0.25
    col = col * (1 - dark[..., None])
    col = np.clip(col, 0, 255).astype(np.uint8)
    img = Image.fromarray(np.dstack([col, np.full((size, size), 255, np.uint8)]), "RGBA")
    if rounded_radius:
        mask = Image.new("L", (size, size), 0)
        r = rounded_radius * (size / float(W))
        ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=r, fill=255)
        img.putalpha(mask)
    return img


def p(x, y):
    return (x * SS, y * SS)


def draw_emblem():
    layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)

    # ---- VPN signal arcs above the rock ----
    cx, cy = 512, 300
    for radius, width, alpha in ((150, 22, 235), (228, 17, 160)):
        box = [cx - radius, cy - radius, cx + radius, cy + radius]
        d.arc([v * SS for v in box], start=225, end=315,
              fill=(255, 255, 255, alpha), width=width * SS)
        for ang in (225, 315):
            ex = cx + radius * np.cos(np.radians(ang))
            ey = cy + radius * np.sin(np.radians(ang))
            r = width / 2.0
            d.ellipse([(ex - r) * SS, (ey - r) * SS, (ex + r) * SS, (ey + r) * SS],
                      fill=(255, 255, 255, alpha))

    # ---- faceted rock (boulder) ----
    P0 = (512, 290)
    P1 = (736, 404)
    P2 = (798, 626)
    P3 = (652, 786)
    P4 = (372, 786)
    P5 = (226, 626)
    P6 = (288, 404)
    C = (512, 556)

    facets = [
        ((C, P6, P0), (255, 255, 255)),   # upper-left
        ((C, P5, P6), (225, 241, 255)),   # left
        ((C, P4, P5), (194, 224, 248)),   # lower-left
        ((C, P3, P4), (166, 206, 238)),   # bottom
        ((C, P2, P3), (185, 219, 245)),   # lower-right
        ((C, P1, P2), (212, 235, 252)),   # right
        ((C, P0, P1), (241, 249, 255)),   # upper-right
    ]
    for pts, col in facets:
        d.polygon([p(*q) for q in pts], fill=col + (255,))

    # subtle facet ridge highlight lines
    for q in (P0, P1, P2, P3, P4, P5, P6):
        d.line([p(*C), p(*q)], fill=(255, 255, 255, 55), width=max(1, SS))

    # ---- tunnel arch cut into the rock base ----
    def arch(half_w, spring_y, base_y, color):
        top = spring_y - half_w
        d.pieslice(p(512 - half_w, top) + p(512 + half_w, spring_y + half_w),
                   180, 360, fill=color)
        d.rectangle(p(512 - half_w, spring_y) + p(512 + half_w, base_y), fill=color)

    arch(86, 666, 786, (8, 27, 53, 255))       # dark tunnel mouth
    arch(50, 704, 786, (255, 166, 61, 255))    # warm amber light
    arch(25, 733, 786, (255, 222, 170, 255))   # bright tunnel end

    return layer


def downscale(img, size):
    return img.resize((size, size), Image.LANCZOS)


def main():
    emblem = draw_emblem()
    emblem_bbox = emblem.getbbox()

    # ---- legacy icon (rounded square) ----
    bg_round = gradient(S, rounded_radius=232)
    legacy = Image.alpha_composite(bg_round, emblem)
    legacy_1024 = downscale(legacy, 1024)
    legacy_1024.save(os.path.join(ART, "rockwork-icon.png"))

    # circular legacy variant
    circle_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(circle_mask).ellipse([0, 0, S - 1, S - 1], fill=255)
    round_img = legacy.copy()
    round_img.putalpha(circle_mask)
    round_1024 = downscale(round_img, 1024)
    round_1024.save(os.path.join(ART, "rockwork-icon-round.png"))

    # ---- adaptive icon layers (108dp canvas, emblem inside 66dp safe zone) ----
    # Render the foreground layer on a 108dp canvas (432px at xxxhdpi).
    fg_canvas = 432 * SS
    fg = Image.new("RGBA", (fg_canvas, fg_canvas), (0, 0, 0, 0))
    crop = emblem.crop(emblem_bbox)
    # target emblem height = 248 / 432 of the 108dp canvas (safe zone is 264/432)
    target_h = int(fg_canvas * (248.0 / 432.0))
    scale = target_h / float(crop.height)
    new_w = max(1, int(round(crop.width * scale)))
    new_h = max(1, int(round(crop.height * scale)))
    crop_resized = crop.resize((new_w, new_h), Image.LANCZOS)
    fg.alpha_composite(crop_resized, ((fg_canvas - new_w) // 2, (fg_canvas - new_h) // 2))

    bg_full = gradient(S, rounded_radius=None)
    bg_full.resize((432, 432), Image.LANCZOS).save(os.path.join(ART, "rockwork-icon-background.png"))
    fg.resize((432, 432), Image.LANCZOS).save(os.path.join(ART, "rockwork-icon-foreground.png"))

    # ---- write mipmaps ----
    legacy_sizes = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}
    adaptive_sizes = {"mdpi": 108, "hdpi": 162, "xhdpi": 216, "xxhdpi": 324, "xxxhdpi": 432}

    for density, size in legacy_sizes.items():
        d = os.path.join(RES, "mipmap-" + density)
        os.makedirs(d, exist_ok=True)
        downscale(legacy, size).save(os.path.join(d, "ic_launcher.png"))
        downscale(round_img, size).save(os.path.join(d, "ic_launcher_round.png"))

    for density, size in adaptive_sizes.items():
        d = os.path.join(RES, "mipmap-" + density)
        os.makedirs(d, exist_ok=True)
        downscale(bg_full, size).save(os.path.join(d, "ic_launcher_background.png"))
        downscale(fg, size).save(os.path.join(d, "ic_launcher_foreground.png"))

    # ---- adaptive XML (API 26+) ----
    anydpi = os.path.join(RES, "mipmap-anydpi-v26")
    os.makedirs(anydpi, exist_ok=True)
    adaptive_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '\t<background android:drawable="@mipmap/ic_launcher_background" />\n'
        '\t<foreground android:drawable="@mipmap/ic_launcher_foreground" />\n'
        '</adaptive-icon>\n'
    )
    for name in ("ic_launcher.xml", "ic_launcher_round.xml"):
        with open(os.path.join(anydpi, name), "w") as f:
            f.write(adaptive_xml)

    print("icon generated, emblem bbox:", emblem_bbox)


if __name__ == "__main__":
    main()
