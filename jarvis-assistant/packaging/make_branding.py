#!/usr/bin/env python3
"""Generate JARVIS branding assets (original, no third-party logos or product impersonation).

Produces, next to this script:
  * JARVIS.ico          - multi-size Windows icon (16..256) for the exe + installer
  * JARVIS_icon.png     - 256px app icon
  * JARVIS_logo.png     - horizontal wordmark (icon + "JARVIS" + tagline)

Design: a cyan hex-shield (security) with a glowing "J" core and circuit nodes (AI/network),
on a deep navy field — futuristic, minimalist, premium. Re-run anytime: it is deterministic.
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, ImageFilter

HERE = Path(__file__).resolve().parent

NAVY = (10, 14, 20)            # #0a0e14 background
NAVY2 = (16, 23, 34)           # panel
CYAN = (25, 211, 255)          # #19d3ff primary
CYAN_DK = (10, 130, 170)
MINT = (80, 255, 210)          # accent
WHITE = (233, 245, 255)


def _font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for name in ("DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                 "Arial Bold.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _hexagon(cx: float, cy: float, r: float, rot: float = 0.0) -> list[tuple[float, float]]:
    return [(cx + r * math.cos(rot + math.pi / 3 * i),
             cy + r * math.sin(rot + math.pi / 3 * i)) for i in range(6)]


def _shield(cx: float, cy: float, w: float, h: float) -> list[tuple[float, float]]:
    """A rounded-top, pointed-bottom shield polygon."""
    top = cy - h / 2
    return [
        (cx - w / 2, top + h * 0.10), (cx - w / 2, top + h * 0.02),
        (cx, top - h * 0.02), (cx + w / 2, top + h * 0.02),
        (cx + w / 2, top + h * 0.10), (cx + w / 2, cy + h * 0.10),
        (cx, cy + h / 2), (cx - w / 2, cy + h * 0.10),
    ]


def draw_icon(size: int = 512) -> Image.Image:
    """Render the app icon at a large size (downsampled later for crisp small icons)."""
    S = size
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # rounded background with a subtle vertical gradient
    bg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(bg)
    for y in range(S):
        t = y / S
        r = int(NAVY[0] + (NAVY2[0] - NAVY[0]) * t)
        g = int(NAVY[1] + (NAVY2[1] - NAVY[1]) * t)
        b = int(NAVY[2] + (NAVY2[2] - NAVY[2]) * t)
        gd.line([(0, y), (S, y)], fill=(r, g, b, 255))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=int(S * 0.22), fill=255)
    img.paste(bg, (0, 0), mask)

    cx = cy = S / 2

    # faint hex-grid halo behind the shield (AI/network texture)
    for ring, rr in enumerate((S * 0.40, S * 0.34)):
        pts = _hexagon(cx, cy, rr, rot=math.pi / 6)
        d.line(pts + [pts[0]], fill=(CYAN[0], CYAN[1], CYAN[2], 40 - ring * 12),
               width=max(1, S // 170))

    # shield: dark fill + glowing cyan border
    shield = _shield(cx, cy, S * 0.52, S * 0.60)
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(glow).polygon(shield, outline=(CYAN[0], CYAN[1], CYAN[2], 255),
                                 width=max(2, S // 42))
    glow = glow.filter(ImageFilter.GaussianBlur(S // 60))
    img.alpha_composite(glow)
    d.polygon(shield, fill=(12, 20, 30, 255), outline=CYAN, width=max(2, S // 70))

    # a scan line / divider across the shield
    d.line([(cx - S * 0.20, cy - S * 0.02), (cx + S * 0.20, cy - S * 0.02)],
           fill=(CYAN_DK[0], CYAN_DK[1], CYAN_DK[2], 150), width=max(1, S // 128))

    # the "J" core
    jf = _font(int(S * 0.40))
    tb = d.textbbox((0, 0), "J", font=jf)
    jw, jh = tb[2] - tb[0], tb[3] - tb[1]
    jx, jy = cx - jw / 2 - tb[0], cy - jh / 2 - tb[1] - S * 0.01
    jglow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(jglow).text((jx, jy), "J", font=jf, fill=(MINT[0], MINT[1], MINT[2], 255))
    img.alpha_composite(jglow.filter(ImageFilter.GaussianBlur(S // 90)))
    d.text((jx, jy), "J", font=jf, fill=WHITE)

    # circuit nodes at the shield shoulders
    for (nx, ny) in ((cx - S * 0.26, cy - S * 0.22), (cx + S * 0.26, cy - S * 0.22)):
        d.ellipse([nx - S * 0.015, ny - S * 0.015, nx + S * 0.015, ny + S * 0.015], fill=CYAN)
    return img


def main() -> None:
    icon = draw_icon(512)
    icon.save(HERE / "JARVIS_icon.png")

    sizes = [16, 24, 32, 48, 64, 128, 256]
    icon.save(HERE / "JARVIS.ico", sizes=[(s, s) for s in sizes])

    # horizontal wordmark: icon + JARVIS + tagline
    W, H = 1200, 360
    logo = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    bg = Image.new("RGBA", (W, H), NAVY + (255,))
    m = Image.new("L", (W, H), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, W - 1, H - 1], radius=40, fill=255)
    logo.paste(bg, (0, 0), m)
    mark = draw_icon(300).resize((300, 300))
    logo.alpha_composite(mark, (36, 30))
    d = ImageDraw.Draw(logo)
    d.text((372, 96), "JARVIS", font=_font(132), fill=WHITE)
    d.text((378, 236), "CYBERSECURITY  AI  WORKSTATION", font=_font(34), fill=CYAN)
    logo.save(HERE / "JARVIS_logo.png")

    print("branding written:",
          ", ".join(p.name for p in (HERE / "JARVIS.ico", HERE / "JARVIS_icon.png",
                                     HERE / "JARVIS_logo.png")))


if __name__ == "__main__":
    main()
