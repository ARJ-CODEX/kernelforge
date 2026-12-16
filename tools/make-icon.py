#!/usr/bin/env python3
"""KernelForge icon by A.R.J. Clean flat 2D, transparent outside the frame,
glossy black only inside, gold kernel chip with pins and a vivid red core.
No white or off-white anywhere. The frame occupies about 75% of the canvas
so circle, squircle, and rounded launcher masks never crop it."""
from PIL import Image, ImageDraw, ImageChops
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = 4096  # supersample canvas, downscaled for clean edges
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
u = S / 512.0

def rr(box, r, **kw): d.rounded_rectangle([v * u for v in box], radius=r * u, **kw)

# Frame: glossy black rounded square with a gold rim, inset to ~75% (64..448).
rr([64, 64, 448, 448], 88, fill=(10, 10, 12, 255))
rr([64, 64, 448, 448], 88, outline=(212, 160, 32, 255), width=int(9 * u))
# Gloss: soft diagonal sheen, clipped strictly inside the frame.
sheen = Image.new("RGBA", (S, S), (0, 0, 0, 0))
ImageDraw.Draw(sheen).polygon(
    [(96 * u, 448 * u), (300 * u, 64 * u), (410 * u, 64 * u), (210 * u, 448 * u)],
    fill=(255, 205, 80, 14))
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle([72 * u, 72 * u, 440 * u, 440 * u], radius=82 * u, fill=255)
# Alpha-composite the clipped sheen. (Pasting with a mask would replace the
# frame's alpha with the sheen's near-zero alpha and erase the frame fill.)
sheen.putalpha(ImageChops.multiply(sheen.getchannel("A"), mask))
img.alpha_composite(sheen)
d = ImageDraw.Draw(img)

GOLD = (230, 178, 45, 255)
GOLD_DARK = (160, 112, 22, 255)
RED = (216, 28, 40, 255)
BLACK = (10, 10, 12, 255)

# Chip pins: four per side, flat gold bars reaching from the chip body
# toward (but never touching) the frame.
pin_positions = [176, 229, 283, 336]
for p in pin_positions:
    d.rounded_rectangle([(p - 11) * u, 118 * u, (p + 11) * u, 172 * u], radius=8 * u, fill=GOLD)   # top
    d.rounded_rectangle([(p - 11) * u, 340 * u, (p + 11) * u, 394 * u], radius=8 * u, fill=GOLD)   # bottom
    d.rounded_rectangle([118 * u, (p - 11) * u, 172 * u, (p + 11) * u], radius=8 * u, fill=GOLD)   # left
    d.rounded_rectangle([340 * u, (p - 11) * u, 394 * u, (p + 11) * u], radius=8 * u, fill=GOLD)   # right
# One red pin (bottom right) as the vivid accent.
d.rounded_rectangle([325 * u, 340 * u, 347 * u, 394 * u], radius=8 * u, fill=RED)

# Chip body: gold rounded square with a darker inner plate.
rr([164, 164, 348, 348], 34, fill=GOLD)
rr([164, 164, 348, 348], 34, outline=BLACK, width=int(7 * u))
rr([196, 196, 316, 316], 24, fill=(24, 22, 18, 255))
rr([196, 196, 316, 316], 24, outline=GOLD_DARK, width=int(6 * u))
# Circuit traces from the core to the plate edges.
for x1, y1, x2, y2 in [(256, 196, 256, 224), (256, 288, 256, 316),
                       (196, 256, 224, 256), (288, 256, 316, 256)]:
    d.line([x1 * u, y1 * u, x2 * u, y2 * u], fill=GOLD, width=int(10 * u))
# Kernel core: vivid red disc with a gold centre dot.
d.ellipse([(256 - 44) * u, (256 - 44) * u, (256 + 44) * u, (256 + 44) * u],
          fill=RED, outline=BLACK, width=int(6 * u))
d.ellipse([(256 - 16) * u, (256 - 16) * u, (256 + 16) * u, (256 + 16) * u], fill=GOLD)

master = img.resize((1024, 1024), Image.LANCZOS)
master.save(os.path.join(ROOT, "icon-1024.png"))
for size, name in [(512, "icon-512.png"), (192, "icon-192.png"),
                   (180, "apple-touch-icon.png"), (512, "icon-maskable-512.png")]:
    master.resize((size, size), Image.LANCZOS).save(os.path.join(ROOT, name))
master.resize((64, 64), Image.LANCZOS).save(
    os.path.join(ROOT, "favicon.ico"), sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])

# Framing contact sheet: circle / squircle / rounded masks plus small sizes,
# on a mid-gray backdrop so transparency and cropping are visible.
sheet = Image.new("RGB", (1400, 900), (70, 70, 78))
sd = ImageDraw.Draw(sheet)
def masked(size, shape):
    im = master.resize((size, size), Image.LANCZOS)
    m = Image.new("L", (size, size), 0)
    md = ImageDraw.Draw(m)
    if shape == "circle": md.ellipse([0, 0, size, size], fill=255)
    elif shape == "squircle": md.rounded_rectangle([0, 0, size, size], radius=int(size * 0.36), fill=255)
    else: md.rounded_rectangle([0, 0, size, size], radius=int(size * 0.22), fill=255)
    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.paste(im, (0, 0), m)
    return out
x = 40
for shape in ["circle", "squircle", "rounded"]:
    sheet.paste(masked(300, shape), (x, 40), masked(300, shape))
    sd.text((x + 90, 355), shape, fill=(240, 220, 160))
    x += 340
x = 40
for size in [192, 128, 96, 64, 48, 32]:
    im = master.resize((size, size), Image.LANCZOS)
    sheet.paste(im, (x, 460), im)
    sd.text((x, 470 + size), f"{size}px", fill=(240, 220, 160))
    x += size + 60
sheet.save(os.path.join(ROOT, "icon-contact-sheet.png"))
print("icons written")
