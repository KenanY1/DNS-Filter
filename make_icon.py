#!/usr/bin/env python3
"""Zeichnet das App-Icon von pyhole (ein Sieb) als pyhole.png, 1024 × 1024.
Braucht Pillow – build.sh installiert es in die Build-Umgebung."""
from PIL import Image, ImageDraw, ImageFilter

S = 1024
SCALE = 4                                   # erst groß zeichnen, dann glätten
N = S * SCALE

img = Image.new("RGBA", (N, N), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# macOS-typische abgerundete Kachel mit Rand (Apple-Raster: 824 px Kachel in 1024 px)
pad = int(100 / 1024 * N)
radius = int(185 / 1024 * N)
top, bottom = (30, 52, 92), (16, 28, 50)    # Dunkelblau, oben heller
tile = Image.new("RGBA", (N, N))
td = ImageDraw.Draw(tile)
for y in range(N):
    t = y / N
    c = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    td.line([(0, y), (N, y)], fill=c + (255,))
mask = Image.new("L", (N, N), 0)
ImageDraw.Draw(mask).rounded_rectangle([pad, pad, N - pad, N - pad], radius, fill=255)
img.paste(tile, (0, 0), mask)

# Sieb: heller Ring mit Löchern
cx = cy = N // 2
r = int(300 / 1024 * N)
d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(235, 241, 248, 255))
hole = int(34 / 1024 * N)
step = int(104 / 1024 * N)
for row in range(-3, 4):
    y = cy + row * int(step * 0.87)
    off = step // 2 if row % 2 else 0
    for col in range(-4, 5):
        x = cx + col * step + off
        if (x - cx) ** 2 + (y - cy) ** 2 <= (r - hole * 2.2) ** 2:
            d.ellipse([x - hole, y - hole, x + hole, y + hole], fill=(24, 40, 70, 255))

# ein geblockter "Werbe-Punkt" oben rechts, der nicht durchs Sieb passt
br = int(70 / 1024 * N)
bx, by = cx + int(250 / 1024 * N), cy - int(250 / 1024 * N)
d.ellipse([bx - br, by - br, bx + br, by + br], fill=(244, 114, 48, 255),
          outline=(16, 28, 50, 255), width=int(14 / 1024 * N))

img = img.resize((S, S), Image.LANCZOS)
img.save("pyhole.png")
print("pyhole.png geschrieben")
