# Draws the application icon and the tray icons.
# The tray icon is the same fork as on the application icon, without the plate and with heavier lines.
# Its colours follow the state: the three signal colours when connected, grey when off, amber while
# the tunnel is being (re)built, red when the kill switch has shut the traffic.
# There are two sets, for a dark and for a light taskbar.
from PIL import Image, ImageDraw
import io, os, struct, sys
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
S = 512
PANEL, GREEN, AMBER, RED, GREY, WHITE = (38, 43, 49), (63, 210, 122), (245, 166, 35), (255, 90, 82), (140, 150, 160), (231, 233, 236)
EDGE = (16, 19, 22)

def app_icon():
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((16, 16, S - 16, S - 16), radius=108, fill=PANEL, outline=EDGE, width=10)
    w = 44
    d.line((110, 190, 256, 190), fill=WHITE, width=w)
    d.line((256, 190, 402, 190), fill=GREEN, width=w)
    d.line((256, 190, 256, 300), fill=AMBER, width=w)
    d.arc((256 - w // 2, 300 - 44, 256 - w // 2 + 132, 300 + 44 + w // 2 - 0), 90, 180, fill=AMBER, width=w)
    d.line((300, 344, 402, 344), fill=AMBER, width=w)
    for (x, y, c) in ((110, 190, WHITE), (402, 190, GREEN), (402, 344, AMBER)):
        d.ellipse((x - 44, y - 44, x + 44, y + 44), fill=c)
        d.ellipse((x - 20, y - 20, x + 20, y + 20), fill=PANEL)
    return im

def save_ico(im, name):
    im.save(os.path.join(out, name), format="ICO", sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256)])

save_ico(app_icon(), "app.ico")
app_icon().resize((64, 64), Image.LANCZOS).save(os.path.join(out, "favicon.png"))
app_icon().resize((256, 256), Image.LANCZOS).save(os.path.join(out, "app.png"))
# ---- tray ----
# Windows loads a tray icon at the large-icon size and the taskbar halves it: 32 becomes 16 at 100 %
# scaling, 40 becomes 20 at 125 %, and so on. So the glyph is designed in taskbar pixels, with every
# straight edge on a whole pixel, and each frame is that design doubled. Halving it gives crisp lines.
SS = 8  # supersampling for the round parts
# size in taskbar pixels: (line, node, hole, y of the upper line, y of the lower line, x of the fork, corner radius)
LAYOUT = {
    16: (2, 6, 2, 4, 12, 8, 2),
    20: (3, 7, 3, 4.5, 15.5, 9.5, 2.5),
    24: (4, 8, 2, 5, 19, 12, 3),
    28: (4, 10, 4, 6, 22, 14, 3),
    32: (5, 11, 3, 6.5, 25.5, 15.5, 3.5),
    40: (6, 14, 4, 8, 32, 20, 5),
    48: (7, 17, 5, 9.5, 38.5, 23.5, 6),
}

def fork(n, scale, trunk, vpn, direct):
    """The fork for a taskbar icon of n pixels, drawn at `scale` output pixels per taskbar pixel."""
    w, d, hole, y1, y2, xj, R = LAYOUT[n]
    k = scale * SS
    size = n * k
    h = w / 2
    xl, xr = d / 2, n - d / 2

    def mask():
        m = Image.new("L", (size, size), 0)
        return m, ImageDraw.Draw(m)

    def box(dr, x0, y0, x1, y1_):
        dr.rectangle((round(x0 * k), round(y0 * k), round(x1 * k) - 1, round(y1_ * k) - 1), fill=255)

    def disc(dr, cx, cy, diam, fill=255):
        r = diam / 2
        dr.ellipse((round((cx - r) * k), round((cy - r) * k), round((cx + r) * k) - 1, round((cy + r) * k) - 1), fill=fill)

    # the trunk: the left node and the line up to the fork, the fork itself included
    mt, dt = mask()
    box(dt, xl, y1 - h, xj + h, y1 + h)
    disc(dt, xl, y1, d)
    # the VPN branch: straight on
    mv, dv = mask()
    box(dv, xj + h, y1 - h, xr, y1 + h)
    disc(dv, xr, y1, d)
    # the direct branch: down, round the corner, to the right
    md, dd = mask()
    cx, cy = xj + R, y2 - R
    dd.pieslice((round((cx - R - h) * k), round((cy - R - h) * k), round((cx + R + h) * k) - 1, round((cy + R + h) * k) - 1), 90, 180, fill=255)
    disc(dd, cx, cy, 2 * (R - h), fill=0)
    box(dd, xj - h, y1 + h, xj + h, y2 - R)
    box(dd, xj + R, y2 - h, xr, y2 + h)
    disc(dd, xr, y2, d)

    im = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    for m, c in ((mt, trunk), (mv, vpn), (md, direct)):
        im.paste(Image.new("RGBA", (size, size), c + (255,)), (0, 0), m)
    # the nodes are rings, as on the application icon: the taskbar shows through
    a = im.getchannel("A")
    da = ImageDraw.Draw(a)
    for (x, y) in ((xl, y1), (xr, y1), (xr, y2)):
        disc(da, x, y, hole, fill=0)
    im.putalpha(a)
    return im.reduce(SS)

def save_frames(frames, name):
    """Writes an .ico where every size is its own drawing (Pillow alone would scale one picture)."""
    blobs = []
    for im in frames:
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        blobs.append(buf.getvalue())
    offset = 6 + 16 * len(frames)
    entries = b""
    for im, blob in zip(frames, blobs):
        side = im.size[0] % 256  # 256 is written as 0
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
    with open(os.path.join(out, name), "wb") as f:
        f.write(struct.pack("<HHH", 0, 1, len(frames)) + entries + b"".join(blobs))

def save_tray(name, trunk, vpn, direct):
    frames = [fork(n, 1, trunk, vpn, direct) for n in (16, 20, 24)]            # asked for at the exact small size
    frames += [fork(n, 2, trunk, vpn, direct) for n in sorted(LAYOUT)]         # 32..96: what the taskbar halves
    frames.append(fork(32, 8, trunk, vpn, direct))                             # 256
    save_frames(frames, name)

# on a dark taskbar the colours are those of the panel; on a light one they are darker, the trunk is the panel colour
LGREEN, LAMBER, LRED, LGREY = (18, 150, 78), (214, 126, 0), (214, 48, 49), (112, 120, 128)
for suffix, trunk, green, amber, red, grey in (("", WHITE, GREEN, AMBER, RED, GREY), ("-light", PANEL, LGREEN, LAMBER, LRED, LGREY)):
    save_tray("tray-on%s.ico" % suffix, trunk, green, amber)
    save_tray("tray-off%s.ico" % suffix, grey, grey, grey)
    save_tray("tray-wait%s.ico" % suffix, amber, amber, amber)
    save_tray("tray-stop%s.ico" % suffix, red, red, red)
print(sorted(os.listdir(out)))
