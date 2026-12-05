r"""Generates the nAV logo: gui/nav.ico (16-256 px), gui/nav.png (512 px), gui/nav-<state>.png tray variants.
Run:  python gui/make_icon.py"""
import os
from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
TOP, BOTTOM = (77, 166, 255), (24, 86, 196)          # blue gradient
STATE = {"ok": ((52, 199, 89), (16, 128, 48)), "warn": ((255, 184, 64), (214, 120, 20)),
         "off": ((240, 82, 82), (170, 30, 40))}


def shield_mask(size):
    s = size
    m = Image.new("L", (s, s), 0)
    d = ImageDraw.Draw(m)
    # shield outline: flat-ish top with rounded shoulders, pointed bottom
    pts = [(0.50, 0.04), (0.88, 0.16), (0.88, 0.46), (0.80, 0.66), (0.66, 0.82), (0.50, 0.95),
           (0.34, 0.82), (0.20, 0.66), (0.12, 0.46), (0.12, 0.16)]
    d.polygon([(x * s, y * s) for x, y in pts], fill=255)
    return m


def gradient(size, top, bottom):
    g = Image.new("RGBA", (size, size))
    px = g.load()
    for y in range(size):
        t = y / (size - 1)
        c = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)) + (255,)
        for x in range(size):
            px[x, y] = c
    return g


def font(px):
    for f in ("segoeuib.ttf", "seguisb.ttf", "arialbd.ttf"):
        try:
            return ImageFont.truetype(os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", f), px)
        except OSError:
            continue
    return ImageFont.load_default()


def logo(size=512, colors=(TOP, BOTTOM)):
    big = size * 4
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    img.paste(gradient(big, *colors), (0, 0), shield_mask(big))
    # subtle highlight on the left half
    hl = Image.new("RGBA", (big, big), (255, 255, 255, 0))
    hd = ImageDraw.Draw(hl)
    hd.polygon([(0.5 * big, 0.04 * big), (0.12 * big, 0.16 * big), (0.12 * big, 0.46 * big), (0.20 * big, 0.66 * big),
                (0.34 * big, 0.82 * big), (0.5 * big, 0.95 * big)], fill=(255, 255, 255, 28))
    img = Image.alpha_composite(img, Image.composite(hl, Image.new("RGBA", (big, big), (0, 0, 0, 0)), shield_mask(big)))
    d = ImageDraw.Draw(img)
    f = font(int(big * 0.58))
    text = "n"
    bb = d.textbbox((0, 0), text, font=f)
    w, h = bb[2] - bb[0], bb[3] - bb[1]
    d.text(((big - w) / 2 - bb[0], big * 0.46 - h / 2 - bb[1]), text, font=f, fill=(255, 255, 255, 255))
    return img.resize((size, size), Image.LANCZOS)


def main():
    base = logo(512)
    base.save(os.path.join(HERE, "nav.png"))
    base.save(os.path.join(HERE, "nav.ico"), sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48),
                                                    (64, 64), (128, 128), (256, 256)])
    for name, cols in STATE.items():
        logo(128, cols).save(os.path.join(HERE, "nav-%s.png" % name))
    print("icons written to", HERE)


if __name__ == "__main__":
    main()
