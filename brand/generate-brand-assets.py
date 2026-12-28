#!/usr/bin/env python3
"""Generate HankoSign brand assets: SVG variations + PNG/ICO exports + preview sheets.
Geometry matches the in-app seal (index.php seal_svg): vermillion rounded-square
stamp, white H whose crossbar sweeps up like a signature flourish."""
import math, os
from PIL import Image, ImageDraw, ImageFont

REPO = os.path.expanduser('~/workspace/hankosign-repo')
BRAND = os.path.join(REPO, 'brand')
SHOTS = os.path.expanduser('~/workspace/hankosign-restyle-shots')
os.makedirs(BRAND, exist_ok=True); os.makedirs(SHOTS, exist_ok=True)

VERM = '#C82027'; VERM_DARK_BG = '#F0564F'; SLATE = '#16283F'; WHITE = '#FFFFFF'
FONT_STACK = "Inter, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"

def mark_group(fill=VERM, stroke=WHITE, scale=1.0, dx=0, dy=0, sw=48, sw2=42):
    return (f'<g transform="translate({dx} {dy}) scale({scale})">'
            f'<rect x="36" y="36" width="440" height="440" rx="110" fill="{fill}"/>'
            f'<g fill="none" stroke="{stroke}" stroke-linecap="round">'
            f'<path d="M170 140 V372" stroke-width="{sw}"/>'
            f'<path d="M342 140 V372" stroke-width="{sw}"/>'
            f'<path d="M170 278 C240 314 312 300 394 202" stroke-width="{sw2}"/></g></g>')

def svg(w, h, body, label):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" aria-label="{label}">\n'
            f'  <title>{label}</title>\n  {body}\n</svg>\n')

# Wordmark metrics: measure with DejaVu Bold as a stand-in for the system stack,
# add headroom so Inter/Segoe/Roboto never clip.
font = ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf', 150)
tw = font.getlength('HankoSign')
TEXT_X, TEXT_Y, FS = 560, 318, 150
LOCK_W = int(TEXT_X + tw + 90)
def lockup(c1, c2, fill=VERM, stroke=WHITE):
    return svg(LOCK_W, 512,
        mark_group(fill, stroke) +
        f'<text x="{TEXT_X}" y="{TEXT_Y}" font-family="{FONT_STACK}" font-size="{FS}" '
        f'font-weight="700" letter-spacing="-3"><tspan fill="{c1}">Hanko</tspan>'
        f'<tspan fill="{c2}">Sign</tspan></text>', 'HankoSign')

files = {
 'logo-primary-light.svg': lockup(SLATE, VERM),
 'logo-primary-dark.svg':  lockup(WHITE, VERM_DARK_BG),
 'logo-mono-black.svg':    lockup('#111111', '#111111', fill='#111111', stroke=WHITE),
 'logo-mono-white.svg':    lockup(WHITE, WHITE, fill=WHITE, stroke='#111111'),
 'logo-mark.svg': svg(512, 512, mark_group(), 'HankoSign mark'),
 # Favicon: simplified, thicker strokes, tighter inset so it reads at 16px.
 'favicon.svg': svg(512, 512,
    '<rect x="16" y="16" width="480" height="480" rx="104" fill="%s"/>'
    '<g fill="none" stroke="#FFFFFF" stroke-linecap="round">'
    '<path d="M162 128 V384" stroke-width="64"/>'
    '<path d="M350 128 V384" stroke-width="64"/>'
    '<path d="M162 282 C240 322 318 306 402 196" stroke-width="56"/></g>' % VERM,
    'HankoSign'),
 # Completion stamp: rotated seal with carved inner ring, slight ink opacity.
 'seal-stamp.svg': svg(512, 512,
    '<g transform="rotate(-4 256 256)" opacity="0.94">'
    '<rect x="36" y="36" width="440" height="440" rx="110" fill="%s"/>'
    '<rect x="66" y="66" width="380" height="380" rx="86" fill="none" stroke="#FFFFFF" stroke-width="10" opacity="0.85"/>'
    '<g fill="none" stroke="#FFFFFF" stroke-linecap="round">'
    '<path d="M176 150 V362" stroke-width="44"/>'
    '<path d="M336 150 V362" stroke-width="44"/>'
    '<path d="M176 276 C242 310 308 296 386 204" stroke-width="38"/></g></g>' % VERM,
    'HankoSign seal'),
 # Stacked lockup (bonus, for square placements / social avatar).
 'logo-stacked-light.svg': svg(760, 820, mark_group(dx=124) +
    f'<text x="380" y="700" text-anchor="middle" font-family="{FONT_STACK}" font-size="118" '
    f'font-weight="700" letter-spacing="-2"><tspan fill="{SLATE}">Hanko</tspan>'
    f'<tspan fill="{VERM}">Sign</tspan></text>', 'HankoSign'),
 'logo-stacked-dark.svg': svg(760, 820, mark_group(dx=124) +
    f'<text x="380" y="700" text-anchor="middle" font-family="{FONT_STACK}" font-size="118" '
    f'font-weight="700" letter-spacing="-2"><tspan fill="{WHITE}">Hanko</tspan>'
    f'<tspan fill="{VERM_DARK_BG}">Sign</tspan></text>', 'HankoSign'),
}
for name, content in files.items():
    open(os.path.join(BRAND, name), 'w').write(content)
print('SVGs:', ', '.join(sorted(files)), '| lockup width', LOCK_W)

# ---------- Raster rendering with PIL (same geometry, supersampled) ----------
def bez(p0, p1, p2, p3, n=60):
    pts = []
    for i in range(n + 1):
        t = i / n; u = 1 - t
        pts.append((u**3*p0[0] + 3*u*u*t*p1[0] + 3*u*t*t*p2[0] + t**3*p3[0],
                    u**3*p0[1] + 3*u*u*t*p1[1] + 3*u*t*t*p2[1] + t**3*p3[1]))
    return pts

def draw_mark(img, x, y, size, fill, stroke, favicon=False, ring=False):
    """Draw the seal mark into img at (x,y) with given pixel size (512-space scaled)."""
    s = size / 512.0
    d = ImageDraw.Draw(img)
    inset = 16 if favicon else 36
    d.rounded_rectangle([x+inset*s, y+inset*s, x+(512-inset)*s, y+(512-inset)*s],
                        radius=(104 if favicon else 110)*s, fill=fill)
    if ring:
        d.rounded_rectangle([x+66*s, y+66*s, x+446*s, y+446*s], radius=86*s,
                            outline=stroke, width=max(1, round(10*s)))
    sw = (64 if favicon else 48) * s; sw2 = (56 if favicon else 42) * s
    lx, rx = (162, 350) if favicon else (170, 342)
    top, bot = (128, 384) if favicon else (140, 372)
    for cx in (lx, rx):
        d.line([x+cx*s, y+top*s, x+cx*s, y+bot*s], fill=stroke, width=max(1, round(sw)))
        for cy in (top, bot):
            r = sw/2; d.ellipse([x+cx*s-r, y+cy*s-r, x+cx*s+r, y+cy*s+r], fill=stroke)
    pts = bez((lx, 282 if favicon else 278), (240, 322 if favicon else 314),
              (318 if favicon else 312, 306 if favicon else 300),
              (402 if favicon else 394, 196 if favicon else 202))
    r = sw2/2
    for px, py in pts:
        d.ellipse([x+px*s-r, y+py*s-r, x+px*s+r, y+py*s+r], fill=stroke)

def render_mark(size, fill=VERM, stroke=WHITE, favicon=False, ring=False, rotate=0, bg=None):
    SS = 4
    img = Image.new('RGBA', (size*SS, size*SS), bg or (0, 0, 0, 0))
    draw_mark(img, 0, 0, size*SS, fill, stroke, favicon, ring)
    if rotate:
        img = img.rotate(rotate, resample=Image.BICUBIC, expand=False)
    return img.resize((size, size), Image.LANCZOS)

def render_lockup(height, c1, c2, fill=VERM, stroke=WHITE, bg=None):
    SS = 3
    f = ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf', int(150*SS*height/512))
    scale = height/512.0
    w = int(LOCK_W*scale)
    img = Image.new('RGBA', (w*SS, height*SS), bg or (0, 0, 0, 0))
    draw_mark(img, 0, 0, height*SS, fill, stroke)
    d = ImageDraw.Draw(img)
    tx, ty = TEXT_X*scale*SS, TEXT_Y*scale*SS
    d.text((tx, ty), 'Hanko', font=f, fill=c1, anchor='ls')
    d.text((tx + f.getlength('Hanko'), ty), 'Sign', font=f, fill=c2, anchor='ls')
    return img.resize((w, height), Image.LANCZOS)

# PNG/ICO exports
for sz in (16, 32, 180, 512):
    render_mark(sz, favicon=True).save(os.path.join(BRAND, f'icon-{sz}.png'))
render_mark(512, favicon=True).save(os.path.join(BRAND, 'favicon.ico'),
                                    sizes=[(16, 16), (32, 32), (48, 48)])
render_lockup(256, SLATE, VERM).save(os.path.join(BRAND, 'logo-primary-light.png'))
render_lockup(256, WHITE, VERM_DARK_BG).save(os.path.join(BRAND, 'logo-primary-dark.png'))
render_mark(512, ring=True, rotate=4).save(os.path.join(BRAND, 'seal-stamp.png'))
print('PNG/ICO exports done')

# ---------- Preview sheets ----------
def label(d, xy, text, fill):
    d.text(xy, text, font=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', 26), fill=fill)

# Sheet 1: variations on light / dark / vermillion
W, H = 1500, 1180
sheet = Image.new('RGB', (W, H), '#F6F8FA'); d = ImageDraw.Draw(sheet)
d.rectangle([0, 0, W, 400], fill='#FFFFFF')
d.rectangle([0, 400, W, 800], fill='#0E141D')
d.rectangle([0, 800, W, H], fill=VERM)
lk = render_lockup(150, SLATE, VERM); sheet.paste(lk, (70, 60), lk)
label(d, (70, 240), 'Primary lockup — light', '#50617A')
mk = render_mark(150); sheet.paste(mk, (70, 430), mk)
lkd = render_lockup(150, WHITE, VERM_DARK_BG); sheet.paste(lkd, (300, 430), lkd)
label(d, (70, 620), 'Mark + primary lockup — dark', '#A7B4C4')
d.rounded_rectangle([50, 830, 780, 1010], radius=16, fill='#FFFFFF')
mb = render_lockup(120, '#111111', '#111111', fill='#111111'); sheet.paste(mb, (70, 860), mb)
# mono-white needs dark chip on vermillion row right side; place on slate chip
d.rounded_rectangle([820, 830, 1440, 1010], radius=16, fill='#16283F')
mw = render_lockup(120, WHITE, WHITE, fill=WHITE, stroke='#111111'); sheet.paste(mw, (850, 860), mw)
label(d, (70, 1030), 'Mono black on white / mono white on slate (vermillion ground)', WHITE)
stamp = render_mark(170, ring=True, rotate=4); sheet.paste(stamp, (1150, 90), stamp)
label(d, (1150, 280), 'Seal stamp', '#50617A')
sheet.save(os.path.join(SHOTS, 'brand-variations.png'))

# Sheet 2: small sizes + header mock
W2, H2 = 1500, 760
s2 = Image.new('RGB', (W2, H2), '#FFFFFF'); d2 = ImageDraw.Draw(s2)
x = 70
for sz in (16, 32, 48, 64, 96, 128):
    ic = render_mark(sz, favicon=True); s2.paste(ic, (x, 90), ic)
    label(d2, (x, 90 + sz + 14), f'{sz}px', '#50617A'); x += sz + 70
label(d2, (70, 40), 'Favicon / app icon at real sizes', '#16283F')
# header mock light + dark
for i, (bg, fg, c2) in enumerate([('#FFFFFF', SLATE, VERM), ('#151E2A', WHITE, VERM_DARK_BG)]):
    y = 360 + i*170
    d2.rectangle([0, y, W2, y+110], fill=bg)
    d2.line([0, y+110, W2, y+110], fill='#DFE6EE' if i == 0 else '#26354A', width=2)
    m = render_mark(56); s2.paste(m, (70, y+27), m)
    f = ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf', 40)
    d2.text((145, y+55), 'Hanko', font=f, fill=fg, anchor='lm')
    d2.text((145 + f.getlength('Hanko'), y+55), 'Sign', font=f, fill=c2, anchor='lm')
    label(d2, (1050, y+42), 'header — ' + ('light' if i == 0 else 'dark'), '#50617A' if i == 0 else '#A7B4C4')
s2.save(os.path.join(SHOTS, 'brand-small-sizes-header.png'))
print('previews done')
