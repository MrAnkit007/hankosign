#!/usr/bin/env python3
"""Generate Phase 5 fill-mode fixture PDFs into tests/fixtures/.

Hand-written PDF operators (reportlab is not installed; no new pip
installs). Fictional data only, generic titles. A4 595x842pt, helpers
use top-left origin points like fill.js items.

  python3 tests/make_fill_fixtures.py
"""
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
W, H = 595.28, 841.89


def esc(t):
    return t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class Page:
    def __init__(self, rotate=0):
        self.ops = []
        self.rotate = rotate

    def text(self, x, y, s, size=11, bold=False):
        font = "F2" if bold else "F1"
        self.ops.append(
            f"BT /{font} {size} Tf 0 0 0 rg {x:.1f} {H - y:.1f} Td ({esc(s)}) Tj ET")

    def line(self, x, y, x1, width=0.8, dotted=False):
        dash = "[2 2] 0 d " if dotted else "[] 0 d "
        self.ops.append(
            f"{dash}{width} w 0 0 0 RG {x:.1f} {H - y:.1f} m {x1:.1f} {H - y:.1f} l S")

    def rect(self, x, y, w, h, width=0.8):
        self.ops.append(
            f"[] 0 d {width} w 0 0 0 RG {x:.1f} {H - y - h:.1f} {w:.1f} {h:.1f} re S")

    def comb(self, x, y, cell_w, cell_h, groups, gap=14):
        """Letter boxes; groups = [2,2,4] style. Returns end x."""
        cx = x
        for gi, n in enumerate(groups):
            if gi:
                cx += gap
            for _ in range(n):
                self.rect(cx, y, cell_w, cell_h)
                cx += cell_w
        return cx

    def tick(self, x, y, label):
        self.rect(x, y, 14, 14)
        self.text(x + 20, y + 11, label, 10.5)

    def stream(self):
        return "\n".join(self.ops).encode("latin-1")


def build(path, pages, fields=None):
    """fields: [(name, page_index, x, y_top, w, h, value)] AcroForm text fields."""
    objects = []  # (num, bytes)

    def add(body):
        objects.append(body)
        return len(objects)  # 1-based object number

    # Reserve: 1 catalog, 2 pages, 3 font F1, 4 font F2, then per page
    # page+content, then field objects.
    page_nums = []
    content_nums = []
    n = 5
    for _ in pages:
        page_nums.append(n); content_nums.append(n + 1); n += 2
    field_nums = []
    if fields:
        for _ in fields:
            field_nums.append(n); n += 1

    kids = " ".join(f"{p} 0 R" for p in page_nums)
    acro = ""
    if fields:
        fl = " ".join(f"{f} 0 R" for f in field_nums)
        acro = f" /AcroForm << /Fields [{fl}] /DA (/F1 11 Tf 0 g) " \
               f"/DR << /Font << /F1 3 0 R /F2 4 0 R >> >> >>"
    add(f"<< /Type /Catalog /Pages 2 0 R{acro} >>".encode())
    add(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

    annots_by_page = {}
    if fields:
        for (name, pi, x, y, w, h, val), fnum in zip(fields, field_nums):
            annots_by_page.setdefault(pi, []).append(fnum)

    for i, page in enumerate(pages):
        annots = ""
        if i in annots_by_page:
            refs = " ".join(f"{f} 0 R" for f in annots_by_page[i])
            annots = f" /Annots [{refs}]"
        rot = f" /Rotate {page.rotate}" if page.rotate else ""
        add((f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W} {H}]{rot} "
             f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
             f"/Contents {content_nums[i]} 0 R{annots} >>").encode())
        data = page.stream()
        add(b"<< /Length %d >>\nstream\n" % len(data) + data + b"\nendstream")

    if fields:
        for (name, pi, x, y, w, h, val) in fields:
            rect = f"[{x:.1f} {H - y - h:.1f} {x + w:.1f} {H - y:.1f}]"
            add((f"<< /Type /Annot /Subtype /Widget /FT /Tx /T ({esc(name)}) "
                 f"/V ({esc(val)}) /DA (/F1 11 Tf 0 g) /Rect {rect} "
                 f"/P {page_nums[pi]} 0 R /F 4 >>").encode())

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    with open(path, "wb") as fh:
        fh.write(out)
    return len(out)


def application_form():
    p = Page()
    p.text(48, 64, "Application form", 18, bold=True)
    p.text(48, 84, "Please complete in block letters. Fictional sample form.", 10)
    p.rect(452, 48, 95, 118)                       # photo box
    p.text(462, 110, "Photo", 10)
    p.text(48, 122, "Full name", 11, bold=True)
    p.comb(48, 130, 18, 22, [20])                  # name letter boxes
    p.text(48, 182, "Date of birth (DD / MM / YYYY)", 11, bold=True)
    p.comb(48, 190, 18, 22, [2, 2, 4])             # DOB date groups
    p.text(48, 242, "Mobile", 11, bold=True)
    p.line(120, 242, 320)
    p.text(48, 272, "Email", 11, bold=True)
    p.line(120, 272, 430)
    p.text(48, 306, "Home address", 11, bold=True)
    p.line(48, 330, 547)
    p.line(48, 362, 547, dotted=True)
    p.text(48, 396, "Suburb", 11, bold=True); p.line(120, 396, 300)
    p.text(320, 396, "Postcode", 11, bold=True); p.comb(392, 378, 18, 22, [4])
    p.text(48, 440, "Employment type", 11, bold=True)
    p.tick(48, 452, "Full-time"); p.tick(180, 452, "Part-time"); p.tick(312, 452, "Casual")
    p.text(48, 502, "Available weekends?", 11, bold=True)
    p.tick(48, 514, "Yes"); p.tick(140, 514, "No")
    p.text(48, 562, "Emergency contact name", 11, bold=True)
    p.line(48, 586, 320)
    p.text(48, 620, "Signature", 11, bold=True)
    p.rect(48, 628, 260, 70)                       # signature box
    p.text(340, 620, "Date", 11, bold=True)
    p.comb(340, 628, 18, 22, [2, 2, 4])
    p2 = Page()
    p2.text(48, 64, "Application form - page 2", 15, bold=True)
    p2.text(48, 104, "Bank account name", 11, bold=True); p2.line(48, 128, 430)
    p2.text(48, 162, "BSB", 11, bold=True); p2.comb(100, 144, 18, 22, [3, 3], gap=10)
    p2.text(48, 202, "Account number", 11, bold=True); p2.comb(48, 210, 18, 22, [9])
    p2.text(48, 266, "Super fund name", 11, bold=True); p2.line(48, 290, 430)
    p2.text(48, 330, "Anything else we should know?", 11, bold=True)
    p2.rect(48, 340, 499, 110)
    return [p, p2], None


def registration_form():
    p = Page()
    p.text(48, 64, "Registration form", 18, bold=True)
    p.text(48, 84, "Fictional sample form for testing only.", 10)
    p.text(48, 122, "Full name", 11, bold=True)
    p.comb(48, 130, 18, 22, [20])
    p.text(48, 182, "Date of birth (DD / MM / YYYY)", 11, bold=True)
    p.comb(48, 190, 18, 22, [2, 2, 4])
    p.text(48, 242, "Reference number", 11, bold=True)
    p.comb(48, 250, 18, 22, [9])
    p.text(48, 306, "Address", 11, bold=True)
    p.line(48, 330, 547); p.line(48, 362, 547)
    p.text(48, 396, "Phone", 11, bold=True); p.line(120, 396, 320)
    p.text(48, 436, "Categories requested", 11, bold=True)
    p.tick(48, 448, "Standard"); p.tick(220, 448, "Priority")
    p.tick(48, 476, "Delivery"); p.tick(220, 476, "Follow-up")
    p.text(48, 528, "Notes and preferences", 11, bold=True)
    p.rect(48, 538, 499, 100)
    p.text(48, 674, "Signature", 11, bold=True)
    p.rect(48, 682, 260, 64)
    p.text(340, 674, "Date", 11, bold=True)
    p.comb(340, 682, 18, 22, [2, 2, 4])
    return [p], None


def letterbox_form():
    p = Page()
    p.text(48, 64, "Application form", 18, bold=True)
    p.text(48, 84, "Use one block capital per box.", 10)
    labels = [("Surname", [16]), ("Given names", [16]),
              ("Date of birth (DD / MM / YYYY)", [2, 2, 4]),
              ("Mobile number", [10]), ("PIN code", [6])]
    y = 130
    for label, groups in labels:
        p.text(48, y, label, 11, bold=True)
        p.comb(48, y + 8, 18, 22, groups)
        y += 64
    p.text(48, y, "Account type", 11, bold=True)
    p.tick(48, y + 12, "Savings"); p.tick(180, y + 12, "Current")
    p.text(48, y + 64, "Signature", 11, bold=True)
    p.rect(48, y + 72, 260, 70)
    return [p], None


def table_form():
    p = Page()
    p.text(48, 64, "Weekly timesheet", 18, bold=True)
    cols = [48, 168, 268, 368, 468, 547]
    heads = ["Day", "Start", "Finish", "Break", "Hours"]
    y = 110
    for i, htxt in enumerate(heads):
        p.rect(cols[i], y, cols[i + 1] - cols[i], 26)
        p.text(cols[i] + 6, y + 17, htxt, 10.5, bold=True)
    days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
    for r, day in enumerate(days):
        ry = y + 26 + r * 34
        for i in range(5):
            p.rect(cols[i], ry, cols[i + 1] - cols[i], 34)
        p.text(cols[0] + 6, ry + 21, day, 10.5)
    p.text(48, 340, "Notes", 11, bold=True)
    p.line(48, 364, 547, dotted=True)
    p.text(48, 404, "Worker signature", 11, bold=True)
    p.rect(48, 412, 260, 64)
    p.text(340, 404, "Date", 11, bold=True)
    p.comb(340, 412, 18, 22, [2, 2, 4])
    return [p], None


def rotated_form():
    p = Page(rotate=90)
    p.text(48, 64, "Rotated form", 18, bold=True)
    p.text(48, 84, "This page carries /Rotate 90.", 10)
    p.text(48, 130, "Full name", 11, bold=True)
    p.comb(48, 138, 18, 22, [16])
    p.text(48, 196, "Date (DD / MM / YYYY)", 11, bold=True)
    p.comb(48, 204, 18, 22, [2, 2, 4])
    p.tick(48, 258, "I agree")
    p.text(48, 306, "Signature", 11, bold=True)
    p.rect(48, 314, 260, 70)
    return [p], None


def acroform_form():
    """Bonus fixture: real AcroForm text fields (one pre-filled)."""
    p = Page()
    p.text(48, 64, "Digital form", 18, bold=True)
    p.text(48, 84, "This PDF has its own form fields.", 10)
    p.text(48, 130, "Full name", 11, bold=True); p.rect(48, 138, 320, 26)
    p.text(48, 196, "Email", 11, bold=True); p.rect(48, 204, 320, 26)
    p.text(48, 262, "City", 11, bold=True); p.rect(48, 270, 200, 26)
    fields = [("full_name", 0, 50, 140, 316, 22, ""),
              ("email", 0, 50, 206, 316, 22, "sample@example.com"),
              ("city", 0, 50, 272, 196, 22, "")]
    return [p], fields


def main():
    os.makedirs(OUT, exist_ok=True)
    jobs = [("application-form.pdf", application_form),
            ("registration-form.pdf", registration_form),
            ("letterbox-form.pdf", letterbox_form),
            ("table-form.pdf", table_form),
            ("rotated-form.pdf", rotated_form),
            ("acroform-form.pdf", acroform_form)]
    for name, fn in jobs:
        pages, fields = fn()
        size = build(os.path.join(OUT, name), pages, fields)
        print(f"{name}: {len(pages)} page(s), {size} bytes")


if __name__ == "__main__":
    main()
