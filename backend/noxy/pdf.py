"""A small PDF writer for table reports. Standard library only.

Uses the built-in Courier fonts (no embedding: every PDF reader has them), so every character is 0.6 em wide and
table layout is plain arithmetic. Text is reduced to Latin-1 (anything else becomes '?') and escaped; callers pass
text through util.safe_text first, so control and bidi characters never reach the file.
"""
import zlib

from . import util

PAGE_W, PAGE_H = 841.89, 595.28                 # A4 landscape, points
MARGIN = 36
CHAR_W = 0.6                                    # Courier: 600/1000 em
SEV_RGB = {"high": (0.85, 0.2, 0.18), "medium": (0.85, 0.6, 0.1), "info": (0.35, 0.55, 0.8), "ok": (0.3, 0.65, 0.35)}
MAX_CELL_LINES = 8


def _latin1(s):
    return str(s).encode("latin-1", "replace").decode("latin-1")


def _esc(s):
    return _latin1(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def wrap(text, width):
    """Hard-wrap text to `width` characters: words where possible, long tokens (URLs, hashes) split anywhere."""
    width = max(1, int(width))
    out = []
    for para in str(text if text is not None else "").split("\n"):
        line = ""
        for word in para.split(" "):
            while len(word) > width:
                room = width - len(line) - (1 if line else 0)
                if room < 4:
                    out.append(line)
                    line, room = "", width
                out.append((line + " " if line else "") + word[:room])
                line, word = "", word[room:]
            if not line:
                line = word
            elif len(line) + 1 + len(word) <= width:
                line += " " + word
            else:
                out.append(line)
                line = word
        out.append(line)
    return out or [""]


class Doc:
    """Pages of drawing operations. Call text/rule/table/heading, then render() for the PDF bytes."""

    def __init__(self, title, footer=""):
        self.title = util.safe_text(title, 200)
        self.footer = util.safe_text(footer, 200)
        self.pages = []
        self.y = 0
        self.new_page()

    # ---------------------------------------------------------------- primitives
    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = PAGE_H - MARGIN

    def room(self, h):
        if self.y - h < MARGIN + 18:
            self.new_page()
            return True
        return False

    def _text(self, x, y, s, size=7, bold=False, rgb=None):
        color = "%.3f %.3f %.3f rg " % rgb if rgb else "0 0 0 rg "
        self.ops.append(f"BT {color}/{'F2' if bold else 'F1'} {size} Tf {x:.2f} {y:.2f} Td ({_esc(s)}) Tj ET")

    def _rect(self, x, y, w, h, rgb):
        self.ops.append("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (*rgb, x, y, w, h))

    def _line(self, x1, y1, x2, y2, gray=0.75):
        self.ops.append(f"{gray} G 0.4 w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    # ---------------------------------------------------------------- blocks
    def heading(self, s, size=13):
        self.room(size * 2.4)
        self.y -= size * 1.6
        self._text(MARGIN, self.y, util.safe_text(s, 160), size, bold=True)
        self.y -= size * 0.6

    def text(self, s, size=8, bold=False, rgb=None, gap=2):
        width = (PAGE_W - 2 * MARGIN) / (size * CHAR_W)
        for line in wrap(util.safe_text(s, 20000), width):
            self.room(size + gap)
            self.y -= size + gap
            self._text(MARGIN, self.y, line, size, bold, rgb)

    def space(self, h=6):
        self.y -= h

    def pairs(self, rows, size=8):
        """Label / value lines."""
        lw = max((len(k) for k, _ in rows), default=0) + 2
        width = (PAGE_W - 2 * MARGIN) / (size * CHAR_W) - lw
        for k, v in rows:
            lines = wrap(util.safe_text(v, 4000), width)
            for i, line in enumerate(lines):
                self.room(size + 2)
                self.y -= size + 2
                if i == 0:
                    self._text(MARGIN, self.y, k, size, bold=True)
                self._text(MARGIN + lw * size * CHAR_W, self.y, line, size)

    def table(self, columns, rows, size=6.5, sev_key=None):
        """columns: [(label, width_weight)]; rows: [[cell, ...]] (already text). sev_key: index of a severity cell
        drawn as a coloured edge, or a function row -> severity."""
        usable = PAGE_W - 2 * MARGIN - 6
        total = sum(w for _, w in columns) or 1
        cw = [usable * w / total for _, w in columns]
        chars = [max(3, int((w - 4) / (size * CHAR_W))) for w in cw]
        lh = size + 1.6

        def header():
            h = lh + 4
            self.room(h + lh)
            self._rect(MARGIN, self.y - h, usable + 6, h, (0.9, 0.9, 0.9))
            x = MARGIN + 6
            for (label, _), w in zip(columns, cw):
                self._text(x + 2, self.y - h + 3.5, label[: int((w - 4) / (size * CHAR_W))], size, bold=True)
                x += w
            self.y -= h

        header()
        for i, row in enumerate(rows):
            cells = []
            for c, n in zip(row, chars):
                lines = wrap(util.safe_text(c, 6000), n)
                if len(lines) > MAX_CELL_LINES:
                    lines = lines[:MAX_CELL_LINES - 1] + [lines[MAX_CELL_LINES - 1][: max(0, n - 4)] + " ..."]
                cells.append(lines)
            h = max(len(c) for c in cells) * lh + 3
            if self.room(h):
                header()
            if i % 2:
                self._rect(MARGIN, self.y - h, usable + 6, h, (0.965, 0.965, 0.965))
            sev = sev_key(row) if callable(sev_key) else (row[sev_key] if sev_key is not None else None)
            if sev in SEV_RGB and sev != "info":
                self._rect(MARGIN, self.y - h, 2.5, h, SEV_RGB[sev])
            x = MARGIN + 6
            for lines, w in zip(cells, cw):
                for j, line in enumerate(lines):
                    self._text(x + 2, self.y - (j + 1) * lh + 0.5, line, size)
                x += w
            self.y -= h
            self._line(MARGIN, self.y, MARGIN + usable + 6, self.y, 0.88)
        if not rows:
            self.text("(none)", size, rgb=(0.45, 0.45, 0.45))

    # ---------------------------------------------------------------- output
    def render(self):
        n = len(self.pages)
        objs = []                                     # object bodies; object k is objs[k - 1]

        def add(body):
            objs.append(body)
            return len(objs)
        catalog = add(b"")
        pages = add(b"")
        f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>")
        kids = []
        for i, ops in enumerate(self.pages, 1):
            foot = list(ops)
            label = f"{self.footer}    page {i} of {n}".strip()
            foot.append(f"BT 0.45 0.45 0.45 rg /F1 6.5 Tf {MARGIN:.2f} {MARGIN - 14:.2f} Td ({_esc(label)}) Tj ET")
            data = zlib.compress("\n".join(foot).encode("latin-1", "replace"), 6)
            stream = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            kids.append(add(("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 %d 0 R "
                             "/F2 %d 0 R >> >> /Contents %d 0 R >>" % (pages, PAGE_W, PAGE_H, f1, f2, stream)).encode()))
        objs[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages
        objs[pages - 1] = ("<< /Type /Pages /Kids [%s] /Count %d >>" % (" ".join(f"{k} 0 R" for k in kids), n)).encode()
        info = add(("<< /Title (%s) /Producer (noxy) /CreationDate (D:%s) >>"
                    % (_esc(self.title), util.utcnow().strftime("%Y%m%d%H%M%SZ"))).encode("latin-1", "replace"))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for k, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % k + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, catalog, info, xref)
        return bytes(out)
