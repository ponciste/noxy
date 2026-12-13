"""0.14.0: icon buttons. Every trash icon asks first; every icon-only button has words; every icon exists."""
import re
import unittest

from base import ROOT

JS = ROOT / "frontend" / "assets" / "js"


def sources():
    return {p.name: p.read_text() for p in JS.glob("*.js")}


class IconTests(unittest.TestCase):
    def test_every_trash_icon_asks_first(self):
        for name, src in sources().items():
            for m in re.finditer(r'\bi?t?btn\("trash"', src):
                line = src[m.start():src.find("\n", m.start())]
                if name == "ui.js" and "confirmDelete(" in line:
                    continue                                          # trashBtn itself: always confirms
                fn = re.findall(r"function (\w+)\(", src[:m.start()])
                if fn and fn[-1] in ("deleteSession", "deleteCases") and ', go,' in line:
                    continue                                          # the button inside the typed confirmation
                if name == "ui.js" and fn and fn[-1] == "confirmDelete":
                    continue                                          # the button inside the typed confirmation
                self.assertTrue("deleteSession(" in line or "deleteCases(" in line,
                                f"{name}: a trash icon without a confirmation: {line.strip()[:120]}")
            for m in re.finditer(r"trashBtn\(", src):
                if "export function trashBtn" in src[max(0, m.start() - 16):m.end()]:
                    continue
                args = src[m.end():m.end() + 300]
                self.assertRegex(args, r'^\s*"[^"]+",\s*[`"]', f"{name}: trashBtn needs a label and a question")

    def test_icon_only_buttons_have_words(self):
        for name, src in sources().items():
            for m in re.finditer(r'\bibtn\(\s*(?:"(\w+)"|[^,]+),\s*([^,]+),', src):
                label = m.group(2).strip()
                if "export function ibtn" in src[max(0, m.start() - 16):m.end()]:
                    continue
                self.assertTrue(label.startswith(('"', "`")) or "?" in label or label.isidentifier(),
                                f"{name}: ibtn without a label: {src[m.start():m.start() + 80]}")
                if label.startswith('"'):
                    self.assertGreater(len(label.strip('"')), 2, f"{name}: label too short: {label}")

    def test_icons_used_exist(self):
        ui = (JS / "ui.js").read_text()
        block = ui[ui.index("const ICONS = {"):ui.index("};", ui.index("const ICONS = {"))]
        known = set(re.findall(r"^\s*(\w+):", block, re.M))
        for name, src in sources().items():
            for used in re.findall(r'\b(?:icon|ibtn|itbtn)\("(\w+)"', src):
                self.assertIn(used, known, f"{name}: unknown icon {used}")

    def test_no_icon_font_or_external_icons(self):
        html = (ROOT / "frontend" / "index.html").read_text()
        self.assertEqual(re.findall(r'(?:href|src)="(?!/assets/)[^"]*"', html), [], "nothing loads from outside noxy")
        for src in sources().values():
            self.assertNotIn("http://", src.replace("http://www.w3.org/2000/svg", ""))

    def test_on_off_is_always_a_switch(self):
        for name, src in sources().items():
            self.assertNotRegex(src, r'\[\s*true,\s*"on"\s*\]', f"{name}: an on/off pair of buttons: use toggle()")
            self.assertNotRegex(src, r'\[\s*0,\s*"off"\s*\]', f"{name}: an off option in a choice: use toggle()")
        ui = (JS / "ui.js").read_text()
        body = ui[ui.index("export function toggle("):ui.index("export function info(")]
        self.assertIn('role: "switch"', body)
        self.assertIn('"aria-checked"', body)

    def test_dates_use_the_one_format(self):
        """0.15.0: every date in the UI goes through fmtD/fmt/fmtS ("Oct 3", "Oct 3, 12:20"); no ISO dates."""
        for name, src in sources().items():
            self.assertNotIn("toISOString", src, f"{name}: format dates with fmtD/fmt/fmtS")

    def test_two_way_choices_are_switches(self):
        """0.15.0: a two-way choice with a default is a toggle; three or more is a dropdown. No joined-button selectors."""
        for name, src in sources().items():
            self.assertNotIn("seg(", src, f"{name}: use toggle() or dropdown()")

    def test_less_is_more_stays(self):
        """0.15.1: things the owner had removed must not come back."""
        src = sources()
        views, ui, main, intel = src["views.js"], src["ui.js"], src["main.js"], src["intel.js"]
        self.assertNotIn("export function bar(", ui, "no glyph bars: say the number")
        self.assertNotIn("VERDICT_PILL", views, "the case header carries no verdict: the findings speak")
        self.assertNotIn("density", views + main, "no compact setting")
        self.assertNotIn("liveEvery", views + main, "no live interval setting: the header dot pauses")
        self.assertNotIn("row${", ui, "no row counts under tables: the panel title has the count")
        self.assertNotIn('"case ", h("span"', main, "the case name is not repeated in the status line")
        self.assertNotIn("this minute", intel, "the per-minute budget is not shown")
        self.assertNotIn("VPILL[x.result", intel, "no verdict column next to the coloured shield")

    def test_lists_line_up(self):
        """0.15.3: shields before values, no hunting queries, "analyzed" with a filter, no lookup box in the queue."""
        src = sources()
        allsrc = "".join(src.values())
        self.assertNotIn("huntBlock", allsrc, "hunting queries were removed")
        self.assertRegex(src["intel.js"], r"withIcon = \(content, kind, value\) => h\(\"span\", \{ class: \"ti-cell\" \}, pinBtn\(kind, value\),\s*tiIcon", "pin, then shield, then the value")
        self.assertIn('"analyzed"', src["intel.js"])
        self.assertNotIn('"this case"', src["intel.js"])
        self.assertNotIn('" out   "', src["views.js"], "bytes have a header, not words on every row")

    def test_owner_choices_0_16(self):
        """0.16.0: one search placeholder, full dates in lists, cases list actions as icons, no process connections panel."""
        src = sources()
        allsrc = "".join(src.values())
        for name, text in src.items():
            for m in re.finditer(r'placeholder: "(filter[^"]*)"', text):
                self.fail(f"{name}: filter boxes say search...: {m.group(1)}")
        self.assertNotIn("setDay", allsrc, "lists show the date on every row")
        self.assertNotIn('"delete all"', src["views.js"], "the cases list deletes the ticked cases")
        self.assertNotIn('itbtn("plus", "new case", () => newSessionModal(ctx), { cls: "primary" }), ibtn("download"', src["views.js"])
        self.assertNotIn("exec.conns", src["views.js"], "connections live in the network section")
        self.assertNotIn('sicon("ip"', src["views.js"], "addresses are in the panels, not behind icons")

    def test_owner_choices_0_16_1(self):
        """0.16.1: clear time names, one count name, shields on panel values (no threat intel blocks), days that line up."""
        src = sources()
        views, intel, ui = src["views.js"], src["intel.js"], src["ui.js"]
        self.assertNotRegex(views, r'label: "(first|last|seen|queries|handshakes|requests|what|by)", render', "column names: time (first), count, finding")
        self.assertNotRegex(views + intel, r'\["(first|last|first seen|last seen|from|addresses|IPs)", ', "panel names match the columns")
        self.assertNotIn("intelBlock", views + intel, "the shield sits on the value in the panel")
        self.assertIn("\\u2007", ui, "one-digit days get a figure space so times line up")
        self.assertIn("rows = [...rows].reverse()", ui, "lists are newest first")

    def test_owner_choices_0_17(self):
        """0.17.0: pins on every indicator, a pinned section, indicators URLs first with a type label, pid column, short look-up box."""
        src = sources()
        views, intel, ui = src["views.js"], src["intel.js"], src["ui.js"]
        css = (JS.parent / "css" / "noxy.css").read_text()
        self.assertIn('["pinned", "pinned", (ctx, sid) => pinnedSection(ctx, sid)]', views, "a pinned section")
        self.assertIn("loadPins(sid", views, "the case page loads its pins")
        for lst in ("files", "net.urls", "net.http", "net.dns", "iocs", "pinned"):
            self.assertRegex(views, r"id: `" + lst.replace(".", r"\.") + r"\.\$\{sid\}`, sid, rows[^\n]*" + ("pinned:" if lst != "pinned" else ""), lst)
        self.assertEqual(views.count("pinned: r => isPinned(\"domain\", r.name)"), 2, "DNS and TLS float pinned names")
        self.assertIn("pinned: x => isPinned(x.kind, x.value)", intel, "analyzed floats pinned values")
        self.assertIn("spec.pinned(r) ? top : rest", ui, "pinned rows go on top")
        self.assertIn("const IOC_RANK = { url: 0, domain: 1, ip: 2 }", views, "URLs, then domains, then IPs")
        self.assertIn('tag(i.type, "ttag")', views, "a type label on each indicator")
        self.assertIn('label: "pid"', views, "pid column in connections")
        self.assertLess(views.index('{ label: "source", render: r => (r.source === "dvm"'), views.index('label: "pid"'))
        self.assertIn(".ti-row input{width:68ch", css, "the look-up box fits a hash")
        self.assertIn("pinBtn(\"domain\", k.name)", views, "the tree has pins too")


    def test_owner_choices_0_17_1(self):
        """0.17.1: an ECH tag in the TLS list keeps the shield on every real name; hop tags in the traffic tree."""
        views = sources()["views.js"]
        self.assertIn('"domain", r.outer && r.name === r.outer ? null : r.name)', views, "shield on every TLS name but an unresolved ECH one")
        self.assertIn('k.hop ? [" ", tag(k.hop, "hop")] : null', views, "hop tag on tree servers")
        self.assertIn('["used as", k.hop || ""]', views, "hop in the server panel")
        self.assertIn("r.ti && !r.ti.queued && r.ti.logged", views, "say when automatic lookups failed")

    def test_owner_choices_0_17_2(self):
        """0.17.2: network connections are a timeline, so pinned rows do not move to the top there (they keep the pin)."""
        views = sources()["views.js"]
        i = views.index("id: `net.conns.${sid}`")
        line = views[i:views.index("\n", i)]
        self.assertNotIn("pinned:", line, "connections keep time order")
        self.assertIn('withIcon(hx(defangHost(r.domain)), "domain", r.domain)', views, "the pin icon is still on connections")

