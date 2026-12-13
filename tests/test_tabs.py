"""0.20.1: the case has no details section, and "pinned" shows only once something is pinned."""
import re
import unittest
from pathlib import Path

VIEWS = (Path(__file__).resolve().parents[1] / "frontend" / "assets" / "js" / "views.js").read_text()


class CaseTabsTests(unittest.TestCase):
    def sections(self):
        block = VIEWS[VIEWS.index("const SECTIONS = ["):VIEWS.index("];", VIEWS.index("const SECTIONS = ["))]
        return re.findall(r'\["(\w+)", "', block)

    def test_no_details_section(self):
        self.assertEqual(self.sections(), ["processes", "network", "files", "indicators", "intel", "pinned", "notes"])
        self.assertNotIn("detailsSection", VIEWS)

    def test_pinned_only_when_something_is_pinned(self):
        self.assertIn('SECTIONS.filter(([id]) => id !== "pinned" || pinRows().length > 0)', VIEWS)
        self.assertIn("shownSections().map(", VIEWS, "the tab bar uses the filtered list")
        self.assertIn("shownSections().some(x => x[0] === ctx.state.section)", VIEWS,
                      "a hidden section falls back to processes")


if __name__ == "__main__":
    unittest.main()
