"""0.15.0: one date format everywhere: "Oct 3", "Oct 3, 12:20", the year only when it is not this year."""
import datetime as dt
import unittest

import base  # noqa: F401  (puts backend/ on the path)
from noxy import util

UTC = dt.timezone.utc


class DateTests(unittest.TestCase):
    def test_readable_has_no_padding_and_no_year_this_year(self):
        now = dt.datetime.now(UTC)
        ts = dt.datetime(now.year, 1, 3, 9, 5, tzinfo=UTC).timestamp()
        self.assertEqual(util.readable(ts), "Jan 3, 09:05 UTC")

    def test_readable_shows_other_years(self):
        self.assertEqual(util.readable(dt.datetime(2015, 12, 12, 12, 20, tzinfo=UTC).timestamp()), "Dec 12, 2015, 12:20 UTC")

    def test_span_drops_the_repeated_day(self):
        now = dt.datetime.now(UTC)
        a = dt.datetime(now.year, 3, 4, 15, 26, tzinfo=UTC).timestamp()
        self.assertEqual(util.span(a, a + 60), "from Mar 4, 15:26 to 15:27 UTC")
        self.assertEqual(util.span(a, a + 86400), "from Mar 4, 15:26 UTC to Mar 5, 15:26 UTC")

    def test_ui_helpers_match(self):
        js = (base.ROOT / "frontend" / "assets" / "js" / "ui.js").read_text()
        self.assertIn("export function fmtD(", js)
        self.assertNotIn("DATE_FORMATS", js)


if __name__ == "__main__":
    unittest.main()
