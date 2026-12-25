import unittest
from pathlib import Path

from slow import build


class Page(unittest.TestCase):
    def test_page_is_current(self):
        path = Path(build.HERE) / "index.html"
        self.assertEqual(build.page(), path.read_text(encoding="utf-8"), "run python -m slow.build")
