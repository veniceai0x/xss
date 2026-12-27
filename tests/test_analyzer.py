from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xss_static.analyzer import analyze_file


class AnalyzerTests(unittest.TestCase):
    def test_named_form_controls_include_hidden_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "form.html"
            path.write_text(
                """
                <form>
                  <input type="text" name="title">
                  <input type="hidden" name="token">
                  <input type="hidden">
                  <textarea name=" biography "></textarea>
                </form>
                """,
                encoding="utf-8",
            )
            parameters = analyze_file(path)
        self.assertEqual([parameter.name for parameter in parameters], ["title", "token", "biography"])
        self.assertTrue(parameters[1].hidden)
        self.assertEqual(parameters[1].line, 4)


if __name__ == "__main__":
    unittest.main()
