from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xss_static.analyzer import analyze_file


class AnalyzerTests(unittest.TestCase):
    def analyze(self, suffix: str, content: str):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"sample{suffix}"
            path.write_text(content, encoding="utf-8")
            return analyze_file(path)

    def test_named_form_controls_include_hidden_inputs(self) -> None:
        result = self.analyze(
            ".html",
            """
            <form>
              <input type="text" name="title">
              <input type="hidden" name="token">
              <input type="hidden">
              <textarea name=" biography "></textarea>
            </form>
            """,
        )
        self.assertEqual([parameter.name for parameter in result.parameters], ["title", "token", "biography"])
        self.assertTrue(result.parameters[1].hidden)
        self.assertEqual(result.parameters[1].line, 4)
        self.assertEqual(result.findings, [])

    def test_express_parameter_flows_through_variable_to_inner_html(self) -> None:
        result = self.analyze(
            ".js",
            "const name = req.query.name;\nelement.innerHTML = name;\n",
        )
        self.assertEqual([parameter.name for parameter in result.parameters], ["name"])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].parameter, "name")
        self.assertEqual(result.findings[0].sink, "innerHTML")
        self.assertIn("variable 'name'", result.findings[0].reason)

    def test_direct_url_search_params_flow_to_document_write(self) -> None:
        result = self.analyze(
            ".js",
            "document.write(new URLSearchParams(location.search).get('q'));\n",
        )
        self.assertEqual([parameter.name for parameter in result.parameters], ["q"])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].score, 95)
        self.assertEqual(result.findings[0].sink, "document-write")

    def test_url_search_params_variable_is_inventoried_and_tainted(self) -> None:
        result = self.analyze(
            ".js",
            "const params = new URLSearchParams(location.search);\nconst q = params.get('q');\nelement.innerHTML = q;\n",
        )
        self.assertIn("q", [parameter.name for parameter in result.parameters])
        self.assertTrue(any(finding.parameter == "q" for finding in result.findings))

    def test_hidden_html_parameter_and_inline_script_are_correlated(self) -> None:
        result = self.analyze(
            ".html",
            """<input type="hidden" name="token">
<script>element.innerHTML = new URLSearchParams(location.search).get('token');</script>
""",
        )
        self.assertTrue(any(parameter.name == "token" and parameter.hidden for parameter in result.parameters))
        self.assertTrue(any(finding.parameter == "token" and finding.hidden for finding in result.findings))

    def test_php_short_echo_flows_directly_to_sink(self) -> None:
        result = self.analyze(".php", "<?= $_GET['q'] ?>\n")
        self.assertEqual([parameter.name for parameter in result.parameters], ["q"])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].sink, "php-short-echo")

    def test_jinja_safe_filter_is_flagged_but_escaped_output_is_not(self) -> None:
        unsafe = self.analyze(".html", "{{ request.args.get('q') | safe }}\n")
        safe = self.analyze(".html", "{{ request.args.get('q') }}\n")
        self.assertEqual(len(unsafe.findings), 1)
        self.assertEqual(unsafe.findings[0].sink, "jinja-safe")
        self.assertEqual(safe.findings, [])
        self.assertEqual([parameter.name for parameter in safe.parameters], ["q"])

    def test_spring_and_rails_parameters_are_inventoried(self) -> None:
        spring = self.analyze(".java", '@RequestParam(name = "q") String query;\n')
        rails = self.analyze(".rb", "name = params[:name]\n")
        self.assertEqual([parameter.name for parameter in spring.parameters], ["q"])
        self.assertEqual([parameter.name for parameter in rails.parameters], ["name"])

    def test_text_content_sink_is_not_reported_as_html_xss(self) -> None:
        result = self.analyze(".js", "element.textContent = req.query.name;\n")
        self.assertEqual([parameter.name for parameter in result.parameters], ["name"])
        self.assertEqual(result.findings, [])


if __name__ == "__main__":
    unittest.main()
