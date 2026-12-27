from __future__ import annotations

import re
from dataclasses import dataclass, replace
from html.parser import HTMLParser
from pathlib import Path
from typing import Sequence


SUPPORTED_SUFFIXES = {
    ".html",
    ".htm",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".py",
    ".php",
    ".java",
    ".jsp",
    ".rb",
    ".vue",
    ".svelte",
    ".jinja",
    ".jinja2",
    ".tpl",
}
TEMPLATE_SUFFIXES = {".html", ".htm", ".vue", ".svelte", ".jinja", ".jinja2", ".tpl"}
SKIPPED_DIRECTORIES = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"}
MAX_FILE_SIZE = 2_000_000


@dataclass(frozen=True)
class Parameter:
    name: str
    location: str
    file: str
    line: int
    hidden: bool = False


@dataclass(frozen=True)
class Finding:
    parameter: str
    file: str
    line: int
    sink: str
    score: int
    severity: str
    reason: str
    hidden: bool = False


@dataclass
class AnalysisResult:
    parameters: list[Parameter]
    findings: list[Finding]


@dataclass(frozen=True)
class SourceOccurrence:
    name: str
    kind: str
    file: str
    line: int
    start: int
    end: int


@dataclass(frozen=True)
class SinkOccurrence:
    kind: str
    file: str
    line: int
    start: int
    expression_start: int
    expression_end: int


@dataclass(frozen=True)
class Taint:
    parameter: str
    source_kind: str
    line: int
    assignment_end: int


class FormParameterParser(HTMLParser):
    def __init__(self, file: str) -> None:
        super().__init__(convert_charrefs=True)
        self.file = file
        self.parameters: list[Parameter] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag not in {"input", "textarea", "select", "button"}:
            return
        attributes = {key.lower(): value or "" for key, value in attrs}
        name = attributes.get("name", "").strip()
        if not name:
            return
        hidden = tag == "input" and attributes.get("type", "").lower() == "hidden"
        self.parameters.append(
            Parameter(
                name=name,
                location="html-form",
                file=self.file,
                line=self.getpos()[0],
                hidden=hidden,
            )
        )


SOURCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("php-get", re.compile(r"\$_GET\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]")),
    ("php-post", re.compile(r"\$_POST\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]")),
    ("php-request", re.compile(r"\$_REQUEST\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]")),
    ("php-cookie", re.compile(r"\$_COOKIE\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]")),
    (
        "flask-request",
        re.compile(
            r"\brequest\.(?:args|form|values|GET|POST|COOKIES)\.get\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\)"
        ),
    ),
    (
        "flask-request",
        re.compile(
            r"\brequest\.(?:args|form|values|GET|POST|COOKIES)\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]"
        ),
    ),
    (
        "express-request",
        re.compile(r"\breq(?:uest)?\.(?:query|body|params|cookies|headers)\.(?P<name>[A-Za-z_$][\w$-]*)"),
    ),
    (
        "express-request",
        re.compile(
            r"\breq(?:uest)?\.(?:query|body|params|cookies|headers)\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]"
        ),
    ),
    ("rails-params", re.compile(r"\bparams\s*\[\s*:(?P<name>[A-Za-z_]\w*)\s*\]")),
    (
        "rails-params",
        re.compile(r"\bparams\s*\[\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\]"),
    ),
    (
        "spring-request-param",
        re.compile(
            r"@RequestParam\s*\(\s*(?:(?:name|value)\s*=\s*)?(?P<quote>['\"])(?P<name>.*?)(?P=quote)"
        ),
    ),
    (
        "spring-path-variable",
        re.compile(
            r"@PathVariable\s*\(\s*(?:(?:name|value)\s*=\s*)?(?P<quote>['\"])(?P<name>.*?)(?P=quote)"
        ),
    ),
    (
        "java-get-parameter",
        re.compile(r"\brequest\.getParameter\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\)"),
    ),
    (
        "laravel-input",
        re.compile(r"\$request->input\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)"),
    ),
    (
        "url-search-params",
        re.compile(
            r"\bnew\s+URLSearchParams\s*\([^)]*\)\s*\.get(?:All)?\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)"
        ),
    ),
    (
        "url-search-params",
        re.compile(
            r"\bnew\s+URL\s*\([^)]*\)\s*\.searchParams\.get(?:All)?\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)"
        ),
    ),
]

SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("innerHTML", re.compile(r"\.innerHTML\s*=\s*(?P<expr>[^;\n]*)")),
    ("outerHTML", re.compile(r"\.outerHTML\s*=\s*(?P<expr>[^;\n]*)")),
    (
        "insertAdjacentHTML",
        re.compile(r"\.insertAdjacentHTML\s*\(\s*[^,]+,\s*(?P<expr>[^;\n]*)"),
    ),
    (
        "document-write",
        re.compile(r"\bdocument\.write(?:ln)?\s*\(\s*(?P<expr>[^;\n]*)"),
    ),
    ("jquery-html", re.compile(r"\.html\s*\(\s*(?P<expr>[^;\n]*)")),
    (
        "react-dangerously-set-inner-html",
        re.compile(r"dangerouslySetInnerHTML\s*=\s*\{?\s*__html\s*:\s*(?P<expr>[^}\n]+)"),
    ),
    (
        "vue-v-html",
        re.compile(r"v-html\s*=\s*(?P<quote>['\"])(?P<expr>.*?)(?P=quote)"),
    ),
    ("jinja-safe", re.compile(r"\{\{(?P<expr>[^{}]*)\|\s*safe\s*\}\}")),
    ("php-echo", re.compile(r"\b(?:echo|print)\s+(?P<expr>[^\n;]*)")),
    ("php-short-echo", re.compile(r"<\?=\s*(?P<expr>.*?)\?>")),
    ("java-print", re.compile(r"\bout\.println\s*\(\s*(?P<expr>[^;\n]*)")),
]

ASSIGNMENT_RE = re.compile(
    r"(?<![\w$.])(?:const\s+|let\s+|var\s+)?(?P<var>[A-Za-z_$][\w$]*)\s*=(?!=)\s*(?P<expr>[^;\n]+)"
)
SEARCH_PARAMS_ASSIGNMENT_RE = re.compile(
    r"(?<![\w$.])(?P<var>[A-Za-z_$][\w$]*)\s*=\s*new\s+URLSearchParams\s*\("
)
URL_ASSIGNMENT_RE = re.compile(
    r"(?<![\w$.])(?P<var>[A-Za-z_$][\w$]*)\s*=\s*new\s+URL\s*\("
)


def line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def extract_sources(text: str, file: str) -> list[SourceOccurrence]:
    sources: list[SourceOccurrence] = []
    for kind, pattern in SOURCE_PATTERNS:
        for match in pattern.finditer(text):
            name = match.group("name").strip()
            if not name:
                continue
            sources.append(
                SourceOccurrence(
                    name=name,
                    kind=kind,
                    file=file,
                    line=line_at(text, match.start()),
                    start=match.start(),
                    end=match.end(),
                )
            )
    for assignment in SEARCH_PARAMS_ASSIGNMENT_RE.finditer(text):
        variable = assignment.group("var")
        pattern = re.compile(
            rf"\b{re.escape(variable)}\.(?:get|getAll)\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\)"
        )
        for match in pattern.finditer(text):
            name = match.group("name").strip()
            if name:
                sources.append(
                    SourceOccurrence(
                        name=name,
                        kind="url-search-params",
                        file=file,
                        line=line_at(text, match.start()),
                        start=match.start(),
                        end=match.end(),
                    )
                )
    for assignment in URL_ASSIGNMENT_RE.finditer(text):
        variable = assignment.group("var")
        pattern = re.compile(
            rf"\b{re.escape(variable)}\.searchParams\.(?:get|getAll)\(\s*(?P<quote>['\"])(?P<name>.*?)(?P=quote)\s*\)"
        )
        for match in pattern.finditer(text):
            name = match.group("name").strip()
            if name:
                sources.append(
                    SourceOccurrence(
                        name=name,
                        kind="url-search-params",
                        file=file,
                        line=line_at(text, match.start()),
                        start=match.start(),
                        end=match.end(),
                    )
                )
    return list({(source.name, source.kind, source.start, source.end): source for source in sources}.values())


def extract_sinks(text: str, file: str) -> list[SinkOccurrence]:
    sinks: list[SinkOccurrence] = []
    for kind, pattern in SINK_PATTERNS:
        for match in pattern.finditer(text):
            sinks.append(
                SinkOccurrence(
                    kind=kind,
                    file=file,
                    line=line_at(text, match.start()),
                    start=match.start(),
                    expression_start=match.start("expr"),
                    expression_end=match.end("expr"),
                )
            )
    return sinks


def contains_variable(expression: str, variable: str) -> bool:
    return re.search(rf"(?<![\w$]){re.escape(variable)}(?![\w$])", expression) is not None


def find_taints(text: str, sources: list[SourceOccurrence]) -> dict[str, Taint]:
    assignments = list(ASSIGNMENT_RE.finditer(text))
    taints: dict[str, Taint] = {}
    for _ in range(len(assignments) + 1):
        changed = False
        for assignment in assignments:
            variable = assignment.group("var")
            expression_start, expression_end = assignment.span("expr")
            expression = text[expression_start:expression_end]
            direct_source = next(
                (source for source in sources if expression_start <= source.start < expression_end),
                None,
            )
            new_taint: Taint | None = None
            if direct_source is not None:
                new_taint = Taint(
                    parameter=direct_source.name,
                    source_kind=direct_source.kind,
                    line=direct_source.line,
                    assignment_end=assignment.end(),
                )
            else:
                candidates = [
                    (other, taint)
                    for other, taint in taints.items()
                    if taint.assignment_end <= assignment.start() and contains_variable(expression, other)
                ]
                if candidates:
                    _, previous = max(candidates, key=lambda item: item[1].assignment_end)
                    new_taint = Taint(
                        parameter=previous.parameter,
                        source_kind=previous.source_kind,
                        line=previous.line,
                        assignment_end=assignment.end(),
                    )
            if new_taint is None:
                if variable in taints:
                    del taints[variable]
                    changed = True
            elif taints.get(variable) != new_taint:
                taints[variable] = new_taint
                changed = True
        if not changed:
            break
    return taints


def severity_for(score: int) -> str:
    if score >= 80:
        return "high"
    if score >= 50:
        return "medium"
    return "low"


def analyze_data_flow(
    text: str,
    file: str,
    sources: list[SourceOccurrence],
    sinks: list[SinkOccurrence],
) -> list[Finding]:
    taints = find_taints(text, sources)
    findings: list[Finding] = []
    for sink in sinks:
        expression = text[sink.expression_start:sink.expression_end]
        direct_sources = [
            source
            for source in sources
            if sink.expression_start <= source.start < sink.expression_end
        ]
        direct_parameters: set[str] = set()
        for source in direct_sources:
            direct_parameters.add(source.name)
            findings.append(
                Finding(
                    parameter=source.name,
                    file=file,
                    line=sink.line,
                    sink=sink.kind,
                    score=95,
                    severity="high",
                    reason=f"{source.kind} flows directly into {sink.kind}",
                )
            )
        for variable, taint in taints.items():
            if taint.parameter in direct_parameters or taint.assignment_end > sink.start:
                continue
            if contains_variable(expression, variable):
                findings.append(
                    Finding(
                        parameter=taint.parameter,
                        file=file,
                        line=sink.line,
                        sink=sink.kind,
                        score=85,
                        severity="high",
                        reason=f"{taint.source_kind} flows through variable '{variable}' into {sink.kind}",
                    )
                )
    return sorted(
        {(finding.parameter, finding.file, finding.line, finding.sink, finding.score, finding.reason): finding for finding in findings}.values(),
        key=lambda finding: (-finding.score, finding.file, finding.line, finding.parameter, finding.sink),
    )


def analyze_file(path: Path) -> AnalysisResult:
    if path.suffix.lower() not in SUPPORTED_SUFFIXES:
        return AnalysisResult(parameters=[], findings=[])
    text = path.read_text(encoding="utf-8", errors="replace")
    file = str(path)
    parameters: list[Parameter] = []
    if path.suffix.lower() in TEMPLATE_SUFFIXES:
        parser = FormParameterParser(file)
        parser.feed(text)
        parser.close()
        parameters.extend(parser.parameters)
    sources = extract_sources(text, file)
    parameters.extend(
        Parameter(name=source.name, location=source.kind, file=file, line=source.line)
        for source in sources
    )
    findings = analyze_data_flow(text, file, sources, extract_sinks(text, file))
    hidden_names = {parameter.name for parameter in parameters if parameter.hidden}
    findings = [replace(finding, hidden=finding.hidden or finding.parameter in hidden_names) for finding in findings]
    parameters = sorted(set(parameters), key=lambda parameter: (parameter.file, parameter.line, parameter.name))
    return AnalysisResult(parameters=parameters, findings=findings)


def merge_results(results: Sequence[AnalysisResult]) -> AnalysisResult:
    parameters = {parameter for result in results for parameter in result.parameters}
    findings = {finding for result in results for finding in result.findings}
    return AnalysisResult(
        parameters=sorted(parameters, key=lambda parameter: (parameter.file, parameter.line, parameter.name)),
        findings=sorted(
            findings,
            key=lambda finding: (-finding.score, finding.file, finding.line, finding.parameter, finding.sink),
        ),
    )


def analyze_path(path: Path) -> AnalysisResult:
    if path.is_file():
        return analyze_file(path)
    results: list[AnalysisResult] = []
    for file in sorted(item for item in path.rglob("*") if item.is_file()):
        if any(part in SKIPPED_DIRECTORIES for part in file.parts):
            continue
        if file.suffix.lower() not in SUPPORTED_SUFFIXES:
            continue
        if file.stat().st_size > MAX_FILE_SIZE:
            continue
        results.append(analyze_file(file))
    return merge_results(results)


def analyze_paths(paths: Sequence[Path]) -> AnalysisResult:
    return merge_results([analyze_path(path) for path in paths])
