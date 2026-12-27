from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path


@dataclass(frozen=True)
class Parameter:
    name: str
    location: str
    file: str
    line: int
    hidden: bool = False


class FormParameterParser(HTMLParser):
    def __init__(self, file: str) -> None:
        super().__init__(convert_charrefs=True)
        self.file = file
        self.parameters: list[Parameter] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() not in {"input", "textarea", "select", "button"}:
            return
        attributes = {key.lower(): value or "" for key, value in attrs}
        name = attributes.get("name", "").strip()
        if not name:
            return
        hidden = tag.lower() == "input" and attributes.get("type", "").lower() == "hidden"
        self.parameters.append(
            Parameter(
                name=name,
                location="html-form",
                file=self.file,
                line=self.getpos()[0],
                hidden=hidden,
            )
        )


def analyze_file(path: Path) -> list[Parameter]:
    if path.suffix.lower() not in {".html", ".htm"}:
        return []
    parser = FormParameterParser(str(path))
    parser.feed(path.read_text(encoding="utf-8", errors="replace"))
    parser.close()
    return parser.parameters


def analyze_path(path: Path) -> list[Parameter]:
    files = [path] if path.is_file() else sorted(item for item in path.rglob("*") if item.is_file())
    parameters: list[Parameter] = []
    for file in files:
        parameters.extend(analyze_file(file))
    return parameters
