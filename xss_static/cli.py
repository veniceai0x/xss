from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from .analyzer import analyze_paths


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Passively inventory parameters and likely XSS data flows")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = analyze_paths(args.paths)
    if args.json:
        print(
            json.dumps(
                {
                    "parameters": [asdict(parameter) for parameter in result.parameters],
                    "findings": [asdict(finding) for finding in result.findings],
                },
                indent=2,
            )
        )
    else:
        for parameter in result.parameters:
            hidden = ", hidden" if parameter.hidden else ""
            print(f"PARAM {parameter.file}:{parameter.line}: {parameter.name} [{parameter.location}{hidden}]")
        for finding in result.findings:
            print(
                f"XSS {finding.file}:{finding.line}: {finding.parameter} -> {finding.sink} "
                f"[{finding.severity} {finding.score}/100] {finding.reason}"
            )
        if not result.parameters and not result.findings:
            print("No parameters or likely XSS data flows found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
