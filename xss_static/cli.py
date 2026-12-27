from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from .analyzer import analyze_path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Passively inventory HTML form parameters")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    parameters = [parameter for path in args.paths for parameter in analyze_path(path)]
    if args.json:
        print(json.dumps([asdict(parameter) for parameter in parameters], indent=2))
    else:
        for parameter in parameters:
            hidden = " hidden" if parameter.hidden else ""
            print(f"{parameter.file}:{parameter.line}: {parameter.name} ({parameter.location}{hidden})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
