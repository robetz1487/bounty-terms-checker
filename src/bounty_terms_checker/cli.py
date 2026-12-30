"""Command-line interface for the Bounty Terms Checker."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from dataclasses import asdict
from pathlib import Path

from .checker import analyze, render_markdown, render_text


def _load(source: str) -> tuple[str, str]:
    if source.startswith(("http://", "https://")):
        request = urllib.request.Request(
            source, headers={"User-Agent": "bounty-terms-checker/0.1"}
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            charset = response.headers.get_content_charset() or "utf-8"
            return response.read().decode(charset, errors="replace"), source
    if source == "-":
        return sys.stdin.read(), "<stdin>"
    path = Path(source)
    return path.read_text(encoding="utf-8", errors="replace"), str(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bounty-terms-checker",
        description=(
            "Screen a bug bounty program's terms before you audit: hidden "
            "submission fees, deposits, credits, KYC, closed programs, and "
            "whether rewards, safe harbour, and a security contact are stated."
        ),
    )
    parser.add_argument(
        "source",
        help="URL of the program page, a saved HTML/text file, or - for stdin",
    )
    parser.add_argument(
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when blockers are found (useful in scripts)",
    )
    args = parser.parse_args(argv)

    try:
        text, label = _load(args.source)
    except Exception as exc:  # noqa: BLE001 - report any load failure plainly
        print(f"error: could not load {args.source}: {exc}", file=sys.stderr)
        return 1

    report = analyze(text, source=label)

    if args.format == "json":
        print(json.dumps(asdict(report), indent=2))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        print(render_text(report))

    if args.strict and report.blockers:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
