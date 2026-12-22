"""Command line: `qg scan <repo>` and `qg eval <repo> <ground_truth.json>`."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cbom import to_cbom
from .engine import DEFAULT_MAX_BYTES, scan
from .evaluate import evaluate
from .models import UsageKind

EXIT_POLICY_VIOLATION = 3


def _table(report) -> str:
    rows = [("CONTEXT", "STATUS", "KIND", "ALGORITHM", "LOCATION", "API")]
    for f in report.findings:
        if f.usage_kind in (UsageKind.COMMENT, UsageKind.IMPORT):
            continue
        rows.append((f.context.value, f.quantum_status.value, f.usage_kind.value,
                     f.label + (" ?" if f.needs_review else ""), f"{f.path}:{f.line}", (f.api or "")[:40]))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows]
    s = report.summary()
    lines.append("")
    lines.append(f"{report.files_scanned} files, {s['total_findings']} findings "
                 f"({s['by_usage_kind'].get('COMMENT', 0)} comment mentions, "
                 f"{s['by_usage_kind'].get('IMPORT', 0)} imports not shown), "
                 f"{s['needs_review']} need review, "
                 f"{s['quantum_vulnerable_main_code']} quantum-vulnerable in main code. '?' = needs review")
    if report.errors:
        lines.append(f"{len(report.errors)} file(s) failed to parse: " + ", ".join(e.path for e in report.errors))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="qg", description="QuantumGuard cryptographic discovery")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a local repository")
    s.add_argument("path")
    s.add_argument("--format", choices=["table", "json", "cbom"], default="table")
    s.add_argument("-o", "--output", help="write to file instead of stdout")
    s.add_argument("--include-tests", action="store_true", help="include TEST-context findings in the CBOM")
    s.add_argument("--cbom-out", help="additionally write the CBOM to this file (one scan, two outputs)")
    s.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    s.add_argument("--fail-on-quantum-vulnerable", action="store_true",
                   help=f"exit {EXIT_POLICY_VIOLATION} if quantum-vulnerable crypto is used in MAIN code (CI gate)")
    e = sub.add_parser("eval", help="compare scanner output with a ground-truth file")
    e.add_argument("path")
    e.add_argument("ground_truth")
    args = ap.parse_args(argv)

    try:
        report = scan(Path(args.path), max_bytes=getattr(args, "max_bytes", DEFAULT_MAX_BYTES))
    except NotADirectoryError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 2

    if args.cmd == "eval":
        result = evaluate(report, json.loads(Path(args.ground_truth).read_text()), Path(args.path))
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.precision == 1.0 and result.recall == 1.0 else 1

    if args.format == "table":
        out = _table(report)
    elif args.format == "json":
        out = json.dumps(report.to_dict(), indent=2)
    else:
        out = json.dumps(to_cbom(report, include_tests=args.include_tests), indent=2)
    if args.output:
        Path(args.output).write_text(out + "\n")
    else:
        print(out)
    if args.cbom_out:
        Path(args.cbom_out).write_text(json.dumps(to_cbom(report, include_tests=args.include_tests), indent=2) + "\n")

    if args.fail_on_quantum_vulnerable and report.summary()["quantum_vulnerable_main_code"] > 0:
        return EXIT_POLICY_VIOLATION
    return 0


if __name__ == "__main__":
    sys.exit(main())
