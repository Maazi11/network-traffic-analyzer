"""pcapscan command line.

    python -m pcapscan analyze data/sample-capture.pcap --out reports/
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, analysis, pcap, report


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="pcapscan", description="Triage a pcap: statistics, detections and Wireshark filters.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze")
    an.add_argument("pcap")
    an.add_argument("--out", default="reports")
    an.add_argument("--internal", action="append", help="internal network CIDR (repeatable; default RFC 1918)")
    an.add_argument("--fail-on", choices=["medium", "high"], help="exit 2 if a finding at or above this severity exists")
    args = ap.parse_args(argv)

    try:
        packets = pcap.read(args.pcap)
    except (OSError, pcap.PcapError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    settings = analysis.Settings(internal=args.internal) if args.internal else analysis.Settings()
    result = analysis.analyse(packets, settings)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    name = Path(args.pcap).name
    (out / "report.html").write_text(report.to_html(result, sorted(packets, key=lambda p: p.ts), name), encoding="utf-8")
    (out / "report.md").write_text(report.to_markdown(result, name), encoding="utf-8")
    (out / "findings.json").write_text(report.to_json(result, name), encoding="utf-8")

    s = result["summary"]
    print(f"{name}: {s['packets']} packets, {s['bytes'] / 1e6:.2f} MB, {s['hosts']} hosts, {s['duration_s'] / 60:.1f} min")
    for f in result["findings"]:
        print(f"  [{f.severity.upper():6}] {f.id:20} {f.src} -> {f.dst}: {f.summary}")
        print(f"           wireshark: {f.wireshark}")
    print(f"Reports written to {out}/")
    if args.fail_on:
        floor = {"high": 1, "medium": 2}[args.fail_on]
        if any(analysis.SEVERITY_ORDER[f.severity] <= floor for f in result["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
