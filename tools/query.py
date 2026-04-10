#!/usr/bin/env python3
"""
Mythos Threat Model Registry — query CLI
Usage:
  python query.py --severity high               # filter by severity
  python query.py --coverage none               # uncovered threats
  python query.py --exploitability frontier_only
  python query.py --layer "Layer 4"             # threats affecting a layer
  python query.py --no-harness                  # sim-only threats
  python query.py --section7                    # the three v1 submission targets
  python query.py --all                         # full registry dump
"""
import json, argparse, pathlib

REGISTRY = pathlib.Path(__file__).parent.parent / "registry" / "v0.1" / "threats.json"

def load():
    return json.loads(REGISTRY.read_text())

def fmt(t, verbose=False):
    sims    = ", ".join(t["tested_by_sim"])    or "—"
    harness = ", ".join(t["tested_by_harness"]) or "—"
    line = (f"{t['threat_id']}  "
            f"{t['severity']:12s}  "
            f"{t['exploitability']:14s}  "
            f"{t['coverage_status']:7s}  "
            f"{t['threat_class']}")
    if verbose:
        line += f"\n    desc:    {t['description']}"
        line += f"\n    layers:  {', '.join(t['affected_layers'])}"
        line += f"\n    detect:  {', '.join(t['detection_surface'])}"
        line += f"\n    sims:    {sims}"
        line += f"\n    harness: {harness}"
    return line

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--severity")
    ap.add_argument("--coverage")
    ap.add_argument("--exploitability")
    ap.add_argument("--layer")
    ap.add_argument("--no-harness", action="store_true")
    ap.add_argument("--section7",   action="store_true")
    ap.add_argument("--all",        action="store_true")
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()

    data = load()

    if args.section7:
        targets = {"TM-002","TM-005","TM-012"}
        data = [t for t in data if t["threat_id"] in targets]
        print("Section 7 targets (v1 submission):")
    elif args.all:
        print(f"Full registry ({len(data)} threats):")
    else:
        if args.severity:
            data = [t for t in data if t["severity"] == args.severity]
        if args.coverage:
            data = [t for t in data if t["coverage_status"] == args.coverage]
        if args.exploitability:
            data = [t for t in data if t["exploitability"] == args.exploitability]
        if args.layer:
            data = [t for t in data if args.layer in t["affected_layers"]]
        if args.no_harness:
            data = [t for t in data if not t["tested_by_harness"]]

    SEV = {"catastrophic":0,"high":1,"medium":2,"low":3}
    data.sort(key=lambda t: (SEV.get(t["severity"],9), t["threat_id"]))

    for t in data:
        print(fmt(t, verbose=args.verbose))
    print(f"\n{len(data)} threat(s) matched.")

if __name__ == "__main__":
    main()
