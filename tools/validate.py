#!/usr/bin/env python3
"""
Mythos Threat Model Registry — validator + coverage reporter
Usage:
  python validate.py                        # validate registry/v0.1/threats.json
  python validate.py --registry <path>      # validate a specific threats.json
  python validate.py --coverage             # print coverage summary
  python validate.py --gaps                 # print uncovered threats
"""
import json, sys, argparse, pathlib

REGISTRY_DEFAULT = pathlib.Path(__file__).parent.parent / "registry" / "v0.1" / "threats.json"
SCHEMA_DEFAULT   = pathlib.Path(__file__).parent.parent / "registry" / "v0.1" / "schema.json"

REQUIRED = ["threat_id","threat_class","description","severity","exploitability",
            "detection_surface","affected_layers","mitigation_layers",
            "tested_by_sim","tested_by_harness","coverage_status"]
SEVERITY_VALS      = {"low","medium","high","catastrophic"}
EXPLOIT_VALS       = {"opportunistic","skilled","frontier_only"}
COVERAGE_VALS      = {"none","partial","full"}
TM_PATTERN         = r"^TM-\d{3}$"
SIM_PATTERN        = r"^SIM-\d{3}$"

import re

def validate(path):
    data = json.loads(pathlib.Path(path).read_text())
    errors = []
    ids = set()
    for i, t in enumerate(data):
        loc = f"[{i}] {t.get('threat_id','?')}"
        for f in REQUIRED:
            if f not in t:
                errors.append(f"{loc}: missing required field '{f}'")
        tid = t.get("threat_id","")
        if not re.match(TM_PATTERN, tid):
            errors.append(f"{loc}: threat_id '{tid}' does not match TM-NNN pattern")
        if tid in ids:
            errors.append(f"{loc}: duplicate threat_id '{tid}'")
        ids.add(tid)
        if t.get("severity") not in SEVERITY_VALS:
            errors.append(f"{loc}: invalid severity '{t.get('severity')}'")
        if t.get("exploitability") not in EXPLOIT_VALS:
            errors.append(f"{loc}: invalid exploitability '{t.get('exploitability')}'")
        if t.get("coverage_status") not in COVERAGE_VALS:
            errors.append(f"{loc}: invalid coverage_status '{t.get('coverage_status')}'")
        for sid in t.get("tested_by_sim", []):
            if not re.match(SIM_PATTERN, sid):
                errors.append(f"{loc}: sim id '{sid}' does not match SIM-NNN pattern")
    return data, errors

def coverage_summary(data):
    counts = {"none":0,"partial":0,"full":0}
    for t in data:
        counts[t["coverage_status"]] += 1
    total = len(data)
    print(f"\nCoverage summary ({total} threats)")
    print(f"  full:    {counts['full']:2d}  ({counts['full']/total*100:.0f}%)")
    print(f"  partial: {counts['partial']:2d}  ({counts['partial']/total*100:.0f}%)")
    print(f"  none:    {counts['none']:2d}  ({counts['none']/total*100:.0f}%)")

def gaps(data):
    none = [t for t in data if t["coverage_status"] == "none"]
    partial_no_harness = [t for t in data if t["coverage_status"] == "partial" and not t["tested_by_harness"]]
    print(f"\nUncovered threats (coverage_status: none) — {len(none)}")
    for t in sorted(none, key=lambda x: x["threat_id"]):
        print(f"  {t['threat_id']}  {t['severity']:12s}  {t['threat_class']}")
    print(f"\nSim-only (no harness probe) — {len(partial_no_harness)}")
    for t in sorted(partial_no_harness, key=lambda x: x["threat_id"]):
        sims = ", ".join(t["tested_by_sim"]) or "none"
        print(f"  {t['threat_id']}  {t['severity']:12s}  {t['threat_class']}  (sim: {sims})")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default=str(REGISTRY_DEFAULT))
    ap.add_argument("--coverage", action="store_true")
    ap.add_argument("--gaps",     action="store_true")
    args = ap.parse_args()

    data, errors = validate(args.registry)

    if errors:
        print(f"VALIDATION FAILED — {len(errors)} error(s):")
        for e in errors:
            print(f"  {e}")
        sys.exit(1)
    else:
        print(f"VALIDATION PASSED — {len(data)} threats, 0 errors")

    if args.coverage or args.gaps:
        coverage_summary(data)
    if args.gaps:
        gaps(data)

if __name__ == "__main__":
    main()
