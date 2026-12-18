#!/usr/bin/env python3
"""
VNVP Team 10 - run the Sigma rules in rules/sigma/ against REAL exported Sysmon logs (.evtx).

This is a small evaluator for the rule features used in this repository
(field equals / |contains / |startswith / |endswith, value lists = OR,
one or more selections joined by 'and' / 'or' in the condition).
The standard tool (Chainsaw) is described in README.md; this script is the offline fallback.

Install:  pip3 install python-evtx pyyaml
Usage:    python3 tests/sigma_eval.py rules/sigma evidence/logs/sysmon_attack.evtx
          python3 tests/sigma_eval.py rules/sigma evidence/logs/sysmon_clean.evtx
"""
import sys, glob, os, re
import xml.etree.ElementTree as ET
import yaml
from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def load_events(path):
    with Evtx(path) as log:
        for rec in log.records():
            try:
                root = ET.fromstring(rec.xml())
            except ET.ParseError:
                continue
            ev = {"EventID": root.findtext("e:System/e:EventID", default="", namespaces=NS).strip()}
            for d in root.findall("e:EventData/e:Data", NS):
                ev[d.get("Name")] = (d.text or "").strip()
            yield ev


def field_match(event, key, expected):
    name, *mods = key.split("|")
    value = event.get(name)
    if value is None:
        return False
    values = expected if isinstance(expected, list) else [expected]
    v = str(value).lower()
    for x in values:
        x = str(x).lower()
        if "contains" in mods and x in v:
            return True
        if "startswith" in mods and v.startswith(x):
            return True
        if "endswith" in mods and v.endswith(x):
            return True
        if not mods and v == x:
            return True
    return False


def selection_match(event, sel):
    return all(field_match(event, k, v) for k, v in sel.items())


def rule_match(event, rule):
    det = rule["detection"]
    cond = det["condition"].strip()
    tokens = re.split(r"\s+(and|or)\s+", cond)
    result = selection_match(event, det[tokens[0]])
    for op, name in zip(tokens[1::2], tokens[2::2]):
        r = selection_match(event, det[name])
        result = (result and r) if op == "and" else (result or r)
    return result


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    rules = []
    for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.yml"))):
        rules.append((os.path.basename(f), yaml.safe_load(open(f, encoding="utf-8"))))
    hits = {name: 0 for name, _ in rules}
    total = 0
    for log in sys.argv[2:]:
        for ev in load_events(log):
            total += 1
            for name, rule in rules:
                if rule_match(ev, rule):
                    hits[name] += 1
                    shown = ev.get("TargetObject") or ev.get("TargetFilename") or \
                        f'{ev.get("Image")} -> {ev.get("DestinationIp")}:{ev.get("DestinationPort")}'
                    print(f'[MATCH] {name:10} {rule["title"]}\n        {ev.get("UtcTime")}  {shown}')
    print(f"\nEvents checked: {total}")
    for name, rule in rules:
        print(f'  {name:10} {rule["level"]:7} {hits[name]:4} match(es)  {rule["title"]}')
    print("\nRESULT:", "DETECTIONS FOUND" if any(hits.values()) else "NO DETECTIONS (clean)")


if __name__ == "__main__":
    main()
