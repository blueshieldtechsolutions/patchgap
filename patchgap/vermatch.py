# SPDX-License-Identifier: Apache-2.0
"""Version comparison and NVD range matching shared by report.py and the CLI."""
import json
import re
from pathlib import Path


def load_rules(data_dir):
    """KEV rules with NVD's ranges (kev_rules.json), corrected by kev_overrides.json where NVD is too coarse."""
    data_dir = Path(data_dir)
    rules = json.loads((data_dir / "kev_rules.json").read_text(encoding="utf-8"))
    path = data_dir / "kev_overrides.json"
    overrides = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for r in rules:
        if r["cve"] in overrides:
            r["ranges"] = overrides[r["cve"]]["ranges"]
    return rules


def vkey(v):
    """Sortable key: numbers compare as numbers, letters as letters (1.0.1f < 1.0.1g < 1.0.2)."""
    out = []
    for tok in re.findall(r"\d+|[a-z]+", str(v).lower()):
        out.append((0, int(tok), "") if tok.isdigit() else (1, 0, tok))
    return tuple(out)


def in_range(version, r):
    """r is one NVD cpeMatch reduced by kev_rules.py: exact, or start/end bounds, or all."""
    v = vkey(version)
    if "exact" in r:
        return v == vkey(r["exact"])
    if r.get("all"):
        return True
    if "versionStartIncluding" in r and v < vkey(r["versionStartIncluding"]):
        return False
    if "versionStartExcluding" in r and v <= vkey(r["versionStartExcluding"]):
        return False
    if "versionEndIncluding" in r and v > vkey(r["versionEndIncluding"]):
        return False
    if "versionEndExcluding" in r and v >= vkey(r["versionEndExcluding"]):
        return False
    return True


def describe(r):
    if "exact" in r:
        return f"= {r['exact']}"
    if r.get("all"):
        return "all versions"
    lo = (">= " + r["versionStartIncluding"]) if "versionStartIncluding" in r else \
         (("> " + r["versionStartExcluding"]) if "versionStartExcluding" in r else "")
    hi = ("<= " + r["versionEndIncluding"]) if "versionEndIncluding" in r else \
         (("< " + r["versionEndExcluding"]) if "versionEndExcluding" in r else "")
    return " and ".join(x for x in (lo, hi) if x)


def kev_hits(component, version, rules):
    """All KEV rules whose NVD ranges include this component version."""
    hits = []
    for rule in rules:
        if rule["component"] != component:
            continue
        for r in rule["ranges"]:
            if in_range(version, r):
                hits.append({"cve": rule["cve"], "name": rule["name"], "range": describe(r),
                             "date_added": rule["date_added"], "ransomware": rule["ransomware"]})
                break
    return hits
