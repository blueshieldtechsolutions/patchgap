# SPDX-License-Identifier: Apache-2.0
"""Post-processing rules for identify.py output, found by reading the kill-test evidence.

Each rule removes a known false reading. The choice is always the conservative one:
when an image holds several versions of a component, the newest counts.
"""
import os
import re

from .vermatch import vkey

RULES = {
    "openssh": "only strings with a patch suffix (6.7p1) are real; OpenSSH_2.5* style entries are compat tables",
    "apache_httpd": "only counts when found in an httpd/apache binary; other tools embed Apache/x.y.z headers",
    "apache_httpd_series": "only the released series (1.3, 2.0, 2.2, 2.4) are httpd versions; QNAP's apache binary also "
                           "carries an 'Apache/2.9.0' string, which beat 2.4.65 under the newest-wins rule",
    "samba": "'Samba x.y.z' text matches are unverified; SAMBA_4.x.y symbol versions are reliable",
    "multiple": "when several versions of one component are present, the newest is scored",
}


def _evidence_files(info):
    return [e.split(":")[0].split(" (path)")[0] for e in info.get("evidence", [])]


def clean_components(comps):
    """Return (scored, set_aside) where each maps component -> dict with version, versions, evidence, note."""
    scored, aside = {}, {}
    for comp, info in comps.items():
        versions = dict(info.get("versions", {}))
        ev = info.get("evidence", [])
        note = []
        if comp == "openssh":
            real = [v for v in versions if re.search(r"\dp\d+$", v)]
            real += [m.group(1) for e in ev for m in [re.search(r"OpenSSH_(\d+\.\d+p\d+)", e)] if m]
            if not real:
                aside[comp] = {**info, "why": RULES["openssh"]}
                continue
            versions = {v: versions.get(v, 1) for v in set(real)}
            note.append("compat strings dropped")
        if comp == "apache_httpd":
            files = [os.path.basename(f) for f in _evidence_files(info)]
            if not any(f.startswith(("httpd", "apache")) for f in files):
                aside[comp] = {**info, "why": RULES["apache_httpd"]}
                continue
            released = {v: n for v, n in versions.items() if re.match(r"(1\.3|2\.[024])\.\d+$", v)}
            if not released:
                aside[comp] = {**info, "why": RULES["apache_httpd_series"]}
                continue
            if len(released) < len(versions):
                note.append("dropped (no such httpd release): " + ", ".join(sorted(set(versions) - set(released))))
                versions = released
        if comp == "samba" and not any("SAMBA_" in e for e in ev):
            aside[comp] = {**info, "why": RULES["samba"]}
            continue
        newest = max(versions, key=vkey)
        if len(versions) > 1:
            note.append("also present: " + ", ".join(sorted((v for v in versions if v != newest), key=vkey)))
        scored[comp] = {"version": newest, "versions": versions, "evidence": ev,
                        "evidence_by_version": info.get("evidence_by_version"),
                        "source": info.get("source", "binary"), "note": "; ".join(note),
                        "self_date": (info.get("dates") or {}).get(newest)}
    return scored, aside
