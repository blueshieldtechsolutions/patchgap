# SPDX-License-Identifier: Apache-2.0
"""Evidence reports: everything behind one finding (one CISA KEV bug matched in one firmware release), so that
anyone can check it without trusting PatchGap.

A report gives the firmware (file, hash, vendor URL, release date and its source, how far it unpacked), the
component (its version, the file it was found in and the exact string matched), the bug (its KEV entry, NVD's
affected range, the first fixed upstream release and when it came out), what the code-presence check found for
each thing the bug needs, the confidence tier and why, the versions of every tool and data file involved, and the
steps to reproduce it. report() builds it as JSON; markdown() renders it for people.

Findings say "known-vulnerable component present", never "exploitable".
"""
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .analyze import DATA, UNPACK_STATES
from .score import fix_for, load_fixes

FORMAT = 1
DATA_FILES = ("kev_rules.json", "kev_overrides.json", "kev_requirements.json", "kev_fixes.json",
              "debian_fixes.json", "upstream_dates.csv", "component_ids.json")
STATEMENTS = {
    "present": "known-vulnerable component present: the vulnerable code ships in this build",
    "unverified": "known-vulnerable component version present; whether the vulnerable code ships could not be confirmed",
    "not_checked": ("known-vulnerable component version present; the image only partly unpacked, so whether the "
                    "vulnerable code ships could not be checked"),
    "fixed": "component version in the affected range, but the installed package already has the distribution's fix",
    "absent": "component version in the affected range, but the vulnerable code is not in this build",
}
LIMITS = [
    "A vendor can fix a bug without changing the version string (a backport). The binary can't show that, so a "
    "match whose code ships is 'probable', not 'confirmed', until an independent fix check exists.",
    "This report says a known-vulnerable component is present. It does not say the device is exploitable: "
    "configuration, exposure and other mitigations are not assessed.",
    "NVD's affected ranges can be coarse; corrections PatchGap applies are in data/kev_overrides.json, with reasons.",
]


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def data_versions(data_dir=DATA):
    """The SHA-256 of each knowledge file findings rest on: the KEV snapshot, the code map and the dates."""
    data_dir = Path(data_dir)
    return {name: file_sha256(data_dir / name) for name in DATA_FILES if (data_dir / name).exists()}


def evidence_id(firmware, cve):
    """A stable ID for one finding: the firmware file's hash and the CVE."""
    return f"{(firmware.get('sha256') or 'unhashed')[:16]}-{cve}"


def found_at(entries):
    """identify.py's evidence lines ("<path in the unpacked image>: <string matched>") as path and match."""
    out = []
    for e in entries or []:
        path, sep, match = str(e).partition(": ")
        out.append({"path": path, "match": match} if sep else {"path": None, "match": path})
    return out


def needs_of(hit):
    """Each requirement of the bug with its status and evidence. Analyses made before needs were kept have only
    the why lines ("<need>: <status>, <evidence>")."""
    if hit.get("needs"):
        return hit["needs"]
    out = []
    for line in hit.get("why") or []:
        need, _, rest = str(line).partition(": ")
        status, _, ev = rest.partition(", ")
        out.append({"need": need, "status": status, "evidence": ev})
    return out


def tools(firmware, kev_newest=None, data_dir=DATA):
    img = (firmware.get("scan") or {}).get("unblob_image")
    return {
        "patchgap": __version__,
        "unblob_image": img,
        "unblob_image_note": None if img else ("not recorded: this file was scanned before scans kept the unpacker "
                                               "image's digest"),
        "kev_snapshot_newest_entry": kev_newest,
        "data_files_sha256": data_versions(data_dir),
    }


def reproduce(device, firmware, cve, img):
    name = firmware.get("file_name") or "firmware.bin"
    pin = f"PATCHGAP_UNBLOB_IMAGE={img['digest']} " if img and img.get("digest") else ""
    date = f" --date {firmware['date']}" if firmware.get("date") else ""
    get = (f"Download the file from the vendor: {firmware['url']} (PatchGap never redistributes firmware)."
           if firmware.get("url") else "Use the same firmware file that was scanned (PatchGap never uploads it).")
    return [
        get,
        f"Check it is the same file: shasum -a 256 {name} should print {firmware.get('sha256')}.",
        f"Unpack and analyze it in the sandbox: {pin}patchgap scan {name}{date} --all --json "
        f"(PatchGap {__version__}, with the data files whose hashes are listed under tools).",
        f"In the output, find {cve} under analysis.kev: its status, needs and evidence should match this report.",
        "To check by hand, unpack the file with the same unblob image and open the paths under component.found_at "
        "and in each need's evidence.",
    ]


def report(device, firmware, hit, fixes=None, kev_newest=None, data_dir=DATA, generated=None):
    """The evidence report of one KEV match (hit) in one firmware release of one device, in the index file's shapes."""
    fixes = load_fixes() if fixes is None else fixes
    a = firmware.get("analysis") or {}
    comp = next((c for c in a.get("components") or []
                 if c.get("component") == hit.get("component") and c.get("version") == hit.get("version")), {})
    entry = fixes.get(hit["cve"]) or {}
    fix = fix_for(hit, fixes)
    fix_source = ((entry.get("fixes") or {}).get(hit.get("range")) or {}).get("source")
    img = (firmware.get("scan") or {}).get("unblob_image")
    unpack = a.get("unpack") or {"state": None, "label": "not recorded",
                                 "reason": "analyzed before unpack states were kept"}
    status = hit.get("status")
    return {
        "format": FORMAT,
        "id": evidence_id(firmware, hit["cve"]),
        "generated": generated or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "finding": {"cve": hit["cve"], "statement": STATEMENTS.get(status, status), "status": status,
                    "confidence": hit.get("confidence"), "confidence_why": hit.get("confidence_why"),
                    "code_evidence": hit.get("code_evidence"), "fix_check": hit.get("fix_check")},
        "firmware": {"device_id": device.get("id"), "vendor": device.get("vendor"), "model": device.get("model"),
                     "category": device.get("category"), "version": firmware.get("version"),
                     "file_name": firmware.get("file_name"), "sha256": firmware.get("sha256"),
                     "bytes": firmware.get("bytes"), "url": firmware.get("url"), "release_date": firmware.get("date"),
                     "release_date_source": firmware.get("date_source"),
                     "unpack": {k: unpack.get(k) for k in ("state", "label", "reason", "exit_code", "error", "stopped")}},
        "component": {"name": hit.get("component"), "version": hit.get("version"),
                      "found_at": found_at(comp.get("evidence")), "seen_in": comp.get("seen_in"),
                      "other_versions_seen": comp.get("other_versions") or [],
                      "other_versions_found_at": {v: found_at(e) for v, e in (comp.get("other_evidence") or {}).items()},
                      "upstream_release": comp.get("released"), "upstream_release_source": comp.get("released_source"),
                      "upstream_release_url": comp.get("released_url"),
                      "note": comp.get("note") or None},
        "vulnerability": {"cve": hit["cve"], "kev_name": hit.get("name"), "kev_date_added": hit.get("date_added"),
                          "kev_ransomware": hit.get("ransomware"), "affected_range": hit.get("range"),
                          "cve_published": entry.get("published"),
                          "first_fixed_upstream": ({"version": fix["fixed_version"], "released": fix["fixed_released"],
                                                    "source": fix_source, "public_since": fix["since"]} if fix else None),
                          "fix_commit": (entry.get("fix_commits") or [None])[0],
                          "nvd": f"https://nvd.nist.gov/vuln/detail/{hit['cve']}",
                          "kev_catalog": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
        "code_presence": {"status": status, "needs": needs_of(hit), "attack": hit.get("attack"), "code": hit.get("code")},
        "tools": tools(firmware, kev_newest, data_dir),
        "reproduce": reproduce(device, firmware, hit["cve"], img),
        "limits": LIMITS,
    }


def reports(device, firmware, fixes=None, kev_newest=None, data_dir=DATA, generated=None):
    """Every finding's report for one release, in the analysis's order."""
    fixes = load_fixes() if fixes is None else fixes
    return [report(device, firmware, h, fixes, kev_newest, data_dir, generated)
            for h in (firmware.get("analysis") or {}).get("kev") or []]


def title(f):
    """What a report calls the firmware: vendor, model and version where known, else the file name."""
    known = " ".join(str(x) for x in (f.get("vendor"), f.get("model"), f.get("version")) if x)
    return known or f.get("file_name") or "firmware"


def _cell(x):
    return "" if x is None else str(x).replace("|", "\\|").replace("\n", " ")


def markdown(r):
    """A report for people. Every value comes from the JSON report; nothing is added."""
    f, c, v, p, t = r["firmware"], r["component"], r["vulnerability"], r["code_presence"], r["tools"]
    fix = v["first_fixed_upstream"]
    u = f["unpack"]
    lines = [
        f"# {r['finding']['cve']} in {title(f)}",
        "",
        f"**{r['finding']['statement'][0].upper() + r['finding']['statement'][1:]}.**",
        "",
        (f"- Confidence: **{_cell(r['finding']['confidence'])}**. {_cell(r['finding']['confidence_why'])}"
         if r["finding"]["confidence"] else "- Confidence: not recorded (analyzed before confidence tiers were kept)"),
        f"- Code evidence: {_cell(r['finding']['code_evidence']) or 'n/a'}",
        *([f"- Fix check: {_cell(r['finding']['fix_check']['source'])}: {r['finding']['fix_check']['url']}"]
          if r["finding"].get("fix_check") else []),
        f"- Report {r['id']}, generated {r['generated']} by PatchGap {t['patchgap']}",
        "",
        "## Firmware",
        "",
        "| | |",
        "|---|---|",
        f"| File | {_cell(f['file_name'])} |",
        f"| SHA-256 | `{_cell(f['sha256'])}` |",
        f"| Size | {_cell(f['bytes'])} bytes |",
        f"| Vendor URL | {_cell(f['url'])} |",
        f"| Release date | {_cell(f['release_date']) or 'unknown'} ({_cell(f['release_date_source']) or 'no source'}) |",
        f"| Unpacking | {_cell(u.get('label') or UNPACK_STATES.get(u.get('state')) or 'not recorded')}"
        + (f": {_cell(u['reason'])}" if u.get("reason") else "") + " |",
        "",
        "## Component",
        "",
        f"{c['name']} {c['version']}, upstream release {_cell(c['upstream_release']) or 'date unknown'}"
        + (f" ({_cell(c['upstream_release_url'] or c['upstream_release_source'])})"
           if c["upstream_release_url"] or c["upstream_release_source"] else "") + ".",
        "",
    ]
    for e in c["found_at"]:
        lines.append(f"- Found in `{_cell(e['path'])}`: `{_cell(e['match'])}`" if e["path"] else f"- `{_cell(e['match'])}`")
    if c["other_versions_seen"]:
        lines.append(f"- Other versions also seen in the image: {', '.join(c['other_versions_seen'])}")
        for v, found in (c.get("other_versions_found_at") or {}).items():
            lines += [f"  - {_cell(v)}: " + (f"`{_cell(e['path'])}`: `{_cell(e['match'])}`" if e["path"]
                                             else f"`{_cell(e['match'])}`") for e in found]
    lines += [
        "",
        "## Vulnerability",
        "",
        f"- {v['cve']}: {_cell(v['kev_name'])}",
        f"- On CISA's KEV list since {_cell(v['kev_date_added'])}; known ransomware use: {_cell(v['kev_ransomware'])}",
        f"- Affected range (NVD): {_cell(v['affected_range'])}",
        f"- CVE published: {_cell(v['cve_published']) or 'unknown'}",
        ("- First fixed upstream: " + (f"{fix['version']}, released {fix['released']}" if fix else "unknown")
         + (f" ({fix['source']})" if fix and fix.get("source") else "")),
        f"- NVD: {v['nvd']}",
        "",
        "## Code presence",
        "",
        f"Status: **{p['status']}**" + (f". Where an attacker must be: {_cell(p['attack'])}" if p.get("attack") else "")
        + (f". Vulnerable code: {_cell(p['code'])}" if p.get("code") else ""),
        "",
        "| Needs | Status | Evidence |",
        "|---|---|---|",
    ]
    lines += [f"| {_cell(n['need'])} | {_cell(n['status'])} | {_cell(n['evidence'])} |" for n in p["needs"]]
    lines += ["", "## Tools and data", "",
              f"- PatchGap {t['patchgap']}",
              "- unblob image: " + (f"`{t['unblob_image'].get('digest') or t['unblob_image'].get('image')}`"
                                    if t["unblob_image"] else _cell(t["unblob_image_note"])),
              f"- KEV snapshot: newest entry {_cell(t['kev_snapshot_newest_entry'])}"]
    lines += [f"- {name}: `{digest[:16]}…`" for name, digest in t["data_files_sha256"].items()]
    lines += ["", "## Reproduce", ""] + [f"{i}. {step}" for i, step in enumerate(r["reproduce"], 1)]
    lines += ["", "## Limits", ""] + [f"- {x}" for x in r["limits"]] + [""]
    return "\n".join(lines)
