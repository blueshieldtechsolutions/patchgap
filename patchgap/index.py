# SPDX-License-Identifier: Apache-2.0
"""The firmware index: for each device and firmware release, what is inside and how old it is.

The full index is PatchGap's paid service: vendor firmware crawled, unpacked and
analyzed continuously, with history. The CLI ships a sample index built from the
kill test (30 routers, cameras and NAS, 47 firmware files). `patchgap index build`
rebuilds an index from analysis result files.
"""
import json
import os
import re
from datetime import date
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

from .analyze import analyze, unpack_status
from .score import SERVER_DATE_SOURCE, UPLOAD_DATE_SOURCE, score, summary, trusted_date

DEFAULT = Path(__file__).resolve().parent / "data" / "index.json"
FORMAT = 1


def default_path():
    return Path(os.environ.get("PATCHGAP_INDEX") or DEFAULT)


def firmware_date(r):
    if r.get("date") and r.get("date_source"):  # from the crawler, which already knows where its date came from
        try:
            return date.fromisoformat(r["date"]), r["date_source"]
        except ValueError:
            pass
    if r.get("vendor_date"):
        return date.fromisoformat(r["vendor_date"]), "vendor download page"
    try:
        return parsedate_to_datetime(r["last_modified"]).date(), SERVER_DATE_SOURCE
    except (TypeError, ValueError, KeyError):
        return None, None


def why_not_unpacked(r):
    """Why a firmware was not analyzed (or, for one that only partly unpacked, what may be missing)."""
    return unpack_status(r)["reason"]


def upload_dates(records):
    """(host, date) pairs where the vendor's server gives different releases the same file date: a re-upload,
    so the date says only that each release is that old or older."""
    seen = {}
    for r, day, src in records:
        if day and src == SERVER_DATE_SOURCE:
            seen.setdefault((urlsplit(r.get("url") or "").hostname, day), set()).add(r.get("version"))
    return {k for k, versions in seen.items() if len(versions) > 1}


def build(results_dir, knowledge, out_path=None):
    """An index from a folder of result files (one JSON per firmware file, as the kill test wrote them)."""
    return build_from([json.loads(p.read_text()) for p in sorted(Path(results_dir).glob("*.json"))], knowledge, out_path)


def build_from(results, knowledge, out_path=None):
    """An index from result records: device_id, vendor, model, category, role, version, url, a date (vendor_date,
    or date and date_source, or last_modified), the file's sha256 and bytes, identify.py's output and unblob's."""
    records = [(r, *firmware_date(r)) for r in results if "device_id" in r]
    shared = upload_dates(records)
    devices = {}
    for r, fw_date, fw_date_src in records:
        if fw_date_src == SERVER_DATE_SOURCE and (urlsplit(r.get("url") or "").hostname, fw_date) in shared:
            fw_date_src = UPLOAD_DATE_SOURCE
        idf = r.get("identify") or {}
        unpack = unpack_status(r)
        a = analyze(idf, knowledge, firmware_date=fw_date if trusted_date(fw_date_src) else None, unpack=unpack)
        dev = devices.setdefault(r["device_id"], {"id": r["device_id"], "category": r["category"],
                                                  "vendor": r["vendor"], "model": r["model"], "firmware": []})
        dev["firmware"].append({
            "role": r["role"], "version": r.get("version"), "date": fw_date.isoformat() if fw_date else None,
            "date_source": fw_date_src, "file_name": r.get("file_name"), "sha256": r.get("sha256"),
            "bytes": r.get("bytes"), "url": r.get("url"), "analysis": a,
            "scan": {"scanned_at": r.get("scanned_at"), "unblob_image": r.get("unblob_image")},
            "not_unpacked_reason": None if a["unpacked"] else unpack["reason"],
        })
    order = {"latest": 0, "latest-alt-os": 1, "older": 2}
    for dev in devices.values():
        dev["firmware"].sort(key=lambda f: (order.get(f["role"], 9), f["date"] or ""))
    index = {"format": FORMAT, "built": date.today().isoformat(), "kev_newest_entry": knowledge.kev_newest,
             "devices": sorted(devices.values(), key=lambda d: (d["vendor"].lower(), d["model"].lower()))}
    out = Path(out_path or DEFAULT)
    out.write_text(json.dumps(index, indent=1))
    return index, out


def load(path=None):
    path = Path(path or default_path())
    if not path.exists():
        raise FileNotFoundError(f"no index at {path}; build one with: patchgap index build <results folder>")
    index = json.loads(path.read_text())
    if index.get("format") != FORMAT:
        raise ValueError(f"{path} is index format {index.get('format')}, this patchgap reads format {FORMAT}")
    return index


def norm(s):
    return re.sub(r"[^a-z0-9]+", "", s.lower())


def find(index, query):
    """Devices whose vendor + model contain every word of the query (punctuation ignored)."""
    words = [norm(w) for w in query.split() if norm(w)]
    out = []
    for d in index["devices"]:
        hay = norm(f"{d['vendor']} {d['model']} {d['id']}")
        if words and all(w in hay for w in words):
            out.append(d)
    return out


def by_sha256(index, digest):
    for d in index["devices"]:
        for f in d["firmware"]:
            if digest and f.get("sha256") == digest:
                return d, f
    return None, None


def unpack_brief(analysis):
    """The unpack state of an analysis, as the lookup shows it; analyses made before states existed have none."""
    u = (analysis or {}).get("unpack")
    return {k: u.get(k) for k in ("state", "label", "reason")} if u else None


def summarize(device, detail=False):
    """One device as GET /v1/lookup returns it: a summary of the latest firmware, plus every
    release with its full analysis when the plan includes detail."""
    latest = device["firmware"][0]
    a = latest["analysis"]
    dates = [f["date"] for f in device["firmware"] if f.get("date")]
    fws = [dict(f, patchgap=score(f["analysis"], f.get("date"), f.get("date_source"))) for f in device["firmware"]]
    return {
        "device": {"id": device["id"], "vendor": device["vendor"], "model": device["model"],
                   "category": device["category"], "firmware_count": len(device["firmware"]),
                   "last_update": max(dates) if dates else None},
        "latest": {"firmware": {k: latest.get(k) for k in ("version", "date", "date_source")},
                   "analyzed": a["unpacked"], "not_analyzed_reason": latest.get("not_unpacked_reason"),
                   "unpack": unpack_brief(a),
                   "patchgap": summary(fws[0]["patchgap"]), "summary": a["summary"] if a["unpacked"] else None},
        "detail": {"firmware": fws} if detail else None,
    }
