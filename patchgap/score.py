# SPDX-License-Identifier: Apache-2.0
"""The PatchGap score: how long the oldest upstream fix a firmware lacked had been out when the firmware shipped.

Only CISA KEV bugs whose code was found in the build (status "present") count. A fix counts from the later of
two days: the day its first fixed upstream release came out, and the day the CVE was published (when the fix
became known as a security fix). Both come from patchgap/data/kev_fixes.json.

A release whose date is only the day a vendor re-uploaded its files gets no score, because that date can be
later than the real release and would make the gap look longer than it was. How long its oldest missing fix
has been out is still reported, since that does not depend on the release date."""
import json
from datetime import date
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
SERVER_DATE_SOURCE = "file date on the vendor's server"
# When a vendor re-uploads its archive, old files all get the same date: then the date only says "on or before".
UPLOAD_DATE_SOURCE = ("vendor's server, which shows the same file date for several releases "
                      "(an upload date, so the release may be older)")
UPLOAD_DATE_MARK = "same file date"


def load_fixes(path=DATA / "kev_fixes.json"):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def trusted_date(source):
    """False when the date is only an upload date shared by several releases."""
    return UPLOAD_DATE_MARK not in (source or "")


def _day(d):
    return date.fromisoformat(d[:10]) if isinstance(d, str) else d


def fix_for(hit, fixes):
    """When the upstream fix for one KEV hit was out and known, or None when its release date is unknown."""
    entry = fixes.get(hit["cve"]) or {}
    fix = (entry.get("fixes") or {}).get(hit.get("range")) or {}
    if not fix.get("released"):
        return None
    published = entry.get("published")
    commit = (entry.get("fix_commits") or [None])[0]
    return {"cve": hit["cve"], "component": hit.get("component"), "version": hit.get("version"),
            "fixed_version": fix["version"], "fixed_released": fix["released"], "published": published,
            "since": max(fix["released"], published) if published else fix["released"],
            "fix_commit": commit}


def score(analysis, firmware_date=None, date_source=None, fixes=None):
    """The score of one analyzed firmware, or None when it was not analyzed."""
    if not analysis or not analysis.get("unpacked"):
        return None
    fixes = load_fixes() if fixes is None else fixes
    present = [h for h in analysis.get("kev") or [] if h.get("status") == "present"]
    missing, unknown = [], []
    for h in present:
        m = fix_for(h, fixes)
        if m:
            missing.append(m)
        else:
            unknown.append(h["cve"])
    missing.sort(key=lambda m: (m["since"], m["cve"]))
    shipped = _day(firmware_date) if firmware_date else None
    at_release = [m for m in missing if shipped and _day(m["since"]) <= shipped]
    days, reason = None, None
    if not shipped:
        reason = "no release date"
    elif not trusted_date(date_source):
        reason = "the release date is only an upload date"
    elif at_release:
        days = (shipped - _day(at_release[0]["since"])).days
    elif unknown:
        reason = "fix dates unknown"
    else:
        days = 0
    return {
        "patchgap_days": days,
        "reason": reason,
        "oldest_missing_at_release": at_release[0] if days else None,
        "missing_at_release": len(at_release) if days is not None else None,
        "oldest_missing_since": missing[0]["since"] if missing else None,
        "missing_fixes": missing,
        "fix_date_unknown": unknown,
    }


def summary(s):
    """A score without CVE details: what starter keys get."""
    if s is None:
        return None
    o = s.get("oldest_missing_at_release")
    return {"patchgap_days": s["patchgap_days"], "reason": s["reason"],
            "oldest_missing_at_release": {"since": o["since"]} if o else None,
            "missing_at_release": s["missing_at_release"], "missing_fixes": len(s["missing_fixes"]),
            "oldest_missing_since": s["oldest_missing_since"], "fix_date_unknown": len(s["fix_date_unknown"])}


def years(days):
    return f"{days / 365.25:.1f} years"


def lines(s, today=None, show_all=False):
    """Plain-language lines for a score (summary counts work too: missing_fixes may be a number)."""
    if s is None:
        return []
    today = today or date.today()
    n_missing = s["missing_fixes"] if isinstance(s["missing_fixes"], int) else len(s["missing_fixes"])
    out = []
    days = s["patchgap_days"]
    if days:
        o = s.get("oldest_missing_at_release") or {}
        head = f"PatchGap: {days:,} days ({years(days)}). When it came out, it lacked a fix for an actively exploited bug"
        out.append(head + (f" that had been out since {o['since']}." if o.get("since") else "."))
        if o.get("cve"):
            out.append(f"  Oldest: {o['cve']} in {o['component']} {o['version']}, fixed upstream in {o['fixed_version']} "
                       f"({o['fixed_released']})" + (f", published {o['published']}" if o["published"] else "") + ".")
    elif days == 0:
        out.append("PatchGap: 0 days. No fix for an actively exploited bug in its code was out yet when it came out.")
    else:
        out.append(f"PatchGap: not scored ({s['reason']}).")
    if n_missing:
        since = s["oldest_missing_since"]
        age = (today - _day(since)).days
        out.append(f"It lacks {n_missing} upstream {'fix' if n_missing == 1 else 'fixes'} for actively exploited bugs; "
                   f"the oldest has been out since {since} ({years(age)}).")
    unknown = s["fix_date_unknown"] if isinstance(s["fix_date_unknown"], int) else len(s["fix_date_unknown"])
    if unknown:
        out.append(f"{unknown} more {'is' if unknown == 1 else 'are'} not counted: no known upstream fix date.")
    if show_all and not isinstance(s["missing_fixes"], int):
        for m in s["missing_fixes"]:
            commit = m.get("fix_commit")
            ref = f"; fix {commit['repo'].rstrip('/')}/commit/{commit['commit'][:12]}" if commit else ""
            out.append(f"  {m['cve']:<15} {m['component']} {m['version']}: fixed in {m['fixed_version']} "
                       f"({m['fixed_released']}), known since {m['since']}{ref}")
    return out
