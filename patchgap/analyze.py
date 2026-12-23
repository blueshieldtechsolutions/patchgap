# SPDX-License-Identifier: Apache-2.0
"""Turn what identify.py saw in a firmware into a PatchGap report: each open-source
component with its upstream release date and age, and every actively exploited CVE
(CISA KEV) whose version range it falls in, checked for whether the vulnerable code
actually ships in this build."""
import csv
import statistics
from datetime import date, datetime
from pathlib import Path

from .applicability import assess, load_requirements
from .clean import clean_components
from .distro import fix_check, load_debian_fixes
from .vermatch import kev_hits, load_rules

DATA = Path(__file__).resolve().parent / "data"
MIN_ELF = 5  # fewer executables than this and the firmware did not really unpack
# Code-presence status of a KEV match (applicability.py). not_checked: the check would have ruled the CVE out,
# but the image only partly unpacked, and a partial tree cannot prove that code is absent.
# fixed: the check did not rule the CVE out, but the installed package has the distribution's fix (distro.py).
STATUS_ORDER = {"present": 0, "unverified": 1, "not_checked": 2, "fixed": 3, "absent": 4}
UNPACK_STATES = {  # how far unpacking got, in the words reports use
    "complete": "unpacked completely",
    "partial": "only partly unpacked",
    "not_recognized": "inner image not recognized (likely encrypted)",
    "failed": "could not be unpacked",
}
# Confidence tiers, shown with every finding (docs/methodology.md). Confirmed needs an independent fix check that
# says the bug is unfixed: a vendor advisory, a distro package tracker or a fix check on the binary.
TIERS = ("confirmed", "probable", "possible", "not_affected")
SPECIFIC_NEEDS = {"apache_mod_rewrite", "php_cgi", "php_fpm"}  # plus every kernel subsystem
INFERRED_NEEDS = {"compat", "kernel_64bit", "kernel_arm32", "no_cpu_timers_task_work", "libc_musl"}


class Knowledge:
    """Public data a report is built from: KEV rules with NVD ranges, what each CVE needs,
    and upstream release dates of component versions."""

    def __init__(self, data_dir=DATA):
        data_dir = Path(data_dir)
        self.rules = load_rules(data_dir)
        self.reqs = load_requirements(data_dir / "kev_requirements.json")
        self.debian_fixes = load_debian_fixes(data_dir / "debian_fixes.json")
        self.dates, self.date_sources = {}, {}
        with open(data_dir / "upstream_dates.csv", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                self.dates[(row["component"], row["version"])] = row["release_date"]
                self.date_sources[(row["component"], row["version"])] = row.get("source") or None
        self.kev_newest = max((r["date_added"] for r in self.rules), default=None)


def years(later, earlier):
    return round((later - earlier).days / 365.25, 1)


def release_date(knowledge, component, version, self_date):
    known = knowledge.dates.get((component, version))
    if known:
        return date.fromisoformat(known), "upstream release listing"
    if self_date:  # OpenSSL prints its own release date next to the version
        try:
            return datetime.strptime(self_date, "%d %b %Y").date(), "date inside the version string"
        except ValueError:
            pass
    return None, None


def unpack_status(res):
    """How far unpacking got, from a scan result (patchgap.scan), an index-builder record or a kill-test result file:
    one of UNPACK_STATES, with unblob's exit code and error, why it stopped early, and the reason in words.

      complete        unblob finished, nothing it tried to extract failed, every file could be read,
                      and enough came out to analyze
      partial         unblob failed or was stopped part way, but something came out: what was found is real,
                      what was not found proves nothing
      not_recognized  the file or its outer container opened, but the image inside was not recognized; usually
                      it is encrypted (PatchGap never decrypts firmware)
      failed          nothing usable came out
    """
    idf = res.get("identify") or {}
    elf = (idf.get("stats") or {}).get("elf_files") or 0
    files = res.get("unpacked_files") or 0
    code = res.get("unpack_exit")
    error = (res.get("unpack_error") or res.get("unpack_stderr_tail") or "").strip() or None
    stopped = res.get("stop_reason") or (
        "unpacking stopped early" if res.get("stopped_early") or res.get("disk_guard_tripped") else None)
    errored = code not in (None, 0)
    magic = str((((res.get("unblob_report") or {}).get("top") or {}).get("magic")) or "")
    failure = (f"unblob stopped with exit code {code}" + (f" ({error})" if error else "")) if errored else None
    if stopped:
        failure = (failure + "; " if failure else "") + f"unpacking stopped at {stopped}"
    report = res.get("unblob_report") or {}
    lost = report.get("failed_extractions") or 0  # unblob exits 0 even when one of these held the main file system
    if lost:
        said = "; ".join(report.get("failed_samples") or [])
        failure = (failure + "; " if failure else "") + (
            f"{lost} extract command{'s' * (lost != 1)} failed" + (f" ({said})" if said else ""))
    if report.get("copy_error"):
        failure = (failure + "; " if failure else "") + report["copy_error"]
    if report.get("ignores_case"):
        failure = (failure + "; " if failure else "") + (
            "the disk it was unpacked on takes names that differ only in case for one file")
    unreadable = (idf.get("stats") or {}).get("unreadable") or 0
    if unreadable:
        failure = (failure + "; " if failure else "") + (
            f"{unreadable} unpacked file{'s' * (unreadable != 1)} or folder{'s' * (unreadable != 1)} could not be read")
    if elf >= MIN_ELF:
        state = "partial" if failure else "complete"
        reason = f"{failure}; part of the image may be missing" if failure else None
    elif "Synology archive" in magic:
        state, reason = "not_recognized", "encrypted Synology archive; PatchGap does not decrypt firmware"
    elif files == 0:
        state = "failed"
        reason = "nothing could be unpacked from the file" + (f" ({failure})" if failure else "")
    elif failure:
        found = elf or idf.get("components")
        state = "partial" if found else "failed"
        reason = (f"{failure}; only {elf} executable{'s' * (elf != 1)} came out, too few to analyze" if found else
                  f"{failure}; nothing usable came out")
    elif elf:
        state = "not_recognized"
        reason = (f"only {elf} executable{'s' * (elf != 1)} came out; the main image was not recognized "
                  "(likely encrypted or in an unsupported format)")
    else:
        state = "not_recognized"
        reason = "the outer container opened but the image inside was not recognized (likely encrypted)"
    return {"state": state, "label": UNPACK_STATES[state], "exit_code": code, "error": error,
            "stopped": stopped, "reason": reason}


def code_evidence(hit):
    """What a present match rests on: specific (a module, marker or binary of the vulnerable code was found),
    inferred (architecture or version rules) or core (the component itself; the bug is in code always built)."""
    if hit.get("status") != "present":
        return None
    present = {n["need"] for n in hit.get("needs") or [] if n["status"] == "present"}
    if present & SPECIFIC_NEEDS or present - SPECIFIC_NEEDS - INFERRED_NEEDS - {"core"}:
        return "specific"
    return "inferred" if present & INFERRED_NEEDS else "core"


def confidence(hit, fix_check=None, complete=True):
    """The confidence tier of one KEV match and why. fix_check is an independent check of this firmware:
    {"verdict": "unfixed" or "fixed", "source": where it comes from}. distro.py only ever says
    fixed, so no match is confirmed yet. complete: whether the image unpacked completely."""
    status = hit.get("status")
    if fix_check and fix_check.get("verdict") == "fixed":
        if not complete:
            return "not_affected", (f"every copy found has the fix, but the image only partly unpacked, so a copy "
                                    f"without it could be missed: {fix_check.get('source')}")
        return "not_affected", f"the fix is proven in this firmware: {fix_check.get('source')}"
    if status == "present":
        if fix_check and fix_check.get("verdict") == "unfixed":
            return "confirmed", (f"the vulnerable code ships, the version is in range, and an independent check says "
                                 f"the bug is unfixed: {fix_check.get('source')}")
        return "probable", ("the vulnerable code ships and the version is in range; a vendor backport of the fix "
                            "is not ruled out")
    if status == "not_checked":
        return "possible", ("the version is in range; the image only partly unpacked, so whether the vulnerable "
                            "code ships could not be checked")
    if status == "unverified":
        return "possible", "the version is in range, but whether the vulnerable code ships could not be confirmed"
    return "not_affected", "the vulnerable code is not in this build"


def analyze(idf, knowledge, firmware_date=None, today=None, unpack=None):
    """The report of one firmware. unpack is unpack_status() of its scan; without it, the tree counts as complete
    when enough came out to analyze."""
    today = today or date.today()
    unpack = unpack or unpack_status({"identify": idf, "unpacked_files": 1})
    complete = unpack["state"] == "complete"
    scored, aside = clean_components(idf.get("components") or {})
    comps, kev = [], []
    for name, info in sorted(scored.items()):
        released, how = release_date(knowledge, name, info["version"], info.get("self_date"))
        lines = info["evidence_by_version"]  # None in scans made before each version kept its own lines
        others = [v for v in info["versions"] if v != info["version"]]
        comps.append({
            "component": name, "version": info["version"],
            "released": released.isoformat() if released else None, "released_source": how,
            "released_url": (getattr(knowledge, "date_sources", {}).get((name, info["version"]))
                             if how == "upstream release listing" else None),
            "age_at_ship": years(firmware_date, released) if released and firmware_date else None,
            "age_today": years(today, released) if released else None,
            "other_versions": others,
            "other_evidence": {v: lines[v] for v in others if v in lines} if lines else {},
            "note": info["note"], "seen_in": info["source"],
            "evidence": info["evidence"][:2] if lines is None else lines.get(info["version"], []),
        })
        for hit in kev_hits(name, info["version"], knowledge.rules):
            hit.update(assess(hit["cve"], name, info["version"], idf, knowledge.reqs, complete=complete))
            hit.update(component=name, version=info["version"])
            check = None if hit["status"] == "absent" else fix_check(
                hit["cve"], idf["components"][name].get("packages"), getattr(knowledge, "debian_fixes", {}))
            if check:
                hit["status"], hit["fix_check"] = "fixed", check
            hit["code_evidence"] = code_evidence(hit)
            hit["confidence"], hit["confidence_why"] = confidence(hit, check, complete)
            kev.append(hit)
    kev.sort(key=lambda h: h["date_added"], reverse=True)  # newest first, then ransomware-linked first
    kev.sort(key=lambda h: (STATUS_ORDER[h["status"]], h.get("ransomware") != "Known"))
    ship = [c["age_at_ship"] for c in comps if c["age_at_ship"] is not None]
    now = [c for c in comps if c["age_today"] is not None]
    oldest = max(now, key=lambda c: c["age_today"]) if now else None
    k = idf.get("kernel") or {}
    elf = (idf.get("stats") or {}).get("elf_files", 0)
    return {
        "unpacked": elf >= MIN_ELF,
        "unpack": unpack,
        "executables": elf,
        "cpu": idf.get("arch") or {},
        "kernel_images": [{"version": i["version"], "arch": sorted(i.get("arch") or {}), "file": i["file"]}
                          for i in k.get("images") or []],
        "kernel_modules": k.get("module_count", 0),
        "components": comps,
        "kev": kev,
        "set_aside": {c: v.get("why") for c, v in aside.items()},
        "summary": {
            "components": len(comps),
            "median_age_at_ship": statistics.median(ship) if ship else None,
            "median_age_today": statistics.median([c["age_today"] for c in now]) if now else None,
            "oldest": {key: oldest[key] for key in ("component", "version", "released", "age_today")} if oldest else None,
            "undated": [f"{c['component']} {c['version']}" for c in comps if c["released"] is None],
            "kev": {s: sum(h["status"] == s for h in kev) for s in STATUS_ORDER},
            "confidence": {t: sum(h["confidence"] == t for h in kev) for t in TIERS},
        },
    }
