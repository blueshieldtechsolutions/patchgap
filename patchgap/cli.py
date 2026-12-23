# SPDX-License-Identifier: Apache-2.0
"""patchgap: how old is the code inside this router, camera or NAS?

  patchgap lookup <vendor/model>     what the firmware index knows about a device
  patchgap scan <firmware file>      unpack a firmware file locally and report what is inside
  patchgap key                       show, create or set your key for the hosted index
  patchgap watch <vendor/model>      email alerts for new firmware or ended updates (Pro)
  patchgap login <email>             tie your key to your email, so you can upgrade
  patchgap index build|info          build or describe the index
"""
import argparse
import getpass
import json
import os
import sys
import textwrap
from datetime import date, datetime, timezone
from pathlib import Path

from . import __version__, api, evidence, sbom
from .analyze import Knowledge, analyze, unpack_status
from .index import build, by_sha256, default_path, find, load
from .scan import UNPACK_TIMEOUT, ScanError, scan_extracted, scan_file
from .score import lines as score_lines
from .score import score

MAX_DEVICES = 8


def fmt_age(y):
    return f"{y:.1f} y" if y is not None else "?"


def render(title, meta, a, show_all, w, not_unpacked_reason=None, gap=None):
    w(title)
    for m in meta:
        w("  " + m)
    if not a["unpacked"]:
        w("  Not analyzed: " + (not_unpacked_reason or
                                f"unpacking gave {a['executables']} executables; "
                                "the image may be encrypted or in an unsupported format"))
        w("")
        return
    u = a.get("unpack") or {}
    if u.get("state") == "partial":
        w(f"  Only partly unpacked: {u.get('reason')}. Matches that rest on code not being found are marked "
          "not checked, and the PatchGap score is a lower bound.")
    s = a["summary"]
    parts = [f"{s['components']} open-source components"]
    if s["median_age_at_ship"] is not None:
        parts.append(f"median age when this firmware came out: {s['median_age_at_ship']:.1f} years")
    elif s["median_age_today"] is not None:
        parts.append(f"median age today: {s['median_age_today']:.1f} years")
    if s["oldest"]:
        o = s["oldest"]
        parts.append(f"oldest: {o['component']} {o['version']} ({o['released'][:4]})")
    w("  " + "; ".join(parts))
    if a["kernel_images"]:
        k = a["kernel_images"][0]
        w(f"  kernel {k['version']} ({', '.join(k['arch']) or 'arch unknown'}), {a['kernel_modules']} modules; "
          f"programs: {', '.join(a['cpu']) or 'none'}")
    for line in score_lines(gap, show_all=show_all):
        w("  " + line)
    groups = {st: [h for h in a["kev"] if h["status"] == st]
              for st in ("present", "unverified", "not_checked", "fixed", "absent")}
    w("")
    w(f"  Actively exploited bugs (CISA KEV) in code this firmware ships: {len(groups['present'])}")
    for h in groups["present"]:
        ransom = ", used by ransomware" if h.get("ransomware") == "Known" else ""
        tier = f" [{h['confidence']}]" if h.get("confidence") else ""
        w(f"    {h['cve']:<15} {h['component']} {h['version']:<9} {h['code']}{tier}")
        w(f"    {'':<15} attacker: {h['attack']}; on CISA's list since {h['date_added']}{ransom}")
        if show_all:
            for why in h["why"]:
                w(f"    {'':<15} why: {why}")
    rest = len(groups["unverified"]) + len(groups["not_checked"]) + len(groups["fixed"]) + len(groups["absent"])
    found = " in every copy found" if (a.get("unpack") or {}).get("state") == "partial" else ""
    if rest and not show_all:
        unchecked = (f", {len(groups['not_checked'])} not checked because the image only partly unpacked"
                     if groups["not_checked"] else "")
        fixed = f", {len(groups['fixed'])} already fixed by the distribution's package{found}" if groups["fixed"] else ""
        w(f"    plus {len(groups['unverified'])} where the code could not be confirmed{unchecked}{fixed} and "
          f"{len(groups['absent'])} ruled out because the code is not in this build (--all lists them)")
    if show_all:
        for st, label in (("unverified", "Could not confirm the code is built"),
                          ("not_checked", "Not checked: the image only partly unpacked"),
                          ("fixed", "Already fixed by the distribution's package" + found),
                          ("absent", "Ruled out: code not in this build")):
            if groups[st]:
                w(f"  {label}: {len(groups[st])}")
                for h in groups[st]:
                    w(f"    {h['cve']:<15} {h['component']} {h['version']:<9} "
                      + (h["fix_check"]["source"] if h.get("fix_check") else " | ".join(h["why"])))
    w("")
    w(f"  {'component':<16} {'version':<12} {'released':<11} {'age at release':>14} {'age today':>10}")
    for c in a["components"]:
        w(f"  {c['component']:<16} {c['version']:<12} {c['released'] or '?':<11} {fmt_age(c['age_at_ship']):>14} "
          f"{fmt_age(c['age_today']):>10}")
    if s["undated"]:
        w(f"  no upstream release date found for: {', '.join(s['undated'])}")
    w("")


def fw_meta(fw):
    meta = [f"firmware {fw['version']} ({fw['role']}), released {fw['date'] or '?'} per the {fw['date_source'] or '?'}"]
    if fw.get("sha256"):
        meta.append(f"file {fw['file_name']}  sha256 {fw['sha256'][:16]}...")
    return meta


def cmd_lookup(a):
    query = " ".join(a.query)
    cfg = api.load_config()
    base = None if (a.offline or a.index) else api.api_url(cfg)
    if base:
        try:
            return lookup_remote(query, a, cfg, base)
        except api.ApiUnavailable as e:
            print(f"patchgap: {e}; showing the sample index shipped with patchgap instead", file=sys.stderr)
    return lookup_local(query, a)


def stderr(m):
    print(m, file=sys.stderr)


def lookup_remote(query, a, cfg, base):
    key = api.ensure_key(cfg, base, log=stderr)
    res = api.request("GET", "/v1/lookup", base=base, key=key, params={"q": query})
    results = res.get("results") or []
    if a.json:
        print(json.dumps(res, indent=1))
        return 0 if results else 1
    if not results:
        print(res.get("message") or f"No device matching '{query}' in the PatchGap index.")
    for item in results:
        render_remote(item, a.all, print)
    if (res.get("total") or 0) > len(results):
        print(f"Showing {len(results)} of {res['total']} matching devices; add more of the model name to narrow it down.")
    if res.get("plan") == "starter":
        q = res.get("quota") or {}
        line = f"Free starter key: {q.get('remaining', '?')} of {q.get('limit', '?')} lookups left today."
        if results:
            line += " Components, CVE lists and firmware history need Pro"
            line += f": {res['upgrade_url']}" if res.get("upgrade_url") else "."
        print(line)
    return 0 if results else 1


def history_line(others, limit=8):
    """One line for the releases not shown in full, newest first, noting builds the vendor has since removed."""
    def one(f):
        a = f.get("analysis") or {}
        day = f.get("date") or "?"
        if "same file date" in (f.get("date_source") or ""):  # an upload date: the release is this old or older
            day = f"by {day}"
        text = f"{f['version']} ({day})"
        text += f": {a['summary']['kev']['present']} KEV" if a.get("unpacked") else ""
        gone = f.get("removed_from_vendor_site")
        return text + (f", removed from the vendor's site {gone}" if gone else "")
    more = f"; and {len(others) - limit} older" if len(others) > limit else ""
    return f"  Older releases: {'; '.join(one(f) for f in others[:limit])}{more}. --all shows each in full.\n"


def render_remote(item, show_all, w):
    d = item["device"]
    title = f"{d['vendor']} {d['model']} ({d['category']})"
    if item.get("detail"):
        fws = item["detail"]["firmware"]
        shown = fws if show_all else fws[:1]
        for fw in shown:
            render(title, fw_meta(fw), fw["analysis"], show_all, w, fw.get("not_unpacked_reason"), fw.get("patchgap"))
        if fws[len(shown):]:
            w(history_line(fws[len(shown):]))
        return
    latest = item["latest"]
    fw = latest["firmware"]
    w(title)
    w(f"  firmware {fw['version']} (latest), released {fw.get('date') or '?'}"
      + (f" per the {fw['date_source']}" if fw.get("date_source") else ""))
    if not latest.get("analyzed"):
        w("  Not analyzed: " + (latest.get("not_analyzed_reason") or "could not be unpacked"))
        w("")
        return
    s = latest["summary"]
    parts = [f"{s['components']} open-source components"]
    if s.get("median_age_at_ship") is not None:
        parts.append(f"median age when this firmware came out: {s['median_age_at_ship']:.1f} years")
    if s.get("oldest"):
        o = s["oldest"]
        parts.append(f"oldest: {o['component']} {o['version']} ({(o.get('released') or '?')[:4]})")
    w("  " + "; ".join(parts))
    for line in score_lines(latest.get("patchgap")):
        w("  " + line)
    k = s["kev"]
    ruled_out = k.get("absent", 0) + k.get("fixed", 0)
    extra = f" (plus {k['unverified']} unconfirmed, {ruled_out} ruled out)" if k.get("unverified") or ruled_out else ""
    w(f"  Actively exploited bugs (CISA KEV) in code this firmware ships: {k['present']}{extra}")
    w("")


def lookup_local(query, a):
    index = load(a.index)
    devs = find(index, query)
    if a.json:
        print(json.dumps(devs, indent=1))
        return 0 if devs else 1
    if not devs:
        vendors = sorted({d["vendor"] for d in index["devices"]})
        print(f"No device matching '{query}' among the {len(index['devices'])} in this index. "
              f"Vendors in it: {', '.join(vendors)}.")
        return 1
    for d in devs[:MAX_DEVICES]:
        shown = d["firmware"] if a.all else d["firmware"][:1]
        for fw in shown:
            render(f"{d['vendor']} {d['model']} ({d['category']})", fw_meta(fw), fw["analysis"], a.all, print,
                   fw.get("not_unpacked_reason"), score(fw["analysis"], fw.get("date"), fw.get("date_source")))
        others = d["firmware"][len(shown):]
        if others:
            line = "; ".join(f"{f['version']} ({f['date'] or '?'}): {f['analysis']['summary']['kev']['present']} KEV"
                             if f["analysis"]["unpacked"] else f"{f['version']}: not analyzed" for f in others)
            print(f"  Also in the index: {line}. --all shows each.\n")
    if len(devs) > MAX_DEVICES:
        print(f"{len(devs) - MAX_DEVICES} more devices match; narrow the search.")
    print(f"Index built {index['built']}; CISA KEV entries up to {index.get('kev_newest_entry')}.")
    return 0


def cmd_scan(a):
    knowledge = Knowledge()
    log = stderr
    try:
        res = scan_extracted(a.firmware) if a.extracted else scan_file(
            a.firmware, timeout=a.timeout, min_free=a.min_free_gb * 1e9, log=log)
    except ScanError as e:
        print(f"patchgap: {e}", file=sys.stderr)
        return 2
    fw_date = date.fromisoformat(a.date) if a.date else None
    analysis = analyze(res["identify"], knowledge, firmware_date=fw_date, unpack=unpack_status(res))
    gap = score(analysis, fw_date)
    known_dev = known_fw = None
    try:
        known_dev, known_fw = by_sha256(load(a.index), res["sha256"])
    except (FileNotFoundError, ValueError):
        pass
    if a.json:
        out = {k: v for k, v in res.items() if k != "identify"}
        out.update(analysis=analysis, patchgap=gap, index_match=({"device": f"{known_dev['vendor']} {known_dev['model']}",
                                                     "firmware": known_fw["version"]} if known_dev else None))
        print(json.dumps(out, indent=1))
    else:
        meta = [f"{res['unpacked_files']} files unpacked" + (f" in {res['unpack_seconds']}s" if res["unpack_seconds"] else "")
                + ("; unpacking stopped early" if res["stopped_early"] else "")]
        if res["sha256"]:
            meta.append(f"sha256 {res['sha256']}")
        if known_dev:
            meta.append(f"same file as {known_dev['vendor']} {known_dev['model']} firmware {known_fw['version']} in the index")
        if not fw_date:
            meta.append("ages are as of today and there is no PatchGap score; pass --date YYYY-MM-DD "
                        "(the firmware's release date) for both")
        render(res["file"], meta, analysis, a.all, print, gap=gap)
        print("Nothing was uploaded; the unpacked files have been deleted." if not a.extracted else "")
    for path in write_exports(a, res, analysis, known_dev, known_fw):
        log(f"wrote {path}")
    if a.fail_on_kev and analysis["summary"]["kev"]["present"]:
        return 3
    return 0


def scanned_release(a, res, analysis, known_dev=None, known_fw=None):
    """A scanned file in the index's shapes, so evidence reports and SBOMs read it like an index entry."""
    dev, fw = known_dev or {}, known_fw or {}
    return ({"id": dev.get("id"), "vendor": dev.get("vendor"), "model": dev.get("model"), "category": dev.get("category")},
            {"version": fw.get("version"), "file_name": res["file"], "sha256": res["sha256"], "bytes": res.get("bytes"),
             "url": fw.get("url"), "date": a.date or fw.get("date"),
             "date_source": "given with --date" if a.date else fw.get("date_source"), "analysis": analysis,
             "scan": {"scanned_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                      "unblob_image": res.get("unblob_image")}})


def write_exports(a, res, analysis, known_dev=None, known_fw=None):
    """The SBOMs and evidence reports asked for with --cyclonedx, --spdx and --evidence; returns the paths written."""
    if not (a.cyclonedx or a.spdx or a.evidence):
        return []
    device, firmware = scanned_release(a, res, analysis, known_dev, known_fw)
    written = []
    for path, make in ((a.cyclonedx, sbom.cyclonedx), (a.spdx, sbom.spdx)):
        if path:
            Path(path).write_text(json.dumps(make(device, firmware), indent=1) + "\n", encoding="utf-8")
            written.append(path)
    if a.evidence:
        out = Path(a.evidence)
        out.mkdir(parents=True, exist_ok=True)
        for r in evidence.reports(device, firmware, kev_newest=Knowledge().kev_newest):
            for suffix, text in ((".json", json.dumps(r, indent=1) + "\n"), (".md", evidence.markdown(r))):
                (out / f"{r['finding']['cve']}{suffix}").write_text(text, encoding="utf-8")
                written.append(str(out / f"{r['finding']['cve']}{suffix}"))
    return written


def cmd_index(a):
    if a.index_cmd == "build":
        index, out = build(a.results_dir, Knowledge(), a.output)
        fws = [f for d in index["devices"] for f in d["firmware"]]
        print(f"wrote {out}: {len(index['devices'])} devices, {len(fws)} firmware files, "
              f"{sum(f['analysis']['unpacked'] for f in fws)} analyzed")
        return 0
    index = load(a.index)
    fws = [f for d in index["devices"] for f in d["firmware"]]
    cats = sorted({d["category"] for d in index["devices"]})
    print(f"{a.index or default_path()}: built {index['built']}, CISA KEV entries up to {index.get('kev_newest_entry')}")
    counts = ", ".join(f"{sum(1 for d in index['devices'] if d['category'] == c)} {c}" for c in cats)
    print(f"{len(index['devices'])} devices ({counts}), {len(fws)} firmware files, "
          f"{sum(f['analysis']['unpacked'] for f in fws)} analyzed")
    return 0


def hosted(cfg, what):
    base = api.api_url(cfg)
    if not base:
        stderr(f"{what} needs the hosted PatchGap index, which isn't live yet. Lookups use the sample index "
               "shipped with patchgap; set PATCHGAP_API_URL to use a hosted index.")
    return base


def cmd_key(a):
    cfg = api.load_config()
    if a.set is not None:
        cfg["key"] = (a.set or getpass.getpass("PatchGap API key: ")).strip()
        print(f"Saved key {api.mask(cfg['key'])} in {api.save_config(cfg)}.")
        return 0
    if a.clear:
        cfg.pop("key", None)
        api.save_config(cfg)
        print("Removed the saved key.")
        return 0
    base = hosted(cfg, "An API key")
    if not base:
        return 1
    if a.new:
        if os.environ.get("PATCHGAP_API_KEY"):
            stderr("PATCHGAP_API_KEY is set, and it overrides any saved key; unset it first.")
            return 1
        cfg.pop("key", None)
    key = api.ensure_key(cfg, base, log=stderr)
    me = api.request("GET", "/v1/me", base=base, key=key)
    if a.json:
        print(json.dumps({**me, "key": api.mask(key)}, indent=1))
        return 0
    q = me.get("quota") or {}
    print(f"key {api.mask(key)}: {me.get('plan', '?')} plan, {q.get('remaining', '?')} of {q.get('limit', '?')} "
          f"lookups left today" + (f", signed in as {me['email']}" if me.get("email") else ""))
    return 0


def cmd_watch(a):
    cfg = api.load_config()
    base = hosted(cfg, "Watching a device")
    if not base:
        return 1
    key = api.ensure_key(cfg, base, log=stderr)
    try:
        res = api.request("POST", "/v1/watch", base=base, key=key, body={"query": " ".join(a.query)})
    except api.ApiError as e:
        if e.code != "ambiguous" or not e.candidates:
            raise
        stderr(f"patchgap: {e} Narrow it down:")
        for c in e.candidates[:10]:
            stderr(f"  {c.get('vendor')} {c.get('model')}")
        return 1
    if a.json:
        print(json.dumps(res, indent=1))
        return 0
    w = res.get("watch") or {}
    print(f"Watching {w.get('vendor')} {w.get('model')}: you'll get an email when new firmware ships or updates stop "
          f"({res.get('watches', '?')} of {res.get('limit', '?')} watches used).")
    return 0


def cmd_login(a):
    cfg = api.load_config()
    base = hosted(cfg, "Signing in")
    if not base:
        return 1
    key = api.ensure_key(cfg, base, log=stderr)
    res = api.request("POST", "/v1/auth/login", base=base, key=key, body={"email": a.email})
    print(json.dumps(res, indent=1) if a.json else res.get("message") or "Check your email for a sign-in link.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="patchgap", description="How old is the code inside this router, camera or NAS?",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=textwrap.dedent("""\
                                     examples:
                                       patchgap lookup asus rt-ax88u
                                       patchgap lookup reolink --all
                                       patchgap scan firmware.bin --date 2024-08-09
                                       patchgap scan --extracted ./squashfs-root"""))
    ap.add_argument("--version", action="version", version=f"patchgap {__version__}")
    ap.add_argument("--index", help="index file (default: $PATCHGAP_INDEX or the sample index shipped with patchgap)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    lk = sub.add_parser("lookup", help="what the firmware index knows about a device")
    lk.add_argument("query", nargs="+", help="vendor and/or model, e.g. asus rt-ax88u")
    lk.add_argument("--all", action="store_true", help="every firmware release in the index, and every CVE with reasons")
    lk.add_argument("--json", action="store_true", help="machine-readable output")
    lk.add_argument("--offline", action="store_true", help="use the sample index shipped with patchgap, not the hosted one")

    sc = sub.add_parser("scan", help="unpack a firmware file on this machine and report what is inside")
    sc.add_argument("firmware", help="firmware file (or, with --extracted, an already unpacked folder)")
    sc.add_argument("--extracted", action="store_true", help="the path is a folder you already unpacked; no Docker needed")
    sc.add_argument("--date", help="the firmware's release date (YYYY-MM-DD), for component ages at release")
    sc.add_argument("--all", action="store_true", help="every CVE, with reasons")
    sc.add_argument("--json", action="store_true", help="machine-readable output")
    sc.add_argument("--fail-on-kev", action="store_true", help="exit with status 3 if a KEV bug's code ships (for CI)")
    sc.add_argument("--timeout", type=int, default=UNPACK_TIMEOUT,
                    help=f"seconds to allow for unpacking (default {UNPACK_TIMEOUT}, 20 minutes)")
    sc.add_argument("--cyclonedx", metavar="FILE", help="also write a CycloneDX 1.6 SBOM of the firmware to FILE")
    sc.add_argument("--spdx", metavar="FILE", help="also write an SPDX 2.3 SBOM of the firmware to FILE")
    sc.add_argument("--evidence", metavar="DIR",
                    help="also write an evidence report (JSON and Markdown) for each KEV match into DIR")
    sc.add_argument("--min-free-gb", type=float, default=2.0, help="stop unpacking below this much free disk (default 2)")

    ky = sub.add_parser("key", help="show, create or set your key for the hosted index")
    g = ky.add_mutually_exclusive_group()
    g.add_argument("--new", action="store_true", help="replace the saved key with a new free starter key")
    g.add_argument("--set", nargs="?", const="", metavar="KEY",
                   help="save a key, e.g. from a Pro account (asks for it if not given, keeping it out of shell history)")
    g.add_argument("--clear", action="store_true", help="remove the saved key")
    ky.add_argument("--json", action="store_true", help="machine-readable output")

    wa = sub.add_parser("watch", help="email me when a device gets new firmware or stops getting updates (Pro)")
    wa.add_argument("query", nargs="+", help="vendor and/or model")
    wa.add_argument("--json", action="store_true", help="machine-readable output")

    li = sub.add_parser("login", help="tie your key to your email, so you can upgrade")
    li.add_argument("email")
    li.add_argument("--json", action="store_true", help="machine-readable output")

    ix = sub.add_parser("index", help="build or describe the index")
    ixs = ix.add_subparsers(dest="index_cmd", required=True)
    b = ixs.add_parser("build", help="build an index from analysis result files")
    b.add_argument("results_dir")
    b.add_argument("-o", "--output", help="where to write it (default: the index shipped with patchgap)")
    ixs.add_parser("info", help="what is in the index")

    a = ap.parse_args(argv)
    try:
        return {"lookup": cmd_lookup, "scan": cmd_scan, "index": cmd_index, "key": cmd_key, "watch": cmd_watch,
                "login": cmd_login}[a.cmd](a)
    except api.ApiError as e:
        msg = f"patchgap: {e}" + (f" (try again in {e.retry_after} seconds)" if e.retry_after else "")
        stderr(msg + (f"\n  upgrade: {e.upgrade_url}" if e.upgrade_url else ""))
        return 1
    except (api.ApiUnavailable, FileNotFoundError, ValueError) as e:
        stderr(f"patchgap: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
