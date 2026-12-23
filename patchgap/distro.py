# SPDX-License-Identifier: Apache-2.0
"""Did the distribution already fix this bug? An independent fix check for firmware built on Debian.

Debian fixes a bug without changing the program's own version string: sudo 1.8.19p1-2.1+deb9u3 still says 1.8.19p1.
identify.py records which installed package owns each file a component was found in, and whether the file still has
the checksum the package lists. fix_check() compares the package's version with the one Debian fixed the bug in
(data/debian_fixes.json, from Debian's security tracker).

It only ever answers "fixed" or nothing, and leans toward nothing. Every file the component was found in must belong
to an installed package and match its checksum, and every package must carry Debian's own security-update version
(+deb9u3). A vendor's rebuild (+deb11u3.ui1), a changed file or a second copy outside the packages gives no verdict.
"""
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
TRACKER = "https://security-tracker.debian.org/tracker/"
CODENAMES = {"squeeze": "6", "wheezy": "7"}  # early security updates were named after the release: -7+squeeze9
# the revision of a Debian security update, with nothing of a vendor's added; +b1 is Debian's own rebuild
REVISION = re.compile(r"\d+(?:\.\d+)*(?:[+~]deb(\d+)u\d+|\+(squeeze|wheezy)\d+)(?:\+b\d+)?")


def load_debian_fixes(path=DATA / "debian_fixes.json"):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    return {k: v for k, v in data.items() if not k.startswith("_")}


def _order(c):
    """dpkg's character order: ~ before the end of the string, then letters, then everything else."""
    return -1 if c == "~" else 0 if not c else ord(c) if c.isalpha() else ord(c) + 256


def _compare_part(a, b):
    while a or b:
        ta, tb = re.match(r"\D*", a).group(), re.match(r"\D*", b).group()
        for i in range(max(len(ta), len(tb))):
            x, y = _order(ta[i:i + 1]), _order(tb[i:i + 1])
            if x != y:
                return -1 if x < y else 1
        a, b = a[len(ta):], b[len(tb):]
        na, nb = re.match(r"[0-9]*", a).group(), re.match(r"[0-9]*", b).group()
        if int(na or 0) != int(nb or 0):
            return -1 if int(na or 0) < int(nb or 0) else 1
        a, b = a[len(na):], b[len(nb):]
    return 0


def _split(v):
    epoch, sep, rest = v.partition(":")
    if not sep:
        epoch, rest = "0", v
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
    return int(epoch), upstream, revision


def compare(a, b):
    """dpkg --compare-versions: -1, 0 or 1 (Debian Policy 5.6.12)."""
    (ea, ua, ra), (eb, ub, rb) = _split(a), _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _compare_part(ua, ub) or _compare_part(ra, rb)


def debian_release(version):
    """The Debian release a security-update version was made for ("9"), or None when it is not Debian's own."""
    if not re.fullmatch(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]*", version or ""):
        return None
    m = REVISION.fullmatch(_split(version)[2])
    return (m.group(1) or CODENAMES[m.group(2)]) if m else None


def fix_check(cve, packages, fixes):
    """{"verdict": "fixed", "source", "url", "packages"} when Debian's packages prove the fix, else None.
    packages is what identify.py recorded for the component."""
    entry = fixes.get(cve)
    if not entry or not packages or packages.get("unverified") or not packages.get("owners"):
        return None
    proof = []
    for p in packages["owners"]:
        release = debian_release(p["source_version"])
        fix = entry.get(p["source"])
        if not release or not fix:
            return None
        fixed = (fix.get("releases") or {}).get(release) or fix.get("unstable")
        if not fixed or compare(p["source_version"], fixed) < 0:
            return None
        proof.append({"package": p["package"], "version": p["version"], "source": p["source"], "fixed_in": fixed,
                      "debian_release": release})
    said = ", ".join(sorted({f"{p['package']} {p['version']} (fixed in {p['fixed_in']})" for p in proof}))
    return {"verdict": "fixed", "source": f"Debian's security tracker, installed package {said}",
            "url": TRACKER + cve, "packages": proof}
