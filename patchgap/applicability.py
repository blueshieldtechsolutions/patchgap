#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Is the code an exploited CVE lives in actually in this firmware?

A version inside NVD's range is not enough. A kernel bug in the USB audio driver
cannot apply to a camera whose kernel was built without that driver, and a bug in
the 32-bit compatibility layer cannot apply to a 32-bit kernel. kev_requirements.json
says what each CVE needs; this checks those needs against what identify.py recorded
and answers, with the evidence:

  present     every need is met by something seen in the firmware
  absent      at least one need is ruled out (the CVE does not apply to this build)
  unverified  nothing rules it out, but not every need could be confirmed
  not_checked the image only partly unpacked, and the only rule-out was not finding the code: a partial tree
              cannot prove absence. Rule-outs from positive evidence (a 32-bit kernel, another C library, a
              Windows-only bug) still count.
"""
import json
import re
from pathlib import Path

from .vermatch import vkey

DATA = Path(__file__).resolve().parent / "data"

# kernel subsystem: (module file names without .ko, identify.KERNEL_MARKERS names, absence rules it out)
# A subsystem is ruled out only when its marker is a string that code always contains when built in,
# the kernel image was found and scanned, and no module carries it.
SUBSYSTEMS = {
    "netfilter_iptables": (("ip_tables", "x_tables", "ip6_tables", "arp_tables"), ("netfilter_iptables",), True),
    "nf_tables": (("nf_tables",), ("nf_tables",), True),
    "ebt_snat": (("ebt_snat",), (), False),
    "snd_usb_audio": (("snd-usb-audio", "snd_usb_audio"), ("snd_usb_audio",), True),
    "alsa": (("snd", "snd-pcm", "snd_pcm"), ("alsa",), True),
    "uvcvideo": (("uvcvideo",), ("uvcvideo",), True),
    "hid": (("hid", "usbhid", "hid-generic", "hid_generic"), ("hid",), True),
    "overlayfs": (("overlay",), ("overlayfs",), True),
    "cgroup_v1": ((), ("cgroup_v1",), True),
    "ipv6": (("ipv6",), ("ipv6",), True),
    "fbdev": (("fb",), ("fbdev",), True),
    "perf_events": ((), ("perf_events",), True),
    "af_packet": (("af_packet",), ("af_packet",), False),
    "af_alg": (("af_alg",), (), False),
    "algif_aead": (("algif_aead",), (), False),
    "ktls": (("tls",), (), False),
    "rds": (("rds",), (), False),
    "watch_queue": ((), (), False),
}
BITS64 = {"arm64", "x86-64", "mips64"}
BITS32 = {"arm", "mips", "x86"}
COMPAT_ELF32 = {"arm64": "ELF32 ARM", "x86-64": "ELF32 x86", "mips64": "ELF32 MIPS"}  # what each can run via compat
COMPAT_ELF64 = {"arm64": "ELF64 AArch64", "x86-64": "ELF64 x86-64", "mips64": "ELF64 MIPS"}
MIN_COMPAT_PROGRAMS = 20  # a 32-bit userland has dozens to hundreds; 7 x86 files on a QNAP can be bootloader pieces


def _short(path):
    """The last two parts of a path inside unpacked firmware, for messages. Reports keep the full path elsewhere."""
    parts = [p for p in str(path).split("/") if p]
    return str(path) if len(parts) <= 2 else ".../" + "/".join(parts[-2:])


# Needs ruled out only by not finding something. On a partly unpacked image they cannot rule anything out.
ABSENCE_OF_EVIDENCE = set(SUBSYSTEMS) | {"apache_mod_rewrite"}
NOT_CHECKED = "not checked, since the image only partly unpacked and the missing part may hold it"


def load_requirements(path=None):
    return json.loads(Path(path or DATA / "kev_requirements.json").read_text())


def vermagic_arch(vm):
    s = (vm or "").lower()
    if "aarch64" in s:
        return "arm64"
    if re.search(r"\barmv\d", s):
        return "arm"
    if "mips" in s:
        return "mips64" if "64bit" in s else "mips"
    return None


def kernel_facts(idf, version):
    """What was seen of the kernel whose version was scored: its images, modules and architecture."""
    k = (idf or {}).get("kernel") or {}
    images = [i for i in k.get("images") or [] if i.get("version") == version]
    by_ver = k.get("modules_by_version") or {}
    modules = set(by_ver.get(version, [])) | set(by_ver.get("?", []))
    if not by_ver:  # results written before modules were split by kernel version
        modules = set(k.get("modules") or [])
    modules = {m.replace("-", "_") for m in modules}
    mm = k.get("module_markers") or {}
    module_markers = {**mm.get("?", {}), **mm.get(version, {})}
    blobs = [b for b in k.get("module_blobs") or [] if not b.get("kernel_versions") or version in b["kernel_versions"]]
    support = [i.get("modules_supported") for i in images]
    loads_modules = True if True in support else (False if support and all(x is False for x in support) else None)
    arch = {}
    for i in images:
        for a, how in (i.get("arch") or {}).items():
            arch.setdefault(a, f"{how} ({_short(i['file'])})")
    va = vermagic_arch((k.get("vermagic") or {}).get(version))
    if va:
        arch.setdefault(va, f"module vermagic '{k['vermagic'][version]}'")
    userland = (idf or {}).get("arch") or {}
    return {"images": images, "modules": modules, "arch": arch, "userland": userland, "version": version,
            "module_markers": module_markers, "blobs": blobs, "loads_modules": loads_modules}


def _subsystem(name, f):
    mods, markers, rule_out = SUBSYSTEMS[name]
    wanted = {m.replace("-", "_") for m in mods}
    hit = sorted(m for m in f["modules"] if m in wanted)
    if hit:
        return "present", f"module {hit[0]} for kernel {f['version']}"
    for i in f["images"]:
        found = [m for m in markers if m in i.get("markers", [])]
        if found:
            return "present", f"built into the kernel image {_short(i['file'])} (marker {found[0]})"
    for mk in markers if mods else ():  # core code (cgroup v1, perf) is never a module; hits there are debug type names
        if mk in f["module_markers"]:
            return "present", f"module {f['module_markers'][mk]} for kernel {f['version']} carries the {mk} marker"
    if not f["images"]:
        return "unverified", f"no module for {name}; the kernel image was not found, so built-in code cannot be checked"
    if not rule_out:
        return "unverified", f"no module for {name}; built-in code has no reliable marker to check"
    where = _short(f["images"][0]["file"])
    if f["blobs"]:
        b = f["blobs"][0]
        return "unverified", (f"not built in (no {name} marker in {where}), but {_short(b['file'])} holds "
                              f"{b['modules_inside']} kernel modules and only {b['modules_unpacked']} could be unpacked")
    if not f["modules"] and f["loads_modules"] is not False:
        return "unverified", (f"not built in (no {name} marker in {where}); the kernel can load modules but none "
                              f"were found, so a module for it cannot be ruled out")
    if f["loads_modules"] is False and not f["modules"]:
        return "absent", f"not built in (no {name} marker in {where}), and the kernel cannot load modules"
    return "absent", f"not built in (no {name} marker in {where}) and no module for it among {len(f['modules'])} modules"


def _arch_need(need, f):
    known = set(f["arch"])
    how = "; ".join(f"{a}: {h}" for a, h in f["arch"].items())
    if len(known) > 1:
        return "unverified", f"kernel architecture is ambiguous ({how})"
    a = next(iter(known), None)
    if need == "kernel_64bit":
        if a in BITS64:
            return "present", f"64-bit kernel ({how})"
        if a in BITS32:
            return "absent", f"32-bit kernel ({how})"
        return "unverified", "kernel architecture not determined"
    if need == "kernel_arm32":
        if a == "arm":
            return "present", f"32-bit ARM kernel ({how})"
        if a:
            return "absent", f"not a 32-bit ARM kernel ({how})"
        return "unverified", "kernel architecture not determined"
    if need == "compat":
        # Only 32-bit programs of the kernel's own instruction set count, and a handful is not enough:
        # a stray x86 helper or a coprocessor's ARM firmware says nothing about CONFIG_COMPAT.
        if a in BITS32:
            return "absent", f"32-bit kernel has no 32-bit compat layer ({how})"
        if a in BITS64:
            n32 = f["userland"].get(COMPAT_ELF32[a], 0)
            if n32 >= MIN_COMPAT_PROGRAMS:
                return "present", (f"64-bit kernel ({how}) running {n32} 32-bit programs ({COMPAT_ELF32[a]}), "
                                   "so CONFIG_COMPAT is on")
            return "unverified", (f"64-bit kernel ({how}) with {n32} 32-bit {COMPAT_ELF32[a]} programs; "
                                  "CONFIG_COMPAT unknown")
        for a64, e32 in COMPAT_ELF32.items():
            e64 = COMPAT_ELF64[a64]
            n64, n32 = f["userland"].get(e64, 0), f["userland"].get(e32, 0)
            if n64 and n32 >= MIN_COMPAT_PROGRAMS:
                return "present", (f"64-bit programs ({e64}) imply a 64-bit kernel, and {n32} 32-bit ones ({e32}) "
                                   "need compat")
        return "unverified", "kernel architecture not determined"
    if need == "no_cpu_timers_task_work":
        if vkey(f["version"]) < vkey("5.10"):
            return "present", "kernel older than 5.10, before CPU timers could move to task context"
        if a in {"arm", "mips"}:
            return "present", f"{a} kernels do not move CPU timers to task context ({how})"
        return "unverified", (f"kernel {f['version']} on {a or 'an undetermined architecture'} "
                              "may run CPU timers in task context (not affected)")
    raise ValueError(need)


def check_need(need, component, version, idf, facts):
    comps = (idf or {}).get("components") or {}
    if need == "core":
        return "present", f"{component} {version} itself"
    if need in SUBSYSTEMS:
        return _subsystem(need, facts)
    if need in ("compat", "kernel_64bit", "kernel_arm32", "no_cpu_timers_task_work"):
        return _arch_need(need, facts)
    if need == "apache_mod_rewrite":
        paths = ((idf or {}).get("presence") or {}).get("apache_mod_rewrite") or []
        if paths:
            return "present", f"mod_rewrite in {_short(paths[0])}"
        return "absent", "no Apache binary or module contains mod_rewrite"
    if need == "libc_musl":
        for libc in ("glibc", "uclibc"):
            if libc in comps:
                return "absent", f"the firmware uses {libc} {comps[libc]['primary']}, not musl"
        return "unverified", "the C library was not identified"
    if need in ("php_cgi", "php_fpm"):
        name = need.replace("_", "-")
        ev = (comps.get("php") or {}).get("evidence") or []
        if any(name in e.split(":")[0] for e in ev):
            return "present", f"{name} binary found"
        return "unverified", f"no {name} binary among the PHP files seen"
    if need == "platform_windows":
        return "absent", "affects Windows only; this firmware runs Linux"
    if need == "distro_ubuntu":
        return "absent", "affects an Ubuntu-only kernel patch"
    raise ValueError(f"unknown need {need}")


def assess(cve, component, version, idf, reqs, complete=True):
    """Whether the code cve lives in ships in this firmware. complete=False for an image that only partly
    unpacked: then a need ruled out only by not finding its code is not_checked instead of absent."""
    req = reqs.get(cve)
    if not req:
        return {"status": "unverified", "why": ["no requirements recorded for this CVE"], "needs": [],
                "attack": None, "code": None}
    facts = kernel_facts(idf, version) if component == "linux_kernel" else None
    results = []
    for n in req["needs"]:
        s, w = check_need(n, component, version, idf, facts)
        if s == "absent" and not complete and n in ABSENCE_OF_EVIDENCE:
            s, w = "not_checked", f"{w}; {NOT_CHECKED}"
        results.append((n, s, w))
    states = {s for _, s, _ in results}
    status = next((s for s in ("absent", "not_checked", "unverified") if s in states), "present")
    return {"status": status, "why": [f"{n}: {s}, {w}" for n, s, w in results],
            "needs": [{"need": n, "status": s, "evidence": w} for n, s, w in results],
            "attack": req.get("attack"), "code": req.get("code")}
