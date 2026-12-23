#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Find open-source components and their versions in an unpacked firmware tree.

Read-only: it opens files and searches their bytes. It never runs anything from
the tree, never follows symlinks, skips special files and ignores files over 64 MB.

Besides versions it records what a later CVE check needs, because the unpacked
files are deleted right after this runs: CPU architecture, each kernel image's
banner, architecture and built-in drivers, kernel modules by kernel version, and a
few root-filesystem markers. On Debian-based images it also records which installed package
owns each file a component was found in (distro.py uses it to tell whether a bug was fixed).

Usage:  python3 -I identify.py <unpacked_dir>   (prints JSON)
"""
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter, defaultdict

MAX_FILE = 64 * 1024 * 1024
RAW_MIN = 64 * 1024

# (component, cheap literal pre-check, regex: named group v = version, optional d = upstream date)
ELF_PATTERNS = [
    ("linux_kernel", b"vermagic=", rb"vermagic=(?P<v>\d+\.\d+(?:\.\d+){0,2})"),
    ("busybox", b"BusyBox v", rb"BusyBox v(?P<v>\d+\.\d+\.\d+)"),
    ("openssl", b"OpenSSL ", rb"OpenSSL (?P<v>\d\.\d\.\d+[a-z]{0,2})(?:-[a-z]+)?\s+(?P<d>\d{1,2} [A-Z][a-z]{2} \d{4})"),
    ("dropbear", b"ropbear", rb"[Dd]ropbear[_ ](?:SSH )?(?:multi-purpose )?v?(?P<v>20\d\d\.\d+)"),
    # real version strings end the token; compat tables look like OpenSSH_2.5* or OpenSSH_2.5.0p1*
    ("openssh", b"OpenSSH_", rb"OpenSSH_(?P<v>\d+\.\d+(?:\.\d+)?(?:p\d+)?)(?=[\x00 \t\r\n,-])"),
    ("dnsmasq", b"nsmasq", rb"[Dd]nsmasq[- ](?:version )?(?P<v>2\.\d+)"),
    ("lighttpd", b"lighttpd/", rb"lighttpd/(?P<v>1\.4\.\d+)"),
    ("nginx", b"nginx/", rb"nginx/(?P<v>1\.\d+\.\d+)"),
    ("apache_httpd", b"Apache/", rb"Apache/(?P<v>2\.\d+\.\d+)"),
    ("boa", b"Boa/", rb"Boa/(?P<v>0\.9\d(?:\.\d+)?(?:rc\d+)?)"),
    ("mini_httpd", b"mini_httpd/", rb"mini_httpd/(?P<v>\d+\.\d+)"),
    ("thttpd", b"thttpd/", rb"thttpd/(?P<v>\d+\.\d+[a-z]?)"),
    ("curl", b"libcurl/", rb"libcurl/(?P<v>\d+\.\d+\.\d+)"),
    ("curl", b"curl ", rb"\bcurl (?P<v>\d+\.\d+\.\d+) \("),
    ("samba", b"SAMBA_4.", rb"SAMBA_(?P<v>4\.\d{1,2}\.\d{1,2})"),
    ("samba", b"Samba ", rb"Samba (?:version )?(?P<v>[34]\.\d{1,2}\.\d{1,2})\b"),
    ("hostapd", b"hostapd v", rb"hostapd v(?P<v>\d+\.\d+(?:\.\d+)?)"),
    ("wpa_supplicant", b"wpa_supplicant v", rb"wpa_supplicant v(?P<v>\d+\.\d+(?:\.\d+)?)"),
    ("miniupnpd", b"PnP", rb"[Mm]ini[Uu][Pp]n[Pp]d/(?P<v>\d+\.\d+(?:\.\d+)?)"),
    ("libupnp", b"UPnP devices/", rb"Portable SDK for UPnP devices/(?P<v>\d+\.\d+\.\d+)"),
    ("minidlna", b"DLNA/", rb"(?:Mini|Ready)DLNA/(?P<v>\d+\.\d+\.\d+)"),
    ("openvpn", b"OpenVPN ", rb"OpenVPN (?P<v>\d+\.\d+\.\d+)"),
    ("php", b"PHP/", rb"PHP/(?P<v>\d+\.\d+\.\d+)"),
    ("zlib", b"flate ", rb"(?:in|de)flate (?P<v>\d+\.\d+\.\d+(?:\.\d+)?) Copyright"),
    ("glibc", b"GNU C Library", rb"GNU C Library \([^)]*\) (?:stable )?release version (?P<v>\d+\.\d+)"),
    ("mbedtls", b"TLS ", rb"[Mm]bed ?TLS (?P<v>\d+\.\d+\.\d+)"),
    ("wolfssl", b"wolfSSL", rb"wolfSSL[ _]v?(?P<v>\d+\.\d+\.\d+)"),
    ("bash", b"Bash version", rb"@\(#\)Bash version (?P<v>\d+\.\d+\.\d+)"),
    ("vsftpd", b"vsFTPd ", rb"\(vsFTPd (?P<v>\d+\.\d+\.\d+)\)"),
    ("proftpd", b"ProFTPD ", rb"ProFTPD (?P<v>1\.\d\.\d+[a-z]?)"),
    ("libpng", b"libpng version ", rb"libpng version (?P<v>1\.\d+\.\d+)"),
    ("expat", b"expat_", rb"expat_(?P<v>2\.\d+\.\d+)"),
    ("sudo", b"sudoers 1.", rb"(?<![\x20-\x7e])sudoers (?P<v>1\.\d{1,2}\.\d{1,2}(?:p\d{1,2})?)(?=\x00)"),
    ("lua", b"Lua 5.", rb"Lua (?P<v>5\.\d\.\d+)  Copyright"),
]
# Programs that print their version through a template ("Sudo version %s") hold the number as a string of its own:
# (component, literal pre-check, regex that proves the file is that program, regex of the lone version string).
# A lone number says little, so it counts only when the file holds exactly one. SQLite's proof is its source ID
# (check-in time and hash), which only files with the library compiled in carry, not programs that link to it.
TEMPLATE_PATTERNS = [
    ("sudo", b"Sudo version %s", re.compile(rb"Sudo version %s"),
     re.compile(rb"(?<![\x20-\x7e])1\.\d{1,2}\.\d{1,2}(?:\.\d{1,2})?(?:p\d{1,2})?(?=\x00)")),
    ("sqlite", b"SQLite", re.compile(rb"20\d\d-\d\d-\d\d \d\d:\d\d:\d\d [0-9a-f]{37}"),
     re.compile(rb"(?<![\x20-\x7e])3\.\d{1,2}\.\d{1,2}(?:\.\d{1,2})?(?=\x00)")),
]
# Lone numbers that belong to a library built into the program: sudo 1.9 carries protobuf-c's version (1.3 to 1.5)
TEMPLATE_NOT = {"sudo": re.compile(rb"1\.[3-5]\.\d$")}
RAW_PATTERNS = [  # run on every file: kernel images and bootloaders are usually not ELF
    ("linux_kernel", b"Linux version ", rb"Linux version (?P<v>\d+\.\d+(?:\.\d+){0,2})[^\s\x00]* \("),
    ("u-boot", b"U-Boot 20", rb"U-Boot (?P<v>20\d\d\.\d\d)"),
]
# ELF files containing these strings: web servers without a version string, Apache modules
PRESENCE = {"goahead": (b"GoAhead-Webs", b"GoAhead-http"), "uhttpd": (b"uhttpd",),
            "apache_mod_rewrite": (b"mod_rewrite.c",)}
# Strings a decompressed kernel image contains when that code is built in (not a module).
# applicability.py decides which are reliable enough that their absence rules the code out.
KERNEL_MARKERS = {
    "netfilter_iptables": (b"Netfilter Core Team",),
    "x_tables": (b"x_tables",),
    "nf_tables": (b"nf_tables",),
    "ebtables": (b"Ebtables v2.0 registered",),
    "snd_usb_audio": (b"snd-usb-audio",),
    "alsa": (b"ALSA device list", b"Advanced Linux Sound Architecture"),
    "uvcvideo": (b"uvcvideo",),
    "hid": (b"hid-generic", b"hidraw", b"usbhid"),
    "overlayfs": (b"overlayfs",),
    "cgroup_v1": (b"release_agent",),
    "ipv6": (b"ADDRCONF(NETDEV",),
    "fbdev": (b"for fb devs",),
    "perf_events": (b"perf_event_paranoid",),
    "af_packet": (b"tpacket_rcv",),
    "io_uring": (b"io_uring",),
    "binder": (b"binder",),
    "ksmbd": (b"ksmbd",),
    "cifs": (b"CIFS VFS",),
}
# Printed by only one architecture's kernel (arch/arm/kernel/setup.c, arch/mips/kernel/cpu-probe.c)
KERNEL_ARCH_STRINGS = ((b"(ARMv%s)", "arm"), (b"revision is: %08x (%s)", "mips"))
# strings kernel/module.c and kernel/kmod.c always carry: the kernel can load modules
MODULE_SUPPORT = (b"disagrees about version of symbol", b"Unknown symbol %s (err", b"/sbin/modprobe")
VERMAGIC_RX = re.compile(rb"vermagic=(?P<v>\d+\.\d+(?:\.\d+){0,2})[^\x00\n]{0,80}")
PATH_PATTERNS = [
    ("linux_kernel", re.compile(r"/lib/modules/(\d+\.\d+\.\d+(?:\.\d+)?)[^/]*/")),
    ("uclibc", re.compile(r"/(?:ld-|lib)?uClibc-(\d+\.\d+\.\d+(?:\.\d+)?)\.so$")),
    ("glibc", re.compile(r"/libc-(\d+\.\d+)\.so$")),
]
DPKG_STATUS = "/var/lib/dpkg/status"
DPKG_MD5SUMS = re.compile(r"/var/lib/dpkg/info/([^/]+)\.md5sums$")
MAX_PACKAGE_FILE = 16 * 1024 * 1024
MAX_VERSIONS = 30  # per component; the newest is reported, so a low limit could drop the one that counts
ROOTFS_MARKERS = ("/bin/busybox", "/bin/sh", "/sbin/init", "/etc/passwd", "/etc/init.d", "/usr/sbin/httpd")
ARCH = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}

# (component, literal, regex, counts_as_primary). In non-ELF files (blobs unblob could not
# parse) the ELF patterns still run, but their hits are kept apart and used only as a fallback.
ELF_ALL = [(c, lit, re.compile(rx), True) for c, lit, rx in ELF_PATTERNS + RAW_PATTERNS]
RAW_ALL = ([(c, lit, re.compile(rx), True) for c, lit, rx in RAW_PATTERNS] +
           [(c, lit, re.compile(rx), False) for c, lit, rx in ELF_PATTERNS])


def elf_arch(head):
    if len(head) < 20:
        return None
    bits = {1: "32", 2: "64"}.get(head[4], "?")
    order = "little" if head[5] == 1 else "big"
    machine = int.from_bytes(head[18:20], order)
    return f"ELF{bits} {ARCH.get(machine, str(machine))}"


def elf_type(head):
    """e_type: 1 = relocatable (kernel modules are), 2 = executable, 3 = shared object."""
    return int.from_bytes(head[16:18], "little" if head[5] == 1 else "big") if len(head) >= 18 else None


NAME_RX = re.compile(rb"(?:^|\x00)name=([A-Za-z0-9_-]{1,55})\x00")
MOD_NAME_RX = re.compile(rb"[A-Za-z0-9_-]{1,55}")


def module_name(data, fallback):
    """A kernel module's own name, whatever its file is called (unblob names carved modules
    'carved.elf'): the modinfo name= entry (newer kernels), else the name field of its
    .gnu.linkonce.this_module section (struct module), else the file name."""
    m = NAME_RX.search(data)
    if m:
        return m.group(1).decode()
    try:
        is64 = data[4] == 2
        order = "little" if data[5] == 1 else "big"

        def u(off, n):
            if off + n > len(data):
                raise ValueError("outside the file")
            return int.from_bytes(data[off:off + n], order)

        if is64:
            shoff, shentsize, shnum, shstrndx = u(0x28, 8), u(0x3A, 2), u(0x3C, 2), u(0x3E, 2)
        else:
            shoff, shentsize, shnum, shstrndx = u(0x20, 4), u(0x2E, 2), u(0x30, 2), u(0x32, 2)

        def section(i):
            b = shoff + i * shentsize
            return (u(b, 4), u(b + 0x18, 8), u(b + 0x20, 8)) if is64 else (u(b, 4), u(b + 0x10, 4), u(b + 0x14, 4))

        _, stroff, _ = section(shstrndx)
        for i in range(min(shnum, 1024)):
            name_off, off, size = section(i)
            start = stroff + name_off
            if data[start:data.find(b"\x00", start)] == b".gnu.linkonce.this_module":
                raw = data[off + (24 if is64 else 12):off + (24 if is64 else 12) + 56].split(b"\x00")[0]
                if MOD_NAME_RX.fullmatch(raw):
                    return raw.decode()
    except (IndexError, ValueError):
        pass
    return fallback


CPIO_HEADER = re.compile(rb"07070[12][0-9A-Fa-f]{104}")


def cpio_end(data, start):
    """Where the newc cpio archive starting at `start` ends, or None if it is not a whole archive.
    Each entry: 110-byte header (magic + 13 hex fields), name, file data, padded to 4 bytes."""
    pos = start
    for _ in range(200000):
        h = data[pos:pos + 110]
        if len(h) < 110 or not CPIO_HEADER.fullmatch(h):
            return None
        filesize, namesize = int(h[54:62], 16), int(h[94:102], 16)
        name = data[pos + 110:pos + 110 + max(namesize - 1, 0)]
        pos += 110 + namesize
        pos += (-(pos - start)) % 4
        pos += filesize
        pos += (-(pos - start)) % 4
        if pos > len(data):
            return None
        if name == b"TRAILER!!!":
            return pos
    return None


def outside_cpio(data):
    """The data with any whole cpio archive blanked out. A kernel image can carry an initramfs
    (programs, scripts, modules); driver markers must come from the kernel itself. Only real
    archives count: the kernel's own cpio parser holds the bare strings "070701" and "TRAILER!!!"."""
    spans = []
    m = CPIO_HEADER.search(data)
    while m and len(spans) < 16:
        end = cpio_end(data, m.start())
        if end:
            spans.append((m.start(), end))
        m = CPIO_HEADER.search(data, end or m.start() + 6)
    if not spans:
        return data, False
    out = bytearray(data)
    for a, b in spans:
        out[a:b] = bytes(b - a)
    return bytes(out), True


def kernel_image_arch(data, banner):
    """Architecture of a kernel image and how it was told: header magic, then strings only one
    architecture's kernel prints, then the compiler named in the banner."""
    found = {}
    if data[0x38:0x3C] == b"ARM\x64":
        found["arm64"] = "arm64 Image header"
    if data[0x202:0x206] == b"HdrS":
        found["x86"] = "bzImage header"
    if data[:4] == b"\x7fELF":
        bits, _, mach = (elf_arch(data[:20]) or "").partition(" ")
        name = {"AArch64": "arm64", "ARM": "arm", "x86-64": "x86-64", "x86": "x86"}.get(mach)
        if mach == "MIPS":
            name = "mips64" if bits == "ELF64" else "mips"
        if name:
            found[name] = "vmlinux ELF header"
    for needle, name in KERNEL_ARCH_STRINGS:
        if needle in data:
            found.setdefault(name, "kernel string " + needle.decode())
    low = banner.lower()
    for key, name in (("aarch64", "arm64"), ("arm64", "arm64"), ("mipsel", "mips"), ("mips", "mips"),
                      ("armv7", "arm"), ("arm-", "arm"), ("x86_64", "x86-64"), ("i686", "x86")):
        if key in low:
            found.setdefault(name, "compiler named in banner")
            break
    return found


def read_dpkg(status_text):
    """The installed packages of a dpkg status file: {name: {version, source, source_version}}."""
    out = {}
    for para in re.split(r"\n\s*\n", status_text):
        f = dict(re.findall(r"^(Package|Status|Version|Source|Architecture): *(.*?) *$", para, re.M))
        if f.get("Status", "").split()[-1:] != ["installed"] or not f.get("Package") or not f.get("Version"):
            continue
        m = re.fullmatch(r"(\S+)(?: \(([^)]+)\))?", f.get("Source") or f["Package"])
        info = {"package": f["Package"], "version": f["Version"], "source": m.group(1) if m else f["Package"],
                "source_version": (m.group(2) if m else None) or f["Version"]}
        out[f["Package"]] = info
        out[f"{f['Package']}:{f.get('Architecture')}"] = info  # two architectures of one library can be installed
    return out


def package_owners(files, status, md5sums):
    """Which installed Debian package each component's files belong to. files: {component: {path: md5}}; status:
    {root folder: status file text}; md5sums: {root folder: {package: md5sums file text}}. A file counts as owned
    only when it still has the checksum its package lists; any other is unverified."""
    owned = {}  # path in the unpacked image -> [(md5, package)]
    for root, text in status.items():
        installed = read_dpkg(text)
        for name, listing in (md5sums.get(root) or {}).items():
            if name not in installed:
                continue
            for line in listing.splitlines():
                digest, _, path = line.partition("  ")
                path = "/" + path.strip()
                # since Debian 12, /lib, /bin and /sbin are links into /usr, but packages may list the old path
                for p in (path, "/usr" + path) if re.match(r"/(?:lib\w*|bin|sbin)/", path) else (path,):
                    owned.setdefault(root + p, []).append((digest, installed[name]))
    out = {}
    for comp, seen in files.items():
        owners, unverified = {}, []
        for path, digest in sorted(seen.items()):
            pkg = next((p for d, p in owned.get(path, ()) if d == digest), None)
            if pkg is None:
                unverified.append(path)
                continue
            o = owners.setdefault((pkg["package"], pkg["version"]), {**pkg, "files": 0})
            o["files"] += 1
        out[comp] = {"owners": [owners[k] for k in sorted(owners)], "unverified": len(unverified),
                     "unverified_files": unverified[:3]}
    return out


def note_evidence(store, comp, version, line):
    """Keep up to two different lines per version, so each version reported can be traced to a file that shows it."""
    lines = store[comp].setdefault(version, [])
    if len(lines) < 2 and line not in lines:
        lines.append(line)


def scan(root):
    versions = defaultdict(Counter)
    blob_versions = defaultdict(Counter)
    evidence = defaultdict(list)
    blob_evidence = defaultdict(list)
    by_version = defaultdict(dict)       # component -> {version: lines that show that version}
    blob_by_version = defaultdict(dict)
    dates = defaultdict(dict)
    stats = Counter()
    arch = Counter()
    presence = defaultdict(list)
    rootfs = []
    kernels = {}                     # banner -> the largest file carrying that kernel banner
    modules = defaultdict(set)       # kernel version from the module's vermagic ("?" if none) -> names
    vermagic = defaultdict(Counter)  # kernel version -> full vermagic strings
    module_markers = defaultdict(dict)  # kernel version -> {driver marker: module that carries it}
    comp_files = defaultdict(dict)   # component -> {file it was found in: md5}
    dpkg_status, dpkg_md5sums = {}, defaultdict(dict)  # by root folder, where the image has Debian's package database
    module_files = []                # paths of every kernel module found
    module_blobs = []                # (path, modules inside, their kernel versions) for non-module files

    def unreadable(_error):  # os.walk skips a folder it can't list without a word
        stats["unreadable"] += 1

    for dirpath, _dirnames, filenames in os.walk(root, onerror=unreadable, followlinks=False):
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = "/" + os.path.relpath(path, root)
            stats["entries"] += 1
            if len(rootfs) < 8 and rel.endswith(ROOTFS_MARKERS):
                rootfs.append(rel)
            try:
                st = os.lstat(path)
            except OSError:
                stats["unreadable"] += 1
                continue
            if stat.S_ISLNK(st.st_mode):
                stats["symlinks"] += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                stats["special"] += 1
                continue
            stats["regular_files"] += 1
            is_ko = name.endswith(".ko")
            listing = DPKG_MD5SUMS.search(rel)
            if (listing or rel.endswith(DPKG_STATUS)) and st.st_size <= MAX_PACKAGE_FILE:
                try:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        if listing:
                            dpkg_md5sums[rel[:listing.start()]][listing.group(1)] = f.read()
                        else:
                            dpkg_status[rel[:-len(DPKG_STATUS)]] = f.read()
                except OSError:
                    stats["unreadable"] += 1
            found = set()  # components this file is evidence for
            for comp, rx in PATH_PATTERNS:
                m = rx.search(rel)
                if m:
                    versions[comp][m.group(1)] += 1
                    found.add(comp)
                    comp_files[comp][rel] = None  # until the file is read and hashed
                    if len(evidence[comp]) < 3:
                        evidence[comp].append(f"{rel} (path)")
                    note_evidence(by_version, comp, m.group(1), f"{rel} (path)")
            if st.st_size == 0 or st.st_size > MAX_FILE:
                stats["skipped_size"] += st.st_size > MAX_FILE
                if is_ko:
                    modules["?"].add(name[:-3])
                continue
            try:
                with open(path, "rb") as f:
                    head = f.read(20)
                    is_elf = head[:4] == b"\x7fELF"
                    if not is_elf and st.st_size < RAW_MIN:
                        if is_ko:
                            modules["?"].add(name[:-3])
                        continue
                    data = head + f.read()
            except OSError:
                stats["unreadable"] += 1
                continue
            stats["bytes_scanned"] += len(data)
            is_mod = is_ko or (is_elf and elf_type(head) == 1 and b"vermagic=" in data)
            if is_elf:
                stats["elf_files"] += 1
                a = elf_arch(head)
                if a and not is_mod:
                    arch[a] += 1
                for comp, needles in PRESENCE.items():
                    if len(presence[comp]) < 3 and any(n in data for n in needles):
                        presence[comp].append(rel)
            if is_mod:
                mv = VERMAGIC_RX.search(data)
                kv = mv.group("v").decode("ascii", "replace") if mv else "?"
                modname = name[:-3] if is_ko else module_name(data, name)
                modules[kv].add(modname)
                module_files.append(rel)
                if mv:
                    vermagic[kv][mv.group(0)[9:].decode("ascii", "replace").strip()] += 1
                for mk, needles in KERNEL_MARKERS.items():
                    if mk not in module_markers[kv] and any(n in data for n in needles):
                        module_markers[kv][mk] = modname
            elif not is_elf and b"vermagic=" in data:  # modules inside an archive unblob may not have opened
                kvs = sorted({m.group("v").decode("ascii", "replace") for m in VERMAGIC_RX.finditer(data)})
                module_blobs.append((rel, data.count(b"vermagic="), kvs))
            banners = []
            # A text file only mentions versions: nmap's fingerprint lists hold dozens of other systems' banners
            is_text = not is_elf and b"\x00" not in data
            for comp, lit, rx, primary in () if is_text else (ELF_ALL if is_elf else RAW_ALL):
                if lit not in data:
                    continue
                vers, ev, per = ((versions, evidence, by_version) if primary else
                                 (blob_versions, blob_evidence, blob_by_version))
                for m in rx.finditer(data):
                    v = m.group("v").decode("ascii", "replace")
                    vers[comp][v] += 1
                    if primary:
                        found.add(comp)
                    if "d" in rx.groupindex and m.group("d"):
                        dates[comp][v] = m.group("d").decode("ascii", "replace")
                    line = f"{rel}: {m.group(0)[:max(90, m.end('v') - m.start())].decode('ascii', 'replace')}"
                    if len(ev[comp]) < 3:
                        ev[comp].append(line)
                    note_evidence(per, comp, v, line)
                    if comp == "linux_kernel" and lit == b"Linux version " and len(banners) < 4:
                        banners.append((v, m.start()))
            for comp, lit, proof, rx in TEMPLATE_PATTERNS if is_elf else ():
                m = proof.search(data) if lit in data else None
                lone = {x for x in rx.findall(data) if comp not in TEMPLATE_NOT or not TEMPLATE_NOT[comp].match(x)} if m else ()
                if m and len(lone) == 1:
                    v = lone.pop().decode("ascii")
                    versions[comp][v] += 1
                    found.add(comp)
                    line = f"{rel}: {v} (in the same file as {m.group(0).decode('ascii')!r})"
                    if len(evidence[comp]) < 3:
                        evidence[comp].append(line)
                    note_evidence(by_version, comp, v, line)
            if found:
                digest = hashlib.md5(data, usedforsecurity=False).hexdigest()  # the checksum dpkg keeps
                for comp in found:
                    comp_files[comp][rel] = digest
            markers = None
            for v, start in banners:
                b = data[start:start + 240].split(b"\x00")[0].split(b"\n")[0].decode("ascii", "replace").strip()
                old = kernels.get(b)
                if old is not None and old["bytes"] >= len(data):
                    continue
                if markers is None:
                    kdata, initramfs = outside_cpio(data)
                    markers = sorted(k for k, needles in KERNEL_MARKERS.items() if any(n in kdata for n in needles))
                    loads_modules = any(n in kdata for n in MODULE_SUPPORT)
                kernels[b] = {"version": v, "banner": b, "file": rel, "bytes": len(data),
                              "arch": kernel_image_arch(data, b), "markers": markers,
                              "modules_supported": loads_modules, "initramfs_cpio": initramfs}
    owners = package_owners(comp_files, dpkg_status, dpkg_md5sums) if dpkg_status else {}
    comps = {}
    for comp in sorted(set(versions) | set(blob_versions)):
        source = "binary" if versions.get(comp) else "blob"
        cnt, ev = (versions[comp], evidence[comp]) if source == "binary" else (blob_versions[comp], blob_evidence[comp])
        kept = dict(cnt.most_common(MAX_VERSIONS))
        per = (by_version if source == "binary" else blob_by_version)[comp]
        comps[comp] = {
            "primary": cnt.most_common(1)[0][0],
            "versions": kept,
            "evidence": ev,
            "evidence_by_version": {v: per[v] for v in kept if v in per},
            "source": source,
        }
        if dates.get(comp):
            comps[comp]["dates"] = dates[comp]
        if source == "binary" and comp in owners:
            comps[comp]["packages"] = owners[comp]
    images = sorted(kernels.values(), key=lambda k: -k["bytes"])[:6]
    all_modules = sorted(set().union(*modules.values())) if modules else []
    blobs = []
    for rel, count, kvs in module_blobs:
        unpacked = sum(1 for p in module_files if p.startswith(rel + "_extract/"))
        if unpacked < count:
            blobs.append({"file": rel, "modules_inside": count, "modules_unpacked": unpacked, "kernel_versions": kvs})
    return {
        "stats": dict(stats),
        "components": comps,
        "arch": dict(arch.most_common(4)),
        "kernel": {
            "images": images,
            "modules_by_version": {v: sorted(n)[:800] for v, n in sorted(modules.items())},
            "vermagic": {v: c.most_common(1)[0][0] for v, c in vermagic.items()},
            "module_count": len(all_modules),
            "module_markers": {v: dict(sorted(m.items())) for v, m in sorted(module_markers.items()) if m},
            "module_blobs": blobs[:20],
            # flat views, as earlier results had them
            "files": [k["file"] for k in images],
            "features": sorted({m for k in images for m in k["markers"]}),
            "modules": all_modules[:600],
            "banners": [k["banner"] for k in images],
            "image_arch": sorted({a for k in images for a in k["arch"]}),
        },
        "presence": dict(presence),
        "rootfs_markers": rootfs,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit("usage: identify.py <unpacked_dir>")
    print(json.dumps(scan(sys.argv[1]), indent=1))
