# SPDX-License-Identifier: Apache-2.0
"""Tests for the PatchGap CLI. Standard library only:  python3 -m unittest discover -s tests"""
import copy
import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patchgap.analyze import Knowledge, analyze  # noqa: E402
from patchgap.applicability import assess, load_requirements  # noqa: E402
from patchgap.clean import clean_components  # noqa: E402
from patchgap.cli import main  # noqa: E402
from patchgap.identify import scan as identify_tree  # noqa: E402
from patchgap.index import build, find, load  # noqa: E402
from patchgap.vermatch import in_range, vkey  # noqa: E402

ELF32_ARM = b"\x7fELF\x01\x01\x01" + bytes(11) + b"\x28\x00"  # e_machine 40 = ARM


def make_firmware(root):
    """A tiny unpacked 'camera': a 32-bit ARM busybox and a kernel 4.9.84 image without USB audio."""
    (root / "bin").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "etc" / "passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    (root / "bin" / "busybox").write_bytes(ELF32_ARM + bytes(500) + b"BusyBox v1.19.4 (2020-01-01)\x00" + bytes(500))
    for name in ("init", "httpd", "udhcpc", "telnetd", "ipcam"):
        (root / "bin" / name).write_bytes(ELF32_ARM + bytes(200))
    k = bytearray(80_000)
    for off, s in ((1000, b"Linux version 4.9.84 (builder@host) (gcc version 6.4.1) #1 SMP\x00"),
                   (9000, b"CPU: %s [%08x] revision %d (ARMv%s), cr=%08lx\n\x00"),
                   (12000, b"ip_tables: (C) 2000-2006 Netfilter Core Team\x00"),
                   (15000, b"release_agent\x00")):
        k[off:off + len(s)] = s
    (root / "kernel.bin").write_bytes(bytes(k))


def make_module(name, extra=b"", vermagic=b"4.9.84 preempt mod_unload ARMv7 "):
    """A minimal 32-bit ARM relocatable ELF with a struct module and modinfo, the way unblob
    carves kernel modules out of archives it cannot list ('carved.elf')."""
    shstr = b"\x00.gnu.linkonce.this_module\x00.shstrtab\x00.modinfo\x00"
    this = bytes(12) + name.encode().ljust(56, b"\x00") + bytes(64)
    modinfo = b"license=GPL\x00vermagic=" + vermagic + b"\x00"
    off_this = 52
    off_str = off_this + len(this)
    off_info = off_str + len(shstr)
    shoff = off_info + len(modinfo) + len(extra)
    shoff += (-shoff) % 4

    def sh(name_off, kind, off, size):
        return struct.pack("<10I", name_off, kind, 0, 0, off, size, 0, 0, 1, 0)

    header = b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack("<HHIIIIIHHHHHH", 1, 40, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 4, 2)
    body = header + this + shstr + modinfo + extra
    body += bytes(shoff - len(body))
    return body + sh(0, 0, 0, 0) + sh(1, 1, off_this, len(this)) + sh(27, 3, off_str, len(shstr)) + sh(37, 1, off_info, len(modinfo))


def cpio_entry(name, body=b""):
    """One newc cpio entry, padded the way the kernel's initramfs builder writes them."""
    nm = name + b"\x00"
    fields = (1, 0o100644, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(nm), 0)
    e = b"070701" + b"".join(b"%08X" % v for v in fields) + nm
    e += bytes(-len(e) % 4) + body
    return e + bytes(-len(e) % 4)


class Versions(unittest.TestCase):
    def test_order(self):
        self.assertLess(vkey("1.0.1f"), vkey("1.0.1g"))
        self.assertLess(vkey("1.0.1g"), vkey("1.0.2"))
        self.assertLess(vkey("8.2"), vkey("8.2p1"))
        self.assertLess(vkey("4.9.84"), vkey("4.9.301"))

    def test_ranges(self):
        r = {"versionStartIncluding": "4.9", "versionEndExcluding": "4.9.301"}
        self.assertTrue(in_range("4.9.84", r))
        self.assertFalse(in_range("4.9.301", r))
        self.assertFalse(in_range("4.4.60", r))
        self.assertTrue(in_range("1.0.1f", {"exact": "1.0.1f"}))


class TemplateVersions(unittest.TestCase):
    """Programs that hold "Sudo version %s" and the number apart, as in Ubiquiti EdgeOS 3.0.1 and ReadyNAS OS 6.10.10."""
    SQLITE_ID = b"2019-02-25 16:06:06 bd49a8271d650fa89e446b42e513b595a717b9212c91dd384aab871fc1d0alt1\x00"

    def found(self, body, head=ELF32_ARM):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "prog").write_bytes(head + bytes(64) + body + bytes(64))
            comps = identify_tree(tmp)["components"]
        return {c: list(v["versions"]) for c, v in comps.items()}

    def test_sudo(self):
        self.assertEqual(self.found(b"Sudo version %s\n\x001.8.19p1\x00"), {"sudo": ["1.8.19p1"]})
        self.assertEqual(self.found(b"Sudo version %s\n\x001.9.17\x00"), {"sudo": ["1.9.17"]})

    def test_the_protobuf_library_inside_sudo_is_not_its_version(self):
        # The version strings of real firmware files: QNAP QTS 5.2.11, Ubiquiti UISP Fiber OLT, ASUSTOR ADM 5.1.5
        self.assertEqual(self.found(b"Sudo version %s\n\x001.4.1\x00"), {})
        self.assertEqual(self.found(b"Sudo version %s\n\x001.4.1\x00sudoers 1.9.12p2\x00"), {"sudo": ["1.9.12p2"]})
        self.assertEqual(self.found(b"Sudo version %s\n\x001.4.1\x001.9.13p3\x00"), {"sudo": ["1.9.13p3"]})
        self.assertEqual(self.found(b"Sudo version %s\n\x001.4.1\x001.9.17p1\x00"), {"sudo": ["1.9.17p1"]})

    def test_sqlite(self):
        self.assertEqual(self.found(b"SQLite format 3\x00\x013.27.2\x00" + self.SQLITE_ID), {"sqlite": ["3.27.2"]})

    def test_a_lone_number_without_the_program_is_not_a_version(self):
        self.assertEqual(self.found(b"\x001.8.19p1\x003.27.2\x00"), {})
        self.assertEqual(self.found(b"SQLite format 3\x003.27.2\x00"), {})  # links to SQLite, or reads its files

    def test_two_candidates_are_not_guessed_between(self):
        self.assertEqual(self.found(b"SQLite format 3\x003.27.2\x003.6.5\x00" + self.SQLITE_ID), {})
        self.assertEqual(self.found(b"Sudo version %s\n\x001.8.19p1\x001.2.11\x00"), {})

    def test_part_of_a_longer_string_is_not_a_version(self):
        self.assertEqual(self.found(b"Sudo version %s\n\x00libfoo 1.8.19\x00"), {})

    def test_not_an_elf_file(self):
        self.assertEqual(self.found(b"Sudo version %s\n\x001.8.19p1\x00" + bytes(70000), head=b"text"), {})

    def test_minidlna_under_netgears_name(self):
        self.assertEqual(self.found(b"UPnP/1.0 ReadyDLNA/1.3.1\x00"), {"minidlna": ["1.3.1"]})
        self.assertEqual(self.found(b"UPnP/1.0 MiniDLNA/1.3.3\x00"), {"minidlna": ["1.3.3"]})


class VersionEvidence(unittest.TestCase):
    """Every version reported has to come with a line that shows that version."""

    def scan(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in files.items():
                (Path(tmp) / name).write_bytes(body)
            return identify_tree(tmp)["components"]

    def test_each_version_keeps_its_own_lines(self):
        elf = ELF32_ARM + bytes(64)
        comps = self.scan({"a": elf + b"dropbear_2016.74\x00" * 5, "b": elf + b"dropbear_2018.76\x00"})
        per = comps["dropbear"]["evidence_by_version"]
        self.assertEqual(per, {"2016.74": ["/a: dropbear_2016.74"], "2018.76": ["/b: dropbear_2018.76"]})
        scored, _ = clean_components(comps)
        self.assertEqual(scored["dropbear"]["version"], "2018.76")
        self.assertEqual(scored["dropbear"]["evidence_by_version"]["2018.76"], ["/b: dropbear_2018.76"])

    def test_the_report_shows_them(self):
        elf = ELF32_ARM + bytes(64)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a").write_bytes(elf + b"dropbear_2016.74\x00" * 5)
            (Path(tmp) / "b").write_bytes(elf + b"dropbear_2018.76\x00")
            a = analyze(identify_tree(tmp), Knowledge())
        c = a["components"][0]
        self.assertEqual((c["version"], c["evidence"]), ("2018.76", ["/b: dropbear_2018.76"]))
        self.assertEqual(c["other_evidence"], {"2016.74": ["/a: dropbear_2016.74"]})

    def test_the_newest_of_many_versions_is_kept(self):
        body = b"".join(b"dropbear_2010.%d\x00" % n * 2 for n in range(10, 22)) + b"dropbear_2020.81\x00"
        scored, _ = clean_components(self.scan({"a": ELF32_ARM + bytes(64) + body}))
        self.assertEqual(scored["dropbear"]["version"], "2020.81")

    def test_a_long_match_is_not_cut_before_its_version(self):
        text = b"GNU C Library (Wind River Linux Toolchain 4.4a-361 - User Built with more words) stable release version 2.11.1"
        lines = self.scan({"libc.so": ELF32_ARM + bytes(64) + text + b"\x00"})["glibc"]["evidence_by_version"]["2.11"]
        self.assertTrue(lines[0].endswith("release version 2.11"), lines)

    def test_a_text_file_is_not_evidence(self):
        text = b"match ftp m|^220 ProFTPD 1.2.8 Server|\nLinux version 2.4.17 (gcc)\n" + b"# filler\n" * 9000
        self.assertEqual(self.scan({"nmap-service-probes": text}), {})
        self.assertEqual(set(self.scan({"kernel.bin": text + b"\x00"})), {"proftpd", "linux_kernel"})


class Cleaning(unittest.TestCase):
    def test_openssh_compat_table_is_not_a_version(self):
        comps = {"openssh": {"primary": "2.5", "versions": {"2.5": 9, "6.7p1": 1}, "source": "binary",
                             "evidence": ["/usr/sbin/sshd: OpenSSH_2.5*", "/usr/sbin/sshd: OpenSSH_6.7p1"]}}
        scored, aside = clean_components(comps)
        self.assertEqual(scored["openssh"]["version"], "6.7p1")

    def test_apache_version_outside_released_series_is_dropped(self):
        comps = {"apache_httpd": {"primary": "2.4.65", "versions": {"2.4.65": 6, "2.9.0": 2}, "source": "binary",
                                  "evidence": ["/opt/apache/bin/apache: Apache/2.4.65", "/opt/apache/bin/apache: Apache/2.9.0"]}}
        scored, aside = clean_components(comps)
        self.assertEqual(scored["apache_httpd"]["version"], "2.4.65")


class CodePresence(unittest.TestCase):
    reqs = load_requirements()
    cam = {"arch": {"ELF32 ARM": 70}, "components": {"glibc": {"primary": "2.30"}},
           "kernel": {"images": [{"version": "4.9.84", "file": "/k", "arch": {"arm": "kernel string"},
                                  "markers": ["netfilter_iptables"], "modules_supported": False}],
                      "modules_by_version": {}, "vermagic": {}}}
    router = {"arch": {"ELF32 ARM": 900, "ELF64 AArch64": 19},
              "kernel": {"images": [{"version": "4.1.51", "file": "/Image", "arch": {"arm64": "arm64 Image header"},
                                     "markers": ["netfilter_iptables"]}],
                         "modules_by_version": {"4.1.51": ["snd-usb-audio"]}, "vermagic": {}}}

    def status(self, cve, idf, version, comp="linux_kernel"):
        return assess(cve, comp, version, idf, self.reqs)["status"]

    def test_compat_bug_needs_a_64bit_kernel(self):
        self.assertEqual(self.status("CVE-2021-22555", self.cam, "4.9.84"), "absent")
        self.assertEqual(self.status("CVE-2021-22555", self.router, "4.1.51"), "present")

    def test_compat_needs_32bit_programs_of_the_same_instruction_set(self):
        nas = copy.deepcopy(self.router)  # arm64 NAS: a 64-bit system plus one stray x86 helper
        nas["arch"] = {"ELF64 AArch64": 2038, "ELF32 x86": 1}
        self.assertEqual(self.status("CVE-2021-22555", nas, "4.1.51"), "unverified")
        nas["arch"]["ELF32 ARM"] = 3      # a few ARM files can be coprocessor firmware
        self.assertEqual(self.status("CVE-2021-22555", nas, "4.1.51"), "unverified")
        nas["arch"]["ELF32 ARM"] = 120    # a 32-bit ARM userland needs CONFIG_COMPAT
        self.assertEqual(self.status("CVE-2021-22555", nas, "4.1.51"), "present")

    def test_driver_bug_needs_the_driver(self):
        self.assertEqual(self.status("CVE-2024-53197", self.cam, "4.9.84"), "absent")
        self.assertEqual(self.status("CVE-2024-53197", self.router, "4.1.51"), "present")

    def test_musl_only_bug_with_glibc(self):
        self.assertEqual(self.status("CVE-2026-123158", self.cam, "6.7p1", "openssh"), "absent")

    def test_every_kev_rule_has_requirements(self):
        rules = json.loads((Path(__file__).resolve().parents[1] / "patchgap" / "data" / "kev_rules.json").read_text())
        self.assertEqual(sorted(r["cve"] for r in rules if r["cve"] not in self.reqs), [])


class ModuleInventory(unittest.TestCase):
    """'Ruled out' needs the full module list: modules can hide in carved files or unopened archives."""
    reqs = load_requirements()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.fw = Path(self.tmp.name) / "fw"
        make_firmware(self.fw)

    def tearDown(self):
        self.tmp.cleanup()

    def usb_audio(self):
        idf = identify_tree(str(self.fw))
        return idf, assess("CVE-2024-53197", "linux_kernel", "4.9.84", idf, self.reqs)

    def test_monolithic_kernel_rules_out(self):
        idf, a = self.usb_audio()
        self.assertFalse(idf["kernel"]["images"][0]["modules_supported"])
        self.assertEqual(a["status"], "absent")

    def test_carved_module_found_by_content(self):
        (self.fw / "x_extract").mkdir()
        (self.fw / "x_extract" / "carved.elf").write_bytes(make_module("snd_usb_audio", b"snd-usb-audio\x00"))
        idf, a = self.usb_audio()
        self.assertEqual(idf["kernel"]["modules_by_version"], {"4.9.84": ["snd_usb_audio"]})
        self.assertEqual(idf["kernel"]["module_markers"], {"4.9.84": {"snd_usb_audio": "snd_usb_audio"}})
        self.assertEqual(a["status"], "present")

    def test_unopened_module_archive_blocks_ruling_out(self):
        blob = bytes(1000) + make_module("mi_ao") + bytes(1000) + make_module("mi_ai") + bytes(70_000)
        (self.fw / "app.bin").write_bytes(blob)
        idf, a = self.usb_audio()
        self.assertEqual([(b["file"], b["modules_inside"], b["modules_unpacked"]) for b in idf["kernel"]["module_blobs"]],
                         [("/app.bin", 2, 0)])
        self.assertEqual(a["status"], "unverified")
        for i, n in enumerate(("mi_ao", "mi_ai")):  # once unblob carves both, the list is complete again
            d = self.fw / "app.bin_extract" / f"{i}.elf32_extract"
            d.mkdir(parents=True)
            (d / "carved.elf").write_bytes(make_module(n))
        idf, a = self.usb_audio()
        self.assertEqual(idf["kernel"]["module_blobs"], [])
        self.assertEqual(a["status"], "absent")

    def test_initramfs_inside_kernel_is_not_the_kernel(self):
        k = bytearray((self.fw / "kernel.bin").read_bytes())
        cpio = (cpio_entry(b"dev") + cpio_entry(b"etc/modprobe.d/usb.conf", b"options snd-usb-audio index=0\n")
                + cpio_entry(b"TRAILER!!!"))
        k[40_000:40_000 + len(cpio)] = cpio
        (self.fw / "kernel.bin").write_bytes(bytes(k))
        idf, a = self.usb_audio()
        self.assertTrue(idf["kernel"]["images"][0]["initramfs_cpio"])
        self.assertNotIn("snd_usb_audio", idf["kernel"]["images"][0]["markers"])
        self.assertEqual(a["status"], "absent")

    def test_kernel_cpio_parser_strings_are_not_an_archive(self):
        # init/initramfs.c holds the bare strings "070701" and "TRAILER!!!": blanking between them
        # once hid real drivers (a camera lost fbdev, hid and ipv6)
        k = bytearray((self.fw / "kernel.bin").read_bytes())
        for off, text in ((30_000, b"070701\x00no cpio magic\x00"), (31_000, b"snd-usb-audio\x00"),
                          (60_000, b"TRAILER!!!\x00")):
            k[off:off + len(text)] = text
        (self.fw / "kernel.bin").write_bytes(bytes(k))
        idf, a = self.usb_audio()
        self.assertFalse(idf["kernel"]["images"][0]["initramfs_cpio"])
        self.assertIn("snd_usb_audio", idf["kernel"]["images"][0]["markers"])
        self.assertEqual(a["status"], "present")


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        make_firmware(self.root / "fw")

    def tearDown(self):
        self.tmp.cleanup()

    def test_identify_and_analyze(self):
        idf = identify_tree(str(self.root / "fw"))
        self.assertEqual(idf["components"]["busybox"]["primary"], "1.19.4")
        self.assertEqual(idf["kernel"]["images"][0]["arch"], {"arm": "kernel string (ARMv%s)"})
        a = analyze(idf, Knowledge(), firmware_date=date(2023, 2, 15), today=date(2026, 12, 19))
        bb = next(c for c in a["components"] if c["component"] == "busybox")
        self.assertEqual(bb["released"], "2012-02-04")
        self.assertEqual(bb["age_at_ship"], 11.0)
        status = {h["cve"]: h["status"] for h in a["kev"]}
        self.assertEqual(status.get("CVE-2021-22555"), "absent")    # 32-bit kernel: no compat layer
        self.assertEqual(status.get("CVE-2022-0492"), "present")    # cgroup v1 release_agent is built in
        self.assertEqual(status.get("CVE-2024-53197"), "absent")    # no USB audio driver

    def test_index_lookup_and_scan(self):
        idf = identify_tree(str(self.root / "fw"))
        res = {"device_id": "c99", "category": "camera", "vendor": "Acme", "model": "Cam-1", "role": "latest",
               "version": "1.0", "vendor_date": "2023-02-15", "url": "https://example.invalid/fw.bin",
               "last_modified": "", "file_name": "fw.bin", "sha256": "ab" * 32, "bytes": 1, "identify": idf}
        (self.root / "results").mkdir()
        (self.root / "results" / "c99_latest.json").write_text(json.dumps(res))
        index, out = build(self.root / "results", Knowledge(), self.root / "index.json")
        self.assertEqual(len(find(load(out), "acme cam 1")), 1)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["--index", str(out), "lookup", "acme"]), 0)
            self.assertEqual(main(["--index", str(out), "lookup", "nothing-like-this"]), 1)
            self.assertEqual(main(["--index", str(out), "scan", "--extracted", str(self.root / "fw"), "--fail-on-kev"]), 3)
        text = buf.getvalue()
        self.assertIn("Acme Cam-1", text)
        self.assertIn("busybox", text)
        self.assertIn("CVE-2022-0492", text)


if __name__ == "__main__":
    unittest.main()
