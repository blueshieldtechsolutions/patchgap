# SPDX-License-Identifier: Apache-2.0
"""The distribution fix check: dpkg version order, who owns a file, and when a match may be called fixed."""
import hashlib
import io
import re
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from patchgap.analyze import Knowledge, analyze  # noqa: E402
from patchgap.cli import render  # noqa: E402
from patchgap.distro import compare, debian_release, load_debian_fixes  # noqa: E402
from patchgap.evidence import markdown, report  # noqa: E402
from patchgap.identify import scan  # noqa: E402
from patchgap.score import score  # noqa: E402

CVE = "CVE-2021-3156"
FIXED = "1.8.19p1-2.1+deb9u3"  # Debian 9's fix, DLA-2534-1
SUDO = b"\x7fELF\x01\x01" + bytes(200) + b"\x00Sudo version %s\n\x001.8.19p1\x00"


class Versions(unittest.TestCase):
    def test_dpkg_order(self):
        for a, b in (("1.0~rc1", "1.0"), ("1.0", "1.0+b1"), ("1.9", "1.10"), ("9.9", "1:0.1"), ("1.0-1", "1.0-1+deb9u1"),
                     ("1.0a", "1.0+"), ("2.4.61-1~deb11u1", "2.4.61-1"), ("1.8.19p1-2.1+deb9u2", FIXED),
                     (FIXED, "1.8.19p1-2.1+deb9u10"), ("1.0.1e-2+deb7u5", "1.0.1g-1")):
            self.assertEqual((compare(a, b), compare(b, a)), (-1, 1), (a, b))
        self.assertEqual(compare("1.0-0", "1.0"), 0)
        self.assertEqual(compare("0:1.00-1", "1.0-1"), 0)

    def test_only_debians_own_security_versions_count(self):
        for v, release in ((FIXED, "9"), ("2.4.61-1~deb11u1", "11"), ("2:4.2.14+dfsg-0+deb8u6", "8"),
                           ("5.3.3-7+squeeze9", "6"), (FIXED + "+b1", "9"), ("1:8.4p1-5+deb11u3.ui1", None),
                           ("1.8.19p1-2.1", None), ("1.8.31-1ubuntu1.2", None), ("1.8.19p1", None),
                           (FIXED + "~bpo8+1", None), ("", None), (None, None), ("x:1-1+deb9u1", None)):
            self.assertEqual(debian_release(v), release, v)

    def test_data_file(self):
        fixes, rules = load_debian_fixes(), {r["cve"] for r in Knowledge().rules}
        self.assertLessEqual(set(fixes), rules)
        for cve, sources in fixes.items():
            for source, fix in sources.items():
                self.assertTrue(fix.get("releases") or fix.get("unstable"), (cve, source))
                for release, version in (fix.get("releases") or {}).items():
                    self.assertEqual(debian_release(version), release, (cve, version))


class FixCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.top = Path(self.tmp.name)
        self.fw = self.top / "img_extract" / "root"
        self.write("usr/bin/sudo", SUDO)
        for i in range(6):
            self.write(f"usr/bin/tool{i}", b"\x7fELF\x01\x01" + bytes(60))
        self.database()

    def write(self, path, data):
        p = self.fw / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def database(self, version=FIXED, status="install ok installed", source="", listed="usr/bin/sudo", data=SUDO):
        self.write("var/lib/dpkg/status", (f"Package: base-files\nStatus: install ok installed\nVersion: 9\n\nPackage: sudo\n"
                                           f"Status: {status}\n{source}Architecture: mips\nVersion: {version}\n"
                                           "Description: x\n Version: 0\n").encode())
        self.write("var/lib/dpkg/info/sudo.md5sums", f"{hashlib.md5(data).hexdigest()}  {listed}\n".encode())

    def hit(self):
        self.idf = scan(str(self.top))
        self.analysis = analyze(self.idf, Knowledge(), firmware_date=date(2025, 1, 1), today=date(2026, 12, 22))
        return next(h for h in self.analysis["kev"] if h["cve"] == CVE)

    def assertNotRuledOut(self):
        h = self.hit()
        self.assertEqual((h["status"], h["confidence"]), ("present", "probable"))
        self.assertNotIn("fix_check", h)

    def test_fixed_package_is_not_affected(self):
        h = self.hit()
        self.assertEqual((h["status"], h["confidence"], h["code_evidence"]), ("fixed", "not_affected", None))
        self.assertIn(FIXED, h["confidence_why"])
        self.assertTrue(h["fix_check"]["url"].endswith("/" + CVE))
        kev = self.analysis["summary"]["kev"]
        self.assertEqual((kev["present"], kev["fixed"]), (0, 1))
        self.assertEqual(score(self.analysis, "2025-01-01")["missing_fixes"], [])
        out = io.StringIO()
        render("fw", [], self.analysis, True, lambda x: out.write(x + "\n"))
        self.assertIn("Already fixed by the distribution's package: 1", out.getvalue())
        text = markdown(report({}, {"sha256": "0" * 64, "analysis": self.analysis}, h))
        self.assertIn("already has the distribution's fix", text)
        self.assertIn(h["fix_check"]["url"], text)

    def test_partial_image_says_only_the_copies_found_are_fixed(self):
        self.assertIn("proven in this firmware", self.hit()["confidence_why"])
        unpack = {"state": "partial", "label": "only partly unpacked", "reason": "stopped"}
        a = analyze(self.idf, Knowledge(), today=date(2026, 12, 22), unpack=unpack)
        h = next(h for h in a["kev"] if h["cve"] == CVE)
        self.assertEqual((h["status"], h["confidence"]), ("fixed", "not_affected"))
        self.assertIn("every copy found has the fix, but the image only partly unpacked", h["confidence_why"])
        self.assertNotIn("proven", h["confidence_why"])
        for show_all in (True, False):
            lines = []
            render("fw", [], a, show_all, lines.append)
            self.assertIn("fixed by the distribution's package in every copy found", "\n".join(lines))

    def test_newer_package_is_fixed_too(self):
        self.database("1.8.19p1-2.1+deb9u4")
        self.assertEqual(self.hit()["status"], "fixed")

    def test_source_version_is_the_one_compared(self):
        self.database("9:9.9-9", source=f"Source: sudo ({FIXED})\n")
        self.assertEqual(self.hit()["status"], "fixed")
        self.database(FIXED, source="Source: sudo (1.8.19p1-2.1+deb9u2)\n")
        self.assertNotRuledOut()

    def test_no_verdict_for(self):
        for name, change in (("an older package", {"version": "1.8.19p1-2.1+deb9u2"}),
                             ("the first release", {"version": "1.8.19p1-2.1"}),
                             ("a vendor rebuild", {"version": FIXED + ".ui1"}),
                             ("a removed package", {"status": "deinstall ok config-files"}),
                             ("another source package", {"source": "Source: vendor-sudo\n"}),
                             ("a changed file", {"data": b"original"}),
                             ("a file no package owns", {"listed": "usr/bin/other"})):
            with self.subTest(name):
                self.database(**change)
                self.assertNotRuledOut()

    def test_second_copy_outside_the_packages_blocks_it(self):
        self.write("opt/vendor/sudo", SUDO)
        self.assertNotRuledOut()
        self.assertEqual(self.idf["components"]["sudo"]["packages"]["unverified_files"],
                         ["/img_extract/root/opt/vendor/sudo"])

    def test_package_database_covers_only_its_own_root(self):
        other = self.top / "img2_extract" / "root" / "usr" / "bin"
        other.mkdir(parents=True)
        (other / "sudo").write_bytes(SUDO)
        self.assertNotRuledOut()

    def test_merged_usr(self):
        self.write("usr/sbin/x", b"")
        (self.fw / "usr/bin/sudo").rename(self.fw / "usr/sbin/sudo")
        self.database(listed="sbin/sudo")
        self.assertEqual(self.hit()["status"], "fixed")

    def test_links_in_the_package_database_are_not_followed(self):
        outside = self.top.parent / (self.top.name + "-outside")
        info = self.fw / "var/lib/dpkg/info"
        info.rename(outside)
        self.addCleanup(lambda: [p.unlink() for p in outside.iterdir()] and outside.rmdir())
        info.symlink_to(outside)
        self.assertNotRuledOut()

    def test_images_without_dpkg_record_nothing(self):
        (self.fw / "var/lib/dpkg/status").unlink()
        self.assertNotRuledOut()
        self.assertNotIn("packages", self.idf["components"]["sudo"])

    def test_messages_name_the_fixed_version(self):
        self.assertTrue(re.search(r"sudo 1\.8\.19p1-2\.1\+deb9u3 \(fixed in 1\.8\.19p1-2\.1\+deb9u3\)",
                                  self.hit()["fix_check"]["source"]))


if __name__ == "__main__":
    unittest.main()
