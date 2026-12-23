# SPDX-License-Identifier: Apache-2.0
"""Phase 1 defect fixes: one set of unpack states, partial images that keep the unpacker's error and cannot rule
code out, confidence tiers and one unpack time limit.
No network and no Docker: the scanner's container is mocked."""
import base64
import copy
import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patchgap import cli, identify, scan  # noqa: E402
from patchgap.analyze import Knowledge, analyze, code_evidence, confidence, unpack_status  # noqa: E402
from patchgap.applicability import assess, load_requirements  # noqa: E402
from patchgap.index import build_from, why_not_unpacked  # noqa: E402

# A 32-bit ARM camera with a monolithic 4.9.84 kernel: USB audio is not built in and cannot be a module.
KERNEL = {"images": [{"version": "4.9.84", "file": "/k", "arch": {"arm": "kernel string"},
                      "markers": ["netfilter_iptables"], "modules_supported": False}],
          "modules_by_version": {}, "vermagic": {}}
IDF = {"stats": {"elf_files": 70}, "arch": {"ELF32 ARM": 70}, "kernel": KERNEL,
       "components": {"linux_kernel": {"primary": "4.9.84", "versions": {"4.9.84": 1},
                                       "evidence": ["/k: Linux version 4.9.84"], "source": "kernel"},
                      "glibc": {"primary": "2.30", "versions": {"2.30": 1}, "evidence": ["/lib/libc.so.6"],
                                "source": "binary"}}}


def record(**kw):
    """The record of one scanned file, as an index is built from it."""
    r = {"device_id": "acme/cam", "category": "camera", "vendor": "Acme", "model": "Cam 1", "role": "latest",
         "version": "1.0", "url": "https://dl.test/cam.bin", "date": "2024-06-01", "date_source": "vendor download page",
         "file_name": "cam.bin", "bytes": 10, "sha256": "ab" * 32, "unpacked_files": 900, "unpacked_bytes": 9000,
         "unblob_report": {"top": {"magic": "data"}}, "identify": IDF, "unpack_exit": 0, "unpack_error": None,
         "stopped_early": False, "stop_reason": None}
    r.update(kw)
    return r


def by_cve(analysis):
    return {h["cve"]: h for h in analysis["kev"]}


class UnpackStates(unittest.TestCase):
    def test_a_clean_run_is_complete(self):
        u = unpack_status(record())
        self.assertEqual((u["state"], u["label"], u["reason"]), ("complete", "unpacked completely", None))

    def test_an_error_after_enough_came_out_is_partial_and_keeps_the_error(self):
        # Like the 8 EdgeRouter and OLT images scanned first: unblob exit 1, thousands of programs out.
        u = unpack_status(record(unpack_exit=1, unpack_error="ExtractCommandFailedReport: 7z exited 2"))
        self.assertEqual((u["state"], u["exit_code"], u["error"]), ("partial", 1, "ExtractCommandFailedReport: 7z exited 2"))
        self.assertIn("exit code 1 (ExtractCommandFailedReport: 7z exited 2)", u["reason"])
        self.assertIn("part of the image may be missing", u["reason"])

    def test_the_time_limit_or_disk_guard_makes_it_partial(self):
        u = unpack_status(record(stopped_early=True, stop_reason="the 1200-second time limit"))
        self.assertEqual(u["state"], "partial")
        self.assertIn("the 1200-second time limit", u["reason"])
        legacy = {"unpacked_files": 900, "identify": IDF, "unpack_exit": 0, "disk_guard_tripped": True}  # kill test
        self.assertEqual(unpack_status(legacy)["state"], "partial")

    def test_an_error_with_too_few_programs_is_partial_but_not_analyzed(self):
        # Like DSR-500: unblob exit 1, 3 programs and 4 components.
        idf = {"stats": {"elf_files": 3}, "components": {"busybox": {"primary": "1.17.0"}}}
        u = unpack_status(record(identify=idf, unpack_exit=1))
        self.assertEqual(u["state"], "partial")
        self.assertIn("only 3 executables came out, too few to analyze", u["reason"])
        self.assertIn("unblob stopped with exit code 1", u["reason"])

    def test_an_opened_container_with_nothing_recognized_inside(self):
        u = unpack_status(record(identify={"stats": {"elf_files": 0}}))
        self.assertEqual(u["state"], "not_recognized")
        self.assertEqual(u["label"], "inner image not recognized (likely encrypted)")
        self.assertIn("outer container opened", u["reason"])
        few = unpack_status(record(identify={"stats": {"elf_files": 2}}))
        self.assertEqual(few["state"], "not_recognized")
        self.assertIn("only 2 executables came out", few["reason"])

    def test_encrypted_synology_archives(self):
        u = unpack_status({"unpacked_files": 0, "unblob_report": {"top": {"magic": "Synology archive data"}}})
        self.assertEqual(u["state"], "not_recognized")
        self.assertIn("does not decrypt", u["reason"])
        self.assertIn("Synology", why_not_unpacked({"unblob_report": {"top": {"magic": "Synology archive data"}}}))

    def test_nothing_out_is_failed(self):
        self.assertEqual(unpack_status(record(unpacked_files=0, identify={}))["state"], "failed")
        u = unpack_status(record(identify={"stats": {"elf_files": 0}}, unpack_exit=1, unpack_error="boom"))
        self.assertEqual(u["state"], "failed")
        self.assertIn("exit code 1 (boom); nothing usable came out", u["reason"])
        legacy = {"unpacked_files": 0, "identify": {}, "unpack_exit": 137, "unpack_stderr_tail": "Killed"}
        self.assertEqual((unpack_status(legacy)["state"], unpack_status(legacy)["error"]), ("failed", "Killed"))


class PartialImagesCannotRuleCodeOut(unittest.TestCase):
    reqs = load_requirements()
    cam = {"arch": {"ELF32 ARM": 70}, "components": {"glibc": {"primary": "2.30"}}, "kernel": KERNEL}

    def test_absence_of_evidence_becomes_not_checked(self):
        full = assess("CVE-2024-53197", "linux_kernel", "4.9.84", self.cam, self.reqs)
        part = assess("CVE-2024-53197", "linux_kernel", "4.9.84", self.cam, self.reqs, complete=False)
        self.assertEqual((full["status"], part["status"]), ("absent", "not_checked"))
        self.assertIn("only partly unpacked", part["why"][0])
        self.assertEqual(part["needs"][0]["need"], "snd_usb_audio")

    def test_positive_evidence_still_rules_out(self):
        # A 32-bit kernel has no compat layer, and glibc is not musl, whatever part of the image is missing.
        for cve, comp, version in (("CVE-2021-22555", "linux_kernel", "4.9.84"), ("CVE-2026-123158", "openssh", "6.7p1")):
            self.assertEqual(assess(cve, comp, version, self.cam, self.reqs, complete=False)["status"], "absent")

    def test_found_code_still_counts(self):
        router = copy.deepcopy(self.cam)
        router["kernel"]["images"][0]["markers"].append("nf_tables")
        a = assess("CVE-2024-1086", "linux_kernel", "4.9.84", router, self.reqs, complete=False)
        self.assertEqual(a["status"], "present")


class AnalysisOfPartialImages(unittest.TestCase):
    knowledge = Knowledge()

    def test_partial_analysis_marks_matches_not_checked(self):
        full = analyze(IDF, self.knowledge, unpack=unpack_status(record()))
        part = analyze(IDF, self.knowledge, unpack=unpack_status(record(unpack_exit=1)))
        self.assertEqual((full["unpack"]["state"], part["unpack"]["state"]), ("complete", "partial"))
        self.assertEqual(by_cve(full)["CVE-2024-53197"]["status"], "absent")
        hit = by_cve(part)["CVE-2024-53197"]
        self.assertEqual((hit["status"], hit["confidence"]), ("not_checked", "possible"))
        self.assertEqual(by_cve(part)["CVE-2021-22555"]["status"], "absent")
        s = part["summary"]["kev"]
        self.assertEqual(sum(s.values()), len(part["kev"]))
        self.assertGreater(s["not_checked"], 0)
        self.assertEqual(s["absent"] + s["not_checked"], full["summary"]["kev"]["absent"])
        self.assertTrue(part["unpacked"])  # still analyzed and scored, as a lower bound

    def test_every_match_gets_a_tier_and_evidence_kind(self):
        a = analyze(IDF, self.knowledge, unpack=unpack_status(record()))
        tiers = a["summary"]["confidence"]
        self.assertEqual(sum(tiers.values()), len(a["kev"]))
        self.assertEqual(tiers["confirmed"], 0)  # no independent fix checks exist yet
        for h in a["kev"]:
            self.assertEqual(h["confidence"], {"present": "probable", "unverified": "possible",
                                               "not_checked": "possible", "absent": "not_affected"}[h["status"]])
            self.assertTrue(h["confidence_why"])
            self.assertEqual(h["code_evidence"] is None, h["status"] != "present")

    def test_rendered_report_flags_the_partial_image(self):
        a = analyze(IDF, self.knowledge, unpack=unpack_status(record(unpack_exit=1)))
        lines = []
        cli.render("Acme Cam 1", [], a, True, lines.append)
        text = "\n".join(lines)
        self.assertIn("Only partly unpacked: unblob stopped with exit code 1", text)
        self.assertIn("Not checked: the image only partly unpacked:", text)
        lines.clear()
        cli.render("Acme Cam 1", [], a, False, lines.append)
        self.assertIn("not checked because the image only partly unpacked", "\n".join(lines))


class Tiers(unittest.TestCase):
    def test_tiers(self):
        self.assertEqual(confidence({"status": "present"})[0], "probable")
        self.assertEqual(confidence({"status": "present"}, {"verdict": "unfixed", "source": "advisory X"}),
                         ("confirmed", "the vulnerable code ships, the version is in range, and an independent check "
                                       "says the bug is unfixed: advisory X"))
        self.assertEqual(confidence({"status": "present"}, {"verdict": "fixed", "source": "advisory Y"})[0], "not_affected")
        self.assertEqual(confidence({"status": "unverified"})[0], "possible")
        self.assertEqual(confidence({"status": "not_checked"})[0], "possible")
        self.assertEqual(confidence({"status": "absent"})[0], "not_affected")

    def test_code_evidence(self):
        def hit(*needs):
            return {"status": "present", "needs": [{"need": n, "status": "present"} for n in needs]}
        self.assertEqual(code_evidence(hit("core")), "core")
        self.assertEqual(code_evidence(hit("kernel_arm32")), "inferred")
        self.assertEqual(code_evidence(hit("netfilter_iptables", "compat")), "specific")
        self.assertEqual(code_evidence(hit("apache_mod_rewrite")), "specific")
        self.assertIsNone(code_evidence({"status": "absent", "needs": []}))


class ScannerKeepsTheUnpackersError(unittest.TestCase):
    def test_report_errors_are_summarized(self):
        report = [{"task": {"path": "/in/fw.bin"}, "reports": [
            {"__typename__": "FileMagicReport", "magic": "POSIX tar archive"},
            {"__typename__": "ExtractCommandFailedReport", "severity": "ERROR", "command": "7z x -y /in/a.7z",
             "stdout": "", "stderr": "ERROR: Data Error : a.bin\n", "exit_code": 2},
            {"__typename__": "UnknownError", "severity": "ERROR", "exception": "Traceback ...\nValueError: bad"},
            {"__typename__": "MaliciousSymlinkRemoved", "severity": "WARNING", "link": "/x", "target": "/etc"}]}]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "report.json"
            p.write_text(json.dumps(report))
            s = scan.unblob_summary(p)
        self.assertEqual(s["errors"], {"ExtractCommandFailedReport": 1, "UnknownError": 1})
        self.assertEqual(s["error_samples"], ["ExtractCommandFailedReport: ERROR: Data Error : a.bin",
                                              "UnknownError: Traceback ... ValueError: bad"])

    FAILED = {"__typename__": "ExtractCommandFailedReport", "severity": "WARNING", "command": "sasquatch -le -f /x",
              "stderr": base64.b64encode(b"ok\nFATAL ERROR: failed to create file /x/lib/a.so, because Permission denied"
                                         ).decode(), "stdout": "", "exit_code": 1}

    def scan_with(self, reports):
        """scan_file with an unpacker that exits 0 and writes each of reports in turn."""
        calls, logs = [], []

        def fake_unpack(firmware, work, timeout, min_free, log, details):
            (Path(work) / "out" / "x").mkdir(parents=True)
            found = reports[len(calls)]  # None: killed before it wrote a report
            if found is not None:
                (Path(work) / "out" / "report.json").write_text(json.dumps([{"reports": found}]))
            calls.append(work)
            return Path(work) / "out" / "x", 1.0, False, 137 if found is None else 0, ""

        with tempfile.TemporaryDirectory() as tmp:
            fw = Path(tmp) / "fw.bin"
            fw.write_bytes(b"firmware")
            with mock.patch.object(scan, "ignores_case", return_value=False), \
                    mock.patch.object(scan, "check_docker", return_value={}), \
                    mock.patch.object(scan, "unpack", side_effect=fake_unpack), \
                    mock.patch.object(scan, "identify_tree", return_value=IDF):
                return scan.scan_file(fw, workdir=tmp, log=logs.append), len(calls), logs

    def test_a_failed_extraction_is_partial_even_when_unblob_exits_0(self):
        # Like the ZenWiFi BE5000 Pro in one test run: 2 of 13 components, marked complete.
        res, calls, logs = self.scan_with([[self.FAILED], [self.FAILED]])
        self.assertEqual((calls, len(logs)), (2, 1))  # one retry, never more
        u = unpack_status(res)
        self.assertEqual(u["state"], "partial")
        self.assertIn("1 extract command failed (sasquatch exited 1: FATAL ERROR: failed to create file", u["reason"])

    def test_a_lost_write_is_retried_and_a_clean_second_try_is_complete(self):
        res, calls, _ = self.scan_with([[self.FAILED], []])
        self.assertEqual((calls, unpack_status(res)["state"]), (2, "complete"))

    def test_a_crash_before_the_report_is_retried(self):
        res, calls, logs = self.scan_with([None, []])
        self.assertEqual((calls, unpack_status(res)["state"]), (2, "complete"))
        self.assertIn("crashed", logs[0])
        res, calls, _ = self.scan_with([None, None])
        self.assertEqual((calls, unpack_status(res)["state"]), (2, "partial"))

    def test_a_corrupt_archive_is_partial_without_a_retry(self):
        bad = {**self.FAILED, "command": "7z x a", "stderr": base64.b64encode(b"Data Error").decode()}
        res, calls, _ = self.scan_with([[bad]])
        self.assertEqual((calls, unpack_status(res)["state"]), (1, "partial"))

    def test_names_that_differ_only_in_case_stay_apart(self):
        # For real, on whatever disk this runs on: a Mac gets a temporary case-sensitive disk image.
        with tempfile.TemporaryDirectory() as tmp:
            with scan.case_sensitive(tmp) as (folder, ok):
                self.assertTrue(ok)
                (Path(folder) / "libxt_DSCP.so").write_text("target")
                (Path(folder) / "libxt_dscp.so").write_text("match")
                self.assertEqual((Path(folder) / "libxt_DSCP.so").read_text(), "target")
                self.assertGreater(scan.free_space(folder), 0)
            self.assertFalse(list(Path(tmp).glob("disk*")))  # unmounted and removed

    def test_on_such_a_disk_the_volume_is_used_and_a_bad_copy_is_partial(self):
        seen = {}

        @contextmanager
        def disk(work, log):
            (Path(work) / "disk").mkdir()
            yield Path(work) / "disk", True

        def fake_unpack(firmware, work, timeout, min_free, log, details, shared=None):
            seen.update(work=Path(work), shared=Path(shared))
            (Path(work) / "out" / "x").mkdir(parents=True)
            (Path(work) / "out" / "report.json").write_text("[]")
            details["copy_error"] = "some unpacked files could not be copied"
            return Path(work) / "out" / "x", 1.0, False, 0, ""

        with tempfile.TemporaryDirectory() as tmp:
            fw = Path(tmp) / "fw.bin"
            fw.write_bytes(b"firmware")
            with mock.patch.object(scan, "case_sensitive", disk), mock.patch.object(scan, "check_docker", return_value={}), \
                    mock.patch.object(scan, "unpack", side_effect=fake_unpack), \
                    mock.patch.object(scan, "identify_tree", return_value=IDF):
                u = unpack_status(scan.scan_file(fw, workdir=tmp, log=lambda m: None))
        self.assertNotIn(seen["work"].parent, seen["shared"].parents)  # Docker is given nothing on that disk
        self.assertEqual(u["state"], "partial")
        self.assertIn("could not be copied", u["reason"])

    def test_a_disk_that_ignores_case_with_no_way_around_it_is_partial(self):
        logs = []
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(scan, "ignores_case", return_value=True), \
                mock.patch.object(scan.subprocess, "run", side_effect=FileNotFoundError("hdiutil")), \
                scan.case_sensitive(tmp, logs.append) as (folder, ok):
            self.assertEqual((folder, ok), (Path(tmp), False))
        self.assertIn("will clash", logs[0])
        u = unpack_status(record(unblob_report={"ignores_case": True}))
        self.assertEqual(u["state"], "partial")
        self.assertIn("differ only in case", u["reason"])

    def test_a_tree_with_locked_folders_is_still_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            locked = Path(tmp) / "x" / "locked"
            (locked / "deeper").mkdir(parents=True)
            (locked / "deeper" / "f").write_text("f")
            locked.chmod(0)
            scan.remove_tree(Path(tmp) / "x")
            self.assertFalse((Path(tmp) / "x").exists())

    def test_a_folder_that_cannot_be_read_is_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = os.scandir
            (Path(tmp) / "lib").mkdir()

            def scandir(p):
                if str(p).endswith("lib"):
                    raise PermissionError(13, "Permission denied", str(p))
                return real(p)

            with mock.patch("os.scandir", side_effect=scandir):
                stats = identify.scan(tmp)["stats"]
        self.assertEqual(stats["unreadable"], 1)
        u = unpack_status(record(identify={**IDF, "stats": {"elf_files": 70, "unreadable": 1}}))
        self.assertEqual(u["state"], "partial")
        self.assertIn("could not be read", u["reason"])

    def test_scan_file_keeps_report_errors_the_stop_reason_and_the_image(self):
        image = {"image": "unblob:test", "digest": "unblob@sha256:" + "c" * 64, "id": "sha256:" + "d" * 64}
        report = [{"reports": [{"__typename__": "UnknownError", "severity": "ERROR", "exception": "ValueError: bad"}]}]

        def fake_unpack(firmware, work, timeout, min_free, log, details):
            self.assertEqual(timeout, scan.UNPACK_TIMEOUT)
            (Path(work) / "out" / "x").mkdir(parents=True)
            (Path(work) / "out" / "report.json").write_text(json.dumps(report))
            details["stop_reason"] = "the 1200-second time limit"
            return Path(work) / "out" / "x", 1200.0, True, 1, ""

        with tempfile.TemporaryDirectory() as tmp:
            fw = Path(tmp) / "fw.bin"
            fw.write_bytes(b"firmware")
            with mock.patch.object(scan, "ignores_case", return_value=False), \
                    mock.patch.object(scan, "check_docker", return_value=image), \
                    mock.patch.object(scan, "unpack", side_effect=fake_unpack):
                res = scan.scan_file(fw, log=lambda m: None, workdir=Path(tmp) / "work")
            self.assertEqual(list((Path(tmp) / "work").iterdir()), [])  # nothing left behind
        self.assertEqual((res["unpack_exit"], res["unpack_error"]), (1, "UnknownError: ValueError: bad"))
        self.assertEqual((res["stopped_early"], res["stop_reason"]), (True, "the 1200-second time limit"))
        self.assertEqual(res["unblob_image"], image)
        self.assertEqual(unpack_status(res)["state"], "failed")  # an empty tree: nothing usable came out

    def test_image_identity(self):
        out = json.dumps([{"Id": "sha256:" + "d" * 64, "RepoDigests": ["ghcr.io/onekey-sec/unblob@sha256:" + "e" * 64]}])
        ident = scan.image_identity(out)
        self.assertEqual((ident["digest"], ident["id"]), ("ghcr.io/onekey-sec/unblob@sha256:" + "e" * 64, "sha256:" + "d" * 64))
        self.assertEqual(scan.image_identity("not json")["digest"], None)
        self.assertEqual(scan.image_identity('{"Id": 1}')["digest"], None)

    def test_one_time_limit_everywhere(self):
        self.assertEqual(scan.UNPACK_TIMEOUT, 1200)
        seen = []
        with mock.patch.object(cli, "cmd_scan", side_effect=lambda a: seen.append(a.timeout) or 0):
            self.assertEqual(cli.main(["scan", "fw.bin"]), 0)
        self.assertEqual(seen, [scan.UNPACK_TIMEOUT])
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        self.assertFalse("10 minutes of unpacking" in readme, "README still gives a 10-minute limit")
        self.assertTrue("20 minutes of unpacking" in readme, "README should give the 20-minute limit")


class IndexEntries(unittest.TestCase):
    def test_the_index_records_each_state(self):
        recs = [record(), record(device_id="acme/er", url="https://dl.test/er.tar", unpack_exit=1),
                record(device_id="acme/dsr", url="https://dl.test/dsr.zip", unpack_exit=1,
                       identify={"stats": {"elf_files": 3}, "components": {"busybox": {
                           "primary": "1.17.0", "versions": {"1.17.0": 1}, "evidence": ["/bin/busybox"], "source": "binary"}}}),
                record(device_id="acme/enc", url="https://dl.test/enc.bin", identify={"stats": {"elf_files": 0}})]
        with tempfile.TemporaryDirectory() as tmp:
            index, _ = build_from(recs, Knowledge(), Path(tmp) / "index.json")
        fws = {d["id"]: d["firmware"][0] for d in index["devices"]}
        states = {k: (f["analysis"]["unpack"]["state"], f["analysis"]["unpacked"]) for k, f in fws.items()}
        self.assertEqual(states, {"acme/cam": ("complete", True), "acme/er": ("partial", True),
                                  "acme/dsr": ("partial", False), "acme/enc": ("not_recognized", False)})
        self.assertIsNone(fws["acme/er"]["not_unpacked_reason"])  # analyzed: the state says it is partial
        self.assertIn("too few to analyze", fws["acme/dsr"]["not_unpacked_reason"])
        self.assertIn("likely encrypted", fws["acme/enc"]["not_unpacked_reason"])
        self.assertIn("scan", fws["acme/cam"])


if __name__ == "__main__":
    unittest.main()
