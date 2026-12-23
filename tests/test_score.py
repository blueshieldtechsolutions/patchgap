# SPDX-License-Identifier: Apache-2.0
"""The PatchGap score, the NVD range corrections and upload-date labels. Pure functions, no network."""
import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patchgap.index import upload_dates  # noqa: E402
from patchgap.score import SERVER_DATE_SOURCE, UPLOAD_DATE_SOURCE, lines, score, trusted_date  # noqa: E402
from patchgap.vermatch import kev_hits, load_rules  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "patchgap" / "data"
FIXES = {
    "CVE-A": {"published": "2019-07-17", "fix_commits": [{"repo": "https://github.com/torvalds/linux", "commit": "64291f7db5bd81"}],
              "fixes": {">= 4.1.39 and < 4.2": {"version": "4.4.185", "released": "2019-07-10", "source": "x"}}},
    "CVE-B": {"published": "2021-04-01", "fix_commits": [],
              "fixes": {"< 4.4.267": {"version": "4.4.267", "released": "2021-04-16", "source": "x"}}},
    "CVE-C": {"published": "2026-06-10", "fix_commits": [],
              "fixes": {"< 5.10.258": {"version": "5.10.258", "released": "2026-06-01", "source": "x"}}},
    "CVE-D": {"published": None, "fix_commits": [], "fixes": {}},
}
RANGES = {"CVE-A": ">= 4.1.39 and < 4.2", "CVE-B": "< 4.4.267", "CVE-C": "< 5.10.258", "CVE-D": "all versions"}


def hit(cve, status="present"):
    return {"cve": cve, "range": RANGES[cve], "status": status, "component": "linux_kernel", "version": "4.1.52"}


def analysis(*hits):
    return {"unpacked": True, "kev": list(hits), "components": [], "summary": {}}


class ScoreTest(unittest.TestCase):
    def test_a_fix_counts_from_the_later_of_its_release_and_the_cve(self):
        s = score(analysis(hit("CVE-A"), hit("CVE-B")), "2022-01-01", "vendor download page", FIXES)
        since = {m["cve"]: m["since"] for m in s["missing_fixes"]}
        self.assertEqual(since, {"CVE-A": "2019-07-17", "CVE-B": "2021-04-16"})

    def test_days_from_the_oldest_fix_out_before_release(self):
        s = score(analysis(hit("CVE-C"), hit("CVE-B"), hit("CVE-A")), "2022-01-01", "vendor download page", FIXES)
        self.assertEqual(s["patchgap_days"], (date(2022, 1, 1) - date(2019, 7, 17)).days)
        self.assertEqual(s["oldest_missing_at_release"]["cve"], "CVE-A")
        self.assertEqual(s["missing_at_release"], 2)  # CVE-C's fix came out after this release
        self.assertEqual([m["cve"] for m in s["missing_fixes"]], ["CVE-A", "CVE-B", "CVE-C"])
        self.assertEqual(s["oldest_missing_since"], "2019-07-17")

    def test_only_code_found_in_the_build_counts(self):
        s = score(analysis(hit("CVE-A", "unverified"), hit("CVE-B", "absent")), "2022-01-01", None, FIXES)
        self.assertEqual((s["patchgap_days"], s["missing_fixes"]), (0, []))

    def test_zero_when_no_fix_was_out_yet(self):
        s = score(analysis(hit("CVE-A"), hit("CVE-C")), "2019-01-01", "vendor download page", FIXES)
        self.assertEqual(s["patchgap_days"], 0)
        self.assertIsNone(s["oldest_missing_at_release"])
        self.assertEqual(len(s["missing_fixes"]), 2)

    def test_no_score_from_an_upload_date_or_without_a_date(self):
        a = analysis(hit("CVE-A"))
        for day, source, reason in (("2024-12-27", UPLOAD_DATE_SOURCE, "the release date is only an upload date"),
                                    (None, None, "no release date")):
            s = score(a, day, source, FIXES)
            self.assertIsNone(s["patchgap_days"])
            self.assertEqual(s["reason"], reason)
            self.assertEqual(s["oldest_missing_since"], "2019-07-17")  # still known: it does not need the date

    def test_unknown_fix_dates_are_not_guessed(self):
        s = score(analysis(hit("CVE-D")), "2022-01-01", None, FIXES)
        self.assertEqual((s["patchgap_days"], s["reason"], s["fix_date_unknown"]), (None, "fix dates unknown", ["CVE-D"]))

    def test_releases_that_were_not_analyzed_have_no_score(self):
        self.assertIsNone(score({"unpacked": False}, "2022-01-01", None, FIXES))
        self.assertIsNone(score(None, "2022-01-01", None, FIXES))

    def test_lines_for_a_full_score_and_for_the_starter_summary(self):
        s = score(analysis(hit("CVE-A"), hit("CVE-B")), "2022-01-01", None, FIXES)
        out = lines(s, today=date(2026, 12, 19), show_all=True)
        self.assertTrue(out[0].startswith("PatchGap: 899 days (2.5 years)."), out[0])
        self.assertIn("Oldest: CVE-A in linux_kernel 4.1.52, fixed upstream in 4.4.185 (2019-07-10), published "
                      "2019-07-17.", out[1])
        self.assertIn("It lacks 2 upstream fixes", out[2])
        self.assertIn("https://github.com/torvalds/linux/commit/64291f7db5bd", "\n".join(out))
        summary = {"patchgap_days": 10, "reason": None, "oldest_missing_at_release": {"since": "2020-01-01"},
                   "missing_at_release": 1, "missing_fixes": 2, "oldest_missing_since": "2020-01-01", "fix_date_unknown": 1}
        text = "\n".join(lines(summary, today=date(2026, 1, 1)))
        self.assertIn("had been out since 2020-01-01", text)
        self.assertIn("It lacks 2 upstream fixes", text)
        self.assertIn("1 more is not counted: no known upstream fix date.", text)
        self.assertEqual(lines(None), [])

    def test_upload_dates_are_not_trusted(self):
        self.assertFalse(trusted_date(UPLOAD_DATE_SOURCE))
        self.assertTrue(trusted_date(SERVER_DATE_SOURCE))
        self.assertTrue(trusted_date(None))


class RangeCorrectionTest(unittest.TestCase):
    def test_patched_bash_is_not_matched_to_shellshock(self):
        rules = load_rules(DATA)
        cves = {v: {h["cve"] for h in kev_hits("bash", v, rules)} for v in ("3.2.57", "3.2.51", "4.3.30", "4.2.48",
                                                                           "4.2.47", "2.05a")}
        self.assertEqual(cves["3.2.57"] & {"CVE-2014-6271", "CVE-2014-7169"}, set())  # GNU's patches 052-053 fixed it
        self.assertEqual(cves["3.2.51"] & {"CVE-2014-6271", "CVE-2014-7169"}, {"CVE-2014-6271", "CVE-2014-7169"})
        self.assertEqual(cves["4.3.30"] & {"CVE-2014-6271", "CVE-2014-7169"}, set())
        self.assertEqual(cves["4.2.48"] & {"CVE-2014-6271", "CVE-2014-7169"}, {"CVE-2014-7169"})
        self.assertEqual(cves["4.2.47"] & {"CVE-2014-6271", "CVE-2014-7169"}, {"CVE-2014-6271", "CVE-2014-7169"})
        self.assertIn("CVE-2014-6271", cves["2.05a"])  # older than any fixed series

    def test_corrections_replace_nvd_ranges_only_for_their_cves(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "kev_rules.json").write_text(json.dumps([{"cve": "CVE-X", "component": "c", "ranges": [{"all": True}]},
                                                          {"cve": "CVE-Y", "component": "c", "ranges": [{"all": True}]}]))
            (d / "kev_overrides.json").write_text(json.dumps({"CVE-X": {"why": "w", "ranges": [{"exact": "1.0"}]}}))
            rules = {r["cve"]: r["ranges"] for r in load_rules(d)}
        self.assertEqual(rules, {"CVE-X": [{"exact": "1.0"}], "CVE-Y": [{"all": True}]})


class UploadDateTest(unittest.TestCase):
    def test_one_server_date_for_different_releases_is_an_upload_date(self):
        recs = [({"url": "https://dl.test/a.zip", "version": "1.0"}, date(2024, 12, 27), SERVER_DATE_SOURCE),
                ({"url": "https://dl.test/b.zip", "version": "2.0"}, date(2024, 12, 27), SERVER_DATE_SOURCE),
                # the same release for several models on one day is a real release date
                ({"url": "https://nas.test/m1.pat", "version": "7.4"}, date(2026, 7, 23), SERVER_DATE_SOURCE),
                ({"url": "https://nas.test/m2.pat", "version": "7.4"}, date(2026, 7, 23), SERVER_DATE_SOURCE),
                # dates from the vendor's page are not file dates
                ({"url": "https://web.test/c.zip", "version": "3"}, date(2026, 1, 1), "vendor download page"),
                ({"url": "https://web.test/d.zip", "version": "4"}, date(2026, 1, 1), "vendor download page")]
        self.assertEqual(upload_dates(recs), {("dl.test", date(2024, 12, 27))})


if __name__ == "__main__":
    unittest.main()
