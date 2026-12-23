# SPDX-License-Identifier: Apache-2.0
"""Evidence reports and SBOMs: every value traces back to the analysis, nothing is invented, and the documents keep
the shapes CycloneDX 1.6 and SPDX 2.3 require. When the official JSON schemas are in tests/schemas/ and the
jsonschema package is installed, the SBOMs are also validated against those schemas.
No network and no Docker: the scanner is mocked."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from patchgap import __version__, cli, evidence, identify, sbom  # noqa: E402
from patchgap.analyze import Knowledge  # noqa: E402
from patchgap.index import build_from, load  # noqa: E402

GEN = "2026-12-20T00:00:00Z"
SHA = "ab" * 32
SCHEMAS = Path(__file__).resolve().parent / "schemas"
# A 32-bit ARM camera: a 4.9.84 kernel that can't load modules and lacks USB audio, plus BusyBox and zlib.
KERNEL = {"images": [{"version": "4.9.84", "file": "/k", "arch": {"arm": "kernel string"},
                      "markers": ["netfilter_iptables"], "modules_supported": False}],
          "modules_by_version": {}, "vermagic": {}}
IDF = {"stats": {"elf_files": 70}, "arch": {"ELF32 ARM": 70}, "kernel": KERNEL,
       "components": {"linux_kernel": {"primary": "4.9.84", "versions": {"4.9.84": 1},
                                       "evidence": ["/k: Linux version 4.9.84"], "source": "kernel"},
                      "busybox": {"primary": "1.30.1", "versions": {"1.30.1": 2, "1.24.0": 1},
                                  "evidence": ["/bin/busybox: BusyBox v1.30.1", "/sbin/bb: BusyBox v1.30.1"],
                                  "source": "binary"},
                      "zlib": {"primary": "1.2.11", "versions": {"1.2.11": 1},
                               "evidence": ["/lib/libz.so.1: inflate 1.2.11"], "source": "binary"}}}


def record(**kw):
    r = {"device_id": "acme/cam", "category": "camera", "vendor": "Acme", "model": "Cam 1", "role": "latest",
         "version": "1.0", "url": "https://dl.test/cam.bin", "date": "2024-06-01", "date_source": "vendor download page",
         "file_name": "cam.bin", "bytes": 10, "sha256": SHA, "unpacked_files": 900, "unpacked_bytes": 9000,
         "unblob_report": {"top": {"magic": "data"}}, "identify": IDF, "unpack_exit": 0, "unpack_error": None,
         "stopped_early": False, "stop_reason": None, "scanned_at": "2026-12-20T01:02:03",
         "unblob_image": {"image": "ghcr.io/onekey-sec/unblob:latest", "digest": "ghcr.io/onekey-sec/unblob@sha256:" + "c" * 64,
                          "id": "sha256:" + "d" * 64}}
    r.update(kw)
    return r


def entry(**kw):
    with tempfile.TemporaryDirectory() as tmp:
        index, _ = build_from([record(**kw)], Knowledge(), Path(tmp) / "index.json")
    d = index["devices"][0]
    return d, d["firmware"][0]


def walk(x):
    """Every key and string value in a JSON document."""
    if isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from walk(v)
    elif isinstance(x, list):
        for v in x:
            yield from walk(v)
    elif isinstance(x, str):
        yield x


class EvidenceReports(unittest.TestCase):
    def setUp(self):
        self.device, self.fw = entry()
        self.hits = self.fw["analysis"]["kev"]
        self.reports = evidence.reports(self.device, self.fw, generated=GEN)

    def test_every_match_gets_a_report_whose_values_come_from_the_analysis(self):
        self.assertGreater(len(self.hits), 0)
        self.assertEqual([r["finding"]["cve"] for r in self.reports], [h["cve"] for h in self.hits])
        for r, h in zip(self.reports, self.hits):
            self.assertEqual(r["id"], f"{SHA[:16]}-{h['cve']}")
            self.assertEqual((r["finding"]["status"], r["finding"]["confidence"], r["finding"]["code_evidence"]),
                             (h["status"], h["confidence"], h["code_evidence"]))
            self.assertEqual(r["finding"]["confidence_why"], h["confidence_why"])
            self.assertEqual((r["component"]["name"], r["component"]["version"]), (h["component"], h["version"]))
            self.assertEqual((r["vulnerability"]["kev_date_added"], r["vulnerability"]["kev_ransomware"],
                              r["vulnerability"]["affected_range"]), (h["date_added"], h["ransomware"], h["range"]))
            self.assertEqual(r["code_presence"]["needs"], h["needs"])
            f = r["firmware"]
            self.assertEqual((f["sha256"], f["url"], f["file_name"], f["release_date"], f["release_date_source"]),
                             (SHA, "https://dl.test/cam.bin", "cam.bin", "2024-06-01", "vendor download page"))
            self.assertEqual(f["unpack"]["state"], "complete")
            self.assertNotIn("exploitable", r["finding"]["statement"])

    def test_the_component_is_traced_to_the_file_and_string_it_was_found_by(self):
        r = next(r for r in self.reports if r["component"]["name"] == "linux_kernel")
        self.assertEqual(r["component"]["found_at"], [{"path": "/k", "match": "Linux version 4.9.84"}])

    def test_tool_and_data_versions_are_recorded(self):
        t = self.reports[0]["tools"]
        self.assertEqual(t["patchgap"], __version__)
        self.assertEqual(t["unblob_image"]["digest"], "ghcr.io/onekey-sec/unblob@sha256:" + "c" * 64)
        self.assertIsNone(t["unblob_image_note"])
        for name in ("kev_rules.json", "kev_requirements.json", "kev_fixes.json", "upstream_dates.csv"):
            self.assertRegex(t["data_files_sha256"][name], r"^[0-9a-f]{64}$")
        steps = " ".join(self.reports[0]["reproduce"])
        self.assertIn("https://dl.test/cam.bin", steps)
        self.assertIn(SHA, steps)
        self.assertIn("PATCHGAP_UNBLOB_IMAGE=ghcr.io/onekey-sec/unblob@sha256:", steps)

    def test_the_first_fixed_release_comes_from_the_fix_table_or_stays_unknown(self):
        h = self.hits[0]
        fixes = {h["cve"]: {"fixes": {h["range"]: {"version": "9.9", "released": "2020-01-02", "source": "https://up.test/"}},
                            "published": "2019-05-06", "fix_commits": ["https://git.test/c/1"]}}
        r = evidence.report(self.device, self.fw, h, fixes=fixes, generated=GEN)
        self.assertEqual(r["vulnerability"]["first_fixed_upstream"],
                         {"version": "9.9", "released": "2020-01-02", "source": "https://up.test/", "public_since": "2020-01-02"})
        self.assertEqual((r["vulnerability"]["cve_published"], r["vulnerability"]["fix_commit"]),
                         ("2019-05-06", "https://git.test/c/1"))
        r = evidence.report(self.device, self.fw, h, fixes={}, generated=GEN)
        self.assertIsNone(r["vulnerability"]["first_fixed_upstream"])

    def test_the_markdown_carries_the_reports_values_and_never_prints_none(self):
        for r in self.reports:
            md = evidence.markdown(r)
            for value in (r["finding"]["cve"], SHA, "https://dl.test/cam.bin", r["finding"]["confidence"], "Acme Cam 1 1.0"):
                self.assertIn(value, md)
            self.assertNotIn("None", md)
            for n in r["code_presence"]["needs"]:
                self.assertIn(f"| {n['need']} | {n['status']} |", md)

    def test_a_partial_image_says_so_and_its_unchecked_matches_say_why(self):
        device, fw = entry(unpack_exit=1, unpack_error="ExtractCommandFailedReport: 7z exited 2")
        rs = evidence.reports(device, fw, generated=GEN)
        self.assertEqual(rs[0]["firmware"]["unpack"]["state"], "partial")
        self.assertIn("7z exited 2", rs[0]["firmware"]["unpack"]["reason"])
        unchecked = [r for r in rs if r["finding"]["status"] == "not_checked"]
        self.assertTrue(unchecked)  # CVE-2024-53197 needs USB audio, which only a complete tree can rule out
        for r in unchecked:
            self.assertIn("could not be checked", r["finding"]["statement"])
            self.assertEqual(r["finding"]["confidence"], "possible")

    def test_an_analysis_from_before_phase_1_is_reported_as_not_recorded(self):
        device, fw = entry()
        a = fw["analysis"]
        del a["unpack"]
        for h in a["kev"]:
            for k in ("needs", "confidence", "confidence_why", "code_evidence"):
                h.pop(k, None)
        del fw["scan"]
        r = evidence.report(device, fw, a["kev"][0], generated=GEN)
        self.assertEqual(r["firmware"]["unpack"]["label"], "not recorded")
        self.assertIsNone(r["tools"]["unblob_image"])
        self.assertIn("not recorded", r["tools"]["unblob_image_note"])
        self.assertTrue(r["code_presence"]["needs"])  # rebuilt from the why lines
        md = evidence.markdown(r)
        self.assertIn("Confidence: not recorded", md)
        self.assertNotIn("None", md)


class CycloneDX(unittest.TestCase):
    def setUp(self):
        self.device, self.fw = entry()
        self.bom = sbom.cyclonedx(self.device, self.fw, generated=GEN)

    def test_the_firmware_and_its_hash(self):
        b = self.bom
        self.assertEqual((b["bomFormat"], b["specVersion"], b["version"]), ("CycloneDX", "1.6", 1))
        self.assertRegex(b["serialNumber"], r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        fw = b["metadata"]["component"]
        self.assertEqual((fw["type"], fw["name"], fw["version"], fw["supplier"]["name"]),
                         ("firmware", "Acme Cam 1 firmware", "1.0", "Acme"))
        self.assertEqual(fw["hashes"], [{"alg": "SHA-256", "content": SHA}])
        self.assertEqual(fw["externalReferences"], [{"type": "distribution", "url": "https://dl.test/cam.bin"}])
        self.assertEqual(b["metadata"]["tools"]["components"][0]["version"], __version__)

    def test_components_with_their_versions_and_where_they_were_found(self):
        comps = {c["name"]: c for c in self.bom["components"]}
        self.assertEqual({k: c["version"] for k, c in comps.items()},
                         {c["component"]: c["version"] for c in self.fw["analysis"]["components"]})
        self.assertEqual(comps["linux_kernel"]["type"], "operating-system")
        self.assertEqual(comps["zlib"]["type"], "library")
        self.assertEqual(comps["busybox"]["evidence"]["occurrences"], [{"location": "/bin/busybox"}, {"location": "/sbin/bb"}])
        props = [(p["name"], p["value"]) for p in comps["busybox"]["properties"]]
        self.assertIn(("patchgap:version_string", "BusyBox v1.30.1"), props)
        self.assertEqual(props.count(("patchgap:version_string", "BusyBox v1.30.1")), 1)
        self.assertIn(("patchgap:other_version_seen", "1.24.0"), props)

    def test_identifiers_only_where_documented_and_no_licenses_invented(self):
        comps = {c["name"]: c for c in self.bom["components"]}
        self.assertEqual(comps["linux_kernel"]["cpe"], "cpe:2.3:o:linux:linux_kernel:4.9.84:*:*:*:*:*:*:*")
        self.assertNotIn("cpe", comps["busybox"])
        self.assertNotIn("cpe", comps["zlib"])
        keys = set(walk(self.bom))
        self.assertNotIn("purl", keys)
        self.assertNotIn("licenses", keys)

    def test_references_are_unique_and_resolve(self):
        refs = [self.bom["metadata"]["component"]["bom-ref"]] + [c["bom-ref"] for c in self.bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        for d in self.bom["dependencies"]:
            self.assertIn(d["ref"], refs)
            for r in d.get("dependsOn", []):
                self.assertIn(r, refs)


class SPDX(unittest.TestCase):
    def setUp(self):
        self.device, self.fw = entry()
        self.doc = sbom.spdx(self.device, self.fw, generated=GEN)

    def test_document_fields(self):
        d = self.doc
        self.assertEqual((d["spdxVersion"], d["dataLicense"], d["SPDXID"]), ("SPDX-2.3", "CC0-1.0", "SPDXRef-DOCUMENT"))
        self.assertTrue(d["documentNamespace"].startswith("https://"))
        self.assertNotIn("#", d["documentNamespace"])
        self.assertRegex(d["creationInfo"]["created"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(d["creationInfo"]["creators"], [f"Tool: patchgap-{__version__}"])

    def test_ids_are_valid_unique_and_every_relationship_resolves(self):
        ids = [p["SPDXID"] for p in self.doc["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        for i in ids:
            self.assertRegex(i, r"^SPDXRef-[0-9a-zA-Z.\-]+$")
        for r in self.doc["relationships"]:
            self.assertIn(r["spdxElementId"], ids + ["SPDXRef-DOCUMENT"])
            self.assertIn(r["relatedSpdxElement"], ids)
        self.assertEqual(sum(r["relationshipType"] == "CONTAINS" for r in self.doc["relationships"]),
                         len(self.fw["analysis"]["components"]))

    def test_nothing_is_invented(self):
        fw, *pkgs = self.doc["packages"]
        self.assertEqual(fw["checksums"], [{"algorithm": "SHA256", "checksumValue": SHA}])
        self.assertEqual((fw["downloadLocation"], fw["primaryPackagePurpose"], fw["supplier"]),
                         ("https://dl.test/cam.bin", "FIRMWARE", "Organization: Acme"))
        for p in self.doc["packages"]:
            self.assertEqual((p["licenseConcluded"], p["licenseDeclared"], p["copyrightText"]),
                             ("NOASSERTION", "NOASSERTION", "NOASSERTION"))
        refs = {p["name"]: [e["referenceLocator"] for e in p.get("externalRefs", [])] for p in pkgs}
        self.assertEqual(refs, {"busybox": [], "linux_kernel": ["cpe:2.3:o:linux:linux_kernel:4.9.84:*:*:*:*:*:*:*"],
                                "zlib": []})
        bb = next(p for p in pkgs if p["name"] == "busybox")
        self.assertIn("/bin/busybox: BusyBox v1.30.1", bb["sourceInfo"])
        self.assertIn("other versions also seen: 1.24.0", bb["sourceInfo"])


class Identifiers(unittest.TestCase):
    def test_every_component_the_identifier_knows_has_a_type_and_cpes_have_a_source(self):
        ids = sbom.load_ids()
        known = ({c for c, *_ in identify.ELF_PATTERNS} | {c for c, *_ in identify.RAW_PATTERNS}
                 | {c for c, *_ in identify.PATH_PATTERNS} | set(identify.PRESENCE))
        self.assertEqual(known - set(ids), set())
        for name, meta in ids.items():
            self.assertIn(meta["type"], sbom.SPDX_TYPES, name)
            if "cpe" in meta:
                self.assertRegex(meta["cpe"], r"^cpe:2\.3:[aoh]:[a-z0-9_]+:[a-z0-9_]+$", name)
                self.assertTrue(meta.get("cpe_source"), name)

    def test_cpe_versions_escape_special_characters(self):
        self.assertEqual(sbom.cpe23("cpe:2.3:a:x:y", "1.0+git"), r"cpe:2.3:a:x:y:1.0\+git:*:*:*:*:*:*:*")
        self.assertEqual(sbom.cpe23("cpe:2.3:a:x:y", "2.6.31-svn_1"), "cpe:2.3:a:x:y:2.6.31-svn_1:*:*:*:*:*:*:*")


class ScannedFiles(unittest.TestCase):
    def res(self):
        return {"file": "fw.bin", "bytes": 10, "sha256": SHA, "unpacked_files": 900, "unpacked_bytes": 9000,
                "unpack_seconds": 3, "stopped_early": False, "stop_reason": None, "unblob_report": {},
                "unpack_exit": 0, "unpack_error": None, "unblob_image": None, "identify": IDF}

    def test_a_file_not_in_the_index_gets_no_made_up_vendor_model_or_url(self):
        a = mock.Mock(date=None)
        device, fw = cli.scanned_release(a, self.res(), entry()[1]["analysis"])
        bom, doc = sbom.cyclonedx(device, fw, generated=GEN), sbom.spdx(device, fw, generated=GEN)
        self.assertEqual(bom["metadata"]["component"]["name"], "fw.bin")
        self.assertNotIn("supplier", bom["metadata"]["component"])
        self.assertNotIn("version", bom["metadata"]["component"])
        self.assertEqual((doc["packages"][0]["supplier"], doc["packages"][0]["downloadLocation"]), ("NOASSERTION", "NOASSERTION"))
        r = evidence.reports(device, fw, generated=GEN)[0]
        self.assertIn("Use the same firmware file", r["reproduce"][0])
        for text in (json.dumps(bom), json.dumps(doc), evidence.markdown(r)):
            self.assertNotIn("None", text)

    def test_patchgap_scan_writes_sboms_and_one_evidence_report_per_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            argv = ["scan", "fw.bin", "--date", "2024-06-01", "--cyclonedx", str(out / "fw.cdx.json"),
                    "--spdx", str(out / "fw.spdx.json"), "--evidence", str(out / "evidence")]
            with mock.patch.object(cli, "scan_file", return_value=self.res()), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(argv), 0)
            self.assertEqual(json.loads((out / "fw.cdx.json").read_text())["specVersion"], "1.6")
            self.assertEqual(json.loads((out / "fw.spdx.json").read_text())["spdxVersion"], "SPDX-2.3")
            reports = sorted((out / "evidence").glob("*.json"))
            self.assertEqual(len(reports), len(entry()[1]["analysis"]["kev"]))
            self.assertEqual(len(list((out / "evidence").glob("*.md"))), len(reports))
            self.assertEqual(json.loads(reports[0].read_text())["firmware"]["release_date_source"], "given with --date")
            self.assertIn("wrote", err.getvalue())


def schema_validator():
    """A validator for the official schemas, or None (with why) when they or the jsonschema package are missing."""
    names = ["bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "spdx-2.3.schema.json"]
    missing = [n for n in names if not (SCHEMAS / n).exists()]
    if missing:
        return None, f"official schemas not in tests/schemas/: {', '.join(missing)}"
    try:
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
    except ImportError:
        return None, "the jsonschema package is not installed"
    schemas = {n: json.loads((SCHEMAS / n).read_text(encoding="utf-8")) for n in names}
    registry = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in schemas.values()])
    return (lambda name, doc: list(Draft7Validator(schemas[name], registry=registry).iter_errors(doc))), None


VALIDATE, WHY_NOT = schema_validator()


@unittest.skipUnless(VALIDATE, WHY_NOT)
class OfficialSchemas(unittest.TestCase):
    def check(self, name, doc):
        errors = VALIDATE(name, doc)
        self.assertEqual([f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errors], [])

    def test_sboms_validate(self):
        for kw in ({}, {"unpack_exit": 1, "unpack_error": "boom"}):
            device, fw = entry(**kw)
            self.check("bom-1.6.schema.json", sbom.cyclonedx(device, fw, generated=GEN))
            self.check("spdx-2.3.schema.json", sbom.spdx(device, fw, generated=GEN))

    def test_sboms_of_a_file_not_in_the_index_validate(self):
        device, fw = cli.scanned_release(mock.Mock(date=None), ScannedFiles.res(None), entry()[1]["analysis"])
        self.check("bom-1.6.schema.json", sbom.cyclonedx(device, fw, generated=GEN))
        self.check("spdx-2.3.schema.json", sbom.spdx(device, fw, generated=GEN))

    def test_every_release_in_the_sample_index_validates(self):
        checked = 0
        for d in load()["devices"]:
            for f in d["firmware"]:
                if (f.get("analysis") or {}).get("components"):
                    checked += 1
                    with self.subTest(device=d["id"], version=f["version"]):
                        self.check("bom-1.6.schema.json", sbom.cyclonedx(d, f, generated=GEN))
                        self.check("spdx-2.3.schema.json", sbom.spdx(d, f, generated=GEN))
        self.assertGreater(checked, 30)


if __name__ == "__main__":
    unittest.main()
