# SPDX-License-Identifier: Apache-2.0
"""SBOMs of analyzed firmware: CycloneDX 1.6 JSON and SPDX 2.3 JSON.

Each SBOM describes one firmware file (its SHA-256, vendor, product, version and download URL) and every
open-source component PatchGap found in it, with its version and the file path inside the image where it was
found. Nothing is invented:
- a CPE appears only where NVD's own CVE records name the product (data/component_ids.json), and no component gets
  a package URL, since upstream builds inside firmware belong to no package manager;
- licenses are NOASSERTION (SPDX) or left out (CycloneDX), since PatchGap does not read licenses from the image;
- a version seen without a recorded path is listed as seen, not given a path.
"""
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .analyze import DATA
from .evidence import found_at

IDS = DATA / "component_ids.json"
SPDX_TYPES = {"operating-system": "OPERATING_SYSTEM", "firmware": "FIRMWARE", "library": "LIBRARY",
              "application": "APPLICATION"}


def load_ids(path=IDS):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if not k.startswith("_")}


def cpe23(prefix, version):
    """A CPE 2.3 formatted string for one version; characters CPE treats as special are escaped."""
    v = re.sub(r"([^A-Za-z0-9._-])", r"\\\1", str(version))
    return f"{prefix}:{v}:*:*:*:*:*:*:*"


def now():
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def components(firmware):
    """The components an SBOM lists: each identified component once, with where it was found."""
    a = firmware.get("analysis") or {}
    out, seen = [], set()
    for c in a.get("components") or []:
        key = (c.get("component"), c.get("version"))
        if not all(key) or key in seen:
            continue
        seen.add(key)
        out.append({"name": key[0], "version": key[1], "found_at": found_at(c.get("evidence")),
                    "other_versions": c.get("other_versions") or [], "released": c.get("released"),
                    "released_source": c.get("released_url") or c.get("released_source")})
    return out


def _name(device, firmware):
    known = " ".join(str(x) for x in (device.get("vendor"), device.get("model")) if x)
    return f"{known} firmware" if known else (firmware.get("file_name") or "firmware image")


def cyclonedx(device, firmware, generated=None, ids=None):
    """A CycloneDX 1.6 SBOM of one analyzed firmware release."""
    ids = load_ids() if ids is None else ids
    generated = generated or now()
    sha = firmware.get("sha256")
    fw = {"type": "firmware", "bom-ref": "firmware", "name": _name(device, firmware)}
    if firmware.get("version"):
        fw["version"] = str(firmware["version"])
    if device.get("vendor"):
        fw["supplier"] = {"name": device["vendor"]}
    if sha:
        fw["hashes"] = [{"alg": "SHA-256", "content": sha}]
    if firmware.get("url"):
        fw["externalReferences"] = [{"type": "distribution", "url": firmware["url"]}]
    props = [{"name": "patchgap:device_id", "value": str(device["id"])}] if device.get("id") else []
    if firmware.get("file_name"):
        props.append({"name": "patchgap:file_name", "value": firmware["file_name"]})
    if firmware.get("date"):
        props.append({"name": "patchgap:release_date", "value": firmware["date"]})
        props.append({"name": "patchgap:release_date_source", "value": str(firmware.get("date_source"))})
    unpack = (firmware.get("analysis") or {}).get("unpack") or {}
    if unpack.get("state"):
        props.append({"name": "patchgap:unpack_state", "value": unpack["state"]})
    fw["properties"] = props
    comps = []
    for c in components(firmware):
        meta = ids.get(c["name"]) or {"type": "application"}
        ref = f"component:{c['name']}@{c['version']}"
        item = {"type": meta["type"], "bom-ref": ref, "name": c["name"], "version": c["version"]}
        if meta.get("cpe"):
            item["cpe"] = cpe23(meta["cpe"], c["version"])
        occurrences = [{"location": e["path"]} for e in c["found_at"] if e["path"]]
        if occurrences:
            item["evidence"] = {"occurrences": occurrences}
        cprops = [{"name": "patchgap:version_string", "value": m}
                  for m in dict.fromkeys(e["match"] for e in c["found_at"] if e["match"])]
        cprops += [{"name": "patchgap:other_version_seen", "value": v} for v in c["other_versions"]]
        if c["released"]:
            cprops.append({"name": "patchgap:upstream_release", "value": c["released"]})
            cprops.append({"name": "patchgap:upstream_release_source", "value": str(c["released_source"])})
        if cprops:
            item["properties"] = cprops
        comps.append(item)
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"patchgap:{sha}:{firmware.get('url')}:{generated}:{__version__}")
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{serial}", "version": 1,
        "metadata": {"timestamp": generated,
                     "tools": {"components": [{"type": "application", "name": "patchgap", "version": __version__}]},
                     "component": fw},
        "components": comps,
        "dependencies": [{"ref": "firmware", "dependsOn": [c["bom-ref"] for c in comps]}]
        + [{"ref": c["bom-ref"]} for c in comps],
    }


def spdx_id(*parts):
    """An SPDX element ID: SPDXRef- followed by letters, digits, dots and hyphens only."""
    return "SPDXRef-" + re.sub(r"[^0-9A-Za-z.-]+", "-", "-".join(str(p) for p in parts)).strip("-")


def spdx(device, firmware, generated=None, ids=None):
    """An SPDX 2.3 SBOM of one analyzed firmware release."""
    ids = load_ids() if ids is None else ids
    generated = generated or now()
    sha = firmware.get("sha256")
    doc_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"patchgap:{sha}:{firmware.get('url')}:{generated}:{__version__}")
    fw_id = "SPDXRef-Firmware"
    fw = {"SPDXID": fw_id, "name": _name(device, firmware),
          "supplier": f"Organization: {device['vendor']}" if device.get("vendor") else "NOASSERTION",
          "downloadLocation": firmware.get("url") or "NOASSERTION", "filesAnalyzed": False,
          "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
          "primaryPackagePurpose": "FIRMWARE"}
    if firmware.get("version"):
        fw["versionInfo"] = str(firmware["version"])
    if sha:
        fw["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha}]
    if firmware.get("file_name"):
        fw["packageFileName"] = firmware["file_name"]
    if firmware.get("date"):
        fw["releaseDate"] = f"{firmware['date']}T00:00:00Z"
    packages, rels = [fw], [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                             "relatedSpdxElement": fw_id}]
    used = {fw_id}
    for c in components(firmware):
        meta = ids.get(c["name"]) or {"type": "application"}
        pid = spdx_id("Package", c["name"], c["version"])
        n = 2
        while pid in used:  # two versions that only differ in characters SPDX IDs can't hold
            pid, n = spdx_id("Package", c["name"], c["version"], n), n + 1
        used.add(pid)
        where = "; ".join(f"{e['path']}: {e['match']}" if e["path"] else e["match"] for e in c["found_at"])
        pkg = {"SPDXID": pid, "name": c["name"], "versionInfo": c["version"], "downloadLocation": "NOASSERTION",
               "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
               "copyrightText": "NOASSERTION", "primaryPackagePurpose": SPDX_TYPES[meta["type"]],
               "sourceInfo": "found by PatchGap " + __version__ + (f" in {where}" if where else "")
               + (f"; other versions also seen: {', '.join(c['other_versions'])}" if c["other_versions"] else "")}
        if meta.get("cpe"):
            pkg["externalRefs"] = [{"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                    "referenceLocator": cpe23(meta["cpe"], c["version"])}]
        packages.append(pkg)
        rels.append({"spdxElementId": fw_id, "relationshipType": "CONTAINS", "relatedSpdxElement": pid})
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": " ".join(x for x in (_name(device, firmware), str(firmware.get("version") or "")) if x),
        "documentNamespace": f"https://spdx.org/spdxdocs/patchgap-{(sha or 'unhashed')[:16]}-{doc_uuid}",
        "creationInfo": {"created": generated, "creators": [f"Tool: patchgap-{__version__}"],
                         "comment": "Components found by reading the unpacked image's bytes; licenses not assessed."},
        "packages": packages,
        "relationships": rels,
    }
