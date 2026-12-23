# How PatchGap reaches a finding

This page explains what PatchGap does to a firmware file, what each label in a report means, and what the numbers
rest on. Every number here was measured. Where nothing has been measured yet, the page says so.

## Detection method

1. **Unpack.** [unblob](https://github.com/onekey-sec/unblob) runs in a Docker container with no network, no Linux
   capabilities, a read-only root filesystem, your own user ID, and limits on memory, CPU, processes and time
   (20 minutes per file). PatchGap never decrypts firmware.
   Each scan records the unpacker image's digest, so a result can be reproduced with the same unpacker.
2. **Identify** (`patchgap/identify.py`). Reads bytes only and never runs anything from the firmware. It matches
   version strings in executables, kernel images and known paths, and keeps up to two places per version, so each
   version reported can be checked. Plain text files don't count: they only mention versions, as nmap's fingerprint
   lists do. It also records each kernel's architecture, built-in
   drivers, whether it can load modules, and its modules.
3. **Clean** (`patchgap/clean.py`). Removes known false readings, such as the `OpenSSH_2.5*` compatibility string
   every modern sshd contains.
4. **Date.** Each component version's upstream release date comes from the project's own release listing, kept with
   its source URL in `patchgap/data/upstream_dates.csv`. A version no listing shows stays undated. Nothing is guessed.
5. **Match** (`patchgap/vermatch.py`). Each component version is checked against the NVD version ranges of every
   CISA KEV CVE for that product. Corrections to NVD ranges live in `data/kev_overrides.json`, each with its reason.
6. **Check the code ships** (`patchgap/applicability.py`, `data/kev_requirements.json`). Each KEV CVE lists what it
   needs: a kernel subsystem or driver, the 32-bit compat layer, a 64-bit kernel, a C library. Each need is checked
   against what step 2 recorded.
7. **Check for a distribution fix** (`patchgap/distro.py`, `data/debian_fixes.json`). See
   [the distribution fix check](#the-distribution-fix-check).
8. **Score** (`patchgap/score.py`, `data/kev_fixes.json`). See [the PatchGap score](#the-patchgap-score).

## Unpack states

| State | Meaning | What it means for findings |
|---|---|---|
| `complete` | unblob finished, no extract command failed, every unpacked file could be read, and enough came out to analyze | Missing code proves the code is absent |
| `partial` | unblob or one of its extract commands failed, it was stopped part way, or a file couldn't be read, but something came out | What was found is real; what was not found proves nothing, so absence-based rule-outs become `not_checked` and the score is a lower bound. When too few executables came out (fewer than 5), the release is not analyzed at all |
| `not_recognized` | the outer container opened, but the image inside was not recognized (usually encrypted) | Not analyzed |
| `failed` | nothing usable came out | Not analyzed |

The unpacker's exit code and error are kept with every partial or failed scan. unblob exits 0 when an extract command
fails, so PatchGap reads its report for those. When a command couldn't write its files, or unblob crashed, PatchGap
unpacks the image once more. Linux firmware often holds files whose names differ only in case, such as `libxt_DSCP.so` and `libxt_dscp.so`. A Mac's
disk takes those for one file, which loses one of them and can make the extractor give up on the whole file system. On
such a disk PatchGap unpacks in a Docker volume, copies the result to a temporary case-sensitive disk image, and calls the image `partial` if it can't.
Scans made up to 2026-12-22 did neither, so some marked `complete` may not be.

## Match statuses

| Status | Meaning |
|---|---|
| `present` | Every need of the bug was found in this build |
| `unverified` | Nothing rules the bug out, but the code couldn't be confirmed (some code has no reliable marker when built in) |
| `not_checked` | The image only partly unpacked, and the only evidence against the bug was code not being found, which proves nothing in a partial tree |
| `fixed` | The version is in range and the code isn't ruled out, but the installed package has the distribution's fix. In a partly unpacked image this covers only the copies found, and the reason says so |
| `absent` | The code is not in this build, or positive evidence rules it out (a 64-bit-only bug on a 32-bit kernel, a glibc bug with musl) |

## Confidence tiers

Each match also has a confidence tier (`confidence`) and the reason for it (`confidence_why`).

| Tier | When | Today |
|---|---|---|
| `confirmed` | The code is present, the version is in range, and an independent fix check says the bug is unfixed: a vendor advisory, a distro package tracker, or a fix check on the binary | The one check there is (Debian packages) only ever says fixed, so no finding is confirmed |
| `probable` | The code is present and the version is in range, but a vendor backport of the fix isn't ruled out | Every `present` match |
| `possible` | The version is in range, but code presence couldn't be checked | Every `unverified` and `not_checked` match |
| `not_affected` | The code is absent, or the fix is proven | Every `absent` and `fixed` match |

`code_evidence` says what a present or absent verdict rests on: `specific` (a module, marker or binary of the
vulnerable code itself was found or ruled out), `inferred` (architecture, word size or C library rules), or `core`
(the vulnerable code is part of the component itself, such as the kernel core).

A finding says "known-vulnerable component present". It never says "exploitable": configuration, exposure and other
mitigations are not assessed.

## The distribution fix check

Debian fixes a bug without changing the program's own version string. For firmware built on Debian, PatchGap reads the
image's package database (`/var/lib/dpkg`) and compares the installed package's version with the one Debian's
[security tracker](https://security-tracker.debian.org/tracker/) says has the fix. A match becomes `fixed` only when all
of these hold:

- every file the component was found in belongs to an installed package, and its MD5 is the one the package lists
- every one of those packages has the version of a Debian security update, such as `1.8.19p1-2.1+deb9u3`, with nothing
  of a vendor's added (`+deb11u3.ui1` gives no verdict)
- that version is the fixed one for its Debian release, or newer, by dpkg's own ordering

In every other case the match keeps its status and tier. The check never says a bug is unfixed. It does not cover the
kernel, which vendors build themselves, or OpenWrt packages (opkg), and it trusts the image's package database: a vendor
that rebuilt a package under Debian's exact version would not be noticed. `data/debian_fixes.json` was copied from the
tracker on 2026-12-22 and has to be updated by hand when KEV gains a bug in a package Debian ships.

## The PatchGap score

How long the oldest upstream fix the firmware lacked had been public when the firmware came out. It leans toward the
vendor at every step: only `present` matches count; a fix counts from the later of its upstream release and the
CVE's publication; releases without a trustworthy date get no score; and for a kernel series that never got the
fix, the fix counts from its first release in any series. On a `partial` image the score is a lower bound, since
code in the missing part can only add findings. The [README](../README.md#the-patchgap-score) has an example.

## Evidence reports

Every finding has an evidence report (`patchgap/evidence.py`, format 1): `patchgap scan --evidence DIR` writes one
per finding. As JSON, a report holds:

- **`finding`:** the CVE, the statement, the status, the confidence tier and why, and what the code evidence rests on
- **`firmware`:** vendor, model, version, file name, SHA-256, size, vendor URL, release date and its source, and the
  unpack state with its reason, exit code and error
- **`component`:** name, version, the file path inside the image and the exact string it was found by, other versions
  seen, and its upstream release date with the listing it came from
- **`vulnerability`:** the KEV entry (name, date added, known ransomware use), NVD's affected range, the CVE's
  publication date, and the first fixed upstream release with its date and source
- **`code_presence`:** each need of the bug, with its status and evidence
- **`tools`:** the PatchGap version, the unpacker image's digest, the newest KEV entry in the snapshot used, and the
  SHA-256 of every data file the finding rests on
- **`reproduce`:** steps to download the same file, check its hash and re-run the analysis
- **`limits`:** what the report does not say

The Markdown form (the `.md` file next to each `.json`) shows the same values and nothing else.

## SBOMs

`patchgap scan --cyclonedx FILE --spdx FILE` writes a CycloneDX 1.6 or SPDX 2.3
JSON SBOM of one analyzed release (`patchgap/sbom.py`):

- the firmware's SHA-256, name, version, vendor and download URL
- every component found, with its version and the file paths inside the image where it was found
- a CPE only where NVD's own CVE records name the product that way (`data/component_ids.json`, with the records
  listed); 10 of the 38 components the identifier knows have one
- no package URLs: upstream builds inside firmware belong to no package manager, so no purl type applies
- licenses `NOASSERTION` (SPDX) or left out (CycloneDX), since PatchGap does not read licenses from the image

The SBOM tests check the structure both formats require: unique references that resolve, valid SPDX IDs, and a
namespace URI. They also validate the SBOMs against the official CycloneDX 1.6 and
SPDX 2.3 JSON schemas in `tests/schemas/`, including one for every analyzed release in the sample index. Those tests are skipped where the `jsonschema` package is not installed.

## Limits

- **Vendor backports are invisible to a binary check.** A vendor can fix a bug without changing the version string.
  This is why a present match is `probable`, not `confirmed`.
- **A program can misstate its own version.** Ubiquiti's EdgeRouter 3.0.1 ships a dnsmasq that calls itself 2.85 but
  has options upstream added in 2.90, the version its package list gives. PatchGap reports the program's own string.
- **Distribution fixes are read for Debian packages only.** See
  [the distribution fix check](#the-distribution-fix-check). Releases analyzed before 2026-12-22 have no package data,
  so they need a new scan before the check can apply to them.
- **NVD ranges can be too coarse.** Known corrections are in `data/kev_overrides.json`.
- **Some code has no reliable marker when built in** (AF_ALG, kernel TLS, watch_queue). Those matches stay `possible`.
- **Encrypted firmware is not analyzed.** PatchGap never decrypts firmware.
- **Some vendors write their own userland** with few third-party version strings (MikroTik RouterOS, for example).

## Validation results

Measured so far:

- **Hand checks, 2026-12-19** ([hand-checks.csv](hand-checks.csv), one row per match with the reason). Without the code
  check, 6 of 10 random version matches were false. With it, 0 of 10 random "code ships" matches were false. Ten is a
  small sample: 0 of 10 still fits a true false-match rate of up to about 26% (95% confidence). Device ids in the file
  are the ones in the sample index.
- **A known false match outside that sample.** ASUSTOR's advisory AS-2024-003 says ADM 4.3.0 and later fix
  CVE-2024-1086, yet the kernel's version didn't change, so PatchGap still lists it as `probable`.

Not measured yet: how often PatchGap misses a component or names a wrong version. Those numbers need a test set whose
answers come from somewhere other than PatchGap and are signed off by a reviewer. Until that exists, PatchGap makes no
accuracy claim beyond the hand checks above.
