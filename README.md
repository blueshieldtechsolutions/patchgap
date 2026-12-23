# PatchGap

**How old is the code inside this router, camera or NAS?**

PatchGap opens IoT firmware, finds the open-source components inside (Linux kernel,
BusyBox, OpenSSL, Samba, dnsmasq, and about 35 more), dates each one against its
upstream release, and lists the actively exploited bugs (CISA KEV) whose code
actually ships in that build. It checks the code is really there, not just the
version number: a USB-audio kernel bug doesn't count against a camera whose kernel
was built without that driver.

Try it now. It needs Python 3.9 or newer, with nothing to install and no account:

```
git clone https://github.com/blueshieldtechsolutions/patchgap
cd patchgap
python3 -m patchgap lookup asus rt-ax88u
```

Once it's [installed](#install-and-test):

```
patchgap lookup asus rt-ax88u          # look a device up in the sample index
patchgap scan firmware.bin             # unpack a firmware file on your machine
patchgap scan --extracted ./rootfs     # or analyze a folder you already unpacked
```

## What a report says

For one firmware release:

- every component found, its version, the upstream release date of that version,
  and its age when the firmware shipped and today
- every CISA KEV bug whose NVD version range includes a component's version, sorted
  into:
  - **code ships**: what the bug needs is in this build (the driver, the subsystem,
    the 32-bit compat layer)
  - **could not confirm**: nothing rules the bug out, but the code couldn't be confirmed
  - **not checked**: the image only partly unpacked, and the only evidence against the
    bug was code not being found, which proves nothing in a partial tree
  - **ruled out**: the code isn't in this build, or the platform is wrong
- for each bug, a confidence tier (**probable**, **possible** or **not affected**; **confirmed**
  needs an independent fix check, which doesn't exist yet), why it was sorted that way, where an
  attacker must be (remote, local, or physical USB access), and the date CISA added it
- how far unpacking got (complete, partly, inner image not recognized, or failed), with the
  unpacker's error when it failed
- on request, an evidence report per finding and a CycloneDX or SPDX SBOM
  (`scan --evidence DIR --cyclonedx FILE --spdx FILE`)
- the **PatchGap score**: how long the oldest upstream fix the firmware lacked had
  been public when the firmware came out (below)

How each label is decided, and what has been measured: [docs/methodology.md](docs/methodology.md).

## The PatchGap score

```
PatchGap: 2,654 days (7.3 years). When it came out, it lacked a fix for an actively exploited bug that had been out since 2019-07-17.
  Oldest: CVE-2019-13272 in linux_kernel 4.1.51, fixed upstream in 4.4.185 (2019-07-10), published 2019-07-17.
It lacks 4 upstream fixes for actively exploited bugs; the oldest has been out since 2019-07-17 (7.4 years).
```

It is built to be hard to argue with, so it leans toward the vendor at every step:

- **Only confirmed code counts.** A KEV bug counts only when its code was found in the
  build ("code ships"), never when it merely couldn't be ruled out.
- **A fix counts from when it was public and known.** That's the later of the day the
  first fixed upstream release came out and the day the CVE was published.
- **Real release dates only.** When a vendor's server shows one file date for several
  releases (an archive re-upload), the date may be later than the real release, so there
  is no score: only how long the oldest missing fix has been out, which doesn't depend
  on the release date.
- **End-of-life series.** When a kernel series never got the fix (NVD lists "4.1.39 up
  to 4.2"), the fix counts from its first release in any series, not from 4.2.

Fix dates come from `patchgap/data/kev_fixes.json`. They come
from each project's own release listings (cdn.kernel.org, ftp.gnu.org, the Apache security
pages, download.samba.org and others) and from [OSV.dev](https://osv.dev) (publication
dates and upstream fix commits). `scan` gives a score when you pass the
firmware's release date with `--date`.

`--json` gives the same report in machine-readable form. `--fail-on-kev` makes
`scan` exit with status 3 when a KEV bug's code ships, for use in CI.

## How it works

1. **Unpack** (`scan` only). [unblob](https://github.com/onekey-sec/unblob) runs in a
   Docker container with no network, no capabilities, a read-only root filesystem,
   memory/CPU/process limits, and your own user ID. It only sees a fresh copy of the
   firmware file. A watchdog stops it if disk space runs low. The unpacked files are
   deleted when the scan ends. Nothing is uploaded.
2. **Identify** (`patchgap/identify.py`). Reads bytes only and never runs anything from
   the firmware. Version strings are matched in executables and kernel images. For
   each kernel it records:
   - the banner and the architecture
   - which drivers are built in (strings those drivers always contain, ignoring any
     initramfs packed inside the image)
   - whether the kernel can load modules
   - every module built for it, found by content as well as by name, since unblob
     names carved modules `carved.elf`
   - archives that hold more modules than could be unpacked
3. **Clean** (`patchgap/clean.py`). Removes known false readings. Example: OpenSSH's
   compatibility table lists `OpenSSH_2.5*` in every modern sshd, and that's not a
   version.
4. **Match** (`patchgap/vermatch.py`). Each component version is checked against the
   NVD version ranges of every CISA KEV CVE for that product.
5. **Check the code ships** (`patchgap/applicability.py`, `data/kev_requirements.json`).
   Each KEV CVE lists what it needs, such as `snd_usb_audio`, `nf_tables`, `compat`
   (32-bit syscalls on a 64-bit kernel), `kernel_64bit`, or `libc_musl`. These are
   checked against what step 2 recorded. A bug is **ruled out** only when the module
   list is complete:
   - the kernel can't load modules, or
   - modules were found and no module archive was left unopened.

   Otherwise it stays **could not confirm**.
6. **Score** (`patchgap/score.py`, `data/kev_fixes.json`). See "The PatchGap score".

## Why the code check matters

In a test on 25 devices, plain version matching flagged an exploited kernel bug on every one.
A hand check of 10 random matches found 6 false: the version was in range, but the code
wasn't built. That's the noise that makes people ignore firmware scanners.

With the code check, a second hand check of 10 random "code ships" matches found 0 false.
Ten is a small sample, so this is a good sign and not an accuracy figure. Every verdict and
its reason: [docs/hand-checks.csv](docs/hand-checks.csv).

One limit no binary check can fix: vendors patch kernels without changing the version
number. ASUSTOR's advisory AS-2024-003 says ADM 4.3.0 and later fix CVE-2024-1086, yet the
ADM 5.1.5 kernel still reads 5.10.107, so PatchGap still flags it.

## What's free and what isn't

Everything in this repository is free and open: the scanner, the identifier, the matcher
and the code-presence rules. Scanning your own firmware needs no account and no key.

`lookup` reads a sample index of 30 devices (10 routers, 10 IP cameras, 10 NAS) that ships
with the package. A hosted index that covers more devices and keeps each one's firmware
history is planned as a paid service. It isn't open yet, so `patchgap watch` and
`patchgap login` don't do anything useful today.

- **What `scan` sends:** nothing. Your firmware stays on your machine.
- **What `lookup` sends:** nothing, unless you set `PATCHGAP_API_URL` (or `api_url` in the config file). Then it sends your query, your key and a hash of a random install ID.
- **Safety:** the client refuses plain-http APIs (except on localhost) and never follows redirects.

## Ground rules

- Firmware is never redistributed. The index keeps only findings, hashes and vendor URLs.
- No decryption or circumvention. Encrypted firmware (Synology DSM 7, some TP-Link
  routers) is reported as not analyzable.
- No exploit code, and no attacks on devices. PatchGap reads firmware files.
- A finding says that known-vulnerable code is present. It never says a device is exploitable.

## Limits

- **Vendor backports are invisible.** A vendor can patch a bug without changing the
  version string. Every version-based scanner shares this. Embedded vendors rarely
  publish kernel patch lists. The one exception is firmware built on Debian: when the
  installed package is a Debian security update that has the fix, PatchGap says so and
  doesn't count the bug ([how](docs/methodology.md#the-distribution-fix-check)).
- **NVD ranges can be too coarse.** NVD lists every bash up to 4.3 as hit by
  Shellshock, even builds that carry GNU's fixes (3.2.57). Such corrections live in
  `data/kev_overrides.json`, each with its reason, and apply whenever the rules load.
- **Some code can't be checked.** Some code has no reliable marker when built in
  (AF_ALG, kernel TLS, watch_queue). Those bugs stay "could not confirm" rather than
  being guessed either way.
- **Some vendors write their own userland.** MikroTik RouterOS, for example, ships
  few third-party components with version strings.

## Install and test

Requires Python 3.9+ and no other packages. `scan` also needs Docker and the unblob
image (`docker pull ghcr.io/onekey-sec/unblob:latest`). Scans work in `~/.cache/patchgap`,
because Colima and other VM-based Docker setups share only your home folder; set
`PATCHGAP_WORK_DIR` to use another folder Docker can see. Each file gets at most
20 minutes of unpacking.

On a Mac, scans unpack inside Docker's own disk, whose file grows but does not shrink when a scan is deleted. With
Colima, `colima ssh -- sudo sh -c 'sync; fstrim /var/lib/docker'` gives the space back.

```
git clone https://github.com/blueshieldtechsolutions/patchgap
cd patchgap
python3 -m venv .venv
.venv/bin/python -m pip install .    # then run .venv/bin/patchgap
python3 -m unittest discover -s tests
```

## Layout

| Path | What |
|---|---|
| `patchgap/` | the CLI package (identify, clean, match, code check, score, scan, index, evidence reports, SBOMs) |
| `patchgap/data/` | KEV rules with NVD ranges and their corrections, CVE requirements, upstream release and fix dates, SBOM component identifiers, sample index |
| `docs/` | how findings are reached (`methodology.md`) and the hand checks (`hand-checks.csv`) |
| `tests/` | unit and end-to-end tests |

## License

Apache License 2.0: see [LICENSE](LICENSE). Attributions are in [NOTICE](NOTICE).

This product uses the NVD API but is not endorsed or certified by the NVD.
