# SPDX-License-Identifier: Apache-2.0
"""Unpack a firmware file on this machine and identify what is inside.

Unpacking runs unblob in a Docker container with no network, no Linux capabilities,
a read-only root filesystem and memory, CPU and process limits, as your own user.
The firmware is copied into a fresh working folder first, so the container sees
nothing else of yours. That folder is under ~/.cache/patchgap (or PATCHGAP_WORK_DIR):
Colima and other VM-based Docker setups share only your home folder with containers.
Linux firmware often holds files whose names differ only in case (libxt_DSCP.so, libxt_dscp.so). A Mac's disk
takes those for one file, so there unblob writes to a temporary Docker volume, and the result is copied to a
temporary case-sensitive disk image in that folder.
Nothing is uploaded anywhere. The unpacked files are deleted when the scan ends, and a
watchdog stops unpacking if free disk space runs low.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from .identify import scan as identify_tree

IMAGE = os.environ.get("PATCHGAP_UNBLOB_IMAGE", "ghcr.io/onekey-sec/unblob:latest")
DOCKER_FAILED = {125, 126, 127}  # docker run itself failed: the unpacker never started
UNPACK_TIMEOUT = 1200  # seconds of unpacking per file (20 minutes)
MAX_ERROR_SAMPLES = 3
# An extractor that says this could not write its output, which is no fault of the firmware. Worth one more try.
LOST_WRITE = re.compile(r"failed to create file|Cannot allocate memory|No space left on device|Input/output error", re.I)


def work_root():
    """Where scans make their working folders: one the container can see."""
    if os.environ.get("PATCHGAP_WORK_DIR"):
        return Path(os.environ["PATCHGAP_WORK_DIR"])
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "patchgap"


class ScanError(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check_docker():
    """Check that Docker runs and has the unpacker image. Returns the image as run: its name, the registry digest it
    was pulled by and its local ID, so every scan records exactly which unblob produced it."""
    if shutil.which("docker") is None:
        raise ScanError("scan needs Docker to unpack firmware safely: https://docs.docker.com/get-docker/\n"
                        "Already unpacked it yourself? Use: patchgap scan --extracted <folder>")
    p = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, text=True)
    if p.returncode != 0:
        if "Cannot connect" in p.stderr or "daemon" in p.stderr.lower():
            raise ScanError("Docker is installed but not running. Start Docker and try again.")
        raise ScanError(f"the unpacker image is not on this machine yet. Get it once with:\n  docker pull {IMAGE}")
    return image_identity(p.stdout)


def image_identity(inspect_output):
    """The name, registry digest and local ID of the unpacker image, from `docker image inspect` output."""
    try:
        info = (json.loads(inspect_output or "[]") or [{}])[0]
    except (ValueError, IndexError, KeyError, TypeError):
        info = {}
    if not isinstance(info, dict):
        info = {}
    digests = info.get("RepoDigests") or []
    return {"image": IMAGE, "digest": digests[0] if digests else None, "id": info.get("Id")}


def remove_tree(path):
    path = Path(path)
    if not path.exists():
        return

    def onerror(func, p, exc):  # unpacked trees keep odd permissions from the firmware
        try:
            os.chmod(os.path.dirname(p), stat.S_IRWXU)
            os.chmod(p, stat.S_IRWXU)
            if func in (os.unlink, os.rmdir):
                func(p)
            else:  # a folder that could not be opened or listed
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass

    shutil.rmtree(path, onerror=onerror)


def ignores_case(folder):
    """Whether folder is on a disk where two names that differ only in case are one file."""
    with tempfile.NamedTemporaryFile(prefix="case_a", dir=folder) as f:
        return os.path.exists(os.path.join(folder, os.path.basename(f.name).swapcase()))


@contextmanager
def case_sensitive(folder, log=print):
    """A folder in folder where names that differ only in case stay apart: folder itself on most Linux disks, and on
    a Mac a temporary disk image, removed at the end. Yields (folder, True), or (folder, False) when there is no way."""
    folder = Path(folder)
    if not ignores_case(folder):
        yield folder, True
        return
    image, mount = folder / "disk.sparseimage", folder / "disk"
    mount.mkdir()
    size = shutil.disk_usage(folder).free // (1 << 20)  # the most it may grow to; it takes only what is written
    try:
        for cmd in (["create", "-quiet", "-size", f"{size}m", "-type", "SPARSE", "-fs", "Case-sensitive APFS",
                     "-volname", "patchgap", str(image)],
                    ["attach", "-quiet", "-nobrowse", "-mountpoint", str(mount), str(image)]):
            subprocess.run(["hdiutil", *cmd], capture_output=True, text=True, timeout=120, check=True)
        (mount / ".metadata_never_index").touch()  # keep Spotlight out
        ok = True
    except (OSError, subprocess.SubprocessError) as e:
        log(f"no case-sensitive disk to unpack on ({type(e).__name__}); files whose names differ only in case will clash")
        ok = False
    try:
        yield (mount if ok else folder), ok
    finally:
        for force in ([], ["-force"], ["-force"]):
            if not os.path.ismount(mount):
                break
            subprocess.run(["hdiutil", "detach", "-quiet", *force, str(mount)], capture_output=True, timeout=120)
        if not os.path.ismount(mount):
            image.unlink(missing_ok=True)
            mount.rmdir()


def free_space(folder):
    """Free bytes for writing in folder: on its own disk and, when that is a disk image, on the disk that holds it."""
    folder = mount = Path(folder).resolve()
    while not os.path.ismount(mount):
        mount = mount.parent
    return min(shutil.disk_usage(p).free for p in {folder, mount.parent})


def tree_size(root):
    files = size = 0
    for dirpath, _, names in os.walk(root):
        for n in names:
            try:
                st = os.lstat(os.path.join(dirpath, n))
            except OSError:
                continue
            files += 1
            size += st.st_size if stat.S_ISREG(st.st_mode) else 0
    return files, size


def copy_volume(volume, dest, timeout=UNPACK_TIMEOUT):
    """Copy what unblob wrote in a Docker volume to the folder dest. Returns None, or what went wrong. tar runs in the
    sandbox, may read every file whatever its mode, and makes the copies readable; the tar here never writes outside dest."""
    pack = subprocess.Popen(
        ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH",
         "--security-opt", "no-new-privileges", "--read-only", "--user", "0", "--entrypoint", "tar",
         "-v", f"{volume}:/out:ro", IMAGE, "-C", "/out", "--exclude", "./unblob.log", "--mode=u+rwX", "-cf", "-", "."],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p = subprocess.run(["/usr/bin/tar", "-xf", "-", "--no-same-owner", "--options", "!mac-ext", "-C", str(dest)],
                           stdin=pack.stdout, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "copying the unpacked files took too long"
    finally:
        pack.stdout.close()
        try:
            code = pack.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pack.kill()
            code = pack.wait()
    if code or p.returncode:
        said = " ".join(p.stderr.split())[-200:]
        return "some unpacked files could not be copied" + (f" ({said})" if said else "")
    return None


def unpack(firmware, workdir, timeout=UNPACK_TIMEOUT, min_free=2e9, log=print, details=None, shared=None):
    """Run unblob on firmware inside the sandbox. Returns (unpacked folder, seconds, stopped early, unblob's exit
    code, the end of its error output). Raises ScanError when the container could not run it at all.
    Pass a dict as details to learn why unpacking stopped early: details["stop_reason"]. When workdir is on a disk
    Docker can't see, shared is a new folder it can see, for the firmware; the output then goes through a volume, and
    details["copy_error"] says what was lost on the way."""
    indir, outdir = Path(shared or Path(workdir) / "in"), Path(workdir) / "out"
    indir.mkdir()
    outdir.mkdir()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(firmware).name)[:120] or "firmware.bin"
    shutil.copyfile(firmware, indir / name)
    container = f"patchgap_{os.getpid()}_{int(time.time())}"
    cmd = ["docker", "run", "--rm", "--name", container, "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "1024",
           "--memory", "3g", "--cpus", "4", "--user", f"{os.getuid()}:{os.getgid()}",
           "-e", "HOME=/tmp", "--tmpfs", "/tmp:size=1g", "-w", "/out",
           "-v", f"{indir}:/in:ro", "-v", f"{container if shared else outdir}:/out", IMAGE,
           "-e", "/out/x", "-d", "12", "-p", "4", "--report", "/out/report.json", "--log", "/out/unblob.log",
           f"/in/{name}"]
    if shared:  # a new volume belongs to root, and Docker resets its mode on each use while it is empty
        made = subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--user", "0",
                               "--entrypoint", "sh", "-v", f"{container}:/out", IMAGE, "-c",
                               "touch /out/.keep && chmod 1777 /out"],
                              capture_output=True, text=True, timeout=120)
        if made.returncode:
            subprocess.run(["docker", "volume", "rm", "-f", container], capture_output=True)
            raise ScanError(f"Docker could not make a volume to unpack in: {made.stderr.strip()[-300:]}")
    guard = {"tripped": False, "running": True, "timed_out": False}

    def watchdog():
        while guard["running"]:
            if free_space(workdir) < min_free:
                guard["tripped"] = True
                subprocess.run(["docker", "kill", container], capture_output=True)
                return
            time.sleep(2)

    threading.Thread(target=watchdog, daemon=True).start()
    log(f"unpacking {Path(firmware).name} in a sandboxed container (no network)...")
    t0 = time.time()
    exit_code, err = None, ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        exit_code, err = p.returncode, p.stderr.strip()[-400:]
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", container], capture_output=True)
        guard["timed_out"] = True
        log(f"unpacking stopped after {timeout}s; reporting what came out so far")
    finally:
        guard["running"] = False
        if shared:
            try:
                copy_error = copy_volume(container, outdir) if exit_code not in DOCKER_FAILED else None
                if details is not None:
                    details["copy_error"] = copy_error
            finally:
                subprocess.run(["docker", "volume", "rm", "-f", container], capture_output=True)
    if guard["tripped"]:
        log(f"unpacking stopped: free disk space fell below {min_free / 1e9:.1f} GB; reporting what came out so far")
    if details is not None:
        details["stop_reason"] = (f"free disk space fell below {min_free / 1e9:.1f} GB" if guard["tripped"] else
                                  f"the {timeout}-second time limit" if guard["timed_out"] else None)
    (indir / name).unlink(missing_ok=True)
    if exit_code in DOCKER_FAILED or (exit_code == 2 and "does not exist" in err):
        raise ScanError(f"Docker could not run the unpacker (exit {exit_code}): {err or 'no error output'}. "
                        f"The container must be able to see {workdir}; set PATCHGAP_WORK_DIR to a folder Docker "
                        "shares (with Colima, one in your home folder).")
    return outdir / "x", round(time.time() - t0, 1), guard["tripped"] or guard["timed_out"], exit_code, err


def _stderr(report):
    """What a failed extract command printed. unblob writes it in base64."""
    text = str(report.get("stderr") or "")
    try:
        return base64.b64decode(text, validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return text


def unblob_summary(report_path, max_bytes=256 * 1024 * 1024):
    """Condense unblob's JSON report: the outer file's type, the formats it recognized, and how much it could not
    open. Kept with a scan to explain a firmware that did not unpack (encrypted, or an unknown format).
    failed_extractions counts the extract commands that failed. unblob only warns about those and still exits 0,
    even when most of a file system is missing. lost_writes counts the ones that could not write their output."""
    try:
        if Path(report_path).stat().st_size > max_bytes:
            return {"report": "too large to read"}
        data = json.loads(Path(report_path).read_text(encoding="utf-8", errors="replace"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {"report": "unreadable"}
    handlers, skipped, errors = Counter(), Counter(), Counter()
    samples = []
    acc = {"encrypted_flags": 0, "unknown_bytes": 0, "failed_extractions": 0, "lost_writes": 0}
    failed = []

    def walk(x):
        if isinstance(x, dict):
            t = x.get("__typename__")
            if t == "ChunkReport":
                handlers[str(x.get("handler_name"))] += 1
            elif t == "ExtractionSkippedReport":
                skipped[str(x.get("reason", ""))[:80]] += 1
            elif t == "EncryptionMetadataReport" and x.get("is_encrypted"):
                acc["encrypted_flags"] += 1
            elif t == "UnknownChunkReport" and isinstance(x.get("size"), int):
                acc["unknown_bytes"] += x["size"]
            if t == "ExtractCommandFailedReport":
                said = _stderr(x)
                acc["failed_extractions"] += 1
                acc["lost_writes"] += bool(LOST_WRITE.search(said))
                tool = str(x.get("command") or "").split(" ")[0].rsplit("/", 1)[-1]
                last = (said.strip().splitlines() or [""])[-1]
                sample = f"{tool} exited {x.get('exit_code')}" + (f": {' '.join(last.split())[-160:]}" if last else "")
                if len(failed) < MAX_ERROR_SAMPLES and sample not in failed:
                    failed.append(sample)
            if t and str(x.get("severity", "")).upper().endswith("ERROR"):  # unblob's error reports
                errors[str(t)] += 1
                detail = str(x.get("exception") or "") or _stderr(x) or next(
                    (str(x[k]) for k in ("command", "handler", "path") if x.get(k)), "")
                sample = f"{t}: {' '.join(detail.split())[:200]}" if detail else str(t)
                if len(samples) < MAX_ERROR_SAMPLES and sample not in samples:
                    samples.append(sample)
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(data)
    top = {}
    first = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}
    for r in first.get("reports") or []:
        t = r.get("__typename__") if isinstance(r, dict) else None
        if t == "FileMagicReport":
            top["magic"] = str(r.get("magic", ""))[:160]
        elif t == "StatReport":
            top["size"] = r.get("size")
        elif t == "ChunkReport":
            top.setdefault("chunks", []).append(f"{r.get('handler_name')}@{r.get('start_offset')}+{r.get('size')}")
    return {"handlers": dict(handlers.most_common(15)), "skipped": dict(skipped),
            "encrypted_flags": acc["encrypted_flags"], "unknown_bytes": acc["unknown_bytes"], "top": top,
            "errors": dict(errors.most_common(15)), "error_samples": samples,
            "failed_extractions": acc["failed_extractions"], "lost_writes": acc["lost_writes"],
            "failed_samples": failed}


def scan_file(firmware, timeout=UNPACK_TIMEOUT, min_free=2e9, log=print, workdir=None, inspect=None):
    """Unpack firmware in the sandbox, identify what is inside, and delete the unpacked files. inspect, if given,
    is called with the unpacked tree before it is deleted (it must only read files); its answer is kept as
    "inspect"."""
    firmware = Path(firmware)
    if not firmware.is_file():
        raise ScanError(f"not a file: {firmware}")
    image = check_docker()
    digest = sha256(firmware)
    root = Path(workdir) if workdir else work_root()
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="patchgap-", suffix=".noindex", dir=root))
    try:
        with case_sensitive(work, log) as (disk, keeps_case):
            for attempt in (1, 2):
                details = {}
                folder = disk / str(attempt)
                folder.mkdir()
                own_disk = {"shared": work / f"in{attempt}"} if disk != work else {}
                x, seconds, stopped, exit_code, err = unpack(firmware, folder, timeout, min_free, log, details,
                                                             **own_disk)
                report = unblob_summary(folder / "out" / "report.json")
                crashed = exit_code and not report  # killed before it could write its report
                if attempt == 2 or stopped or not (crashed or report.get("lost_writes")):
                    break
                log("the unpacker " + ("crashed (is Docker short of memory?)" if crashed else "could not write some files")
                    + "; trying once more...")
                remove_tree(folder)
            if not keeps_case:
                report["ignores_case"] = True
            if details.get("copy_error"):
                report["copy_error"] = details["copy_error"]
            files, size = tree_size(x) if x.exists() else (0, 0)
            idf = identify_tree(str(x)) if x.exists() else {}
            seen = inspect(x) if inspect and x.exists() else None
            remove_tree(folder)
    finally:
        remove_tree(work)
    # unblob writes its errors to its report, not to stderr: keep them, since the report is deleted with the folder
    error = (err or "; ".join(report.get("error_samples") or [])) if exit_code else None
    out = {"file": firmware.name, "bytes": firmware.stat().st_size, "sha256": digest, "unpacked_files": files,
           "unpacked_bytes": size, "unpack_seconds": seconds, "stopped_early": stopped,
           "stop_reason": details.get("stop_reason"), "unblob_report": report, "unpack_exit": exit_code,
           "unpack_error": error or None, "unblob_image": image, "identify": idf}
    if inspect:
        out["inspect"] = seen
    return out


def scan_extracted(folder):
    folder = Path(folder)
    if not folder.is_dir():
        raise ScanError(f"not a folder: {folder}")
    files, size = tree_size(folder)
    return {"file": folder.name, "bytes": None, "sha256": None, "unpacked_files": files, "unpacked_bytes": size,
            "unpack_seconds": None, "stopped_early": False, "stop_reason": None, "unblob_report": {}, "unpack_exit": None,
            "unpack_error": None, "unblob_image": None, "identify": identify_tree(str(folder))}
