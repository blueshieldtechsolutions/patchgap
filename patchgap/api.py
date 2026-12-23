# SPDX-License-Identifier: Apache-2.0
"""Client for the PatchGap index API. Standard library only.

Until the hosted index is live there is no default API URL, so `patchgap lookup`
reads the sample index shipped with the package. Set PATCHGAP_API_URL (or `api_url`
in the config file) to use a hosted index.
"""
import hashlib
import json
import os
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__

DEFAULT_API_URL = None
TIMEOUT = 15
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ApiError(Exception):
    """The API answered with an error status."""

    def __init__(self, status, code, message, retry_after=None, upgrade_url=None, candidates=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.retry_after = retry_after
        self.upgrade_url = upgrade_url
        self.candidates = candidates or []


class ApiUnavailable(Exception):
    """No API is configured, or it could not be reached."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError for the 3xx, so the key is never sent to another URL


_opener = None


def ssl_context():
    """A verifying TLS context, also on Python builds that ship without CA certificates (python.org on macOS)."""
    ctx = ssl.create_default_context()
    if not ctx.get_ca_certs() and not (os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR")):
        for bundle in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
            if os.path.exists(bundle):
                ctx.load_verify_locations(cafile=bundle)
                break
    return ctx


def _get_opener():
    global _opener
    if _opener is None:
        _opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl_context()))
    return _opener


def config_path():
    if os.environ.get("PATCHGAP_CONFIG"):
        return Path(os.environ["PATCHGAP_CONFIG"])
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "patchgap" / "config.json"


def load_config():
    p = config_path()
    try:
        cfg = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise ValueError(f"cannot read {p}: {e}") from None
    if not isinstance(cfg, dict):
        raise ValueError(f"{p} is not a JSON object")
    return cfg


def save_config(cfg):
    """Write the config readable by this user only, since it holds the API key."""
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
    os.chmod(tmp, 0o600)  # in case a leftover .tmp file had looser permissions
    os.replace(tmp, p)
    return p


def api_url(cfg=None):
    cfg = load_config() if cfg is None else cfg
    url = os.environ.get("PATCHGAP_API_URL") or cfg.get("api_url") or DEFAULT_API_URL
    return url.rstrip("/") if url else None


def api_key(cfg=None):
    cfg = load_config() if cfg is None else cfg
    return os.environ.get("PATCHGAP_API_KEY") or cfg.get("key")


def fingerprint(cfg):
    """An anonymous ID for this install, so the free tier can count starter keys per machine.
    It is a hash of a random ID kept in the config file; nothing about the machine is sent."""
    if not cfg.get("install_id"):
        cfg["install_id"] = secrets.token_hex(16)
    return hashlib.sha256(f"patchgap-install|{cfg['install_id']}".encode()).hexdigest()


def mask(key):
    return f"{key[:7]}…{key[-4:]}" if key and len(key) > 14 else "(hidden)"


def request(method, path, *, base, key=None, params=None, body=None):
    if not base:
        raise ApiUnavailable("no PatchGap API is configured")
    parts = urllib.parse.urlsplit(base)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
        raise ValueError(f"refusing to use {base}: the API must be https (plain http only to localhost)")
    url = base + path + ("?" + urllib.parse.urlencode(params) if params else "")
    data = None if body is None else json.dumps(body).encode()
    headers = {"User-Agent": f"patchgap/{__version__}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _get_opener().open(req, timeout=TIMEOUT) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read() or b"{}").get("error") or {}
        except (ValueError, AttributeError):
            err = {}
        raise ApiError(e.code, err.get("code") or f"http_{e.code}",
                       err.get("message") or f"the API answered {e.code} {e.reason}",
                       retry_after=e.headers.get("Retry-After"), upgrade_url=err.get("upgrade_url"),
                       candidates=err.get("candidates")) from None
    except (urllib.error.URLError, OSError) as e:
        raise ApiUnavailable(f"cannot reach {base}: {getattr(e, 'reason', e)}") from None
    try:
        return json.loads(raw or b"{}")
    except ValueError:
        raise ApiUnavailable(f"{base} did not answer with JSON") from None


def ensure_key(cfg, base, log):
    """The configured key, or a new free starter key saved to the config file."""
    key = api_key(cfg)
    if key:
        return key
    res = request("POST", "/v1/keys/starter", base=base,
                  body={"fingerprint": fingerprint(cfg), "client": f"patchgap/{__version__}"})
    if not isinstance(res.get("key"), str):
        raise ApiUnavailable("the API did not return a key")
    cfg["key"] = res["key"]
    path = save_config(cfg)
    log(f"Created a free starter key ({res.get('daily_quota', 10)} lookups a day), saved in {path}.")
    return cfg["key"]
