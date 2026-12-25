#!/usr/bin/env python3
"""Core transport, signing, redaction, and GitHub REST client for gh-jump-bridge.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

PROTOCOL_VERSION = "v1"
MARKER_PREFIX = f"<!-- gh-jump-bridge:{PROTOCOL_VERSION} -->"
CONTROL_ISSUE_PREFIX = "[gh-jump-bridge] control-channel:"
ASSET_RELEASE_TAG = "gh-jump-bridge-assets"
ASSET_RELEASE_NAME = "gh-jump-bridge temporary assets"

INLINE_LIMIT_BYTES = 42 * 1024  # 42 KB
BLOB_LIMIT_BYTES = 40 * 1024 * 1024  # 40 MB
MAX_ASSET_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB
DEFAULT_TIMESTAMP_WINDOW = 300  # seconds

# Common secret patterns to scrub before uploading outputs/logs to GitHub
_SECRET_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "github_pat_[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "gh_[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "sk-[REDACTED]"),
    (re.compile(r"(?i)(Authorization\s*:\s*(?:Bearer|token)\s+)[^\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(GH_BRIDGE_(?:TOKEN|HMAC_SECRET)\s*=\s*)[^\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:password|passwd|api_key|apikey|secret|token)\s*[:=]\s*['\"]?)[^\s'\",;}{]{6,}"), r"\1[REDACTED]"),
]


def redact_secrets(text: str) -> str:
    """Scrub common token/password patterns from text before uploading."""
    if not text:
        return text
    result = text
    for pattern, repl in _SECRET_PATTERNS:
        result = pattern.sub(repl, result)
    return result


def load_env_file(path: str) -> Dict[str, str]:
    """Parse a simple KEY=VALUE .env file without external dependencies."""
    env: Dict[str, str] = {}
    if not path or not os.path.isfile(path):
        return env
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            env[key] = val
    return env


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_envelope(envelope: Dict[str, Any], hmac_secret: str) -> Dict[str, Any]:
    """Attach ts, nonce, and HMAC-SHA256 signature to an envelope copy."""
    signed = dict(envelope)
    signed.pop("sig", None)
    signed.setdefault("v", PROTOCOL_VERSION)
    signed.setdefault("ts", int(time.time()))
    signed.setdefault("nonce", secrets.token_hex(16))
    mac = hmac.new(hmac_secret.encode("utf-8"), _canonical_json(signed), hashlib.sha256).hexdigest()
    signed["sig"] = mac
    return signed


class NonceCache:
    """Thread-safe TTL nonce deduplication cache for replay protection."""

    def __init__(self, ttl_seconds: int = DEFAULT_TIMESTAMP_WINDOW * 2) -> None:
        self._ttl = ttl_seconds
        self._seen: Dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_add(self, nonce: str, now: Optional[float] = None) -> bool:
        """Return True if nonce is fresh and recorded; False if duplicate."""
        ts = now if now is not None else time.time()
        with self._lock:
            expired = [k for k, v in self._seen.items() if ts - v > self._ttl]
            for k in expired:
                del self._seen[k]
            if nonce in self._seen:
                return False
            self._seen[nonce] = ts
            return True


def verify_envelope(
    envelope: Dict[str, Any],
    hmac_secret: str,
    nonce_cache: Optional[NonceCache] = None,
    window_seconds: int = DEFAULT_TIMESTAMP_WINDOW,
    now: Optional[float] = None,
) -> Tuple[bool, str]:
    """Verify HMAC-SHA256 signature, timestamp window, and nonce uniqueness."""
    if not isinstance(envelope, dict):
        return False, "Envelope is not a JSON object"
    sig = envelope.get("sig")
    ts = envelope.get("ts")
    nonce = envelope.get("nonce")
    if not isinstance(sig, str) or not isinstance(ts, (int, float)) or not isinstance(nonce, str):
        return False, "Missing sig, ts, or nonce"

    cur = now if now is not None else time.time()
    if abs(cur - float(ts)) > window_seconds:
        return False, f"Timestamp outside {window_seconds}s window"

    unsigned = {k: v for k, v in envelope.items() if k != "sig"}
    expected = hmac.new(hmac_secret.encode("utf-8"), _canonical_json(unsigned), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return False, "Invalid HMAC signature"

    if nonce_cache is not None and not nonce_cache.check_and_add(nonce, cur):
        return False, "Duplicate command nonce / replay detected"

    return True, "ok"


def format_comment(envelope: Dict[str, Any]) -> str:
    """Format a signed envelope into a GitHub Issue comment body."""
    body_json = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False)
    return f"{MARKER_PREFIX}\n```json\n{body_json}\n```"


def parse_comment(body: str) -> Optional[Dict[str, Any]]:
    """Extract a bridge envelope from a GitHub Issue comment body, or None."""
    if not body or MARKER_PREFIX not in body:
        return None
    match = re.search(r"```json\s*(\{.*?\})\s*```", body, re.DOTALL)
    if not match:
        return None
    try:
        data = json.loads(match.group(1))
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


class GitHubAPIError(RuntimeError):
    def __init__(self, status: int, message: str, url: str = "") -> None:
        super().__init__(f"GitHub API HTTP {status} ({url}): {message}")
        self.status = status
        self.url = url


@dataclass
class ETagResponse:
    not_modified: bool
    data: Any
    etag: Optional[str]


class GitHubClient:
    """Minimal stdlib GitHub REST API client with ETag caching & retries."""

    def __init__(
        self,
        repo: str,
        token: Optional[str] = None,
        api_base: str = "https://api.github.com",
        upload_base: Optional[str] = None,
        timeout: int = 30,
        use_gh_cli: bool = False,
    ) -> None:
        self.repo = repo.strip("/")
        self.token = token or ""
        self.api_base = api_base.rstrip("/")
        if upload_base:
            self.upload_base = upload_base.rstrip("/")
        elif self.api_base == "https://api.github.com":
            self.upload_base = "https://uploads.github.com"
        else:
            self.upload_base = self.api_base
        self.timeout = timeout
        self.use_gh_cli = use_gh_cli and not self.token
        self._etags: Dict[str, str] = {}
        self._etag_lock = threading.Lock()

        if not self.token and self.use_gh_cli and not shutil.which("gh"):
            raise RuntimeError("No GH_BRIDGE_TOKEN provided and 'gh' CLI not found in PATH")

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "gh-jump-bridge/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def _request_via_gh(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        cmd = ["gh", "api", "-X", method, path]
        input_bytes = None
        if payload is not None:
            cmd.extend(["--input", "-"])
            input_bytes = json.dumps(payload).encode("utf-8")
        proc = subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=self.timeout)
        if proc.returncode != 0:
            raise GitHubAPIError(500, proc.stderr.decode("utf-8", errors="replace").strip(), path)
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        return json.loads(out) if out else None

    def request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        raw_data: Optional[bytes] = None,
        content_type: str = "application/json",
        base_url: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        expect_raw: bool = False,
        retries: int = 3,
    ) -> Tuple[int, Dict[str, str], Any]:
        if self.use_gh_cli and raw_data is None and not expect_raw and extra_headers is None:
            data = self._request_via_gh(method, path, payload)
            return 200, {}, data

        url = path if path.startswith("http://") or path.startswith("https://") else f"{(base_url or self.api_base)}{path}"
        headers = self._headers(extra_headers)
        body: Optional[bytes] = None
        if raw_data is not None:
            body = raw_data
            headers["Content-Type"] = content_type
        elif payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_err: Optional[Exception] = None
        for attempt in range(retries):
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = resp.status
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    raw = resp.read()
                    if expect_raw:
                        return status, resp_headers, raw
                    if not raw:
                        return status, resp_headers, None
                    return status, resp_headers, json.loads(raw.decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code == 304:
                    return 304, {k.lower(): v for k, v in e.headers.items()}, None
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8", errors="replace")[:500]
                except Exception:
                    pass
                if e.code in (502, 503, 504) and attempt + 1 < retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise GitHubAPIError(e.code, err_body, url) from e
            except (urllib.error.URLError, ssl.SSLError, TimeoutError, ConnectionResetError) as e:
                last_err = e
                if attempt + 1 < retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise RuntimeError(f"Network error calling {url}: {e}") from e
        raise RuntimeError(f"Failed request to {url}: {last_err}")

    def get_with_etag(self, path: str) -> ETagResponse:
        with self._etag_lock:
            etag = self._etags.get(path)
        extra = {"If-None-Match": etag} if etag else None
        status, headers, data = self.request("GET", path, extra_headers=extra)
        if status == 304:
            return ETagResponse(not_modified=True, data=None, etag=etag)
        new_etag = headers.get("etag")
        if new_etag:
            with self._etag_lock:
                self._etags[path] = new_etag
        return ETagResponse(not_modified=False, data=data, etag=new_etag)

    # --- Control Issue Helpers ---

    def ensure_control_issue(self, agent_id: str) -> int:
        title = f"{CONTROL_ISSUE_PREFIX}{agent_id}"
        _, _, issues = self.request(
            "GET",
            f"/repos/{self.repo}/issues?state=open&per_page=100",
        )
        for issue in issues or []:
            if issue.get("title") == title and "pull_request" not in issue:
                return int(issue["number"])
        _, _, created = self.request(
            "POST",
            f"/repos/{self.repo}/issues",
            payload={
                "title": title,
                "body": (
                    f"Control channel for `gh-jump-bridge` agent `{agent_id}`.\n\n"
                    "Do not close while the bridge is in use."
                ),
            },
        )
        return int(created["number"])

    def list_comments(
        self,
        issue_number: int,
        since_iso: Optional[str] = None,
        use_etag: bool = False,
        per_page: int = 100,
    ) -> ETagResponse:
        query = f"per_page={per_page}"
        if since_iso:
            query += f"&since={urllib.parse.quote(since_iso)}"
        path = f"/repos/{self.repo}/issues/{issue_number}/comments?{query}"
        if use_etag:
            return self.get_with_etag(path)
        _, headers, data = self.request("GET", path)
        return ETagResponse(not_modified=False, data=data or [], etag=headers.get("etag"))

    def create_comment(self, issue_number: int, body: str) -> Dict[str, Any]:
        _, _, data = self.request(
            "POST",
            f"/repos/{self.repo}/issues/{issue_number}/comments",
            payload={"body": body},
        )
        return data

    # --- 3-Tier Payload Storage (Inline / Orphan Blob / Release Asset) ---

    def create_blob(self, raw_bytes: bytes) -> str:
        encoded = base64.b64encode(raw_bytes).decode("ascii")
        _, _, data = self.request(
            "POST",
            f"/repos/{self.repo}/git/blobs",
            payload={"content": encoded, "encoding": "base64"},
        )
        return str(data["sha"])

    def get_blob(self, sha: str) -> bytes:
        _, _, data = self.request("GET", f"/repos/{self.repo}/git/blobs/{sha}")
        if data.get("encoding") == "base64":
            return base64.b64decode(data["content"])
        return str(data.get("content", "")).encode("utf-8")

    def ensure_asset_release(self) -> Dict[str, Any]:
        try:
            _, _, rel = self.request("GET", f"/repos/{self.repo}/releases/tags/{ASSET_RELEASE_TAG}")
            return rel
        except GitHubAPIError as e:
            if e.status != 404:
                raise
        _, _, rel = self.request(
            "POST",
            f"/repos/{self.repo}/releases",
            payload={
                "tag_name": ASSET_RELEASE_TAG,
                "name": ASSET_RELEASE_NAME,
                "body": "Temporary large payload storage for gh-jump-bridge (auto-cleaned).",
                "draft": False,
                "prerelease": True,
            },
        )
        return rel

    def upload_release_asset(self, raw_bytes: bytes, asset_name: str) -> Dict[str, Any]:
        rel = self.ensure_asset_release()
        rel_id = rel["id"]
        path = f"/repos/{self.repo}/releases/{rel_id}/assets?name={urllib.parse.quote(asset_name)}"
        _, _, data = self.request(
            "POST",
            path,
            raw_data=raw_bytes,
            content_type="application/octet-stream",
            base_url=self.upload_base,
        )
        return data

    def download_release_asset(self, asset_id: int) -> bytes:
        _, _, raw = self.request(
            "GET",
            f"/repos/{self.repo}/releases/assets/{asset_id}",
            extra_headers={"Accept": "application/octet-stream"},
            expect_raw=True,
        )
        return raw

    def delete_release_asset(self, asset_id: int) -> None:
        try:
            self.request("DELETE", f"/repos/{self.repo}/releases/assets/{asset_id}")
        except GitHubAPIError as e:
            if e.status != 404:
                raise

    def list_release_assets(self) -> List[Dict[str, Any]]:
        try:
            rel = self.ensure_asset_release()
        except GitHubAPIError:
            return []
        _, _, assets = self.request(
            "GET",
            f"/repos/{self.repo}/releases/{rel['id']}/assets?per_page=100",
        )
        return assets or []


def encode_payload(
    client: GitHubClient,
    payload_obj: Dict[str, Any],
    inline_limit: int = INLINE_LIMIT_BYTES,
    blob_limit: int = BLOB_LIMIT_BYTES,
    tag_prefix: str = "payload",
) -> Dict[str, Any]:
    """Encode a JSON payload using 3-tier transport (inline / blob / release asset)."""
    raw_json = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
    compressed = gzip.compress(raw_json, compresslevel=6)
    sha256 = hashlib.sha256(raw_json).hexdigest()

    if len(compressed) <= inline_limit:
        return {
            "tier": "inline",
            "encoding": "gzip+base64",
            "sha256": sha256,
            "data": base64.b64encode(compressed).decode("ascii"),
        }
    if len(compressed) <= blob_limit:
        blob_sha = client.create_blob(compressed)
        return {
            "tier": "blob",
            "encoding": "gzip",
            "sha256": sha256,
            "blob_sha": blob_sha,
            "size": len(compressed),
        }
    if len(compressed) <= MAX_ASSET_BYTES:
        asset_name = f"{tag_prefix}-{int(time.time())}-{secrets.token_hex(4)}.json.gz"
        asset = client.upload_release_asset(compressed, asset_name)
        return {
            "tier": "release_asset",
            "encoding": "gzip",
            "sha256": sha256,
            "asset_id": int(asset["id"]),
            "asset_name": asset_name,
            "size": len(compressed),
        }
    raise ValueError(f"Compressed payload ({len(compressed)} bytes) exceeds 2 GB GitHub limit")


def decode_payload(
    client: GitHubClient,
    descriptor: Dict[str, Any],
    delete_asset_after_download: bool = True,
) -> Dict[str, Any]:
    """Decode a 3-tier payload descriptor back into a Python dict."""
    tier = descriptor.get("tier")
    if tier == "inline":
        compressed = base64.b64decode(descriptor["data"])
    elif tier == "blob":
        compressed = client.get_blob(descriptor["blob_sha"])
    elif tier == "release_asset":
        asset_id = int(descriptor["asset_id"])
        compressed = client.download_release_asset(asset_id)
        if delete_asset_after_download:
            try:
                client.delete_release_asset(asset_id)
            except Exception:
                pass
    else:
        raise ValueError(f"Unsupported payload tier: {tier}")

    raw_json = gzip.decompress(compressed)
    expected_sha = descriptor.get("sha256")
    if expected_sha and hashlib.sha256(raw_json).hexdigest() != expected_sha:
        raise ValueError("Payload SHA256 integrity check failed")
    return json.loads(raw_json.decode("utf-8"))
