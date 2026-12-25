#!/usr/bin/env python3
"""End-to-end test suite for gh-jump-bridge against a local mock GitHub HTTP API server."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import secrets
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bridge_core
from bridge_core import (
    GitHubClient,
    NonceCache,
    decode_payload,
    encode_payload,
    format_comment,
    redact_secrets,
    sign_envelope,
    verify_envelope,
)
from jump_agent import JumpAgent
import jumpctl


class MockGitHubState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.issues: Dict[int, Dict[str, Any]] = {}
        self.comments: Dict[int, List[Dict[str, Any]]] = {}
        self.blobs: Dict[str, Dict[str, Any]] = {}
        self.releases: Dict[str, Dict[str, Any]] = {}
        self.assets: Dict[int, Dict[str, Any]] = {}
        self.next_issue = 1
        self.next_comment = 100
        self.next_release = 10
        self.next_asset = 1000
        self.etag_hits_304 = 0
        self.token_users: Dict[str, str] = {
            "tok_allowed": "gxy9808",
            "tok_intruder": "evil_user",
        }

    def comments_etag(self, issue_num: int) -> str:
        items = self.comments.get(issue_num, [])
        raw = json.dumps([c["id"] for c in items]).encode("utf-8")
        return f'W/"{hashlib.sha1(raw).hexdigest()}"'


def make_handler(state: MockGitHubState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _auth_user(self) -> str:
            auth = self.headers.get("Authorization", "")
            tok = auth.replace("Bearer ", "").strip()
            return state.token_users.get(tok, "gxy9808")

        def _send_json(self, code: int, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(obj).encode("utf-8") if obj is not None else b""
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            with state.lock:
                # List issues
                if path.endswith("/issues"):
                    self._send_json(200, list(state.issues.values()))
                    return

                # List comments (with ETag support)
                if "/issues/" in path and path.endswith("/comments"):
                    issue_num = int(path.split("/issues/")[1].split("/")[0])
                    etag = state.comments_etag(issue_num)
                    if self.headers.get("If-None-Match") == etag:
                        state.etag_hits_304 += 1
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.end_headers()
                        return
                    self._send_json(200, list(state.comments.get(issue_num, [])), {"ETag": etag})
                    return

                # Get blob
                if "/git/blobs/" in path:
                    sha = path.split("/git/blobs/")[1]
                    blob = state.blobs.get(sha)
                    if not blob:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    self._send_json(200, blob)
                    return

                # Get release by tag
                if "/releases/tags/" in path:
                    tag = path.split("/releases/tags/")[1]
                    rel = state.releases.get(tag)
                    if not rel:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    self._send_json(200, rel)
                    return

                # List release assets
                if "/releases/" in path and path.endswith("/assets"):
                    rel_id = int(path.split("/releases/")[1].split("/")[0])
                    items = [
                        {k: v for k, v in a.items() if k != "_bytes"}
                        for a in state.assets.values()
                        if a["release_id"] == rel_id
                    ]
                    self._send_json(200, items)
                    return

                # Download release asset
                if "/releases/assets/" in path:
                    asset_id = int(path.split("/releases/assets/")[1])
                    asset = state.assets.get(asset_id)
                    if not asset:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    raw = asset["_bytes"]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

            self._send_json(404, {"message": f"Unhandled GET {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            raw = self._read_body()

            with state.lock:
                # Create issue
                if path.endswith("/issues"):
                    body = json.loads(raw.decode("utf-8"))
                    num = state.next_issue
                    state.next_issue += 1
                    issue = {"number": num, "title": body["title"], "body": body.get("body", "")}
                    state.issues[num] = issue
                    state.comments[num] = []
                    self._send_json(201, issue)
                    return

                # Create comment
                if "/issues/" in path and path.endswith("/comments"):
                    issue_num = int(path.split("/issues/")[1].split("/")[0])
                    body = json.loads(raw.decode("utf-8"))
                    cid = state.next_comment
                    state.next_comment += 1
                    comment = {
                        "id": cid,
                        "body": body["body"],
                        "user": {"login": self._auth_user()},
                    }
                    state.comments.setdefault(issue_num, []).append(comment)
                    self._send_json(201, comment)
                    return

                # Create blob
                if path.endswith("/git/blobs"):
                    body = json.loads(raw.decode("utf-8"))
                    sha = hashlib.sha1(body["content"].encode("utf-8")).hexdigest()
                    state.blobs[sha] = {"sha": sha, "content": body["content"], "encoding": body.get("encoding", "base64")}
                    self._send_json(201, {"sha": sha})
                    return

                # Create release
                if path.endswith("/releases"):
                    body = json.loads(raw.decode("utf-8"))
                    rid = state.next_release
                    state.next_release += 1
                    rel = {"id": rid, "tag_name": body["tag_name"], "name": body.get("name", "")}
                    state.releases[body["tag_name"]] = rel
                    self._send_json(201, rel)
                    return

                # Upload release asset
                if "/releases/" in path and path.endswith("/assets"):
                    rel_id = int(path.split("/releases/")[1].split("/")[0])
                    qs = urllib.parse.parse_qs(parsed.query)
                    name = qs.get("name", ["asset.bin"])[0]
                    aid = state.next_asset
                    state.next_asset += 1
                    asset = {
                        "id": aid,
                        "release_id": rel_id,
                        "name": name,
                        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "_bytes": raw,
                    }
                    state.assets[aid] = asset
                    self._send_json(201, {k: v for k, v in asset.items() if k != "_bytes"})
                    return

            self._send_json(404, {"message": f"Unhandled POST {path}"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            with state.lock:
                if "/releases/assets/" in path:
                    asset_id = int(path.split("/releases/assets/")[1])
                    if asset_id in state.assets:
                        del state.assets[asset_id]
                        self.send_response(204)
                        self.end_headers()
                        return
                    self._send_json(404, {"message": "Not Found"})
                    return
            self._send_json(404, {"message": f"Unhandled DELETE {path}"})

    return Handler


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class BridgeE2ETest(unittest.TestCase):
    def setUp(self) -> None:
        self.state = MockGitHubState()
        self.server = ReusableTCPServer(("127.0.0.1", 0), make_handler(self.state))
        self.port = self.server.server_address[1]
        self.api_base = f"http://127.0.0.1:{self.port}"
        self.srv_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.srv_thread.start()

        self.tmpdir = tempfile.mkdtemp(prefix="gh_bridge_test_")
        self.hmac_secret = secrets.token_hex(32)
        self.cfg = {
            "repo": "gxy9808/ai-tools",
            "agent_id": "jump-test",
            "allowed_user": "gxy9808",
            "hmac_secret": self.hmac_secret,
            "token": "tok_allowed",
            "api_base": self.api_base,
            "upload_base": self.api_base,
        }

        self.agent = JumpAgent(
            repo="gxy9808/ai-tools",
            token="tok_allowed",
            hmac_secret=self.hmac_secret,
            allowed_users={"gxy9808"},
            agent_id="jump-test",
            state_dir=os.path.join(self.tmpdir, "state"),
            poll_active=0.05,
            poll_warm=0.05,
            poll_idle=0.05,
            api_base=self.api_base,
            upload_base=self.api_base,
        )
        self.agent_thread = threading.Thread(target=self.agent.run_forever, daemon=True)
        self.agent_thread.start()
        time.sleep(0.15)

    def tearDown(self) -> None:
        self.agent.stop()
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_security_signing_replay_and_redaction(self) -> None:
        env = sign_envelope({"type": "cmd", "cmd_id": "1", "action": "ping"}, self.hmac_secret)
        cache = NonceCache()
        ok, _ = verify_envelope(env, self.hmac_secret, cache)
        self.assertTrue(ok)
        # Replay rejected
        ok2, reason2 = verify_envelope(env, self.hmac_secret, cache)
        self.assertFalse(ok2)
        self.assertIn("replay", reason2.lower())
        # Tampered rejected
        tampered = dict(env, action="exec")
        ok3, _ = verify_envelope(tampered, self.hmac_secret, NonceCache())
        self.assertFalse(ok3)
        # Secret redaction
        sample = "token=mysecretvalue123 github_pat_1234567890abcdefghijklmnop"
        cleaned = redact_secrets(sample)
        self.assertNotIn("mysecretvalue123", cleaned)
        self.assertNotIn("1234567890abcdefghijklmnop", cleaned)

    def test_unauthorized_author_rejected(self) -> None:
        evil_client = GitHubClient(
            repo="gxy9808/ai-tools",
            token="tok_intruder",
            api_base=self.api_base,
        )
        issue_num = evil_client.ensure_control_issue("jump-test")
        desc = encode_payload(evil_client, {})
        env = sign_envelope(
            {"type": "cmd", "cmd_id": "evil1", "agent_id": "jump-test", "action": "ping", "payload": desc},
            self.hmac_secret,
        )
        evil_client.create_comment(issue_num, format_comment(env))
        time.sleep(0.25)
        comments = self.state.comments[issue_num]
        res_comments = [c for c in comments if '"type":"res"' in c["body"] and "evil1" in c["body"]]
        self.assertEqual(res_comments, [])

    def test_ping_exec_and_etag_304(self) -> None:
        res = jumpctl.send_rpc(self.cfg, "ping", {}, timeout=10, poll_interval=0.05)
        self.assertEqual(res["agent_id"], "jump-test")

        ex = jumpctl.send_rpc(
            self.cfg,
            "exec",
            {"command": "echo hello_bridge && echo github_pat_1234567890abcdefghijklmnop"},
            timeout=10,
            poll_interval=0.05,
        )
        self.assertEqual(ex["returncode"], 0)
        self.assertIn("hello_bridge", ex["stdout"])
        self.assertIn("github_pat_[REDACTED]", ex["stdout"])

        time.sleep(0.2)
        self.assertGreater(self.state.etag_hits_304, 0)

    def test_job_lifecycle_and_logs(self) -> None:
        started = jumpctl.send_rpc(
            self.cfg,
            "job_start",
            {
                "command": "echo line1; echo ERROR: boom; sleep 5; echo line3",
                "name": "test-job",
                "cwd": self.tmpdir,
            },
            timeout=10,
            poll_interval=0.05,
        )
        job_id = started["job_id"]
        time.sleep(0.25)

        listed = jumpctl.send_rpc(self.cfg, "job_list", {}, timeout=10, poll_interval=0.05)
        self.assertTrue(any(j["job_id"] == job_id for j in listed["jobs"]))

        st = jumpctl.send_rpc(self.cfg, "job_status", {"job_id": job_id, "tail": 10}, timeout=10, poll_interval=0.05)
        self.assertEqual(st["status"], "running")
        self.assertIn("line1", st["tail"])

        logs = jumpctl.send_rpc(
            self.cfg,
            "job_logs",
            {"job_id": job_id, "grep": "error", "ignore_case": True},
            timeout=10,
            poll_interval=0.05,
        )
        self.assertIn("ERROR: boom", logs["content"])
        self.assertNotIn("line1", logs["content"])

        stopped = jumpctl.send_rpc(self.cfg, "job_stop", {"job_id": job_id}, timeout=10, poll_interval=0.05)
        self.assertEqual(stopped["status"], "stopped")

    def test_file_put_and_get_with_exclude(self) -> None:
        src_dir = os.path.join(self.tmpdir, "src")
        os.makedirs(src_dir)
        with open(os.path.join(src_dir, "keep.txt"), "w", encoding="utf-8") as f:
            f.write("important data")
        with open(os.path.join(src_dir, "skip.ckpt"), "w", encoding="utf-8") as f:
            f.write("huge checkpoint")

        remote_file = os.path.join(self.tmpdir, "remote", "hello.sh")
        put_res = jumpctl.send_rpc(
            self.cfg,
            "file_put",
            {
                "remote_path": remote_file,
                "is_archive": False,
                "chmod": "0755",
                "content_b64": base64.b64encode(b"#!/bin/sh\necho hi\n").decode("ascii"),
            },
            timeout=10,
            poll_interval=0.05,
        )
        self.assertTrue(os.path.isfile(remote_file))
        self.assertEqual(put_res["bytes"], 18)

        get_res = jumpctl.send_rpc(
            self.cfg,
            "file_get",
            {"remote_path": src_dir, "excludes": ["*.ckpt"]},
            timeout=10,
            poll_interval=0.05,
        )
        self.assertTrue(get_res["is_archive"])
        out_dir = os.path.join(self.tmpdir, "fetched")
        os.makedirs(out_dir)
        import io, tarfile
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(get_res["content_b64"])), mode="r:gz") as tf:
            tf.extractall(out_dir)
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "keep.txt")))
        self.assertFalse(os.path.exists(os.path.join(out_dir, "skip.ckpt")))

    def test_three_tier_payload_transport(self) -> None:
        client = GitHubClient(
            repo="gxy9808/ai-tools",
            token="tok_allowed",
            api_base=self.api_base,
            upload_base=self.api_base,
        )
        payload = {"msg": "x" * 2000 + secrets.token_hex(500)}

        # Tier 1: inline
        d1 = encode_payload(client, payload, inline_limit=100_000, blob_limit=200_000)
        self.assertEqual(d1["tier"], "inline")
        self.assertEqual(decode_payload(client, d1), payload)

        # Tier 2: orphan Git Blob
        d2 = encode_payload(client, payload, inline_limit=10, blob_limit=200_000)
        self.assertEqual(d2["tier"], "blob")
        self.assertEqual(decode_payload(client, d2), payload)

        # Tier 3: Release Asset (with auto-delete after download)
        d3 = encode_payload(client, payload, inline_limit=10, blob_limit=20)
        self.assertEqual(d3["tier"], "release_asset")
        self.assertIn(d3["asset_id"], self.state.assets)
        self.assertEqual(decode_payload(client, d3, delete_asset_after_download=True), payload)
        self.assertNotIn(d3["asset_id"], self.state.assets)


if __name__ == "__main__":
    unittest.main()
