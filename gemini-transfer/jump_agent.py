#!/usr/bin/env python3
"""Remote jump-host daemon for gh-jump-bridge.

Zero external dependencies (Python 3.8+ standard library only).
Exposes 9 generic primitives:
  ping, exec, job_start, job_list, job_status, job_logs, job_stop, file_put, file_get
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import fnmatch
import io
import json
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from bridge_core import (
    GitHubClient,
    NonceCache,
    decode_payload,
    encode_payload,
    format_comment,
    load_env_file,
    parse_comment,
    redact_secrets,
    sign_envelope,
    verify_envelope,
)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _matches_exclude(rel_path: str, excludes: List[str]) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    for pat in excludes:
        if fnmatch.fnmatch(rel_path, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
            return True
    return False


class JobManager:
    """Detached PGID job manager persisted under <state_dir>/jobs/."""

    def __init__(self, state_dir: str) -> None:
        self.jobs_dir = os.path.join(state_dir, "jobs")
        os.makedirs(self.jobs_dir, exist_ok=True)
        self._lock = threading.Lock()

    def _job_dir(self, job_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", job_id)
        return os.path.join(self.jobs_dir, safe)

    def _meta_path(self, job_id: str) -> str:
        return os.path.join(self._job_dir(job_id), "meta.json")

    def _load_meta(self, job_id: str) -> Optional[Dict[str, Any]]:
        path = self._meta_path(job_id)
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self._refresh_status(meta)
        return meta

    def _save_meta(self, meta: Dict[str, Any]) -> None:
        job_dir = self._job_dir(meta["job_id"])
        os.makedirs(job_dir, exist_ok=True)
        tmp = self._meta_path(meta["job_id"]) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        os.replace(tmp, self._meta_path(meta["job_id"]))

    def _refresh_status(self, meta: Dict[str, Any]) -> None:
        rc_path = meta.get("rc_path")
        if rc_path and os.path.isfile(rc_path):
            try:
                with open(rc_path, "r", encoding="utf-8") as f:
                    meta["returncode"] = int(f.read().strip())
                if meta.get("status") == "running":
                    meta["status"] = "exited"
                if not meta.get("ended_at"):
                    meta["ended_at"] = int(os.path.getmtime(rc_path))
            except Exception:
                pass
        if meta.get("status") == "running":
            if not _pid_alive(int(meta.get("pid", 0))):
                meta["status"] = "exited"
                if not meta.get("ended_at"):
                    meta["ended_at"] = int(time.time())

    def start(
        self,
        command: str,
        name: Optional[str] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        ts_str = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        short = uuid.uuid4().hex[:6]
        prefix = re.sub(r"[^A-Za-z0-9_-]", "-", name)[:32] if name else "job"
        job_id = f"{prefix}-{ts_str}-{short}"
        job_dir = self._job_dir(job_id)
        os.makedirs(job_dir, exist_ok=True)

        log_path = os.path.join(job_dir, "output.log")
        rc_path = os.path.join(job_dir, "exit_code")
        run_cwd = os.path.expanduser(cwd) if cwd else os.getcwd()

        # Wrapper script records exit code even if jump_agent restarts
        wrapper_path = os.path.join(job_dir, "run.sh")
        with open(wrapper_path, "w", encoding="utf-8", newline="\n") as wf:
            wf.write("#!/usr/bin/env bash\n")
            wf.write("set +e\n")
            wf.write(command + "\n")
            wf.write("rc=$?\n")
            wf.write(f'printf "%s\\n" "$rc" > "{rc_path}"\n')
            wf.write('exit "$rc"\n')
        os.chmod(wrapper_path, 0o700)

        proc_env = os.environ.copy()
        if env:
            proc_env.update({str(k): str(v) for k, v in env.items()})

        log_fp = open(log_path, "ab", buffering=0)
        try:
            proc = subprocess.Popen(
                ["bash", wrapper_path],
                cwd=run_cwd,
                env=proc_env,
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        finally:
            log_fp.close()

        pgid = os.getpgid(proc.pid)
        meta: Dict[str, Any] = {
            "job_id": job_id,
            "name": name or prefix,
            "command": command,
            "cwd": run_cwd,
            "pid": proc.pid,
            "pgid": pgid,
            "status": "running",
            "returncode": None,
            "started_at": int(time.time()),
            "ended_at": None,
            "log_path": log_path,
            "rc_path": rc_path,
        }
        with self._lock:
            self._save_meta(meta)
        return meta

    def list_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        if not os.path.isdir(self.jobs_dir):
            return entries
        for name in os.listdir(self.jobs_dir):
            meta = self._load_meta(name)
            if meta:
                entries.append(meta)
        entries.sort(key=lambda m: m.get("started_at", 0), reverse=True)
        return entries[:limit]

    def status(self, job_id: str, tail_lines: int = 0) -> Dict[str, Any]:
        meta = self._load_meta(job_id)
        if not meta:
            raise FileNotFoundError(f"Unknown job_id: {job_id}")
        out = dict(meta)
        if tail_lines > 0:
            log_info = self.read_logs(job_id=job_id, tail=tail_lines)
            out["tail"] = log_info["content"]
            out["log_size"] = log_info["size"]
        return out

    def read_logs(
        self,
        job_id: Optional[str] = None,
        path: Optional[str] = None,
        offset: Optional[int] = None,
        tail: int = 100,
        grep: Optional[str] = None,
        ignore_case: bool = False,
        max_bytes: int = 512 * 1024,
    ) -> Dict[str, Any]:
        target_path: Optional[str] = None
        if path:
            target_path = os.path.expanduser(path)
        elif job_id:
            meta = self._load_meta(job_id)
            if not meta:
                raise FileNotFoundError(f"Unknown job_id: {job_id}")
            target_path = meta["log_path"]
        else:
            raise ValueError("Either job_id or path is required")

        if not os.path.isfile(target_path):
            return {"path": target_path, "size": 0, "next_offset": 0, "content": ""}

        file_size = os.path.getsize(target_path)
        with open(target_path, "rb") as f:
            if offset is not None:
                start = max(0, min(int(offset), file_size))
                f.seek(start)
                raw = f.read(max_bytes)
                next_offset = start + len(raw)
                text = raw.decode("utf-8", errors="replace")
            else:
                if file_size > max_bytes:
                    f.seek(file_size - max_bytes)
                raw = f.read()
                next_offset = file_size
                text = raw.decode("utf-8", errors="replace")

        lines = text.splitlines()
        if grep:
            flags = re.IGNORECASE if ignore_case else 0
            pat = re.compile(grep, flags)
            lines = [ln for ln in lines if pat.search(ln)]
        if offset is None and tail > 0 and len(lines) > tail:
            lines = lines[-tail:]

        content = redact_secrets("\n".join(lines))
        return {
            "path": target_path,
            "size": file_size,
            "next_offset": next_offset,
            "content": content,
        }

    def stop(self, job_id: str, sig_name: str = "TERM") -> Dict[str, Any]:
        meta = self._load_meta(job_id)
        if not meta:
            raise FileNotFoundError(f"Unknown job_id: {job_id}")
        sig_attr = f"SIG{sig_name.upper().lstrip('SIG')}"
        sig = getattr(signal, sig_attr, signal.SIGTERM)
        pgid = int(meta.get("pgid") or meta.get("pid") or 0)
        killed = False
        if pgid > 0:
            try:
                os.killpg(pgid, sig)
                killed = True
            except ProcessLookupError:
                killed = False
        meta["status"] = "stopped"
        meta["ended_at"] = int(time.time())
        with self._lock:
            self._save_meta(meta)
        return {"job_id": job_id, "pgid": pgid, "signal": sig_attr, "signaled": killed, "status": meta["status"]}


class JumpAgent:
    """Thin GitHub-polled jump-host agent."""

    def __init__(
        self,
        repo: str,
        token: str,
        hmac_secret: str,
        allowed_users: Set[str],
        agent_id: str = "jump-01",
        state_dir: str = "~/.gh-jump-bridge",
        max_workers: int = 4,
        max_get_mb: int = 200,
        poll_active: float = 1.5,
        poll_warm: float = 3.0,
        poll_idle: float = 5.0,
        api_base: str = "https://api.github.com",
        upload_base: Optional[str] = None,
    ) -> None:
        self.repo = repo
        self.hmac_secret = hmac_secret
        self.allowed_users = {u.strip() for u in allowed_users if u.strip()}
        self.agent_id = agent_id
        self.state_dir = os.path.expanduser(state_dir)
        os.makedirs(self.state_dir, exist_ok=True)
        self.max_get_bytes = int(max_get_mb) * 1024 * 1024
        self.poll_active = poll_active
        self.poll_warm = poll_warm
        self.poll_idle = poll_idle

        self.client = GitHubClient(repo=repo, token=token, api_base=api_base, upload_base=upload_base)
        self.jobs = JobManager(self.state_dir)
        self.nonces = NonceCache()
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
        self.issue_number: Optional[int] = None
        self._stop_event = threading.Event()
        self._state_path = os.path.join(self.state_dir, f"agent-{agent_id}.json")
        self._last_comment_id: int = self._load_last_comment_id()
        self._last_activity = 0.0
        self._state_lock = threading.Lock()

    def _load_last_comment_id(self) -> int:
        if not os.path.isfile(self._state_path):
            return 0
        try:
            with open(self._state_path, "r", encoding="utf-8") as f:
                return int(json.load(f).get("last_comment_id", 0))
        except Exception:
            return 0

    def _save_last_comment_id(self, cid: int) -> None:
        with self._state_lock:
            if cid <= self._last_comment_id:
                return
            self._last_comment_id = cid
            tmp = self._state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"last_comment_id": self._last_comment_id}, f)
            os.replace(tmp, self._state_path)

    def _current_poll_interval(self) -> float:
        idle_for = time.time() - self._last_activity
        if idle_for < 30:
            return self.poll_active
        if idle_for < 300:
            return self.poll_warm
        return self.poll_idle

    def _handle_action(self, action: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if action == "ping":
            return {
                "agent_id": self.agent_id,
                "hostname": socket.gethostname(),
                "user": os.environ.get("USER") or os.environ.get("USERNAME") or "unknown",
                "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
                "python": platform.python_version(),
                "pid": os.getpid(),
                "ts": int(time.time()),
            }

        if action == "exec":
            cmd = str(args["command"])
            cwd = os.path.expanduser(args["cwd"]) if args.get("cwd") else None
            timeout = int(args.get("timeout") or 60)
            env = os.environ.copy()
            if isinstance(args.get("env"), dict):
                env.update({str(k): str(v) for k, v in args["env"].items()})
            t0 = time.time()
            try:
                proc = subprocess.run(
                    ["bash", "-lc", cmd],
                    cwd=cwd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=timeout,
                )
                return {
                    "returncode": proc.returncode,
                    "stdout": redact_secrets(proc.stdout.decode("utf-8", errors="replace")),
                    "stderr": redact_secrets(proc.stderr.decode("utf-8", errors="replace")),
                    "duration_ms": int((time.time() - t0) * 1000),
                }
            except subprocess.TimeoutExpired as e:
                out = (e.stdout or b"").decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
                err = (e.stderr or b"").decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
                return {
                    "returncode": 124,
                    "stdout": redact_secrets(out),
                    "stderr": redact_secrets(err + f"\n[jump_agent] Command timed out after {timeout}s"),
                    "duration_ms": int((time.time() - t0) * 1000),
                }

        if action == "job_start":
            return self.jobs.start(
                command=str(args["command"]),
                name=args.get("name"),
                cwd=args.get("cwd"),
                env=args.get("env"),
            )

        if action == "job_list":
            return {"jobs": self.jobs.list_jobs(limit=int(args.get("limit") or 50))}

        if action == "job_status":
            return self.jobs.status(job_id=str(args["job_id"]), tail_lines=int(args.get("tail") or 0))

        if action == "job_logs":
            return self.jobs.read_logs(
                job_id=args.get("job_id"),
                path=args.get("path"),
                offset=args.get("offset"),
                tail=int(args.get("tail") if args.get("tail") is not None else 100),
                grep=args.get("grep"),
                ignore_case=bool(args.get("ignore_case", False)),
            )

        if action == "job_stop":
            return self.jobs.stop(job_id=str(args["job_id"]), sig_name=str(args.get("signal") or "TERM"))

        if action == "file_put":
            remote_path = os.path.expanduser(str(args["remote_path"]))
            is_archive = bool(args.get("is_archive", False))
            raw_bytes = base64.b64decode(args["content_b64"])
            chmod_str = args.get("chmod")

            if is_archive:
                os.makedirs(remote_path, exist_ok=True)
                with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
                    # Guard against path traversal
                    abs_dest = os.path.abspath(remote_path)
                    for member in tf.getmembers():
                        member_dest = os.path.abspath(os.path.join(abs_dest, member.name))
                        if not (member_dest == abs_dest or member_dest.startswith(abs_dest + os.sep)):
                            raise ValueError(f"Unsafe tar path: {member.name}")
                    tf.extractall(path=abs_dest)
                return {"remote_path": remote_path, "is_archive": True, "bytes": len(raw_bytes)}
            else:
                parent = os.path.dirname(os.path.abspath(remote_path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(remote_path, "wb") as f:
                    f.write(raw_bytes)
                if chmod_str:
                    os.chmod(remote_path, int(str(chmod_str), 8))
                return {"remote_path": remote_path, "is_archive": False, "bytes": len(raw_bytes)}

        if action == "file_get":
            remote_path = os.path.expanduser(str(args["remote_path"]))
            excludes = list(args.get("excludes") or [])
            if not os.path.exists(remote_path):
                raise FileNotFoundError(f"Remote path does not exist: {remote_path}")

            if os.path.isfile(remote_path):
                size = os.path.getsize(remote_path)
                if size > self.max_get_bytes:
                    raise ValueError(f"File size ({size}) exceeds GH_BRIDGE_MAX_GET_MB ({self.max_get_bytes})")
                with open(remote_path, "rb") as f:
                    raw_bytes = f.read()
                return {
                    "remote_path": remote_path,
                    "is_archive": False,
                    "bytes": len(raw_bytes),
                    "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
                }

            buf = io.BytesIO()
            total_raw = 0
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for root, dirs, files in os.walk(remote_path):
                    rel_root = os.path.relpath(root, remote_path)
                    # Prune excluded directories
                    dirs[:] = [
                        d for d in dirs
                        if not _matches_exclude(d if rel_root == "." else os.path.join(rel_root, d), excludes)
                    ]
                    for fname in files:
                        rel_file = fname if rel_root == "." else os.path.join(rel_root, fname)
                        if _matches_exclude(rel_file, excludes):
                            continue
                        full = os.path.join(root, fname)
                        try:
                            total_raw += os.path.getsize(full)
                        except OSError:
                            continue
                        if total_raw > self.max_get_bytes:
                            raise ValueError(f"Archive source exceeds GH_BRIDGE_MAX_GET_MB ({self.max_get_bytes})")
                        tf.add(full, arcname=rel_file)
            archive_bytes = buf.getvalue()
            return {
                "remote_path": remote_path,
                "is_archive": True,
                "bytes": len(archive_bytes),
                "content_b64": base64.b64encode(archive_bytes).decode("ascii"),
            }

        raise ValueError(f"Unknown action: {action}")

    def _process_command(self, comment: Dict[str, Any], envelope: Dict[str, Any]) -> None:
        cmd_id = str(envelope.get("cmd_id", "unknown"))
        action = str(envelope.get("action", "unknown"))
        try:
            args = decode_payload(self.client, envelope["payload"], delete_asset_after_download=True)
            result = self._handle_action(action, args)
            resp_payload = {"ok": True, "result": result}
        except Exception as e:
            resp_payload = {"ok": False, "error": redact_secrets(f"{type(e).__name__}: {e}")}

        descriptor = encode_payload(self.client, resp_payload, tag_prefix=f"res-{cmd_id[:8]}")
        res_env = sign_envelope(
            {
                "type": "res",
                "cmd_id": cmd_id,
                "agent_id": self.agent_id,
                "action": action,
                "payload": descriptor,
            },
            self.hmac_secret,
        )
        assert self.issue_number is not None
        self.client.create_comment(self.issue_number, format_comment(res_env))

    def poll_once(self) -> int:
        """Poll GitHub once and dispatch any new valid commands. Returns dispatched count."""
        if self.issue_number is None:
            self.issue_number = self.client.ensure_control_issue(self.agent_id)

        resp = self.client.list_comments(self.issue_number, use_etag=True)
        if resp.not_modified or not resp.data:
            return 0

        dispatched = 0
        for comment in resp.data:
            cid = int(comment.get("id", 0))
            if cid <= self._last_comment_id:
                continue
            self._save_last_comment_id(cid)

            env = parse_comment(comment.get("body", ""))
            if not env or env.get("type") != "cmd":
                continue
            if env.get("agent_id") != self.agent_id:
                continue

            author = (comment.get("user") or {}).get("login", "")
            if self.allowed_users and author not in self.allowed_users:
                print(f"[jump_agent] Rejected command {env.get('cmd_id')} from unauthorized user '{author}'", flush=True)
                continue

            ok, reason = verify_envelope(env, self.hmac_secret, self.nonces)
            if not ok:
                print(f"[jump_agent] Rejected command {env.get('cmd_id')}: {reason}", flush=True)
                continue

            self._last_activity = time.time()
            dispatched += 1
            self.executor.submit(self._process_command, comment, env)

        return dispatched

    def run_forever(self) -> None:
        self.issue_number = self.client.ensure_control_issue(self.agent_id)
        # On first startup with no saved state, skip historical comments
        if self._last_comment_id == 0:
            resp = self.client.list_comments(self.issue_number, use_etag=False)
            if resp.data:
                self._save_last_comment_id(max(int(c["id"]) for c in resp.data))

        print(
            f"JumpAgent started: repo={self.repo} agent_id={self.agent_id} "
            f"issue=#{self.issue_number} allowed_users={sorted(self.allowed_users)}",
            flush=True,
        )
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as e:
                print(f"[jump_agent] Poll error: {redact_secrets(str(e))}", file=sys.stderr, flush=True)
            self._stop_event.wait(self._current_poll_interval())

    def stop(self) -> None:
        self._stop_event.set()
        self.executor.shutdown(wait=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="gh-jump-bridge remote jump-host daemon")
    parser.add_argument("--env-file", default=".env", help="Path to .env config file")
    args = parser.parse_args()

    file_env = load_env_file(args.env_file)

    def get_cfg(key: str, default: Optional[str] = None) -> str:
        val = os.environ.get(key) or file_env.get(key)
        if val is not None and val != "":
            return val
        if default is not None:
            return default
        raise SystemExit(f"Missing required config: {key}")

    agent = JumpAgent(
        repo=get_cfg("GH_BRIDGE_REPO"),
        token=get_cfg("GH_BRIDGE_TOKEN"),
        hmac_secret=get_cfg("GH_BRIDGE_HMAC_SECRET"),
        allowed_users=set(get_cfg("GH_BRIDGE_ALLOWED_USERS").split(",")),
        agent_id=get_cfg("GH_BRIDGE_AGENT_ID", "jump-01"),
        state_dir=get_cfg("GH_BRIDGE_STATE_DIR", "~/.gh-jump-bridge"),
        max_workers=int(get_cfg("GH_BRIDGE_MAX_WORKERS", "4")),
        max_get_mb=int(get_cfg("GH_BRIDGE_MAX_GET_MB", "200")),
        poll_active=float(get_cfg("GH_BRIDGE_POLL_ACTIVE", "1.5")),
        poll_warm=float(get_cfg("GH_BRIDGE_POLL_WARM", "3.0")),
        poll_idle=float(get_cfg("GH_BRIDGE_POLL_IDLE", "5.0")),
        api_base=get_cfg("GH_BRIDGE_API_BASE", "https://api.github.com"),
        upload_base=file_env.get("GH_BRIDGE_UPLOAD_BASE") or os.environ.get("GH_BRIDGE_UPLOAD_BASE"),
    )

    def _sig_handler(signum: int, _frame: Any) -> None:
        print(f"\n[jump_agent] Received signal {signum}, shutting down...", flush=True)
        agent.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    agent.run_forever()


if __name__ == "__main__":
    main()
