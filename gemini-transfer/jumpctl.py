#!/usr/bin/env python3
"""Local CLI client (jumpctl.py) for gh-jump-bridge.

Zero external dependencies (Python 3.8+ standard library only).
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import io
import json
import os
import secrets
import shlex
import sys
import tarfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from bridge_core import (
    GitHubClient,
    decode_payload,
    encode_payload,
    format_comment,
    parse_comment,
    sign_envelope,
    verify_envelope,
)

DEFAULT_CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
DEFAULT_NODES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nodes.json")


def _matches_exclude(rel_path: str, excludes: List[str]) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    for pat in excludes:
        if fnmatch.fnmatch(rel_path, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
            return True
    return False


def load_config(config_path: str) -> Dict[str, Any]:
    if not os.path.isfile(config_path):
        raise SystemExit(
            f"Config file not found: {config_path}\n"
            "Run: python3 jumpctl.py init --repo <owner>/<repo> --allowed-user <github_user>"
        )
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if os.environ.get("GH_BRIDGE_TOKEN"):
        cfg["token"] = os.environ["GH_BRIDGE_TOKEN"]
    if os.environ.get("GH_BRIDGE_HMAC_SECRET"):
        cfg["hmac_secret"] = os.environ["GH_BRIDGE_HMAC_SECRET"]
    if os.environ.get("GH_BRIDGE_API_BASE"):
        cfg["api_base"] = os.environ["GH_BRIDGE_API_BASE"]
    if os.environ.get("GH_BRIDGE_UPLOAD_BASE"):
        cfg["upload_base"] = os.environ["GH_BRIDGE_UPLOAD_BASE"]
    return cfg


def build_client(cfg: Dict[str, Any]) -> GitHubClient:
    token = cfg.get("token") or ""
    return GitHubClient(
        repo=cfg["repo"],
        token=token,
        api_base=cfg.get("api_base", "https://api.github.com"),
        upload_base=cfg.get("upload_base"),
        use_gh_cli=not bool(token),
    )


def send_rpc(
    cfg: Dict[str, Any],
    action: str,
    args: Dict[str, Any],
    timeout: float = 90.0,
    poll_interval: float = 1.0,
) -> Dict[str, Any]:
    client = build_client(cfg)
    agent_id = cfg.get("agent_id", "jump-01")
    hmac_secret = cfg["hmac_secret"]
    issue_number = client.ensure_control_issue(agent_id)

    cmd_id = uuid.uuid4().hex[:12]
    descriptor = encode_payload(client, args, tag_prefix=f"cmd-{cmd_id[:8]}")
    env = sign_envelope(
        {
            "type": "cmd",
            "cmd_id": cmd_id,
            "agent_id": agent_id,
            "action": action,
            "payload": descriptor,
        },
        hmac_secret,
    )
    created = client.create_comment(issue_number, format_comment(env))
    sent_id = int(created["id"])

    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = client.list_comments(issue_number, use_etag=True)
        if not resp.not_modified and resp.data:
            for c in resp.data:
                if int(c.get("id", 0)) <= sent_id:
                    continue
                parsed = parse_comment(c.get("body", ""))
                if not parsed or parsed.get("type") != "res" or parsed.get("cmd_id") != cmd_id:
                    continue
                ok, reason = verify_envelope(parsed, hmac_secret)
                if not ok:
                    raise RuntimeError(f"Invalid response signature: {reason}")
                body = decode_payload(client, parsed["payload"], delete_asset_after_download=True)
                if not body.get("ok"):
                    raise RuntimeError(f"Remote error: {body.get('error')}")
                return body["result"]
        time.sleep(poll_interval)
    raise TimeoutError(f"Timed out after {timeout}s waiting for response to {action} ({cmd_id})")


# --- Command Handlers ---

def cmd_init(args: argparse.Namespace) -> None:
    hmac_secret = args.hmac_secret or secrets.token_hex(32)
    cfg = {
        "repo": args.repo,
        "agent_id": args.agent_id,
        "allowed_user": args.allowed_user,
        "hmac_secret": hmac_secret,
        "token": args.token or "",
        "api_base": args.api_base,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.config)), exist_ok=True)
    with open(args.config, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    try:
        os.chmod(args.config, 0o600)
    except OSError:
        pass

    print(f"Initialized local config: {args.config}")
    print("\n--- Remote jump host .env snippet (save with chmod 600 .env) ---")
    print(f"GH_BRIDGE_REPO={args.repo}")
    print(f"GH_BRIDGE_TOKEN={args.token or 'github_pat_REPLACE_ME'}")
    print(f"GH_BRIDGE_HMAC_SECRET={hmac_secret}")
    print(f"GH_BRIDGE_ALLOWED_USERS={args.allowed_user}")
    print(f"GH_BRIDGE_AGENT_ID={args.agent_id}")
    print("GH_BRIDGE_STATE_DIR=~/.gh-jump-bridge")
    print("GH_BRIDGE_MAX_WORKERS=4")
    print("GH_BRIDGE_MAX_GET_MB=200")
    print("GH_BRIDGE_POLL_ACTIVE=1.5")
    print("GH_BRIDGE_POLL_WARM=3.0")
    print("GH_BRIDGE_POLL_IDLE=5.0")


def cmd_ping(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    t0 = time.time()
    res = send_rpc(cfg, "ping", {}, timeout=args.timeout)
    rtt_ms = int((time.time() - t0) * 1000)
    print(
        f"PONG from {res['agent_id']} ({res['user']}@{res['hostname']}, "
        f"{res['os']}, Python {res['python']}, pid={res['pid']}) | RTT={rtt_ms}ms"
    )


def cmd_exec(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    res = send_rpc(
        cfg,
        "exec",
        {"command": args.command, "cwd": args.cwd, "timeout": args.cmd_timeout},
        timeout=max(args.timeout, args.cmd_timeout + 30),
    )
    if res.get("stdout"):
        sys.stdout.write(res["stdout"])
        if not res["stdout"].endswith("\n"):
            sys.stdout.write("\n")
    if res.get("stderr"):
        sys.stderr.write(res["stderr"])
        if not res["stderr"].endswith("\n"):
            sys.stderr.write("\n")
    sys.exit(int(res.get("returncode", 0)))


def cmd_sh(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    cwd: Optional[str] = args.cwd
    print(f"Interactive gh-jump-bridge shell ({cfg.get('agent_id', 'jump-01')}). Type 'exit' to quit.")
    while True:
        try:
            prompt = f"jump:{cwd or '~'}$ "
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("exit", "quit"):
            break
        if line.startswith("cd "):
            target = line[3:].strip()
            res = send_rpc(cfg, "exec", {"command": f"cd {shlex.quote(target)} && pwd", "cwd": cwd, "timeout": 30})
            if res.get("returncode") == 0 and res.get("stdout"):
                cwd = res["stdout"].strip().splitlines()[-1]
            else:
                sys.stderr.write(res.get("stderr", "cd failed\n"))
            continue
        res = send_rpc(cfg, "exec", {"command": line, "cwd": cwd, "timeout": 60}, timeout=90)
        if res.get("stdout"):
            sys.stdout.write(res["stdout"])
        if res.get("stderr"):
            sys.stderr.write(res["stderr"])


def cmd_job(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    sub = args.job_cmd
    if sub == "start":
        res = send_rpc(cfg, "job_start", {"command": args.command, "name": args.name, "cwd": args.cwd})
        print(json.dumps(res, indent=2))
    elif sub == "ls":
        res = send_rpc(cfg, "job_list", {"limit": args.limit})
        jobs = res.get("jobs", [])
        if not jobs:
            print("No jobs found.")
            return
        print(f"{'JOB_ID':<38} {'STATUS':<9} {'RC':<4} {'PID':<8} {'NAME'}")
        for j in jobs:
            rc = "-" if j.get("returncode") is None else str(j["returncode"])
            print(f"{j['job_id']:<38} {j['status']:<9} {rc:<4} {str(j.get('pid','-')):<8} {j.get('name','')}")
    elif sub == "status":
        res = send_rpc(cfg, "job_status", {"job_id": args.job_id, "tail": args.tail})
        tail = res.pop("tail", None)
        print(json.dumps(res, indent=2))
        if tail is not None:
            print("\n--- tail ---")
            print(tail)
    elif sub == "logs":
        if args.follow:
            offset: Optional[int] = None
            while True:
                res = send_rpc(
                    cfg,
                    "job_logs",
                    {
                        "job_id": args.job_id,
                        "path": args.path,
                        "offset": offset,
                        "tail": args.tail,
                        "grep": args.grep,
                        "ignore_case": args.ignore_case,
                    },
                )
                if res.get("content"):
                    print(res["content"], flush=True)
                offset = res.get("next_offset", offset)
                time.sleep(args.interval)
        else:
            res = send_rpc(
                cfg,
                "job_logs",
                {
                    "job_id": args.job_id,
                    "path": args.path,
                    "tail": args.tail,
                    "grep": args.grep,
                    "ignore_case": args.ignore_case,
                },
            )
            if res.get("content"):
                print(res["content"])
    elif sub == "stop":
        res = send_rpc(cfg, "job_stop", {"job_id": args.job_id, "signal": args.signal})
        print(json.dumps(res, indent=2))


def cmd_put(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    local_path = os.path.expanduser(args.local_path)
    if not os.path.exists(local_path):
        raise SystemExit(f"Local path not found: {local_path}")

    excludes = args.exclude or []
    if os.path.isfile(local_path):
        with open(local_path, "rb") as f:
            raw_bytes = f.read()
        is_archive = False
    else:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for root, dirs, files in os.walk(local_path):
                rel_root = os.path.relpath(root, local_path)
                dirs[:] = [
                    d for d in dirs
                    if not _matches_exclude(d if rel_root == "." else os.path.join(rel_root, d), excludes)
                ]
                for fname in files:
                    rel_file = fname if rel_root == "." else os.path.join(rel_root, fname)
                    if _matches_exclude(rel_file, excludes):
                        continue
                    tf.add(os.path.join(root, fname), arcname=rel_file)
        raw_bytes = buf.getvalue()
        is_archive = True

    res = send_rpc(
        cfg,
        "file_put",
        {
            "remote_path": args.remote_path,
            "is_archive": is_archive,
            "chmod": args.chmod,
            "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
        },
        timeout=args.timeout,
    )
    print(f"Uploaded {local_path} -> {res['remote_path']} ({res['bytes']} bytes, archive={res['is_archive']})")


def cmd_get(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    res = send_rpc(
        cfg,
        "file_get",
        {"remote_path": args.remote_path, "excludes": args.exclude or []},
        timeout=args.timeout,
    )
    raw_bytes = base64.b64decode(res["content_b64"])
    local_path = os.path.expanduser(args.local_path)

    if res.get("is_archive"):
        os.makedirs(local_path, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            abs_dest = os.path.abspath(local_path)
            for member in tf.getmembers():
                member_dest = os.path.abspath(os.path.join(abs_dest, member.name))
                if not (member_dest == abs_dest or member_dest.startswith(abs_dest + os.sep)):
                    raise ValueError(f"Unsafe tar path: {member.name}")
            tf.extractall(path=abs_dest)
    else:
        parent = os.path.dirname(os.path.abspath(local_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(local_path, "wb") as f:
            f.write(raw_bytes)
    print(f"Downloaded {args.remote_path} -> {local_path} ({len(raw_bytes)} bytes, archive={res.get('is_archive')})")


def cmd_gc(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    client = build_client(cfg)
    assets = client.list_release_assets()
    cutoff = time.time() - args.days * 86400
    deleted = 0
    for a in assets:
        created_str = a.get("created_at", "")
        try:
            dt = datetime.strptime(created_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            created_ts = dt.timestamp()
        except Exception:
            created_ts = 0
        if args.days <= 0 or created_ts < cutoff:
            client.delete_release_asset(int(a["id"]))
            deleted += 1
    print(f"GC complete: deleted {deleted} release asset(s) (total scanned: {len(assets)}).")


# --- Local Cluster Helpers (NPU/GPU SSH Fan-Out via Thin Agent) ---

def _load_nodes(nodes_path: str, selector: str) -> List[Dict[str, Any]]:
    if not os.path.isfile(nodes_path):
        raise SystemExit(f"Nodes file not found: {nodes_path}. Copy examples/nodes.example.json -> nodes.json")
    with open(nodes_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    nodes = data.get("nodes", data) if isinstance(data, dict) else data
    if selector == "all":
        return nodes
    selected: List[Dict[str, Any]] = []
    tokens = [t.strip() for t in selector.split(",") if t.strip()]
    for tok in tokens:
        if "-" in tok and tok.replace("-", "").isdigit():
            lo, hi = [int(x) for x in tok.split("-", 1)]
            for idx in range(lo, hi + 1):
                if 0 <= idx < len(nodes):
                    selected.append(nodes[idx])
        elif tok.isdigit():
            idx = int(tok)
            if 0 <= idx < len(nodes):
                selected.append(nodes[idx])
        else:
            for n in nodes:
                if n.get("name") == tok or n.get("host") == tok:
                    selected.append(n)
    return selected


def _build_parallel_ssh_script(nodes: List[Dict[str, Any]], remote_cmd: str) -> str:
    lines = ["set -u", 'tmpdir=$(mktemp -d)', 'trap "rm -rf $tmpdir" EXIT', "pids=()"]
    for i, node in enumerate(nodes):
        name = node.get("name", f"node-{i}")
        host = node["host"]
        user = node.get("user")
        port = node.get("port", 22)
        target = f"{user}@{host}" if user else host
        extra = node.get("ssh_opts", "-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10")
        ssh_cmd = f"ssh -n -p {port} {extra} {shlex.quote(target)} {shlex.quote(remote_cmd)}"
        lines.append(
            f'({{ echo "===== [{name} ({host})] ====="; {ssh_cmd} 2>&1; }} > "$tmpdir/{i}.out") & pids+=($!)'
        )
    lines.append('rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done')
    lines.append('for f in "$tmpdir"/*.out; do cat "$f"; done; exit $rc')
    return "\n".join(lines)


def cmd_npu(args: argparse.Namespace) -> None:
    cfg = load_config(args.config)
    nodes = _load_nodes(args.nodes_file, args.nodes)
    if not nodes:
        raise SystemExit(f"No nodes matched selector '{args.nodes}'")

    if args.npu_cmd == "smi":
        script = _build_parallel_ssh_script(nodes, "npu-smi info 2>/dev/null || nvidia-smi 2>/dev/null || hostname")
    elif args.npu_cmd == "run":
        script = _build_parallel_ssh_script(nodes, args.command)
    elif args.npu_cmd == "stop":
        if args.job_id:
            try:
                send_rpc(cfg, "job_stop", {"job_id": args.job_id})
            except Exception as e:
                print(f"[warn] job_stop {args.job_id}: {e}", file=sys.stderr)
        if not args.kill_pattern:
            print(f"Stopped job {args.job_id} on jump host.")
            return
        pat = args.kill_pattern
        bracketed = f"[{pat[0]}]{pat[1:]}" if pat else pat
        script = _build_parallel_ssh_script(nodes, f"pkill -f {shlex.quote(bracketed)} || true; echo stopped")
    else:
        raise SystemExit(f"Unknown npu subcommand: {args.npu_cmd}")

    res = send_rpc(cfg, "exec", {"command": script, "timeout": args.timeout}, timeout=args.timeout + 30)
    if res.get("stdout"):
        sys.stdout.write(res["stdout"])
    if res.get("stderr"):
        sys.stderr.write(res["stderr"])
    sys.exit(int(res.get("returncode", 0)))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="gh-jump-bridge local controller (jumpctl.py)")
    p.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Path to local config.json")
    p.add_argument("--nodes-file", default=DEFAULT_NODES_PATH, help="Path to local nodes.json")
    p.add_argument("--timeout", type=float, default=90.0, help="RPC wait timeout in seconds")

    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("init", help="Initialize local config.json and generate HMAC secret")
    sp.add_argument("--repo", required=True, help="Private GitHub repo (<owner>/<repo>)")
    sp.add_argument("--allowed-user", required=True, help="GitHub username allowed to issue commands")
    sp.add_argument("--agent-id", default="jump-01", help="Agent identifier")
    sp.add_argument("--token", default="", help="Optional Fine-Grained PAT (else uses gh CLI)")
    sp.add_argument("--hmac-secret", default="", help="Optional pre-generated 64-hex HMAC secret")
    sp.add_argument("--api-base", default="https://api.github.com", help="GitHub API base URL")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("ping", help="Ping the remote jump_agent")
    sp.set_defaults(func=cmd_ping)

    sp = sub.add_parser("exec", help="Execute a short shell command (<60s) on the jump host")
    sp.add_argument("command", help="Shell command string")
    sp.add_argument("--cwd", default=None, help="Working directory on jump host")
    sp.add_argument("--cmd-timeout", type=int, default=60, help="Remote execution timeout (seconds)")
    sp.set_defaults(func=cmd_exec)

    sp = sub.add_parser("sh", help="Interactive remote shell over gh-jump-bridge")
    sp.add_argument("--cwd", default=None, help="Initial working directory")
    sp.set_defaults(func=cmd_sh)

    sp = sub.add_parser("job", help="Manage detached background jobs on the jump host")
    jsub = sp.add_subparsers(dest="job_cmd", required=True)

    j_start = jsub.add_parser("start", help="Start a detached background job")
    j_start.add_argument("command", help="Command to execute in background")
    j_start.add_argument("--name", default=None, help="Human-readable job name")
    j_start.add_argument("--cwd", default=None, help="Working directory")
    j_start.set_defaults(func=cmd_job)

    j_ls = jsub.add_parser("ls", help="List background jobs")
    j_ls.add_argument("--limit", type=int, default=50)
    j_ls.set_defaults(func=cmd_job)

    j_st = jsub.add_parser("status", help="Show job status and optional log tail")
    j_st.add_argument("job_id")
    j_st.add_argument("--tail", type=int, default=0)
    j_st.set_defaults(func=cmd_job)

    j_log = jsub.add_parser("logs", help="Read/grep/follow job or remote file logs")
    j_log.add_argument("job_id", nargs="?", default=None)
    j_log.add_argument("--path", default=None, help="Arbitrary remote log file path")
    j_log.add_argument("--tail", type=int, default=100)
    j_log.add_argument("--grep", default=None, help="Regex filter")
    j_log.add_argument("-i", "--ignore-case", action="store_true")
    j_log.add_argument("--follow", action="store_true")
    j_log.add_argument("--interval", type=float, default=3.0)
    j_log.set_defaults(func=cmd_job)

    j_stop = jsub.add_parser("stop", help="Stop a detached background job by PGID")
    j_stop.add_argument("job_id")
    j_stop.add_argument("--signal", default="TERM")
    j_stop.set_defaults(func=cmd_job)

    sp = sub.add_parser("put", help="Upload a local file or directory to the jump host")
    sp.add_argument("local_path")
    sp.add_argument("remote_path")
    sp.add_argument("--chmod", default=None, help="Octal file mode (e.g. 0755)")
    sp.add_argument("--exclude", action="append", default=[], help="Glob patterns to exclude")
    sp.set_defaults(func=cmd_put)

    sp = sub.add_parser("get", help="Download a remote file or directory from the jump host")
    sp.add_argument("remote_path")
    sp.add_argument("local_path")
    sp.add_argument("--exclude", action="append", default=[], help="Glob patterns to exclude")
    sp.set_defaults(func=cmd_get)

    sp = sub.add_parser("gc", help="Delete old temporary GitHub Release Assets")
    sp.add_argument("--days", type=float, default=7.0, help="Delete assets older than N days (0=all)")
    sp.set_defaults(func=cmd_gc)

    sp = sub.add_parser("npu", help="Parallel SSH helpers across backend NPU/GPU nodes")
    nsub = sp.add_subparsers(dest="npu_cmd", required=True)

    n_smi = nsub.add_parser("smi", help="Run npu-smi / nvidia-smi across nodes")
    n_smi.add_argument("--nodes", default="all")
    n_smi.set_defaults(func=cmd_npu)

    n_run = nsub.add_parser("run", help="Run a shell command across nodes in parallel")
    n_run.add_argument("command")
    n_run.add_argument("--nodes", default="all")
    n_run.set_defaults(func=cmd_npu)

    n_stop = nsub.add_parser("stop", help="Stop a job on jump host and kill matching processes on nodes")
    n_stop.add_argument("job_id", nargs="?", default=None)
    n_stop.add_argument("--nodes", default="all")
    n_stop.add_argument("--kill-pattern", default=None)
    n_stop.set_defaults(func=cmd_npu)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
