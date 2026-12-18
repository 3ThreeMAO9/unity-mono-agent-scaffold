"""Three-layer scaffold supervisor: OwnedHost Game Service (:8764/:18764) + Policy Service (:8765)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import queue
import secrets
import signal
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.request

from . import lab_logging, policy_api, private_store as store
from .policies import compact_player_view_v2 as v2

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "local/service-stack"
ACTIVE_FILE = LOCAL / "active.json"


def _pid_alive(pid: Any) -> bool:
    if type(pid) is not int or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def effective_reasoning_effort(args: argparse.Namespace) -> str:
    if getattr(args, "llm_reasoning_effort", None) is not None:
        return args.llm_reasoning_effort
    if args.policy in policy_api.REASONING_EFFORT_POLICIES:
        default_model = "o4-mini" if args.policy in (policy_api.WARRIOR_V7_POLICY, policy_api.WARRIOR_V8_POLICY, "arena_play") else v2.DEFAULT_MODEL
        return v2.default_reasoning_effort_for_model(args.llm_model or default_model)
    return "none"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Start OwnedHost Game Service + Policy Service.")
    p_start.add_argument("--host", default="127.0.0.1")
    p_start.add_argument("--game-port", type=int, default=8764)
    p_start.add_argument("--read-port", type=int, default=18764)
    p_start.add_argument("--policy-port", type=int, default=8765)
    p_start.add_argument("--default-policy", "--policy", dest="policy", choices=policy_api.POLICY_NAMES,
                         default=policy_api.DEFAULT_POLICY_BACKEND)
    p_start.add_argument("--seed", type=int, default=None)
    p_start.add_argument("--llm-endpoint", default=None)
    p_start.add_argument("--llm-model", default=None)
    p_start.add_argument("--llm-reasoning-effort", choices=policy_api.LLM_REASONING_EFFORTS, default=None)
    p_start.add_argument("--llm-max-output-tokens", type=int, default=None)
    p_start.add_argument("--llm-timeout-ms", type=int, default=None)
    policy_api.add_dual_model_args(p_start)
    lab_logging.add_log_level_arg(p_start)

    sub.add_parser("status", help="Show active three-layer service stack status.")

    p_pre = sub.add_parser("preflight", help="Validate build manifest and selected policy identity without starting services.")
    p_pre.add_argument("--default-policy", "--policy", dest="policy", choices=policy_api.POLICY_NAMES,
                       default=policy_api.DEFAULT_POLICY_BACKEND)

    p_demo = sub.add_parser("run-demo", help="Run one complete synthetic match across Policy Service + Game Service + OwnedHost.")
    p_demo.add_argument("--policy", choices=policy_api.POLICY_NAMES, default="random")
    return parser


class _ChildProc:
    def __init__(self, name: str, cmd: list[str], log_dir: Path) -> None:
        self.name = name
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.q: queue.Queue[str | None] = queue.Queue()
        self.log_path = log_dir / f"{name}.stdout.log"
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        with self.log_path.open("a", encoding="utf-8") as f:
            for line in self.proc.stdout:
                f.write(line)
                f.flush()
                self.q.put(line.strip())
        self.q.put(None)

    def wait_listening(self, timeout_s: float = 30.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"{self.name} exited prematurely ({self.proc.returncode}): {err[:600]}")
            try:
                line = self.q.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is None:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict) and obj.get("status") == "listening":
                return obj
        raise TimeoutError(f"{self.name} did not report listening within {timeout_s}s.")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2.0)


def _http_json(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {}, method=method)
    with urllib.request.urlopen(req, timeout=30.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "status":
        if not ACTIVE_FILE.is_file():
            print(json.dumps({"status": "stopped"}))
            return 0
        info = store.read(ACTIVE_FILE)
        info["alive"] = _pid_alive(info.get("stack_pid"))
        print(json.dumps(info, indent=2))
        return 0

    if args.command == "preflight":
        from .bridge.session import ensure_verified_manifest
        from . import decision_protocol_v2 as wire
        try:
            manifest = ensure_verified_manifest()
        except (FileNotFoundError, OSError) as error:
            print(json.dumps({
                "status": "preflight_unavailable",
                "reason": "native_bridge_platform_boundary",
                "message": str(error),
            }, ensure_ascii=False, indent=2))
            return 2
        pol, _ = policy_api.resolve_policy(args.policy, llm_reasoning_effort=effective_reasoning_effort(args))
        print(json.dumps({
            "status": "preflight_ok",
            "bridge_demo_mvid": manifest["outputs"]["demo"]["assembly_mvid"],
            "policy_marker": pol.descriptor().service_marker(wire.fingerprint()),
        }, indent=2))
        return 0

    if args.command == "run-demo":
        info = store.read(ACTIVE_FILE)
        pol_url = f"{info['policy_url']}/v1/policies/{args.policy}"
        res = _http_json("POST", f"{info['game_url']}/v1/run_demo_match", {"policy_url": pol_url})
        print(json.dumps(res, indent=2))
        return 0

    run_dir = store.private_directory(LOCAL / f"run-{int(time.time())}-{secrets.token_hex(4)}")
    pol_cmd = [
        sys.executable, "-m", "mono_gameplay.policy_service",
        "--host", args.host, "--port", str(args.policy_port),
        "--default-policy", args.policy,
        "--records", str(run_dir / "policy"),
        "--log-level", args.log_level or "info",
    ]
    if args.seed is not None:
        pol_cmd.extend(["--seed", str(args.seed)])
    if args.llm_endpoint:
        pol_cmd.extend(["--llm-endpoint", args.llm_endpoint])
    if args.llm_model:
        pol_cmd.extend(["--llm-model", args.llm_model])
    eff = effective_reasoning_effort(args)
    if eff != "none" or args.llm_reasoning_effort is not None:
        pol_cmd.extend(["--llm-reasoning-effort", eff])

    game_cmd = [
        sys.executable, "-m", "mono_gameplay.game_service",
        "--host", args.host, "--port", str(args.game_port),
        "--latest-state-port", str(args.read_port),
        "--log-level", args.log_level or "info",
    ]

    pol_child = _ChildProc("policy_service", pol_cmd, run_dir)
    game_child: _ChildProc | None = None
    stopping = False

    def _on_sig(*_: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _on_sig)
    signal.signal(signal.SIGTERM, _on_sig)
    try:
        pol_info = pol_child.wait_listening(timeout_s=20.0)
        game_child = _ChildProc("game_service", game_cmd, run_dir)
        game_info = game_child.wait_listening(timeout_s=45.0)
        active = {
            "status": "running",
            "stack_pid": os.getpid(),
            "run_dir": str(run_dir.relative_to(ROOT)),
            "policy_url": f"http://{args.host}:{pol_info['port']}",
            "game_url": game_info["url"],
            "read_url": game_info["read_url"],
            "owned_host_target": game_info["owned_host_target"],
        }
        if ACTIVE_FILE.exists():
            ACTIVE_FILE.unlink()
        store.write(ACTIVE_FILE, active)
        print(json.dumps(active), flush=True)
        while not stopping and pol_child.proc.poll() is None and game_child.proc.poll() is None:
            time.sleep(0.2)
    finally:
        if game_child is not None:
            game_child.stop()
        pol_child.stop()
        ACTIVE_FILE.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
