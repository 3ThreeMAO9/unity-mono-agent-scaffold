"""Zero-recompile reflection probe and loopback /v1/read auto-router."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from mono_probe.process import ProbeError
from . import builder
from .runtime import BridgeRuntime, OwnedHostProcess, ReadSpec, op_quiescent

ROOT = builder.ROOT
GAME_SERVICE_ACTIVE = ROOT / "local/game-service/active.json"


def _pid_alive(pid: Any) -> bool:
    if type(pid) is not int or pid <= 0:
        return False
    if sys.platform == "win32":
        # os.kill(pid, 0) is NOT a liveness probe on Windows: CPython maps it
        # to TerminateProcess(pid, 0) and would kill the service. Use the
        # Win32 process APIs instead.
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def discover_active_read_url(active_file: Path = GAME_SERVICE_ACTIVE) -> str | None:
    if not active_file.is_file() or active_file.is_symlink():
        return None
    try:
        info = json.loads(active_file.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not _pid_alive(info.get("game_service_pid")):
        return None
    if isinstance(info.get("read_url"), str) and info["read_url"].startswith("http://127.0.0.1:"):
        return info["read_url"]
    return None


def _http_post_read(url: str, payload: dict[str, Any], timeout_s: float = 5.0) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ProbeError("probe_non_loopback_url", f"Refusing non-loopback probe URL: {url}")
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return json.loads(resp.read(1_048_576).decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw_err = err.read(65_536).decode("utf-8", errors="replace")
        try:
            body = json.loads(raw_err)
            raise ProbeError(body.get("error") or f"http_{err.code}", body.get("message") or raw_err) from err
        except json.JSONDecodeError:
            raise ProbeError(f"http_{err.code}", raw_err) from err


def query_read_channel(
    channel: str,
    args: dict[str, Any] | None = None,
    *,
    optional_roots: tuple[str, ...] = ("GameState",),
    runtime: BridgeRuntime | None = None,
    host: OwnedHostProcess | None = None,
    active_file: Path = GAME_SERVICE_ACTIVE,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    if runtime is not None:
        res = runtime.execute_read(
            ReadSpec(channel=channel, request_id=secrets.token_hex(16), args=args or {}, optional_roots=optional_roots),
            host=host,
            timeout_s=timeout_s,
        )
        if not op_quiescent(res):
            raise ProbeError("probe_not_quiescent", f"Probe {channel} not quiescent.")
        bridge = res["bridge"]
        if bridge.get("status") != "captured":
            raise ProbeError(bridge.get("reason") or "probe_incomplete", f"Probe {channel} incomplete: {bridge.get('reason')}")
        return {"route": "direct_runtime", "snapshot": bridge["snapshot"], "receipt": res}

    read_url = discover_active_read_url(active_file)
    if read_url is not None:
        resp = _http_post_read(
            read_url,
            {"channel": channel, "args": args or {}, "optional_roots": list(optional_roots)},
            timeout_s=timeout_s,
        )
        return {"route": "game_service_http", "snapshot": resp["snapshot"], "receipt": resp.get("receipt")}

    raise ProbeError("game_service_not_running", "Start `python -m mono_gameplay.service_stack start` or pass an OwnedHostProcess runtime.")


def status(**kwargs: Any) -> dict[str, Any]:
    return query_read_channel("read.reflect_probe", {"mode": "scene_summary"}, **kwargs)


def dump_type(type_name: str, **kwargs: Any) -> dict[str, Any]:
    return query_read_channel("read.reflect_probe", {"mode": "dump_type", "type_name": type_name}, **kwargs)


def eval_path(expr: str, **kwargs: Any) -> dict[str, Any]:
    parts = expr.split(".", 1)
    type_name = parts[0]
    path = parts[1] if len(parts) > 1 else ""
    return query_read_channel("read.reflect_probe", {"mode": "eval_path", "type_name": type_name, "path": path}, **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p_dump = sub.add_parser("dump")
    p_dump.add_argument("type_name")
    p_path = sub.add_parser("path")
    p_path.add_argument("expr")
    args = parser.parse_args(argv)
    if args.cmd == "status":
        out = status()
    elif args.cmd == "dump":
        out = dump_type(args.type_name)
    else:
        out = eval_path(args.expr)
    print(json.dumps(out["snapshot"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
