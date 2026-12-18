"""Single-load ResidentRuntime (restricted to OwnedHostProcess via mandatory 64-hex nonce)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import threading
import time
from typing import Any

from mono_demo import tooling as demo_tooling
from mono_probe.probe import cancellation_window, describe_error, process_alive
from mono_probe.process import Identity, MacProcesses, ProbeError
from mono_probe.target_lock import TargetProcessLease, assert_owned_host_nonce
from . import builder

ENGINE_MONO_EXPORTS: tuple[str, ...] = (
    "mono_method_get_token", "mono_method_get_class", "mono_class_get_type_token", "mono_class_get_image",
    "mono_image_get_name", "mono_image_get_guid", "mono_domain_get", "mono_domain_get_id", "mono_domain_assembly_open",
    "mono_assembly_get_image", "mono_class_from_name", "mono_class_get_method_from_name", "mono_runtime_invoke",
    "mono_string_new", "mono_string_to_utf8", "mono_free",
    "mono_gchandle_new_v2", "mono_gchandle_get_target_v2", "mono_gchandle_free_v2", "mono_error_ok",
    "mono_image_loaded", "mono_unity_class_try_get_vtable", "mono_class_get_field", "mono_field_get_parent",
    "mono_field_get_flags", "mono_field_get_type", "mono_type_get_type", "mono_field_static_get_value",
    "mono_field_get_value",
)


def cleanup_confirmed(cleanup: dict[str, Any] | None) -> bool:
    if not isinstance(cleanup, dict):
        return False
    if cleanup.get("mode") == "bridge_v3_resident":
        return (
            cleanup.get("active") == 0
            and cleanup.get("inflight") == 0
            and cleanup.get("in_bridge") == 0
            and cleanup.get("handles_balanced") is True
            and not cleanup.get("detached")
        )
    if cleanup.get("resident_active") is True:
        return not cleanup.get("errors", []) and not cleanup.get("detached")
    hooks = cleanup.get("native_hooks") or {}
    native = hooks.get("native") or {}
    closed = cleanup.get("bridge_close") or {}
    bridge = closed.get("bridge")
    inert = (closed.get("not_loaded") is True and closed.get("no_owned_delegate") is True) or (
        bridge is not None
        and bridge.get("closed") is True
        and bridge.get("context_released") is True
        and bridge.get("roots_released") is True
        and bridge.get("late_delegate_inert") is True
    )
    return (
        cleanup.get("agent_unload") == "completed"
        and cleanup.get("session_detach") == "completed"
        and cleanup.get("message_handler_removed") is True
        and hooks.get("detached") is True
        and hooks.get("listeners") == 2
        and native.get("active") == 0
        and native.get("inflight") == 0
        and native.get("handles") == native.get("freed")
        and inert
        and not cleanup.get("errors", [])
    )


@dataclass(frozen=True)
class ReadSpec:
    channel: str
    request_id: str
    args: dict[str, Any] | None = None
    required_roots: tuple[str, ...] = ("SceneMgr",)
    optional_roots: tuple[str, ...] = ()
    result_limit: int = 524_288


@dataclass(frozen=True)
class CommandSpec:
    channel: str
    operation: int
    request_id: str
    args: dict[str, Any] | None = None
    ttl_ms: int = 1500
    expected_version: int = 0
    required_roots: tuple[str, ...] = ("SceneMgr",)
    optional_roots: tuple[str, ...] = ()
    result_limit: int = 65_536


def op_quiescent(receipt: dict[str, Any]) -> bool:
    return op_quiescence_failure(receipt) is None


def op_quiescence_failure(receipt: dict[str, Any]) -> str | None:
    if type(receipt) is not dict or receipt.get("ready") is not True:
        return "receipt_not_ready"
    if receipt.get("error_code") != 0:
        return f"native_error={receipt.get('error_code')}"
    if receipt.get("bridge") is None:
        return "missing_bridge_result"
    op_stats = receipt.get("op_stats") or {}
    engine = receipt.get("engine") or {}
    alloc = op_stats.get("handles_allocated")
    if type(alloc) is not int or alloc < 0 or alloc != op_stats.get("handles_freed"):
        return "operation_handles_unbalanced"
    if engine.get("in_bridge") != 0:
        return "engine_in_bridge"
    if engine.get("dispatch_validated") is not True:
        return "dispatch_not_validated"
    loads = engine.get("lifetime_loads")
    if type(loads) is not int or loads not in (0, 1):
        return f"unexpected_lifetime_loads={loads}"
    lifetime_handles = engine.get("lifetime_handles")
    if type(lifetime_handles) is not int or lifetime_handles != engine.get("lifetime_freed"):
        return "lifetime_handles_unbalanced"
    if engine.get("seam_failure_flags") != 0:
        return f"seam_failure_flags={engine.get('seam_failure_flags')}"
    return None


def _resolve_root_tuples(profile: dict[str, Any], names: tuple[str, ...]) -> list[list[Any]]:
    tokens = profile["tokens"]
    resolved: list[list[Any]] = []
    for cls_name in names:
        field_key = f"{cls_name}.s_instance"
        if cls_name not in tokens or field_key not in tokens:
            raise ProbeError("bridge_root_undeclared", f"Undeclared static root {field_key!r} in Profile.")
        resolved.append([cls_name, tokens[cls_name], tokens[field_key]])
    return resolved


def build_engine_script_source(
    target: Identity,
    flavor_output: dict[str, Any],
    *,
    runtime_path: str,
    owner_nonce: str,
) -> str:
    verified_nonce = assert_owned_host_nonce(owner_nonce)
    bridge_abs = builder.resolve_manifest_artifact(
        flavor_output["bridge_relpath"],
        flavor_output["bridge_sha256"],
    )
    prof = flavor_output["profile"]
    seam = prof["seam"]

    defines = [
        f'#define BRIDGE_SEAM_ASSEMBLY {json.dumps(seam["assembly"])}',
        f'#define BRIDGE_SEAM_MVID {json.dumps(seam["mvid"])}',
        f'#define BRIDGE_SEAM_TYPE_TOKEN 0x{seam["type_token"]:08X}u',
        f'#define BRIDGE_SEAM_METHOD_TOKEN 0x{seam["method_token"]:08X}u',
        f'#define BRIDGE_GAME_ASSEMBLY {json.dumps(prof["game"]["name"])}',
        f'#define BRIDGE_GAME_MVID {json.dumps(prof["game"]["mvid"])}',
        f'#define BRIDGE_ASSEMBLY_PATH {json.dumps(str(bridge_abs))}',
        f'#define BRIDGE_ASSEMBLY_NAME {json.dumps(flavor_output["assembly_name"])}',
        f'#define BRIDGE_ASSEMBLY_MVID {json.dumps(flavor_output["assembly_mvid"])}',
        f'#define BRIDGE_TYPE_TOKEN 0x{flavor_output["bridge_type_token"]:08X}u',
        f'#define BRIDGE_DISPATCH_TOKEN 0x{flavor_output["dispatch_method_token"]:08X}u',
    ]

    is_windows = sys.platform == "win32"
    exports = list(ENGINE_MONO_EXPORTS)
    c_source = (builder.NATIVE_DIR / "resident_engine.c").read_text(encoding="utf-8")
    js_name = "resident_agent.js"
    if is_windows:
        # Official Mono lacks Unity's private vtable accessor and the *_v2 GC
        # handle API. Map to the public equivalents and inject shims that
        # reproduce Unity's pointer-typed handle semantics on uint32 handles.
        rename = {
            "mono_unity_class_try_get_vtable": "mono_class_vtable",
            "mono_gchandle_new_v2": "mono_gchandle_new",
            "mono_gchandle_get_target_v2": "mono_gchandle_get_target",
            "mono_gchandle_free_v2": "mono_gchandle_free",
        }
        exports = [rename.get(e, e) for e in exports]
        for old, new in rename.items():
            c_source = c_source.replace(old, new)
        # Replace the extern declarations (official API returns uint32) with
        # pointer-typed shims so the rest of the CModule code is unchanged.
        shim = (
            "extern guint32 mono_gchandle_new(gpointer obj, gboolean pinned);\n"
            "extern gpointer mono_gchandle_get_target(guint32 gchandle);\n"
            "extern void mono_gchandle_free(guint32 gchandle);\n"
            "static gpointer wb_new_handle(gpointer obj, gboolean pinned) {\n"
            "  return (gpointer)(guintptr)mono_gchandle_new(obj, pinned);\n}\n"
            "static gpointer wb_get_handle_target(gpointer h) {\n"
            "  return mono_gchandle_get_target((guint32)(guintptr)h);\n}\n"
            "static void wb_free_handle(gpointer h) {\n"
            "  mono_gchandle_free((guint32)(guintptr)h);\n}\n"
        )
        c_source = c_source.replace(
            "extern gpointer mono_gchandle_new(gpointer obj, gboolean pinned);\n"
            "extern gpointer mono_gchandle_get_target(gpointer gchandle);\n"
            "extern void mono_gchandle_free(gpointer gchandle);\n",
            shim + "#define mono_gchandle_new wb_new_handle\n"
            "#define mono_gchandle_get_target wb_get_handle_target\n"
            "#define mono_gchandle_free wb_free_handle\n",
        )
        # Windows x64 inserts __chkstk for stack frames > 4KB and the tcc-based
        # CModule has no such import. Keep the small locals on the stack and
        # move the 16KB args_json copy into a writable JS-allocated buffer
        # passed as the `engine_scratch` data import. (CModule statics must NOT
        # be used: Frida maps the module's data pages PAGE_EXECUTE_READ, so
        # writing to a static faults and hangs the intercepted thread.)
        c_source = c_source.replace(
            "#define MAX_OPT_ROOTS 4",
            "#define MAX_OPT_ROOTS 4\nextern char engine_scratch[MAX_ARGS_BYTES];",
            1,
        )
        c_source = c_source.replace(
            "char local_channel[64], local_req[40], local_args[MAX_ARGS_BYTES];",
            "char local_channel[64], local_req[40];",
        )
        c_source = c_source.replace(
            "memcpy(local_args, read_mailbox.args_json, sizeof(local_args));",
            "memcpy(engine_scratch, read_mailbox.args_json, MAX_ARGS_BYTES);",
        )
        c_source = c_source.replace(
            "memcpy(local_args, command_mailbox.args_json, sizeof(local_args));",
            "memcpy(engine_scratch, command_mailbox.args_json, MAX_ARGS_BYTES);",
        )
        c_source = c_source.replace(
            "mono_string_new(domain, local_args)",
            "mono_string_new(domain, engine_scratch)",
        )
        js_name = "resident_agent_win.js"
    config = {
        "pid": target.pid,
        "executable": target.executable,
        "ownerNonce": verified_nonce,
        "runtimePath": runtime_path,
        "exports": exports,
        "headerDefines": "\n".join(defines),
        "cSource": c_source,
    }
    if is_windows:
        # Pass the real owned-host main thread id so the Frida agent can
        # reproduce pthread_main_np() semantics accurately.
        from mono_probe.process import WindowsProcesses
        config["mainThreadId"] = WindowsProcesses().main_thread_id(target.pid)
    js_body = (builder.NATIVE_DIR / js_name).read_text(encoding="utf-8")
    return "const ENGINE_CONFIG = " + json.dumps(config, separators=(",", ":")) + ";\n" + js_body


class BridgeRuntime:
    """Single-attach, zero-child-script resident runtime strictly bound to an OwnedHostProcess."""

    def __init__(
        self,
        target: Identity,
        *,
        owner_nonce: str,
        manifest: dict[str, Any] | None = None,
        lock_dir: Path | None = None,
    ) -> None:
        import frida

        self.owner_nonce = assert_owned_host_nonce(owner_nonce)
        self.target = target
        self._processes = MacProcesses()
        self.verify_target_alive()

        self.manifest = manifest or builder.build_all()
        self.flavor_output = self.manifest["outputs"]["demo"]
        self.profile = self.flavor_output["profile"]
        runtime_path = self.manifest["runtime"]["path"]

        self._lock = threading.RLock()
        self._read_lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self._closed = False
        self._detached = False
        self.reported_target_crash = False
        self.child_scripts_created = 0
        self.real_attach_count = 0

        self.messages: list[dict[str, Any]] = []
        self._load_error: str | None = None
        self._target_lease: TargetProcessLease | None = TargetProcessLease(target, lock_dir=lock_dir)
        self._session: Any = None
        self._script: Any = None
        try:
            script_source = build_engine_script_source(
                target,
                self.flavor_output,
                runtime_path=runtime_path,
                owner_nonce=self.owner_nonce,
            )
            with cancellation_window(frida, 8):
                dev = frida.get_local_device()
                if dev.type != "local":
                    raise ProbeError("bridge_nonlocal_device", "Only local Frida device is permitted.")
                try:
                    self._session = dev.attach(target.pid, thread_suspend_monitor=False, persist_timeout=0)
                except frida.OperationCancelledError as error:
                    raise ProbeError(
                        "bridge_attach_cancelled",
                        f"Frida attach to PID {target.pid} was cancelled before session establishment.",
                    ) from error
                self.real_attach_count = 1
                self._session.on("detached", self._on_detached)
                self._script = self._session.create_script(script_source, runtime="qjs")
                self._script.on("message", self._on_script_message)
                self._script.load()
                if self._load_error is not None:
                    raise ProbeError("bridge_script_load_failed", self._load_error)
        except BaseException:
            self.close()
            raise

    def _on_script_message(self, message: dict[str, Any], data: Any = None) -> None:
        self.messages.append(message)
        if isinstance(message, dict) and message.get("type") == "error":
            self._load_error = str(message.get("stack") or message.get("description") or message)

    def _on_detached(self, reason: Any = None, crash: Any = None) -> None:
        with self._lock:
            self._detached = True
            if reason == "process-terminated" and getattr(crash, "pid", None) == self.target.pid:
                self.reported_target_crash = True

    def verify_target_alive(self) -> None:
        if self.target.uid != os.geteuid() or self._processes.read(self.target.pid) != self.target:
            raise ProbeError("bridge_owned_target_changed", "Owned fixture host identity changed.")

    def _rpc(self, method: str, *args: Any, timeout_s: float = 4.0, exact_timeout: bool = False) -> Any:
        import frida

        with self._lock:
            if self._closed or self._detached or self._script is None:
                raise ProbeError("bridge_runtime_closed", "BridgeRuntime is closed or detached.")
            fn = getattr(self._script.exports_sync, method)
        with cancellation_window(frida, timeout_s if exact_timeout else max(1, int(timeout_s) + 1)):
            return fn(*args)

    def engine_stats(self) -> dict[str, Any]:
        return self._rpc("engine_stats")

    def execute_read(
        self,
        spec: ReadSpec,
        *,
        host: "OwnedHostProcess | None" = None,
        timeout_s: float = 4.0,
    ) -> dict[str, Any]:
        if not spec.channel.startswith("read."):
            raise ProbeError("bridge_invalid_read_channel", f"ReadSpec channel must start with 'read.': {spec.channel}")
        deadline = time.monotonic() + timeout_s
        self.verify_target_alive()
        payload = {
            "channel": spec.channel,
            "request_id": spec.request_id,
            "args_json": json.dumps(spec.args or {}, separators=(",", ":"), sort_keys=True),
            "result_limit": spec.result_limit,
            "required_roots": _resolve_root_tuples(self.profile, spec.required_roots),
            "optional_roots": _resolve_root_tuples(self.profile, spec.optional_roots),
        }
        remaining = max(0.0, deadline - time.monotonic())
        if not self._read_lock.acquire(timeout=remaining):
            raise ProbeError("bridge_read_busy", f"Read channel {spec.channel} could not acquire the mailbox before its deadline.")
        try:
            submitted = self._rpc("submit_read", payload, timeout_s=deadline - time.monotonic(), exact_timeout=True)
            if not submitted.get("submitted"):
                raise ProbeError("bridge_read_busy", "Read mailbox did not accept submission.")
            expected_gen = int(submitted["expected_generation"])
            while time.monotonic() < deadline:
                if host is not None:
                    host.pump_tick()
                polled = self._rpc("poll_read", expected_gen, timeout_s=deadline - time.monotonic(), exact_timeout=True)
                if time.monotonic() >= deadline:
                    break
                if polled.get("ready") is True:
                    bridge = polled.get("bridge")
                    if bridge is not None and (bridge.get("request_id"), bridge.get("channel")) != (spec.request_id, spec.channel):
                        raise ProbeError("bridge_read_mismatch", f"Read channel {spec.channel} returned a different request.")
                    alive, _ = process_alive(self._processes, self.target)
                    polled["original_process_alive"] = alive
                    return polled
                time.sleep(max(0.0, min(0.005, deadline - time.monotonic())))
            raise ProbeError("bridge_read_timeout", f"Read channel {spec.channel} timed out waiting for ExecuteTasks seam.")
        finally:
            self._read_lock.release()

    def submit_read_async(self, spec: ReadSpec) -> int:
        payload = {
            "channel": spec.channel,
            "request_id": spec.request_id,
            "args_json": json.dumps(spec.args or {}, separators=(",", ":"), sort_keys=True),
            "result_limit": spec.result_limit,
            "required_roots": _resolve_root_tuples(self.profile, spec.required_roots),
            "optional_roots": _resolve_root_tuples(self.profile, spec.optional_roots),
        }
        submitted = self._rpc("submit_read", payload)
        if not submitted.get("submitted"):
            raise ProbeError("bridge_read_busy", "Read mailbox busy.")
        return int(submitted["expected_generation"])

    def poll_read_generation(self, expected_gen: int) -> dict[str, Any]:
        return self._rpc("poll_read", expected_gen)

    def submit_command_async(self, spec: CommandSpec) -> int:
        payload = {
            "channel": spec.channel,
            "operation": spec.operation,
            "request_id": spec.request_id,
            "args_json": json.dumps(spec.args or {}, separators=(",", ":"), sort_keys=True),
            "ttl_ms": spec.ttl_ms,
            "expected_version": spec.expected_version,
            "result_limit": spec.result_limit,
            "required_roots": _resolve_root_tuples(self.profile, spec.required_roots),
            "optional_roots": _resolve_root_tuples(self.profile, spec.optional_roots),
        }
        submitted = self._rpc("submit_command", payload)
        if not submitted.get("submitted"):
            raise ProbeError("bridge_command_busy", "Command mailbox busy.")
        return int(submitted["expected_generation"])

    def poll_command_generation(self, expected_gen: int) -> dict[str, Any]:
        return self._rpc("poll_command", expected_gen)

    def execute_command(
        self,
        spec: CommandSpec,
        *,
        host: "OwnedHostProcess | None" = None,
        timeout_s: float = 4.0,
    ) -> dict[str, Any]:
        if spec.channel.startswith("read."):
            raise ProbeError("bridge_invalid_command_channel", f"CommandSpec cannot target read.* channel: {spec.channel}")
        self.verify_target_alive()
        with self._cmd_lock:
            expected_gen = self.submit_command_async(spec)
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if host is not None:
                    host.pump_tick()
                polled = self.poll_command_generation(expected_gen)
                if polled.get("ready") is True:
                    alive, _ = process_alive(self._processes, self.target)
                    polled["original_process_alive"] = alive
                    return polled
                time.sleep(0.005)
            raise ProbeError("bridge_command_timeout", f"Command {spec.channel} op={spec.operation} timed out.")

    def status(self) -> dict[str, Any]:
        eng: dict[str, Any] = {}
        engine_error = None
        with self._lock:
            can_read = not self._closed and not self._detached and self._script is not None
        if can_read:
            try:
                eng = self.engine_stats()
            except Exception as err:
                engine_error = describe_error(err, "bridge_engine_stats")
        with self._lock:
            return {
                "is_owned_demo": True,
                "child_scripts_created": self.child_scripts_created,
                "closed": self._closed,
                "detached": self._detached,
                "engine": {} if self._closed or self._detached else eng,
                "engine_error": engine_error,
            }

    def close(self) -> dict[str, Any]:
        import frida

        with self._lock:
            if self._closed:
                return {"already_closed": True}
            self._closed = True
            script = self._script
            session = self._session
            self._script = None
            self._session = None

        errors: list[dict[str, Any]] = []
        shutdown_res: dict[str, Any] = {}
        if script is not None:
            try:
                if not self._detached:
                    with cancellation_window(frida, 3):
                        shutdown_res = script.exports_sync.shutdown_engine()
                with cancellation_window(frida, 3):
                    script.unload()
            except Exception as err:
                # On Windows, Frida may destroy the script as part of the
                # shutdown RPC; a subsequent unload then reports "script is
                # destroyed". Treat that specific case as a clean shutdown.
                msg = str(err)
                if not (sys.platform == "win32" and "destroyed" in msg.lower() and "script" in msg.lower()):
                    errors.append(describe_error(err, "bridge_script_shutdown"))
        if session is not None:
            try:
                if not self._detached:
                    with cancellation_window(frida, 2):
                        session.detach()
            except Exception as err:
                errors.append(describe_error(err, "bridge_session_detach"))
        if self._target_lease is not None:
            self._target_lease.release()
            self._target_lease = None
        return {"closed": True, "shutdown": shutdown_res, "errors": errors}


class OwnedHostProcess:
    """Lifecycle wrapper around v3-owned-host + LabFixtures.dll for synthetic Frida/Mono verification."""

    def __init__(self, manifest: dict[str, Any] | None = None) -> None:
        self.manifest = manifest or builder.build_all()
        self.nonce = secrets.token_hex(32)
        self.host_bin = builder.resolve_manifest_artifact(
            self.manifest["owned_host"]["relpath"],
            self.manifest["owned_host"]["sha256"],
        )
        self.fixtures_dll = builder.resolve_manifest_artifact(
            self.manifest["fixtures"]["relpath"],
            self.manifest["fixtures"]["sha256"],
        )
        self._proc: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self.target: Identity | None = None
        self.domain_id: int = 0

    def __enter__(self) -> "OwnedHostProcess":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def start(self) -> Identity:
        demo_tooling.prepare_mono_dirs()
        env = demo_tooling.environment()
        self._proc = subprocess.Popen(
            [
                str(self.host_bin),
                str(demo_tooling.LOCAL / "lib"),
                str(demo_tooling.LOCAL / "etc"),
                str(self.fixtures_dll),
                self.nonce,
            ],
            cwd=builder.ROOT,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert self._proc.stdout is not None

        def _pump_stdout() -> None:
            assert self._proc is not None and self._proc.stdout is not None
            try:
                for raw in self._proc.stdout:
                    self._lines.put(raw.strip())
            finally:
                self._lines.put(None)

        threading.Thread(target=_pump_stdout, daemon=True).start()
        ready = self._read_json_line(timeout_s=8.0)
        if ready.get("kind") != "ready" or ready.get("nonce") != self.nonce:
            raise ProbeError("owned_host_boot_failed", f"Unexpected owned-host greeting: {ready}")
        self.domain_id = int(ready["domain_id"])
        self.target = MacProcesses().read(self._proc.pid)
        return self.target

    def _read_json_line(self, timeout_s: float = 5.0) -> dict[str, Any]:
        try:
            line = self._lines.get(timeout=timeout_s)
        except queue.Empty as err:
            raise ProbeError("owned_host_timeout", "Timed out waiting for owned-host stdout.") from err
        if line is None:
            stderr_txt = ""
            if self._proc is not None and self._proc.stderr is not None:
                try:
                    stderr_txt = self._proc.stderr.read()
                except Exception:
                    pass
            raise ProbeError("owned_host_eof", f"Owned host exited unexpectedly: {stderr_txt[:500]}")
        return json.loads(line)

    def _send(self, command: str, expected_kind: str) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.poll() is not None:
            raise ProbeError("owned_host_not_running", "Owned host is not running.")
        self._proc.stdin.write(command + "\n")
        self._proc.stdin.flush()
        reply = self._read_json_line()
        if reply.get("kind") != expected_kind:
            raise ProbeError("owned_host_protocol", f"Expected {expected_kind!r}, got {reply}")
        return reply

    def check(self) -> None:
        if self._proc is None or self._proc.poll() is not None or self.target is None:
            raise ProbeError("owned_host_not_running", "Owned host is not running.")
        live = MacProcesses().read(self._proc.pid)
        if live != self.target:
            raise ProbeError("owned_identity_changed", "Owned host process Identity changed.")

    def pump_tick(self) -> dict[str, Any]:
        return self._send("tick", "tick_done")

    def mutate(self, mutation: str) -> dict[str, Any]:
        return self._send(f"mutate {mutation}", "mutated")

    def read_truth(self) -> dict[str, Any]:
        return self._send("truth", "truth")["data"]

    def stop(self) -> None:
        if self._proc is None:
            return
        if self._proc.poll() is None:
            try:
                if self._proc.stdin is not None:
                    self._proc.stdin.write("quit\n")
                    self._proc.stdin.flush()
                self._proc.wait(timeout=3.0)
            except Exception:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=2.0)
                except Exception:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
        for s in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
            if s is not None and not s.closed:
                try:
                    s.close()
                except OSError:
                    # Windows pipes of a terminated process can raise EINVAL on
                    # close; the handle is already invalid and cleanup is done.
                    pass
