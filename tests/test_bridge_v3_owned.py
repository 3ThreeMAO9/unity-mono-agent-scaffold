"""End-to-end real Frida + v3-owned-host + 3-layer HTTP stack integration tests."""

from __future__ import annotations

import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import threading
import unittest
import urllib.request

from mono_gameplay import game_service, game_truth, policy_service
from mono_gameplay.bridge import (
    ActionLeaseStore,
    BridgeRuntime,
    CommandSpec,
    OwnedHostProcess,
    ReadSpec,
    build_all,
    build_development_bridge,
    capture_connection,
    capture_scaffold_state,
    execute_leased_action,
    op_quiescent,
    probe,
)
from mono_probe.process import MacProcesses, ProbeError


def _http_json(method: str, url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


class BridgeV3OwnedScaffoldIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = build_all()

    def test_wrong_nonce_or_unowned_process_is_rejected_inside_frida_agent(self):
        with OwnedHostProcess(self.manifest) as host:
            wrong_nonce = "f" * 64 if host.nonce != "f" * 64 else "0" * 64
            with self.assertRaises(ProbeError) as err:
                BridgeRuntime(host.target, owner_nonce=wrong_nonce, manifest=self.manifest)
            self.assertIn("bridge_engine_nonce_mismatch", str(err.exception))

    def test_single_load_400kb_read_and_gc_handle_balance(self):
        with OwnedHostProcess(self.manifest) as host:
            rt = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=self.manifest)
            try:
                res = rt.execute_read(
                    ReadSpec("read.bridge_health", secrets.token_hex(16), args={"pad_bytes": 400_000}),
                    host=host,
                )
                self.assertTrue(op_quiescent(res))
                snap = res["bridge"]["snapshot"]
                self.assertEqual(len(snap["padding"]), 400_000)
                stats = rt.engine_stats()
                self.assertEqual(stats["lifetime_loads"], 1)
                self.assertEqual(stats["lifetime_handles"], stats["lifetime_freed"])
                self.assertEqual(rt.child_scripts_created, 0)
            finally:
                self.assertEqual(rt.close()["errors"], [])

    def test_sequential_reattach_loads_fingerprinted_development_bridge(self):
        dev_manifest = build_development_bridge()
        with OwnedHostProcess(self.manifest) as host:
            rt1 = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=self.manifest)
            try:
                conn = capture_connection(rt1, host=host)
                self.assertEqual(conn["snapshot"]["scene_raw"], 3)
                self.assertEqual(rt1.engine_stats()["bound_assembly"]["name"], "LabBridgeDemo")
            finally:
                self.assertEqual(rt1.close()["errors"], [])

            # Sequential reattach on the SAME owned host process with distinct fingerprinted assembly
            rt2 = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=dev_manifest)
            try:
                conn2 = capture_connection(rt2, host=host)
                self.assertEqual(conn2["snapshot"]["scene_raw"], 3)
                bound = rt2.engine_stats()["bound_assembly"]["name"]
                self.assertTrue(bound.startswith("LabBridgeDemoDev_"))
            finally:
                self.assertEqual(rt2.close()["errors"], [])

    def test_reflect_probe_direct_and_lock_free_http_v1_read_routing(self):
        with OwnedHostProcess(self.manifest) as host, TemporaryDirectory(dir="local") as tmp:
            tdir = Path(tmp).resolve()
            rt = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=self.manifest)
            leases = ActionLeaseStore(tdir / "control.sqlite", artifacts_dir=tdir / "leases")
            try:
                dumped = probe.dump_type("SceneMgr", runtime=rt, host=host)
                self.assertEqual(dumped["route"], "direct_runtime")
                field_names = {f["name"] for f in dumped["snapshot"]["fields"]}
                self.assertIn("m_mode", field_names)

                # Expose lock-free /v1/read HTTP gateway and verify auto-routing via active.json
                state = game_service.GameServiceState(rt, leases, host)
                read_srv = game_service.LatestStateHTTPServer(("127.0.0.1", 0), state)
                t = threading.Thread(target=read_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t.start()
                try:
                    active_file = tdir / "active.json"
                    active_file.write_text(json.dumps({
                        "game_service_pid": __import__("os").getpid(),
                        "read_url": f"http://127.0.0.1:{read_srv.server_port}/v1/read",
                    }), encoding="utf-8")
                    via_http = probe.eval_path("SceneMgr.s_instance.m_mode", active_file=active_file)
                    self.assertEqual(via_http["route"], "game_service_http")
                    self.assertEqual(via_http["snapshot"]["value"], 3)
                finally:
                    read_srv.shutdown()
                    read_srv.server_close()
            finally:
                self.assertEqual(rt.close()["errors"], [])

    def test_command_preempts_read_and_close_on_inner_enter_cancels_before_dispatch(self):
        with OwnedHostProcess(self.manifest) as host:
            rt = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=self.manifest)
            try:
                host.mutate("setup_active_match")
                req_id = f"{'a' * 16}{1:016x}"
                # Inspect & arm queue WITHOUT pumping host yet
                insp = rt.execute_command(
                    CommandSpec("scaffold.end_turn", 0, req_id, args={"expected_turn": 1}, optional_roots=("GameState",)),
                    host=host,
                )
                ver = insp["bridge"]["snapshot_version"]
                q = rt.execute_command(
                    CommandSpec("scaffold.end_turn", 1, req_id, ttl_ms=5000, expected_version=ver, optional_roots=("GameState",)),
                    host=host,
                )
                self.assertEqual(q["bridge"]["state"], "queued")

                # Submit BOTH a read AND op=3 close before the next ExecuteTasks tick:
                # op=3 runs on_inner_enter BEFORE ExecuteTasks drains the queued delegate!
                r_gen = rt.submit_read_async(ReadSpec("read.connection", secrets.token_hex(16), optional_roots=("GameState",)))
                c_gen = rt.submit_command_async(CommandSpec("scaffold.end_turn", 3, req_id))
                host.pump_tick()
                c_res = rt.poll_command_generation(c_gen)
                self.assertTrue(c_res["ready"])
                self.assertEqual(c_res["bridge"]["dispatch_attempts"], 0)
                self.assertTrue(c_res["bridge"]["closed"])
                # Drain pending read on next tick and confirm turn remained 1 (zero dispatch!)
                host.pump_tick()
                r_res = rt.poll_read_generation(r_gen)
                self.assertTrue(r_res["ready"])
                self.assertEqual(capture_scaffold_state(rt, host=host)["turn"], 1)
            finally:
                self.assertEqual(rt.close()["errors"], [])

    def test_zero_dispatch_preflight_rejection_delayed_poll_and_op4_unknown_resolution(self):
        with OwnedHostProcess(self.manifest) as host, TemporaryDirectory(dir="local") as tmp:
            tdir = Path(tmp).resolve()
            rt = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=self.manifest)
            leases = ActionLeaseStore(tdir / "control.sqlite", artifacts_dir=tdir / "leases")
            try:
                host.mutate("setup_active_match")
                # 1. Stale expected_turn rejected at op=0 with zero dispatch
                stale = execute_leased_action(
                    rt, leases, channel="scaffold.end_turn",
                    args={"expected_turn": 99}, optional_roots=("GameState",), host=host,
                )
                self.assertEqual((stale["lease_outcome"], stale["dispatch_attempt_count"], stale["reason"]),
                                 ("no_effect", 0, "turn_mismatch"))

                # 2. Multi-tick delayed completion succeeds cleanly via op=2 polling
                delayed = execute_leased_action(
                    rt, leases, channel="scaffold.end_turn",
                    args={"expected_turn": 1, "delay_completion_ticks": 3},
                    optional_roots=("GameState",), host=host,
                )
                self.assertEqual((delayed["lease_outcome"], delayed["dispatch_attempt_count"]), ("completed", 1))
                self.assertEqual(capture_scaffold_state(rt, host=host)["turn"], 2)

                # 3. Simulated exception after dispatch latches `unknown` in both C# & WAL SQLite;
                #    Game Truth still reads cleanly, and op=4 resolves both atomically!
                host.mutate("arm_throw_after_dispatch")
                unk = execute_leased_action(
                    rt, leases, channel="scaffold.end_turn",
                    args={"expected_turn": 2}, optional_roots=("GameState",), host=host,
                )
                self.assertEqual((unk["lease_outcome"], unk["dispatch_attempt_count"]), ("unknown", 1))
                # Game Truth is NOT blocked by unresolved action leases
                truth = game_truth.capture(rt, host=host)
                self.assertEqual(truth["classification"], "active_match")

                # Subsequent action claim is blocked until op=4 resolution
                with self.assertRaises(ProbeError) as barrier:
                    execute_leased_action(rt, leases, channel="scaffold.end_turn", args={"expected_turn": 2}, host=host)
                self.assertEqual(barrier.exception.code, "unresolved_action_barrier")

                host.mutate("clear_throw_after_dispatch")
                host.mutate("advance_turn_externally")
                resolved = leases.resolve_unknown_via_bridge(
                    rt,
                    unk["request_id"],
                    new_state="superseded",
                    reason="turn_advanced_observed_by_game_truth",
                    evidence={"turn": capture_scaffold_state(rt, host=host)["turn"]},
                    host=host,
                )
                self.assertEqual(resolved["state"], "superseded")

                # Channel is now unblocked and can advance turn 3 -> 4 cleanly
                after = execute_leased_action(
                    rt, leases, channel="scaffold.end_turn",
                    args={"expected_turn": 3}, optional_roots=("GameState",), host=host,
                )
                self.assertEqual(after["lease_outcome"], "completed")
                self.assertEqual(capture_scaffold_state(rt, host=host)["turn"], 4)
            finally:
                self.assertEqual(rt.close()["errors"], [])

    def test_full_three_layer_http_match_over_owned_v3_host(self):
        """End-to-end proof of BridgeRuntime <-> Game Service (:HTTP) <-> Policy Service (:HTTP) on v3-owned-host."""
        with OwnedHostProcess(self.manifest) as host, TemporaryDirectory(dir="local") as tmp:
            tdir = Path(tmp).resolve()
            rt = BridgeRuntime(host.target, owner_nonce=host.nonce, manifest=self.manifest)
            leases = ActionLeaseStore(tdir / "control.sqlite", artifacts_dir=tdir / "leases")
            try:
                pol_state = policy_service.PolicyServiceState(tdir / "policy", policy="random", seed=7)
                pol_srv = policy_service.PolicyHTTPServer(
                    ("127.0.0.1", 0),
                    pol_state,
                    catalog=policy_service.PolicyCatalog(tdir / "policy-cat", default_backend="random", seed=7),
                )
                game_state = game_service.GameServiceState(rt, leases, host)
                game_srv = game_service.GameHTTPServer(("127.0.0.1", 0), game_state)

                t_pol = threading.Thread(target=pol_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t_game = threading.Thread(target=game_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                t_pol.start()
                t_game.start()
                try:
                    pol_url = f"http://127.0.0.1:{pol_srv.server_port}/v1/policies/random"
                    game_url = f"http://127.0.0.1:{game_srv.server_port}"

                    health = _http_json("GET", f"{game_url}/v1/health")
                    self.assertEqual(health["status"], "ok")
                    truth_before = _http_json("GET", f"{game_url}/v1/truth")
                    self.assertEqual(truth_before["classification"], "idle_menu")

                    match_res = _http_json("POST", f"{game_url}/v1/run_demo_match", {
                        "policy_url": pol_url,
                        "slot_dir": str(tdir / "match-slot"),
                        "max_decisions": 24,
                        "max_seconds": 30.0,
                    })
                    self.assertEqual(match_res["status"], "completed")
                    self.assertEqual(match_res["outcome"], "win")
                    self.assertGreaterEqual(match_res["decisions"], 2)
                    self.assertEqual(match_res["settled_classification"], "idle_menu")
                    self.assertEqual(match_res["settled_scene"], 3)
                finally:
                    game_srv.shutdown()
                    game_srv.server_close()
                    pol_srv.shutdown()
                    pol_srv.server_close()
            finally:
                self.assertEqual(rt.close()["errors"], [])


if __name__ == "__main__":
    unittest.main()
