"""Bounded private decision debug evidence."""

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import time

from mono_probe.process import ProbeError
from . import job_progress as progress, decision_protocol_v1 as p, private_store as store

LOCAL = p.ROOT / "local/strategy-debug"
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_TRACE_BYTES = 32 * 1024 * 1024
MAX_TRACE_RECORDS = 2048


class Trace:
    def __init__(self, scope, *, target=None, request_id=None, metadata=None, level=None):
        reporter = progress.CURRENT.get()
        chosen = level if level is not None else reporter.level if reporter is not None else progress.DEFAULT_LEVEL
        if chosen not in ("debug", "info"):
            raise ProbeError("decision_debug_level", "Debug level must be debug or info.")
        self.enabled = chosen == "debug"
        self.scope, self.target, self.request_id = scope, deepcopy(target), request_id
        self.metadata = deepcopy(metadata or {})
        self.path = LOCAL / secrets.token_hex(16) / "events.jsonl"
        self.sequence, self.bytes = 0, 0
        self.complete, self.error = True, None

    def record(self, stage, value):
        if not self.enabled:
            return None
        record = {"schema": 1, "level": "debug", "scope": self.scope, "stage": stage,
                  "sequence": self.sequence + 1, "time_ms": time.time_ns() // 1000000,
                  "monotonic_ns": time.monotonic_ns(), "target": self.target, "request_id": self.request_id,
                  "metadata": self.metadata, "value": value,
                  "fresh_game_read_performed_by_logger": False, "game_input_sent_by_logger": False}
        try:
            encoded = (json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
        except (TypeError, ValueError) as error:
            self.complete, self.error = False, {"code": "decision_debug_encoding", "stage": stage}
            raise ProbeError("decision_debug_encoding", "Debug evidence is not a finite JSON value.") from error
        if len(encoded) > MAX_RECORD_BYTES or self.bytes + len(encoded) > MAX_TRACE_BYTES or \
                self.sequence >= MAX_TRACE_RECORDS:
            self.complete, self.error = False, {"code": "decision_debug_budget", "stage": stage}
            raise ProbeError("decision_debug_budget", "Debug evidence exceeded its declared bound; no silent truncation.")
        store.private_directory(self.path.parent)
        try:
            flags = os.O_WRONLY | os.O_NOFOLLOW | (os.O_CREAT | os.O_EXCL if self.sequence == 0 else os.O_APPEND)
            fd = os.open(self.path, flags, 0o600)
            with os.fdopen(fd, "ab") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    self.complete, self.error = False, {"code": "decision_debug_privacy", "stage": stage}
                    raise ProbeError("decision_debug_privacy", "Debug trace permissions changed; no public evidence write.")
                stream.write(encoded)
                stream.flush()
                if stage != "poll":
                    os.fsync(stream.fileno())
        except OSError as error:
            self.complete, self.error = False, {"code": "decision_debug_write", "stage": stage}
            raise ProbeError("decision_debug_write", "Private debug evidence could not be saved.") from error
        self.sequence += 1
        self.bytes += len(encoded)
        bridge = value.get("bridge") if type(value) is dict else None
        native = value.get("native") if type(value) is dict else None
        progress.emit("debug_evidence", stage=stage, request_id=self.request_id, sequence=self.sequence,
                      evidence=self.path.relative_to(p.ROOT).as_posix(),
                      state=bridge.get("state") if type(bridge) is dict else None,
                      reason=bridge.get("reason") if type(bridge) is dict else None,
                      native_error=native.get("error") if type(native) is dict else None,
                      internal_state=bridge.get("debug") if type(bridge) is dict else None)
        return self.path

    def export(self):
        return {"level": "debug" if self.enabled else "info", "records": self.sequence, "bytes": self.bytes,
                "file": self.path.relative_to(p.ROOT).as_posix() if self.sequence else None,
                "complete": self.complete, "error": self.error,
                "fresh_game_read_performed_by_logger": False, "game_input_sent_by_logger": False}


def reference(stage, path, **facts):
    reporter = progress.CURRENT.get()
    if reporter is None:
        return
    path = Path(path).absolute()
    try:
        if path.resolve() != path or not path.is_relative_to(p.ROOT / "local") or \
                not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_RECORD_BYTES:
            raise ProbeError("decision_debug_source", "Debug source must be an existing bounded regular evidence file.")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as error:
        raise ProbeError("decision_debug_source", "Original debug evidence could not be read.") from error
    progress.emit("debug_source", stage=stage, source=path.relative_to(p.ROOT).as_posix(), sha256=digest, **facts)
