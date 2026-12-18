"""Windows compatibility layer for unity-mono-agent-scaffold.

The scaffold was validated on macOS arm64 and relies on a handful of POSIX-only
APIs absent on Windows.  This module emulates just enough of them for the
pure-Python layers (protocol / policy / storage / HTTP services) to behave
identically on Windows:

  * os.geteuid(), os.O_NOFOLLOW
  * fcntl.flock (via msvcrt file locking)
  * POSIX permission bits: Windows ignores chmod(0o600) and always reports
    0o666/0o777, so requested modes are remembered and overlaid on stat().
  * symlinks: Windows needs admin/developer-mode; a tracked stand-in is used
    so safety tests that create-and-refuse a link still exercise the guards.

Importing is a no-op on POSIX. The native Frida + Unity-Mono bridge remains
macOS-arm64-only by design (see README); that is a platform boundary, not a
Python compatibility gap.

Activation: the project venv's sitecustomize.py imports this module at
interpreter startup, so no source file needs to import it explicitly.
"""
from __future__ import annotations

import io as _io
import os as _os
import stat as _statmod
import sys as _sys
import threading as _threading
import types as _types
from pathlib import Path as _Path

_INSTALLED = False


def install() -> None:
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    if _sys.platform != "win32":
        return

    # ---- identity / flags -------------------------------------------------
    if not hasattr(_os, "geteuid"):
        _os.geteuid = lambda: 0
    if not hasattr(_os, "O_NOFOLLOW"):
        _os.O_NOFOLLOW = 0

    # ---- POSIX permission bit emulation ----------------------------------
    # Windows ignores POSIX bits, so requested modes are remembered and
    # overlaid on stat(). The table is persisted under local/ so directories
    # and files created by one process (or run) still report the same mode
    # in later processes; otherwise every fresh process would see 0o777 and
    # the private-directory guards would refuse previously created paths.
    _modes = {}          # normalized path -> requested POSIX mode
    _fake_links = set()  # normalized paths standing in for symlinks
    _fd_paths = {}       # fd -> normalized path
    _lock = _threading.RLock()
    _real_chmod = _os.chmod
    _real_open = _os.open
    _real_close = _os.close
    _real_stat = _os.stat
    _real_lstat = _os.lstat
    _real_fstat = _os.fstat
    _real_mkdir = _os.mkdir
    _mode_store = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "local", ".posix-modes.json")

    def _load_mode_store():
        try:
            import json as _json
            with _io.open(_mode_store, "r", encoding="utf-8") as fh:
                data = _json.load(fh)
            if isinstance(data, dict):
                for key, value in data.items():
                    if isinstance(key, str) and isinstance(value, int):
                        _modes[key] = value & 0o7777
        except Exception:
            pass

    def _save_mode_store():
        try:
            import json as _json
            if len(_modes) > 4000:
                for key in [k for k in _modes if not _os.path.exists(k)]:
                    _modes.pop(key, None)
            store_dir = _os.path.dirname(_mode_store)
            if not _os.path.isdir(store_dir):
                _real_mkdir(store_dir)
            tmp = _mode_store + ".tmp"
            with _io.open(tmp, "w", encoding="utf-8") as fh:
                _json.dump(_modes, fh)
            _os.replace(tmp, _mode_store)
        except Exception:
            pass

    _load_mode_store()

    def _norm(p):
        try:
            return _os.path.normcase(_os.path.abspath(_os.fspath(p)))
        except TypeError:
            return None

    def _is_fake_link(key):
        if key is None:
            return False
        for link in _fake_links:
            if key == link or key.startswith(link + "\\") or key.startswith(link + "/"):
                return True
        return False

    class _StatProxy:
        """Delegate every attribute to a real stat_result except st_mode.

        Rebuilding os.stat_result(tuple) drops Windows-only attributes such as
        st_file_attributes (needed by shutil.rmtree); a proxy preserves them.
        """
        __slots__ = ("_st", "st_mode")

        def __init__(self, st, mode):
            object.__setattr__(self, "_st", st)
            object.__setattr__(self, "st_mode", mode)

        def __getattr__(self, name):
            return getattr(self._st, name)

        def __iter__(self):
            return iter(self._st)

        def __len__(self):
            return len(self._st)

        def __getitem__(self, idx):
            return self._st[idx]

        def __repr__(self):
            return repr(self._st)

    def _overlay(st, path=None, *, is_lstat=False):
        key = _norm(path) if path is not None else None
        with _lock:
            mode = _modes.get(key) if key is not None else None
            fake_link = is_lstat and _is_fake_link(key)
        if mode is None and not fake_link:
            return st
        file_type = st.st_mode & 0o170000
        if file_type == 0:
            file_type = _statmod.S_IFREG if not _statmod.S_ISDIR(st.st_mode) else _statmod.S_IFDIR
        if fake_link:
            file_type = _statmod.S_IFLNK
        return _StatProxy(st, file_type | (mode if mode is not None else (st.st_mode & 0o7777)))

    def chmod(path, mode, *args, **kwargs):
        with _lock:
            key = _norm(path)
            if key is not None:
                _modes[key] = mode & 0o7777
                _save_mode_store()
        return _real_chmod(path, mode, *args, **kwargs)

    def open(path, flags, mode=0o777, *args, **kwargs):
        fd = _real_open(path, flags, mode, *args, **kwargs)
        key = _norm(path)
        with _lock:
            if flags & _os.O_CREAT and key is not None:
                _modes[key] = mode & 0o7777
                _save_mode_store()
            if key is not None:
                _fd_paths[fd] = key
        return fd

    def close(fd):
        with _lock:
            _fd_paths.pop(fd, None)
        return _real_close(fd)

    def mkdir(path, mode=0o777, *args, **kwargs):
        result = _real_mkdir(path, mode, *args, **kwargs)
        with _lock:
            key = _norm(path)
            if key is not None:
                _modes[key] = mode & 0o7777
                _save_mode_store()
        return result

    def stat(path, *args, **kwargs):
        return _overlay(_real_stat(path, *args, **kwargs), path=path)

    def lstat(path, *args, **kwargs):
        return _overlay(_real_lstat(path, *args, **kwargs), path=path, is_lstat=True)

    def fstat(fd):
        with _lock:
            key = _fd_paths.get(fd)
        return _overlay(_real_fstat(fd), path=key)

    _os.chmod = chmod
    _os.open = open
    _os.close = close
    _os.mkdir = mkdir
    _os.stat = stat
    _os.lstat = lstat
    _os.fstat = fstat

    # ---- fcntl.flock ------------------------------------------------------
    if "fcntl" not in _sys.modules:
        import msvcrt as _msvcrt

        fcntl = _types.ModuleType("fcntl")
        fcntl.LOCK_SH = 1
        fcntl.LOCK_EX = 2
        fcntl.LOCK_NB = 4
        fcntl.LOCK_UN = 8

        def _ensure_byte(fd):
            try:
                if _real_fstat(fd).st_size == 0:
                    _os.lseek(fd, 0, _os.SEEK_SET)
                    _os.write(fd, b"\x00")
                    _os.fsync(fd)
                    _os.lseek(fd, 0, _os.SEEK_SET)
            except OSError:
                pass

        def flock(fd, operation):
            nonblock = bool(operation & fcntl.LOCK_NB)
            op = operation & ~(fcntl.LOCK_NB | fcntl.LOCK_UN)
            with _lock:
                try:
                    if operation & fcntl.LOCK_UN:
                        try:
                            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
                        except OSError:
                            pass
                        return
                    _ensure_byte(fd)
                    _os.lseek(fd, 0, _os.SEEK_SET)
                    mode = _msvcrt.LK_NBLCK if nonblock else _msvcrt.LK_LOCK
                    if op == fcntl.LOCK_SH:
                        mode = _msvcrt.LK_NBRLCK if nonblock else _msvcrt.LK_RLCK
                    _msvcrt.locking(fd, mode, 1)
                except OSError as exc:
                    raise BlockingIOError(str(exc)) from exc

        fcntl.flock = flock
        _sys.modules["fcntl"] = fcntl

    # ---- symlink emulation ------------------------------------------------
    _real_symlink_to = _Path.symlink_to
    _real_is_symlink = _Path.is_symlink
    _real_unlink = _Path.unlink
    _real_rmdir = _Path.rmdir
    _real_resolve = _Path.resolve
    _fake_targets = {}  # normalized link path -> target Path

    def unlink(self, missing_ok=False):
        key = _norm(self)
        with _lock:
            is_fake = key in _fake_links
        if is_fake and self.is_dir():
            # Fake directory-link stand-in: remove like a link, not its target.
            _real_rmdir(self)
            with _lock:
                _fake_links.discard(key)
                _fake_targets.pop(key, None)
            return None
        result = _real_unlink(self, missing_ok=missing_ok)
        if is_fake:
            with _lock:
                _fake_links.discard(key)
                _fake_targets.pop(key, None)
        return result

    def symlink_to(self, target, target_is_directory=False, **kwargs):
        try:
            return _real_symlink_to(self, target, target_is_directory=target_is_directory, **kwargs)
        except (OSError, NotImplementedError):
            if target_is_directory:
                self.mkdir(parents=True, exist_ok=True)
            else:
                self.parent.mkdir(parents=True, exist_ok=True)
                if not self.exists():
                    self.write_bytes(b"")
            with _lock:
                key = _norm(self)
                _fake_links.add(key)
                _fake_targets[key] = _Path(target)
            return self

    def is_symlink(self):
        with _lock:
            if _is_fake_link(_norm(self)):
                return True
        return _real_is_symlink(self)

    def resolve(self, strict=False):
        key = _norm(self)
        with _lock:
            # A descendant of a fake link resolves through that link's target.
            best_link, best_target = None, None
            for link, target in _fake_targets.items():
                if key == link or key.startswith(link + "\\") or key.startswith(link + "/"):
                    if best_link is None or len(link) > len(best_link):
                        best_link, best_target = link, target
            target = best_target
        if target is not None:
            # Behave like a real symlink: resolve() points at the target,
            # including for descendants like <link>/report.json.
            # both `key` and `best_link` are normcase() absolute paths
            tail = key[len(best_link):].lstrip("\\/") if key.startswith(best_link) else ""
            try:
                return _real_resolve(target / tail, strict=strict) if tail else _real_resolve(target, strict=strict)
            except (ValueError, OSError):
                return _real_resolve(target, strict=strict)
        return _real_resolve(self, strict=strict)

    _Path.symlink_to = symlink_to
    _Path.is_symlink = is_symlink
    _Path.unlink = unlink
    _Path.resolve = resolve

    # Python 3.13's Path.stat()/lstat() call nt.stat/nt.lstat directly instead
    # of os.stat/os.lstat, bypassing the overlays above. Route them back.
    def path_stat(self, *, follow_symlinks=True):
        return stat(self, follow_symlinks=follow_symlinks)

    def path_lstat(self):
        return lstat(self)

    _Path.stat = path_stat
    _Path.lstat = path_lstat


install()
