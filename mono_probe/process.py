"""macOS local process identity reader via libproc (restricted to owned test hosts)."""

import ctypes
from dataclasses import asdict, dataclass
import errno
import os
import sys


class ProbeError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Identity:
    pid: int
    uid: int
    start_seconds: int
    start_microseconds: int
    executable: str

    def export(self) -> dict:
        return asdict(self)


class BSDInfo(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint32) for name in (
            "flags", "status", "xstatus", "pid", "ppid", "uid", "gid", "ruid",
            "rgid", "svuid", "svgid", "reserved",
        )
    ] + [
        ("comm", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
    ] + [
        (name, ctypes.c_uint32) for name in ("nfiles", "pgid", "pjobc", "tdev", "tpgid")
    ] + [
        ("nice", ctypes.c_int32),
        ("start_seconds", ctypes.c_uint64),
        ("start_microseconds", ctypes.c_uint64),
    ]


class WindowsProcesses:
    """Windows process identity reader via kernel32 (owned-host target only).

    Mirrors macOS ``MacProcesses`` semantics: stable (pid, uid, start time,
    executable) tuple used to detect PID reuse. FILETIME is epoch-1601 based,
    so it is converted to Unix epoch seconds/microseconds for parity.
    """

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    THREAD_QUERY_LIMITED_INFORMATION = 0x0800

    def __init__(self):
        if sys.platform != "win32":
            raise ProbeError("unsupported_platform", "Windows process reader requires win32.")
        import ctypes
        from ctypes import wintypes

        self.uid = os.geteuid()
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self._k32.OpenProcess.restype = wintypes.HANDLE
        self._k32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        self._k32.GetProcessTimes.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
        ]
        self._k32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
        ]
        self._k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._ctypes = ctypes
        self._wintypes = wintypes

    def main_thread_id(self, pid: int) -> int:
        """Return the process's first (main) thread id via Toolhelp32."""
        ctypes = self._ctypes
        wintypes = self._wintypes
        TH32CS_SNAPTHREAD = 0x4
        snapshot = self._k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, pid)
        if snapshot == -1:  # INVALID_HANDLE_VALUE
            return 0
        try:
            class THREADENTRY32(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ThreadID", wintypes.DWORD),
                    ("th32OwnerProcessID", wintypes.DWORD),
                    ("tpBasePri", wintypes.LONG),
                    ("tpDeltaPri", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD),
                ]
            self._k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
            self._k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
            entry = THREADENTRY32()
            entry.dwSize = ctypes.sizeof(THREADENTRY32)
            if self._k32.Thread32First(snapshot, ctypes.byref(entry)):
                while True:
                    if entry.th32OwnerProcessID == pid:
                        return int(entry.th32ThreadID)
                    if not self._k32.Thread32Next(snapshot, ctypes.byref(entry)):
                        break
            return 0
        finally:
            self._k32.CloseHandle(snapshot)

    @staticmethod
    def _filetime_epoch_us(ft) -> int:
        raw = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        return raw // 10 - 11644473600000000  # 100ns ticks -> Unix microseconds

    def _path(self, pid: int) -> str | None:
        ctypes = self._ctypes
        wintypes = self._wintypes
        handle = self._k32.OpenProcess(self.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            size = wintypes.DWORD(32768)
            buf = ctypes.create_unicode_buffer(size.value)
            ok = self._k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))
            return buf.value if ok else None
        finally:
            self._k32.CloseHandle(handle)

    def read(self, pid: int) -> Identity:
        ctypes = self._ctypes
        wintypes = self._wintypes
        path = self._path(pid)
        if path is None:
            raise ProbeError("target_unavailable", "The owned target process is no longer readable.")
        handle = self._k32.OpenProcess(self.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            raise ProbeError("target_unavailable", "The owned target process is no longer readable.")
        try:
            creation = wintypes.FILETIME()
            exit_t = wintypes.FILETIME()
            kernel_t = wintypes.FILETIME()
            user_t = wintypes.FILETIME()
            if not self._k32.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_t),
                                             ctypes.byref(kernel_t), ctypes.byref(user_t)):
                raise ProbeError("process_identity_failed", "Unable to read process times.")
            micros = self._filetime_epoch_us(creation)
            if micros <= 0 or self._path(pid) != path:
                raise ProbeError("target_changed", "Process identity changed while inspected.")
            return Identity(pid, self.uid, micros // 1_000_000, micros % 1_000_000, path)
        finally:
            self._k32.CloseHandle(handle)


class MacProcesses:
    def __new__(cls):
        if sys.platform == "win32":
            return WindowsProcesses()
        return super().__new__(cls)

    def __init__(self):
        if sys.platform == "win32":
            return  # delegating to WindowsProcesses via __new__
        if sys.platform != "darwin":
            raise ProbeError("unsupported_platform", "macOS libproc process identity requires darwin.")
        self.uid = os.geteuid()
        self.lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self.lib.proc_pidpath.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
        self.lib.proc_pidpath.restype = ctypes.c_int
        self.lib.proc_pidinfo.argtypes = (
            ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.byref(BSDInfo).__class__ if False else ctypes.c_void_p, ctypes.c_int,
        )
        self.lib.proc_pidinfo.restype = ctypes.c_int

    def _path(self, pid: int) -> str | None:
        buffer = ctypes.create_string_buffer(4096)
        if self.lib.proc_pidpath(pid, buffer, len(buffer)) <= 0:
            return None
        return os.fsdecode(buffer.value)

    def read(self, pid: int) -> Identity:
        path = self._path(pid)
        if path is None:
            raise ProbeError("target_unavailable", "The owned target process is no longer readable.")
        info = BSDInfo()
        used = self.lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
        if used != ctypes.sizeof(info):
            code = ctypes.get_errno()
            if code == errno.ESRCH:
                raise ProbeError("target_unavailable", "The owned target process exited.")
            raise ProbeError("process_identity_failed", "Unable to read complete macOS process identity.")
        if info.pid != pid or info.start_seconds == 0 or self._path(pid) != path:
            raise ProbeError("target_changed", "Process identity changed while inspected.")
        return Identity(pid, info.uid, info.start_seconds, info.start_microseconds, path)
