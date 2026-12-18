"""Compile owned C/C# fixtures; .NET Roslyn compiles C#, Unity Mono executes owned targets."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request

from offline_il import tooling as il_tools

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(__file__).resolve().parent
LOCAL = ROOT / "local/mono-demo"
MANIFEST = SOURCE / "toolchain.json"
BUILD = LOCAL / "build"
UPSTREAM = LOCAL / "upstream"
INCLUDE = LOCAL / "include"


def manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _discover_unity_mono_bundle() -> tuple[Path, Path, Path] | None:
    hint = os.environ.get("UNITY_MONO_BUNDLE_PATH", "").strip()
    candidates: list[Path] = []
    if hint:
        candidates.append(Path(hint).expanduser())
    # Check Unity Hub Editor installations first, then local /Applications Unity Mono bundles
    unity_hub = Path("/Applications/Unity/Hub/Editor")
    if unity_hub.is_dir():
        for p in sorted(unity_hub.glob("*/Unity.app/Contents/MonoBleedingEdge")):
            rt = p / "MonoEmbedRuntime/osx/libmonobdwgc-2.0.dylib"
            cor = p / "lib/mono/4.5/mscorlib.dll"
            nat = p / "lib/libmono-native.dylib"
            if rt.is_file() and cor.is_file() and nat.is_file():
                return rt.resolve(), cor.resolve(), nat.resolve()
    apps_root = Path("/Applications")
    if apps_root.is_dir():
        candidates.extend(sorted(apps_root.glob("*.app")))
        candidates.extend(sorted(apps_root.glob("*/*.app")))
    for app in candidates:
        rt = app / "Contents/Frameworks/libmonobdwgc-2.0.dylib"
        nat = app / "Contents/Frameworks/libmono-native.dylib"
        cor = app / "Contents/Resources/Data/Managed/mscorlib.dll"
        if rt.is_file() and nat.is_file() and cor.is_file():
            return rt.resolve(), cor.resolve(), nat.resolve()
    return None


def check_runtime() -> dict:
    config = manifest()
    if sys.platform == "win32":
        raise FileNotFoundError(
            "原生桥接层（Frida CModule + Unity Mono）仅支持 macOS arm64，Windows 上无法运行："
            "它依赖 libmonobdwgc-2.0.dylib / libmono-native.dylib 等 macOS 动态库与 clang/install_name_tool 工具链。"
            "纯 Python 层（协议/策略/存储/HTTP 服务）在 Windows 上可正常运行："
            "可执行 python -m tools.run_tests fast 与 python tools/evaluate_policy_benchmark.py --policy warrior_beam。"
        )
    rt_env = os.environ.get("MONO_RUNTIME_DYLIB_PATH", "").strip()
    cor_env = os.environ.get("MONO_CORLIB_DLL_PATH", "").strip()
    nat_env = os.environ.get("MONO_NATIVE_DYLIB_PATH", "").strip()
    if rt_env and cor_env and nat_env:
        rt, cor, nat = Path(rt_env).resolve(), Path(cor_env).resolve(), Path(nat_env).resolve()
    else:
        found = _discover_unity_mono_bundle()
        if found is None:
            raise FileNotFoundError(
                "Unity Mono runtime libraries (libmonobdwgc-2.0.dylib, libmono-native.dylib, mscorlib.dll) not found. "
                "Set MONO_RUNTIME_DYLIB_PATH / MONO_CORLIB_DLL_PATH / MONO_NATIVE_DYLIB_PATH or UNITY_MONO_BUNDLE_PATH."
            )
        rt, cor, nat = found
    for p in (rt, cor, nat):
        if not p.is_file():
            raise FileNotFoundError(f"Missing Mono runtime dependency: {p}")
    return {
        **config,
        "runtime": {"path": str(rt), "sha256": digest(rt)},
        "corlib": {"path": str(cor), "sha256": digest(cor)},
        "native_support": {"path": str(nat), "sha256": digest(nat)},
    }


def environment() -> dict[str, str]:
    env = il_tools.environment()
    for key, path in {
        "HOME": LOCAL / "home",
        "DOTNET_CLI_HOME": LOCAL / "home",
        "TMPDIR": LOCAL / "tmp",
        "TMP": LOCAL / "tmp",
        "TEMP": LOCAL / "tmp",
        "CLANG_MODULE_CACHE_PATH": LOCAL / "clang-cache",
    }.items():
        path.mkdir(parents=True, exist_ok=True)
        env[key] = str(path)
    for key in list(env):
        if key.startswith(("MONO_", "DYLD_")):
            env.pop(key)
    env["MONO_PATH"] = str(LOCAL / "lib/mono/4.5")
    return env


def fetch() -> None:
    config = check_runtime()
    for relative, expected in config["sources"].items():
        url = f"https://raw.githubusercontent.com/Unity-Technologies/mono/{config['commit']}/{relative}"
        destination = UPSTREAM / relative
        if not destination.exists():
            with urllib.request.urlopen(url, timeout=30) as response:
                data = response.read(2_000_001)
            if len(data) > 2_000_000:
                raise ValueError("Upstream header exceeds download bound.")
            actual = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
            if actual != expected:
                raise ValueError(f"Official Git blob mismatch: {relative}.")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        data = destination.read_bytes()
        if hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() != expected:
            raise ValueError(f"Cached official source changed: {relative}.")
        if relative.endswith(".h"):
            installed = INCLUDE / ("mono/jit/jit.h" if relative == "mono/mini/jit.h" else relative)
            installed.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(destination, installed)


def prepare_mono_dirs() -> dict:
    config = check_runtime()
    if not (INCLUDE / "mono/jit/jit.h").is_file():
        fetch()
    BUILD.mkdir(parents=True, exist_ok=True)
    config_dir = LOCAL / "etc/mono"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config").write_text(
        '<configuration><dllmap dll="System.Native" target="'
        + config["native_support"]["path"] + '"/></configuration>\n',
        encoding="utf-8",
    )
    corlib_dir = LOCAL / "lib/mono/4.5"
    corlib_dir.mkdir(parents=True, exist_ok=True)
    link = corlib_dir / "mscorlib.dll"
    if link.exists() or link.is_symlink():
        if link.resolve() != Path(config["corlib"]["path"]):
            link.unlink()
    if not link.exists():
        link.symlink_to(config["corlib"]["path"])
    return config


def run(command, *, cwd=ROOT, timeout=30):
    result = subprocess.run([str(x) for x in command], cwd=cwd, env=environment(),
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"Command exited {result.returncode}: {result.stderr[:6000]}\n{result.stdout[:3000]}")
    return result


def compile_cs(source: Path | list[Path] | tuple[Path, ...], destination: Path, *, extra_args: tuple[str, ...] = ()) -> None:
    config = check_runtime()
    sources = [source] if isinstance(source, Path) else list(source)
    if not sources:
        raise ValueError("compile_cs requires at least one C# source file.")
    t_root = il_tools.toolchain_root()
    run([
        il_tools.dotnet_path(),
        t_root / f"dotnet/sdk/{config['dotnet_sdk_compiler_only']}/Roslyn/bincore/csc.dll",
        "-nologo", "-noconfig", "-nostdlib+", "-deterministic+", "-debug:portable",
        "-optimize-", "-target:exe" if destination.suffix == ".exe" else "-target:library",
        f"-reference:{config['corlib']['path']}", *extra_args, f"-out:{destination}", *sources,
    ])


def compile_c(source: Path, output: Path, *, objects=(), extra=()) -> None:
    config = prepare_mono_dirs()
    run([
        "/usr/bin/clang", "-arch", "arm64", "-std=c11", "-g", "-O0", "-Wall", "-Wextra",
        "-I", INCLUDE, "-include", "stdio.h", source, *objects, *extra,
        config["runtime"]["path"], "-Wl,-rpath," + str(Path(config["runtime"]["path"]).parent),
        "-o", output,
    ])
    run([
        "/usr/bin/install_name_tool", "-change",
        "@executable_path/../Frameworks/MonoEmbedRuntime/osx/libmonobdwgc-2.0.dylib",
        config["runtime"]["path"], output,
    ])
