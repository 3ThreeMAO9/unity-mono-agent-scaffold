"""Project-local .NET/ILSpy tools; never loads the target into an execution context."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "local/offline-il"
MANIFEST = Path(__file__).with_name("toolchain.json")
DOTNET = LOCAL / "dotnet/dotnet"
ILSPY = LOCAL / "ilspy/tools/net10.0/any/ilspycmd.dll"


def toolchain_root() -> Path:
    """Resolve read-only .NET/ILSpy/catalog toolchain root (supports HS_LAB_TOOLCHAIN_DIR across worktrees)."""
    override = os.environ.get("HS_LAB_TOOLCHAIN_DIR", "").strip()
    if not override:
        return LOCAL
    candidate = Path(override).expanduser()
    if candidate.is_symlink():
        raise ValueError("HS_LAB_TOOLCHAIN_DIR must not be a symbolic link.")
    resolved = candidate.resolve()
    if not resolved.is_dir():
        raise ValueError(f"HS_LAB_TOOLCHAIN_DIR does not exist: {override}")
    return resolved


def work_root() -> Path:
    """Keep mutable CLI home, temp, and build-cache directories inside the current worktree."""
    t_root = toolchain_root()
    if t_root == LOCAL.resolve() or t_root == LOCAL:
        return LOCAL
    return ROOT / "local/offline-il-work"


def dotnet_path() -> Path:
    base = toolchain_root() / "dotnet/dotnet"
    if sys.platform == "win32":
        return base.with_suffix(".exe")
    return base


def ilspy_path() -> Path:
    return toolchain_root() / "ilspy/tools/net10.0/any/ilspycmd.dll"


def metadata_index_dll() -> Path:
    shared = toolchain_root() / "build/bin/MetadataIndex/release/MetadataIndex.dll"
    if shared.is_file():
        return shared
    local_dll = work_root() / "build/bin/MetadataIndex/release/MetadataIndex.dll"
    if not local_dll.is_file() and dotnet_path().is_file():
        run_tool("dotnet", [
            "build", str(ROOT / "offline_il/metadata/MetadataIndex.csproj"),
            "--artifacts-path", str(work_root() / "build"),
            "-c", "Release", "--disable-build-servers",
            f"-p:RestoreConfigFile={ROOT / 'offline_il/NuGet.Config'}",
            "--nologo", "-v:q",
        ])
    return local_dll if local_dll.is_file() else shared


def catalog_path(name: str = "catalog.sqlite") -> Path:
    return toolchain_root() / "analysis" / name


def environment() -> dict[str, str]:
    env = dict(os.environ)
    t_root = toolchain_root()
    w_root = work_root()
    home = w_root / "home"
    temp = w_root / "tmp"
    paths = {
        "HOME": home, "XDG_CONFIG_HOME": home / ".config", "XDG_CACHE_HOME": home / ".cache",
        "DOTNET_ROOT": t_root / "dotnet", "DOTNET_CLI_HOME": home,
        "NUGET_PACKAGES": w_root / "nuget/packages",
        "NUGET_HTTP_CACHE_PATH": w_root / "nuget/http-cache",
        "NUGET_SCRATCH": w_root / "nuget/scratch",
        "NUGET_PLUGINS_CACHE_PATH": w_root / "nuget/plugins-cache",
        "TMPDIR": temp, "TMP": temp, "TEMP": temp,
        "DOTNET_BUNDLE_EXTRACT_BASE_DIR": w_root / "bundle-cache",
        "MSBUILDDEBUGPATH": w_root / "msbuild-logs",
    }
    for key, path in paths.items():
        path.mkdir(parents=True, exist_ok=True)
        env[key] = str(path)
    env.update({
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
        "DOTNET_GENERATE_ASPNET_CERTIFICATE": "false", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH": "false", "DOTNET_MULTILEVEL_LOOKUP": "0",
        "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "true",
        "DOTNET_SDK_VULNERABILITY_CHECK_DISABLE": "true",
        "DOTNET_CLI_USE_MSBUILD_SERVER": "0", "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER": "1",
        "MSBUILDDISABLENODEREUSE": "1", "DOTNET_CLI_UI_LANGUAGE": "en-US",
        "NUGET_XMLDOC_MODE": "skip",
    })
    for key in ("DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "DOTNET_SHARED_STORE",
                "MSBuildSDKsPath", "MSBUILD_EXE_PATH"):
        env.pop(key, None)
    return env


def download(url: str, destination: Path, expected: str) -> dict:
    if not url.startswith(("https://builds.dotnet.microsoft.com/", "https://api.nuget.org/")):
        raise ValueError("Only the fixed official dependency sources are allowed.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        partial = destination.with_suffix(destination.suffix + ".partial")
        try:
            with urllib.request.urlopen(url, timeout=60) as response, partial.open("xb") as stream:
                shutil.copyfileobj(response, stream)
            partial.replace(destination)
        finally:
            partial.unlink(missing_ok=True)
    digest = hashlib.sha512()
    with destination.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"SHA512 mismatch for {destination.name}; refusing extraction.")
    return {"file": str(destination.relative_to(ROOT)), "bytes": destination.stat().st_size,
            "sha512": digest.hexdigest(), "url": url}


def bootstrap() -> None:
    manifest = json.loads(MANIFEST.read_text())
    sdk, ilspy = manifest["sdk"], manifest["ilspycmd"]
    is_win = sys.platform == "win32"
    if not is_win and (sys.platform != "darwin" or platform.machine() != "arm64"):
        raise ValueError("The pinned toolchain is specifically for macOS arm64 or Windows x64.")
    environment()
    if is_win:
        win_sdk = manifest.get("sdk_windows", {})
        sdk_url = win_sdk.get("url", f"https://builds.dotnet.microsoft.com/dotnet/Sdk/{sdk['version']}/dotnet-sdk-{sdk['version']}-win-x64.zip")
        sdk_sha = win_sdk.get("sha512", "")
        sdk_file = LOCAL / f"downloads/dotnet-sdk-{sdk['version']}-win-x64.zip"
        if not sdk_sha:
            raise ValueError("sdk_windows.sha512 is not declared in toolchain.json; refusing unverified download.")
    else:
        sdk_url, sdk_sha = sdk["url"], sdk["sha512"]
        sdk_file = LOCAL / f"downloads/dotnet-sdk-{sdk['version']}-osx-arm64.tar.gz"
    receipts = [
        download(sdk_url, sdk_file, sdk_sha),
        download(ilspy["url"], LOCAL / f"downloads/ilspycmd.any.{ilspy['version']}.nupkg",
                 base64.b64decode(ilspy["sha512_base64"]).hex()),
    ]
    if not dotnet_path().exists():
        (LOCAL / "dotnet").mkdir(exist_ok=True)
        if is_win:
            with zipfile.ZipFile(ROOT / receipts[0]["file"]) as archive:
                for entry in archive.infolist():
                    target = Path(entry.filename)
                    if target.is_absolute() or ".." in target.parts:
                        raise ValueError("Unsafe path in official SDK package.")
                archive.extractall(LOCAL / "dotnet")
        else:
            with tarfile.open(ROOT / receipts[0]["file"], "r:gz") as archive:
                archive.extractall(LOCAL / "dotnet", filter="data")
    if not ILSPY.exists():
        (LOCAL / "ilspy").mkdir(exist_ok=True)
        with zipfile.ZipFile(ROOT / receipts[1]["file"]) as archive:
            for entry in archive.infolist():
                target = Path(entry.filename)
                if target.is_absolute() or ".." in target.parts:
                    raise ValueError("Unsafe path in official tool package.")
            archive.extractall(LOCAL / "ilspy")
    if not ILSPY.is_file():
        raise ValueError("The pinned official package does not contain its declared tool entrypoint.")
    receipt = {"schema": 1, "tools": receipts, "all_paths_project_local": True,
               "external_installation_requested": False}
    (LOCAL / "install-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


def run_tool(tool: str, args: list[str], output: Path | None = None,
             timeout: float = 120) -> subprocess.CompletedProcess:
    command = [str(dotnet_path())] + ([str(ilspy_path()), "--disable-updatecheck"] if tool == "ilspy" else []) + args
    partial = output.with_name(output.name + ".partial") if output else None
    try:
        with (partial.open("w") if partial else open(os.devnull, "w")) as stream:
            result = subprocess.run(command, cwd=ROOT, env=environment(),
                                    stdout=stream if output else subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError(f"{tool} exited {result.returncode}: {result.stderr[:6000]}")
        if partial:
            partial.replace(output)
        return result
    finally:
        if partial:
            partial.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("bootstrap")
    for name in ("dotnet", "ilspy"):
        item = sub.add_parser(name)
        item.add_argument("--out", type=Path)
        item.add_argument("--timeout", type=float, default=120)
        item.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        if args.command == "bootstrap":
            bootstrap()
        else:
            parameters = args.args[1:] if args.args[:1] == ["--"] else args.args
            if args.out:
                output = args.out.resolve()
                if not output.is_relative_to(LOCAL):
                    raise ValueError("Tool outputs must remain under local/offline-il.")
                output.parent.mkdir(parents=True, exist_ok=True)
            result = run_tool(args.command, parameters, args.out, args.timeout)
            if result.stdout:
                print(result.stdout, end="")
            if result.stderr:
                print(result.stderr, file=sys.stderr, end="")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"offline-il: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
