# Windows 原生桥接层移植方案

本文件记录把 Frida + Unity Mono 原生桥接层从 macOS arm64 移植到 Windows x64 的完整改造点。
README 所述的「4 处宿主系统胶水」是主干，实际展开为下列逐项工作。

## 现状

| 胶水 | 状态 | 实现 |
|---|---|---|
| 2. 进程身份 libproc | ✅ 已完成 | `mono_probe/process.py` 新增 `WindowsProcesses`（kernel32 OpenProcess / GetProcessTimes / QueryFullProcessImageNameW），`MacProcesses.__new__` 在 win32 委托给它 |
| 3. 文件锁 fcntl.flock | ✅ 已完成 | `platform_compat.py` 用 `msvcrt.locking` 实现 flock（LOCK_EX/SH/NB/UN） |
| 1. Frida 挂钩模块名 | ⬜ 待做 | `resident_agent.js` 里 `libmonobdwgc-2.0.dylib` → Windows Mono DLL 名 |
| 4. 时钟/线程基元 + 编译链 | ⬜ 待做 | `mach_absolute_time` → `QueryPerformanceCounter`；`pthread_main_np` → Windows 主线程检测；clang arm64 → MinGW-w64 GCC |

## 详细改造清单

### A. Mono 运行时（Windows）

- 来源：Mono 官方 6.12.0 x64 MSI（MIT 许可），下载到 `local/mono-runtime-win/`。
- 需提取：`libmonoboehm-2.0.dll`（Boehm GC，对应 macOS 的 libmonobdwgc）、`mono-native.dll` 或 `libmono-native.dll`、`mscorlib.dll` 及 `etc/mono/config`。
- 差异：官方 Mono **没有** Unity 私有符号 `mono_unity_class_try_get_vtable`。

### B. owned_host.c（自建靶机）

- `#define _DARWIN_C_SOURCE` → Windows 等价（去掉）。
- `<sys/resource.h>` 的 `setrlimit(RLIMIT_CORE)` → Windows 无对应，直接删除（仅禁 core dump）。
- `<unistd.h>` 的 `alarm(60)` → Windows 无对应，删除或用 `SetTimer`。
- `__attribute__((visibility("default")))` → MSVC/GCC Windows 用 `__declspec(dllexport)` 或保持 GCC 属性（MinGW 支持）。
- 链接：GCC 直接链接 `libmonoboehm-2.0.dll`，需要对应的导入库（`.dll.a` 或生成）。
- 输出：`v3-owned-host.exe`。

### C. resident_engine.c（Frida CModule 源码）

- `mono_unity_class_try_get_vtable(domain, klass)` → 标准 Mono 的 `mono_class_vtable(domain, klass)`（官方 Mono 有此符号），需确认签名与语义一致。
- `engine_pthread_main_np` / `engine_mach_time` 是 JS 注入的外部函数，改为 Windows 基元后由 JS 提供。

### D. resident_agent.js（Frida agent）

- 平台校验：`Process.platform !== "darwin"` → `"windows"`；`Process.arch !== "arm64"` → `"x64"`。
- 模块：`Process.findModuleByName("libmonobdwgc-2.0.dylib")` → Windows Mono DLL 名；`EngineConfig.runtimePath` 对齐。
- 系统库：`libsystem_pthread.dylib` / `libsystem_kernel.dylib` → `kernel32.dll`。
- 时钟：`mach_timebase_info` + `mach_absolute_time` → `QueryPerformanceCounter` + `QueryPerformanceFrequency`（返回纳秒或 ticks，需与 C 侧的 COMMAND_TIMEBASE_NUMER/DENOM 对齐）。
- 主线程：`pthread_main_np` → Windows 主线程检测（比较当前线程 id 与进程主线程 id，可用 `Process.getCurrentThreadId()` 与启动时记录的主线程 id）。
- CModule imports：`engine_pthread_main_np` / `engine_mach_time` 改为对应 Windows 实现或直接在 CModule 内用 Frida 提供的 Gum API。

### E. mono_demo/tooling.py（编译链）

- `check_runtime()`：Windows 分支读取环境变量指定的 Mono DLL/corlib/native，计算 sha256，不再强制 dylib。
- `compile_c()`：`/usr/bin/clang -arch arm64 ...` + `install_name_tool` → MinGW GCC（`/c/msys64/mingw64/bin/gcc.exe`），链接 Windows Mono 导入库，去掉 rpath/install_name_tool。
- `prepare_mono_dirs()`：symlink mscorlib.dll → Windows 上复制文件（symlink 需管理员权限）。
- `_discover_unity_mono_bundle()`：增加 Windows 路径探测（`Program Files/Mono`、项目内 `local/mono-runtime-win`）。

### F. offline_il/tooling.py（.NET SDK）

- `bootstrap()` 硬编码 `sys.platform != darwin` 拒绝，且 toolchain.json 锁定 osx-arm64 SDK URL + SHA512。
- 需新增 win-x64 SDK 条目（`dotnet-sdk-10.0.403-win-x64.zip`，已验证可下载），并让 bootstrap 按平台选择。
- ILSpy 是 any-framework nupkg，跨平台通用，无需改。

### G. builder.py / session.py

- `_index_assembly` 用 `dotnet_path()`，Windows 上路径是 `.exe`（`toolchain_root()/dotnet/dotnet.exe`），`dotnet_path()` 需按平台加 `.exe`。
- manifest 的 `sources_sha256` 基于源码文件内容，Windows 换行符必须为 LF（已处理）。

## 风险点

1. **Unity 私有符号**：`mono_unity_class_try_get_vtable` 用 `mono_class_vtable` 替代后，字段读取的 vtable 语义需实测对齐，否则反射探测会失败。
2. **Frida CModule 在 Windows 的编译器**：Frida 的 `toolchain: "internal"` 在 Windows 上用内置 tinycc，能否编译 resident_engine.c 的 glib/gum 调用需实测。
3. **时钟对齐**：Windows QPC 与 macOS mach_absolute_time 的 timebase 不同，C 侧 `COMMAND_TIMEBASE_*` 宏与 JS 侧计算必须一致，否则动作超时判定失准。
4. **下载与体积**：Mono MSI 161MB，网络较慢，需续传；工具链全部放 `local/`（gitignore）。

## 验证目标

- `python -m tools.run_tests contract` 全绿（含 `test_v3_resident_engine_hooks_only_static_exports...`）
- `python -m tools.run_tests owned` 全绿（真实 Frida 附加 + 三层 HTTP）
- `python -m mono_gameplay.service_stack preflight` 返回 `preflight_ok`
- `python -m mono_gameplay.service_stack start` + `run-demo` 合成对局完成
