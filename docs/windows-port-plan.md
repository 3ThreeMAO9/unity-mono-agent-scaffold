# Windows 原生桥接层移植方案

本文件记录把 Frida + Unity Mono 原生桥接层从 macOS arm64 移植到 Windows x64 的完整改造点。
README 所述的「4 处宿主系统胶水」是主干，实际展开为下列逐项工作。

## 现状

| 胶水 | 状态 | 实现 |
|---|---|---|
| 2. 进程身份 libproc | ✅ 已完成 | `mono_probe/process.py` 新增 `WindowsProcesses`（kernel32 OpenProcess / GetProcessTimes / QueryFullProcessImageNameW），`MacProcesses.__new__` 在 win32 委托给它 |
| 3. 文件锁 fcntl.flock | ✅ 已完成 | `platform_compat.py` 用 `msvcrt.locking` 实现 flock（LOCK_EX/SH/NB/UN） |
| 1. Frida 挂钩模块名 | ✅ 已完成 | Windows 使用 `resident_agent_win.js`，挂钩 `mono-2.0-sgen.dll`（官方 Mono 6.12 x64）；`build_engine_script_source` 对 Unity 私有符号做等价映射 |
| 4. 时钟/线程基元 + 编译链 | ✅ 已完成 | `mach_absolute_time` → `QueryPerformanceCounter` NativeCallback；`pthread_main_np` → Windows 主线程检测；clang arm64 → MinGW-w64 GCC + 导入库 |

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

## 验证目标与实际结果

| 目标 | 结果 |
|---|---|
| 依赖与工具链 | ✅ Python 依赖、Mono 6.12 sgen 运行时、MinGW GCC、.NET SDK 10.0.403 win-x64、官方 Mono 头文件全部就位 |
| `build_all()` 编译 | ✅ LabFixtures.dll / v3-owned-host.exe / LabBridgeDemo.dll 全部编译成功 |
| owned-host 启动 | ✅ 初始化 Mono、加载程序集、打印 ready 协议 |
| Frida 附加 | ✅ 可附加到 owned-host |
| Frida CModule 编译加载 | ✅ TypeScript/JS 脚本通过 identity / nonce / 符号解析校验 |
| contract 测试 | ✅ 3/3 全绿 |
| owned 集成测试 | ✅ 7/7 全绿（400KB 读取与 GC 句柄平衡、顺序重连、反射探针 + HTTP 只读路由、命令抢占与取消、零派发预检与 unknown 解析、三层 HTTP 对局闭环） |

## 已解决的问题（根因记录）

### 1. Windows x64 hook 回调期间脚本被销毁、`tick` 挂起（已修复）

**现象**：`execute_read` 提交后 `pump_tick()` 不返回，随后任何 RPC 报 `script has been destroyed`，但 owned-host 进程仍存活。

**定位过程**：
- 纯 JS `Interceptor.attach` 钩 `mono_runtime_invoke` / `mono_runtime_try_invoke` 正常，排除 Gum 本身；
- 最小 CModule 回调（计数、调用 `QueryPerformanceCounter` NativeCallback、主线程回调）均正常；
- 截断 `execute_read_mailbox` 发现卡点在 `memcpy(local_channel, read_mailbox.channel, 64)`；
- 挂起时抓主线程上下文：RIP 固定停在 frida-agent 内置 `memcpy` 的 `vmovdqu %ymm1,-0x40(%rcx,%r9,1)`，目标地址页保护为 `0x20 = PAGE_EXECUTE_READ`（源页为 `PAGE_READWRITE`）。写只读页触发访问违例，Frida 异常处理使该指令被反复重试，主线程永久卡死并销毁脚本。

**根因**：Windows 适配时为避开 `__chkstk` 导入，把 `local_channel / local_req / local_args` 改成了 `static`，而 Frida CModule（tcc）的静态数据页在加载后被映射为只读（RX）。**CModule 内的静态变量不可写**。

**修复**：撤销 `static` 改写；小缓冲（`local_channel[64]`、`local_req[40]`、`local_roots`、`local_opts`，合计 < 1KB）留在栈上（帧小于 4KB，不需要 `__chkstk`）；16KB 的 `args_json` 拷贝改用 JS 侧 `Memory.alloc(16384)` 的可写缓冲，通过 `engine_scratch` 数据 import 传给 CModule（`mono_gameplay/bridge/runtime.py`、`resident_agent_win.js`）。

### 2. `probe._pid_alive` 在 Windows 上误用 `os.kill(pid, 0)`（已修复）

CPython 在 Windows 上把 `os.kill(pid, 0)` 映射为 `TerminateProcess(pid, 0)`，不是存活探测，会真的杀掉目标进程。改为 Win32 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetExitCodeProcess == STILL_ACTIVE`。同时修正 `tests/test_bridge_v3_owned.py` 中 `MacProcesses().uid and os.getpid()`（Windows 上 `geteuid() == 0` 为假值，导致写入的 `game_service_pid` 为 0）。

### 3. POSIX 权限位模拟跨进程失效（已修复）

`platform_compat.py` 的权限位覆盖表原先只存在进程内存中，新进程看到已有目录的真实 `0o777` 会拒绝通过私有目录校验（`local/probe-errors`、租约、日志）。现将权限表持久化到 `local/.posix-modes.json`，并在 `chmod/mkdir/open(O_CREAT)` 时更新，跨进程/跨次运行一致。

## 说明

- 官方 Mono 6.12 x64 的 `mono-2.0-sgen.dll` 缺少 Unity 私有导出 `mono_unity_class_try_get_vtable` 与 `mono_gchandle_*_v2`：前者映射为标准 `mono_class_vtable`，后者在 C 侧注入 `wb_*_handle` shim 以保持 `void*` 句柄语义（与 `owned_host_win.c` 的 shim 一致）。
- Windows 上 `Process.mainModule` 可能指向 Frida 注入的辅助 DLL，`resident_agent_win.js` 改为在 `Process.enumerateModules()` 中按可执行文件全路径查找 owned-host 镜像。
- 若后续换用 Unity Editor for Windows 自带的 `mono-2.0-bdwgc.dll`，可去掉上述符号映射/shim，但当前官方 Mono 6.12 方案已通过全部 owned 集成测试。
