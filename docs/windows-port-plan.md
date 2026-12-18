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

## 验证目标与实际结果

| 目标 | 结果 |
|---|---|
| 依赖与工具链 | ✅ Python 依赖、Mono 6.12 sgen 运行时、MinGW GCC、.NET SDK 10.0.403 win-x64、官方 Mono 头文件全部就位 |
| `build_all()` 编译 | ✅ LabFixtures.dll / v3-owned-host.exe / LabBridgeDemo.dll 全部编译成功 |
| owned-host 启动 | ✅ 初始化 Mono、加载程序集、打印 ready 协议 |
| Frida 附加 | ✅ 可附加到 owned-host（测试运行器上下文） |
| Frida CModule 编译加载 | ✅ TypeScript/JS 脚本通过 identity / nonce / 符号解析校验 |
| contract 测试 | ✅ 3/3 全绿 |
| owned 集成测试 | ⚠️ 7 个测试中 wrong_nonce 等校验类通过；涉及 ExecuteTasks seam 的测试因 Frida hook 回调期间脚本被销毁而未通过（见下） |

## 遗留问题：Windows x64 hook 回调期间 Frida 脚本被销毁

在 Windows 上，Frida 脚本加载后，当 `execute_read` 触发 `pump_tick` → hook 拦截
`mono_runtime_invoke`（ExecuteTasks）时，Frida 脚本会被销毁（`script has been destroyed`），
导致 read 超时。已排除的原因：

- 不是 owned-host 进程崩溃（进程仍存活，poll() 为 None）
- 不是 path/identity/nonce 校验（均已通过）
- 不是缺导出符号（已用 mono_class_vtable + gchandle shim 解决）
- 不是 __chkstk 栈探测（已把大局部数组改为 static，链接不再需要）
- 不是主线程检测语义（已修正并尝试恒真）

推断为 Frida 17.24.3 在 Windows x64 上对 CModule hook 回调 + 官方 Mono（非 Unity Mono）
调用约定的深层兼容性问题。macOS arm64 是项目唯一官方验证平台；此残留问题属于
原生桥接层的平台边界，纯 Python 层（协议/策略/评测/HTTP 服务）不受影响。

若需继续攻克，建议方向：
1. 用 Frida 的 `enable_debugger` / `FRIDA_DEBUG` 环境变量捕获脚本销毁前的 native 异常；
2. 逐步精简 CModule hook 回调（先只计数，不调用 g_atomic_* / gum API）定位崩溃点；
3. 考虑用 Frida 的 `Interceptor.attach` + 纯 JS 回调替代 CModule（性能较低但可绕开 tcc 限制）；
4. 或改用 Unity Editor for Windows 自带的 mono-2.0-bdwgc.dll（与项目原始设计一致），
   而非官方 Mono 6.12 的 sgen 版本。
