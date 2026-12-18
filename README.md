# Unity Mono Agent Scaffold

面向回合制战术决策研究与 **Unity Mono 进程内安全桥接架构教学**的开源研究脚手架（Research Scaffold）。

> **免责声明**：本项目为独立的系统架构与智能体决策研究样板，与任何商业游戏厂商无关联或背书关系；代码在底层物理绑定自建合成测试靶机，严禁用于接入、修改或自动化操作任何商业在线游戏客户端。

## 合规与安全设计边界（Clean-Room & Owned-Host Isolation）

本仓库仅提供**通用架构样板、开发方法论与纯离线策略评测**，严格排除任何针对商业在线游戏进程的现成注入或自动化外挂功能：

1. **物理级自建靶机隔离（Mandatory `owner_nonce`）**：[`BridgeRuntime`](mono_gameplay/bridge/runtime.py) 与原生 [`resident_agent.js`](mono_gameplay/bridge/native/resident_agent.js) 在底层强制校验 64 位随机 `demo_probe_nonce`，**物理上仅允许附加到本进程自启动的合成测试宿主 `v3-owned-host`**，拒绝附加任何外部商业应用进程。
2. **零商业二进制、零私有字段导出表、零反挂机绕过**：不包含任何商业游戏 `.dll`、反编译源码、批量私有字段签名表、启动器操控或防暂离绕过逻辑（由 [`tests/test_no_jit_hooks.py`](tests/test_no_jit_hooks.py) 静态合约自动守卫）。
3. **纯离线策略与脱敏测试集**：`fixtures/` 下所有卡牌局面均为合成或完全脱敏的静态协议快照，用于评测规则搜索与大语言模型多步规划。

---

## 项目内容（三层解耦架构）

项目完整演示 **Bridge → Game Service → Policy Service** 三层架构在自建合成靶机上的闭环运行：

- **Bridge 层（`mono_gameplay/bridge/`、`mono_probe/`、`offline_il/`）**：
  - 使用 `.NET System.Reflection.Metadata` 扫描自建靶机程序集生成 `Profile.demo.g.cs`（MVID + MetadataToken 强校验）；
  - Frida CModule 仅挂钩 `libmonobdwgc-2.0.dylib` 的静态导出符号（`mono_runtime_try_invoke` / `mono_runtime_invoke`），严禁修改 Mono JIT 共享代码页；
  - 实现读写双邮箱抢占、`op=0..4` 动作状态机、SQLite WAL `action_leases` 账本及免重编反射探针 `bridge.probe`。
- **Game Service 层（`mono_gameplay/game_service.py`、`game_truth.py`）**：
  - 管理 `OwnedHostProcess` 与唯一常驻 `BridgeRuntime`，提供 `:8764` 控制面（`/v1/health`、`/v1/truth`、`/v1/run_demo_match`）与 `:18764` 零锁只读网关（`/v1/read`）；
  - 将靶机状态投影为标准 `decision_protocol_v2` 快照并驱动策略对局闭环。
- **Policy Service 层（`mono_gameplay/policy_service.py`、`policies/`）**：
  - 独立 `:8765` HTTP 策略服务（`/v2/handshake`、`/v2/decide`、`/v2/events`），内置随机、规则、确定性 Beam Search 与可插拔单／双路 LLM 策略底座。

---

## 平台与前置依赖

- **当前验证平台**：macOS Apple Silicon（`arm64`）。
- **Python 与依赖包**：Python `>= 3.11`（`pip install -e .` 安装 `frida==17.24.3`、`Jinja2==3.1.6`、`jsonschema==4.25.1`）。
- **系统编译与本地工具链**：Xcode Command Line Tools（`clang`、`install_name_tool`）；`.NET SDK 10.0.403` 与 `ILSpyCmd` 由下方 `bootstrap` 自动下载至本地 `local/`，无需全局安装。
- **Unity Mono 基础运行库（非游戏业务 DLL）**：`v3-owned-host` 仅只读链接 3 个标准 Unity Mono 运行库（`libmonobdwgc-2.0.dylib`、`libmono-native.dylib`、`mscorlib.dll`），可从官方开源仓库 [`Unity-Technologies/mono`](https://github.com/Unity-Technologies/mono)（MIT）自编译、从免费版 Unity Editor 获取，或通过环境变量 `MONO_RUNTIME_DYLIB_PATH` / `MONO_CORLIB_DLL_PATH` / `MONO_NATIVE_DYLIB_PATH` 指定。

## 跨平台说明

整体方案基于 Unity 桌面端的跨平台机制设计，**约 95% 代码在桌面端（Windows / macOS / Linux）直接通用**：

- **适用边界（桌面端 Mono vs 移动端 IL2CPP）**：桌面端 Unity Mono 采用标准 PE/CIL `.dll`、`UnitySynchronizationContext` 主线程队列及相同的 Mono C 嵌入导出函数，因此 C# 桥接代码、`offline_il` 元数据索引器、三层 HTTP 服务、SQLite WAL 租约与全部策略无需修改。（移动端 IL2CPP AOT 无 Mono 运行时，不适用本方案。）
- **迁往 Windows / Linux 仅需替换 4 处宿主系统胶水**：
  1. Frida 挂钩模块名改为 `mono-2.0-bdwgc.dll`（Windows）或 `libmonobdwgc-2.0.so`（Linux）；
  2. `mono_probe/process.py` 中的 `libproc` 进程身份读取替换为对应平台 API；
  3. `mono_probe/target_lock.py` 中的 `fcntl.flock` 替换为跨平台文件锁；
  4. `resident_engine.c` 的 `mach_absolute_time` 与 `mono_demo/tooling.py` 编译链切换为目标平台工具链。

### Windows 运行说明

本仓库已在 Windows 11 + Python 3.13 上完成适配，**纯 Python 层与 Frida 原生桥接层（含真实 `owned-v3-host` 读写、三层 HTTP 对局闭环）均可运行**。项目自带的 `platform_compat.py` 提供 POSIX 兼容层，`mono_probe/process.py` 增加了 `WindowsProcesses`。

1. **安装依赖并启用兼容层**（PowerShell）：
   ```powershell
   python -m venv local\mono-probe-venv
   .\local\mono-probe-venv\Scripts\python.exe -m pip install -e .
   .\local\mono-probe-venv\Scripts\python.exe tools\enable_windows_compat.py
   ```
   `enable_windows_compat.py` 会在 venv 的 `site-packages` 写入 `sitecustomize.py`，自动加载 `platform_compat.py`。每次新建 venv 后执行一次即可。若仓库从 Git 检出时为 CRLF，需先执行 `git config core.autocrlf false` 并以 LF 重新检出，否则策略描述符的源码字节哈希会与固定值不符。
   兼容层把 POSIX 权限位记录持久化在 `local/.posix-modes.json`，使跨进程的私有目录校验（`local/probe-errors`、租约、日志）行为一致。

2. **准备 Windows 原生工具链**（均放在 gitignore 的 `local/` 下）：
   - **Mono 运行时**：官方 Mono 6.12.0 x64 MSI（MIT）解压后，将 `bin/mono-2.0-sgen.dll`、`lib/mono/4.5/mscorlib.dll`、`libmono-btls-shared.dll` 放入 `local/mono-runtime-win/runtime/`（官方 Mono 没有 Unity 私有符号 `mono_unity_class_try_get_vtable` 与 `*_v2` GC 句柄 API，Windows 适配在脚本层做了等价映射与 shim）；`mono_demo/tooling.py` 会用 MinGW-w64 GCC + 生成的导入库 `libmono-2.0-sgen.dll.a` 编译 `v3-owned-host.exe`。
   - **C 头文件**：`local/mono-demo/include/` 放置 Mono 头文件（26 个）。
   - **.NET SDK**：`local/offline-il/dotnet/`（`offline_il.tooling.bootstrap` 自动下载 `dotnet-sdk-10.0.403-win-x64`）。
   - **GCC**：MSYS2 MinGW-w64（`C:\msys64\mingw64\bin\gcc.exe`，需在 PATH 中）。

3. **运行离线测试与策略评测**（均已验证通过）：
   ```powershell
   .\local\mono-probe-venv\Scripts\python.exe -m tools.run_tests fast
   .\local\mono-probe-venv\Scripts\python.exe -m tools.run_tests contract
   .\local\mono-probe-venv\Scripts\python.exe -m tools.run_tests owned
   .\local\mono-probe-venv\Scripts\python.exe tools\evaluate_policy_benchmark.py --policy warrior_beam
   ```

4. **单独启动 Policy Service**（已验证 `:18765` 监听、`/v1/policies` 返回策略列表）：
   ```powershell
   .\local\mono-probe-venv\Scripts\python.exe -m mono_gameplay.policy_service --host 127.0.0.1 --port 18765 --default-policy random --records local\verify-policy
   ```

5. **原生桥接层（Windows 适配状态）**：README 所述的 4 处宿主胶水已全部移植到 Windows x64——进程身份（`WindowsProcesses`）、文件锁（`platform_compat` 的 msvcrt flock）、Frida 模块名（`resident_agent_win.js`，挂钩 `mono-2.0-sgen.dll`）、时钟与编译链（`QueryPerformanceCounter` + MinGW GCC）。验证结果：
   - `build_all()` 编译 `LabFixtures.dll` / `v3-owned-host.exe` / `LabBridgeDemo.dll` 成功；
   - `contract` 3/3 全绿；`owned` 7/7 全绿（真实 Frida 附加、CModule 加载、400KB 读取与 GC 句柄平衡、顺序重连、反射探针、命令抢占与取消、零派发预检、三层 HTTP 对局闭环）。

   详细改造点、Windows 平台差异与已解决问题的根因分析见 [`docs/windows-port-plan.md`](docs/windows-port-plan.md)。

> 注：批量运行 `fast` 测试时，若沙箱对临时目录的批量删除设置了阈值，少数使用 `TemporaryDirectory` 的用例可能在清理阶段被环境拦截；单独运行这些用例均通过，属测试环境限制而非代码缺陷。

---

## 用法

### 1. 安装环境与工具链

```sh
python3 -m venv local/mono-probe-venv
local/mono-probe-venv/bin/pip install -e .

# 拉取固定版本 .NET SDK 10.0.403 与 ILSpyCmd 到 local/offline-il（或设 HS_LAB_TOOLCHAIN_DIR 复用已有目录）
PYTHONDONTWRITEBYTECODE=1 local/mono-probe-venv/bin/python -m offline_il.tooling bootstrap
```

### 2. 编译靶机并运行全量测试

```sh
local/mono-probe-venv/bin/python -m tools.run_tests owned     # 自有合成靶机真实 Frida + 三层 HTTP 对局集成测试
local/mono-probe-venv/bin/python -m tools.run_tests contract  # 零 JIT Hook / 零源码拼接 / 零外部客户端绑定检查
local/mono-probe-venv/bin/python -m tools.run_tests full      # 全量测试（fast + contract + owned）
```

### 3. 启动三层服务栈、实时反射探测与合成对局演示

```sh
# 终端 1：启动 Policy Service (:8765) + Game Service (:8764/:18764) + OwnedHostProcess
local/mono-probe-venv/bin/python -m mono_gameplay.service_stack start

# 终端 2：免重编反射查看合成靶机中的 C# 类型与实例字段
local/mono-probe-venv/bin/python -m mono_gameplay.bridge.probe status
local/mono-probe-venv/bin/python -m mono_gameplay.bridge.probe dump SceneMgr
local/mono-probe-venv/bin/python -m mono_gameplay.bridge.probe path SceneMgr.s_instance.m_mode

# 终端 2：驱动三层服务栈在合成靶机上完整打完一局演示对局并自动结算回主菜单
local/mono-probe-venv/bin/python -m mono_gameplay.service_stack run-demo --policy random
```

### 4. 离线策略基准评测与本地 LLM 网关

LLM 策略默认请求本机回环兼容端点（如运行在 `127.0.0.1:5001` 的 LiteLLM / vLLM 等本地代理，支持 `/v1/responses` 与 `/v1/chat/completions`；可选设 `HS_LLM_API_KEY`）：

```sh
# 评测确定性 Beam Search 策略（38 题火炮战脱敏题库，无需联网）
local/mono-probe-venv/bin/python tools/evaluate_policy_benchmark.py --policy warrior_beam

# 通过本地兼容网关评测 LLM 策略
local/mono-probe-venv/bin/python tools/evaluate_policy_benchmark.py \
  --policy warrior_llm_v8 \
  --llm-endpoint http://127.0.0.1:5001/v1/responses \
  --llm-model o4-mini \
  --llm-reasoning-effort low
```

## 文档导航

- [Agent 开发与安全规范（AGENTS.md）](AGENTS.md)
- [文档总索引](docs/README.md)
- [V3 桥接架构与新通道开发指南](docs/bridge-v3-guide.md)
- [Game Truth 与 WAL 动作租约恢复设计](docs/state-authority.md)
- [决策协议 v2 设计](docs/decision-protocol-v2-design.md) 与 [紧凑 LLM 契约 Schema](docs/llm-policy.schema.json)

采用 [MIT License](LICENSE) 开源。
