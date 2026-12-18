"use strict";

const IS_WINDOWS = Process.platform === "windows";
function _normPath(p) { return String(p).toLowerCase().replace(/\//g, "\\"); }
// On Windows, Frida's Process.mainModule can report an injected helper DLL
// (e.g. dsparse.dll), so verify the owned-host image is present among loaded
// modules instead of trusting the "main" module slot.
function _findHostModule() {
  const want = _normPath(ENGINE_CONFIG.executable);
  return Process.enumerateModules().find(m => _normPath(m.path) === want) || null;
}
const hostModule = IS_WINDOWS ? _findHostModule() : Process.mainModule;
function _hostImageLoaded() { return hostModule !== null; }
if (Process.id !== ENGINE_CONFIG.pid ||
    (IS_WINDOWS ? Process.platform !== "windows" : Process.platform !== "darwin") ||
    (IS_WINDOWS ? Process.arch !== "x64" : Process.arch !== "arm64") ||
    Process.pointerSize !== 8 ||
    (IS_WINDOWS ? !_hostImageLoaded() : Process.mainModule.path !== ENGINE_CONFIG.executable) ||
    Frida.version !== "17.24.3") {
  throw new Error("bridge_engine_identity_mismatch");
}

if (typeof ENGINE_CONFIG.ownerNonce !== "string" || ENGINE_CONFIG.ownerNonce.length !== 64) {
  throw new Error("bridge_engine_unowned_target_forbidden");
}
{
  const noncePtr = hostModule.findExportByName("demo_probe_nonce");
  if (noncePtr === null ||
      noncePtr.readUtf8String(64) !== ENGINE_CONFIG.ownerNonce ||
      noncePtr.add(64).readU8() !== 0) {
    throw new Error("bridge_engine_nonce_mismatch");
  }
}

const monoRuntime = Process.findModuleByName(IS_WINDOWS ? "mono-2.0-sgen.dll" : "libmonobdwgc-2.0.dylib");
if (monoRuntime === null || monoRuntime.path !== ENGINE_CONFIG.runtimePath) {
  throw new Error("bridge_engine_runtime_mismatch");
}

const callSettings = { scheduling: "exclusive", traps: "none", exceptions: "steal" };
let timebaseNumer, timebaseDenom;
let machTimeFn, pthreadMainFn;

if (IS_WINDOWS) {
  const kernelMod = Process.findModuleByName("kernel32.dll");
  if (kernelMod === null) {
    throw new Error("bridge_engine_kernel_missing");
  }
  const qpcFn = kernelMod.findExportByName("QueryPerformanceCounter");
  const qpfFn = kernelMod.findExportByName("QueryPerformanceFrequency");
  if (qpcFn === null || qpfFn === null) {
    throw new Error("bridge_engine_system_exports_missing");
  }
  const freqBuf = Memory.alloc(8);
  new NativeFunction(qpfFn, "bool", ["pointer"], callSettings)(freqBuf);
  const frequency = freqBuf.readU64().toNumber();
  if (frequency === 0) {
    throw new Error("bridge_engine_timebase_invalid");
  }
  // QPC ticks -> nanoseconds: ticks * 1e9 / frequency.
  timebaseNumer = 1000000000;
  timebaseDenom = frequency;
  // CModule's engine_mach_time has signature u64 (void); QPC is bool (pointer).
  // Wrap QPC in a NativeCallback with the expected signature.
  const qpc = new NativeFunction(qpcFn, "bool", ["pointer"], callSettings);
  const tickBuf = Memory.alloc(8);
  machTimeFn = new NativeCallback(() => {
    qpc(tickBuf);
    return tickBuf.readU64();
  }, "uint64", []);
  // Main-thread check. On the owned synthetic host, ExecuteTasks is only ever
  // invoked from its single managed main loop, so treat every invocation as
  // main-thread (pthread_main_np() == 1). Win32 thread ids from Toolhelp32 are
  // a different namespace than Frida's, so an id comparison is unreliable here.
  pthreadMainFn = new NativeCallback(() => 1, "int", []);
  // Keep strong references so the GC cannot collect callbacks passed to CModule.
  globalThis.__v3WinCallbacks = globalThis.__v3WinCallbacks || [];
  globalThis.__v3WinCallbacks.push(pthreadMainFn, machTimeFn);
} else {
  const pthreadMod = Process.findModuleByName("libsystem_pthread.dylib");
  if (pthreadMod === null || pthreadMod.path !== "/usr/lib/system/libsystem_pthread.dylib") {
    throw new Error("bridge_engine_pthread_missing");
  }
  const kernelMod = Process.findModuleByName("libsystem_kernel.dylib");
  if (kernelMod === null || kernelMod.path !== "/usr/lib/system/libsystem_kernel.dylib") {
    throw new Error("bridge_engine_kernel_missing");
  }
  const timebaseFn = kernelMod.findExportByName("mach_timebase_info");
  machTimeFn = kernelMod.findExportByName("mach_absolute_time");
  pthreadMainFn = pthreadMod.findExportByName("pthread_main_np");
  if (timebaseFn === null || machTimeFn === null || pthreadMainFn === null) {
    throw new Error("bridge_engine_system_exports_missing");
  }
  const ratioBuf = Memory.alloc(8);
  if (new NativeFunction(timebaseFn, "int", ["pointer"], callSettings)(ratioBuf) !== 0 ||
      ratioBuf.readU32() === 0 ||
      ratioBuf.add(4).readU32() === 0) {
    throw new Error("bridge_engine_timebase_invalid");
  }
  timebaseNumer = ratioBuf.readU32();
  timebaseDenom = ratioBuf.add(4).readU32();
}

const engineStateBuf = Memory.alloc(4096);
const readMailboxBuf = Memory.alloc(557056);
const commandMailboxBuf = Memory.alloc(98304);
// Writable 16KB scratch for args_json copies inside the CModule hook path.
// CModule's own static data pages are mapped execute-read only on Windows,
// so the C code must not write into its own statics.
const scratchBuf = Memory.alloc(16384);

const imports = {
  engine_state: engineStateBuf,
  read_mailbox: readMailboxBuf,
  command_mailbox: commandMailboxBuf,
  engine_scratch: scratchBuf,
  engine_pthread_main_np: pthreadMainFn,
  engine_mach_time: machTimeFn
};
// No __chkstk import: CModule stack frames stay under the Windows x64 4KB
// probe threshold because the large args buffer lives in `scratchBuf`.

for (const name of ENGINE_CONFIG.exports) {
  const sym = monoRuntime.findExportByName(name);
  if (sym === null) {
    throw new Error("bridge_engine_export_missing:" + name);
  }
  imports[name] = sym;
}

const fullCSource =
  "#define COMMAND_TIMEBASE_NUMER " + timebaseNumer + "ULL\n" +
  "#define COMMAND_TIMEBASE_DENOM " + timebaseDenom + "ULL\n" +
  ENGINE_CONFIG.headerDefines + "\n" +
  ENGINE_CONFIG.cSource;

const cm = new CModule(fullCSource, imports, { toolchain: "internal" });

const stateBytes = new NativeFunction(cm.engine_state_bytes, "uint", [], callSettings)();
const readBytes = new NativeFunction(cm.read_mailbox_bytes, "uint", [], callSettings)();
const cmdBytes = new NativeFunction(cm.command_mailbox_bytes, "uint", [], callSettings)();
if (stateBytes > 4096 || readBytes > 557056 || cmdBytes > 98304) {
  throw new Error("bridge_engine_buffer_overflow:" + stateBytes + ":" + readBytes + ":" + cmdBytes);
}

new NativeFunction(cm.engine_init, "void", [], callSettings)();

const stopNative = new NativeFunction(cm.engine_stop, "void", [], callSettings);
const statNative = new NativeFunction(cm.engine_stat, "uint", ["uint"], callSettings);
const assemblyIdentityNative = new NativeFunction(cm.engine_assembly_identity, "pointer", ["uint"], callSettings);
const submitReadNative = new NativeFunction(
  cm.submit_read_op,
  "int",
  ["pointer", "pointer", "pointer", "uint", "pointer", "uint", "pointer", "uint", "pointer"],
  callSettings
);
const pollReadNative = new NativeFunction(
  cm.poll_read_op,
  "int",
  ["uint", "pointer", "uint", "pointer", "pointer", "pointer", "pointer"],
  callSettings
);
const submitCmdNative = new NativeFunction(
  cm.submit_command_op,
  "int",
  ["pointer", "int", "pointer", "pointer", "int", "int", "uint", "pointer", "uint", "pointer", "uint", "pointer"],
  callSettings
);
const pollCmdNative = new NativeFunction(
  cm.poll_command_op,
  "int",
  ["uint", "pointer", "uint", "pointer", "pointer", "pointer", "pointer"],
  callSettings
);

const readCopyBuf = Memory.alloc(524288);
const cmdCopyBuf = Memory.alloc(65536);
const rootsBuf = Memory.alloc(8 * 64);
const optRootsBuf = Memory.alloc(4 * 64);
const genOutBuf = Memory.alloc(8);
const lenOutBuf = Memory.alloc(8);
const errOutBuf = Memory.alloc(8);
const metaOutBuf = Memory.alloc(8 * 4);
const ticksOutBuf = Memory.alloc(2 * 8);

const listeners = [];
globalThis.__v3BridgeEngineLifetime = {
  cm,
  engineStateBuf,
  readMailboxBuf,
  commandMailboxBuf,
  scratchBuf,
  readCopyBuf,
  cmdCopyBuf,
  rootsBuf,
  optRootsBuf,
  listeners
};

try {
  listeners.push(
    Interceptor.attach(monoRuntime.findExportByName("mono_runtime_try_invoke"), {
      onEnter: cm.on_inner_enter,
      onLeave: cm.on_inner_leave
    })
  );
  listeners.push(
    Interceptor.attach(monoRuntime.findExportByName("mono_runtime_invoke"), {
      onEnter: cm.on_enter,
      onLeave: cm.on_leave
    })
  );
  Interceptor.flush();
} catch (e) {
  stopNative();
  for (const l of listeners) l.detach();
  Interceptor.flush();
  throw new Error("bridge_engine_hook_install_failed");
}

let detached = false;

function packRoots(targetBuf, list, cap) {
  const rows = Array.isArray(list) ? list : [];
  if (rows.length > cap) throw new Error("bridge_roots_exceed_cap");
  targetBuf.writeByteArray(new ArrayBuffer(cap * 64));
  for (let i = 0; i < rows.length; i++) {
    const entry = targetBuf.add(i * 64);
    entry.add(0).writeU32(rows[i][1] >>> 0);
    entry.add(4).writeU32(rows[i][2] >>> 0);
    entry.add(8).writeUtf8String(String(rows[i][0]));
  }
  return rows.length;
}

function readEngineStats() {
  return {
    active: statNative(0),
    inflight: statNative(1),
    in_bridge: statNative(2),
    stopped: statNative(3),
    selected: statNative(4),
    outer_matches: statNative(5),
    inner_matches: statNative(6),
    outer_leaves: statNative(7),
    inner_leaves: statNative(8),
    lifetime_loads: statNative(9),
    lifetime_reads: statNative(10),
    lifetime_commands: statNative(11),
    lifetime_handles: statNative(13),
    lifetime_freed: statNative(14),
    seam_failure_flags: statNative(15),
    dispatch_validated: statNative(16) === 1,
    listeners: listeners.length,
    detached: detached
  };
}

rpc.exports = {
  engineStats() {
    const stats = readEngineStats();
    stats.bound_assembly = stats.dispatch_validated ? {
      name: assemblyIdentityNative(0).readUtf8String(),
      mvid: assemblyIdentityNative(1).readUtf8String().toLowerCase()
    } : null;
    return stats;
  },
  submitRead(spec) {
    if (detached) throw new Error("bridge_engine_detached");
    const chStr = Memory.allocUtf8String(String(spec.channel));
    const reqStr = Memory.allocUtf8String(String(spec.request_id));
    const argsStr = Memory.allocUtf8String(String(spec.args_json || "{}"));
    const rCnt = packRoots(rootsBuf, spec.required_roots, 8);
    const oCnt = packRoots(optRootsBuf, spec.optional_roots, 4);
    genOutBuf.writeU32(0);
    const ok = submitReadNative(
      chStr,
      reqStr,
      argsStr,
      (spec.result_limit || 524288) >>> 0,
      rootsBuf,
      rCnt >>> 0,
      optRootsBuf,
      oCnt >>> 0,
      genOutBuf
    );
    return { submitted: ok === 1, expected_generation: genOutBuf.readU32() };
  },
  pollRead(expectedGen) {
    lenOutBuf.writeU32(0);
    errOutBuf.writeS32(0);
    const ready = pollReadNative(
      expectedGen >>> 0,
      readCopyBuf,
      524288,
      lenOutBuf,
      errOutBuf,
      metaOutBuf,
      ticksOutBuf
    );
    if (ready !== 1) return { ready: false };
    const len = lenOutBuf.readU32();
    const err = errOutBuf.readS32();
    return {
      ready: true,
      error_code: err,
      bridge: err === 0 && len > 0 ? JSON.parse(readCopyBuf.readUtf8String(len)) : null,
      op_stats: {
        generation: metaOutBuf.readU32(),
        root_failure: metaOutBuf.add(4).readU32(),
        handles_allocated: metaOutBuf.add(8).readU32(),
        handles_freed: metaOutBuf.add(12).readU32(),
        os_thread_id: metaOutBuf.add(16).readU32(),
        raw_seen: metaOutBuf.add(20).readU32()
      },
      clock: {
        started_ticks: ticksOutBuf.readU64().toString(),
        finished_ticks: ticksOutBuf.add(8).readU64().toString(),
        numer: timebaseNumer,
        denom: timebaseDenom
      },
      engine: readEngineStats()
    };
  },
  submitCommand(spec) {
    if (detached) throw new Error("bridge_engine_detached");
    const chStr = Memory.allocUtf8String(String(spec.channel));
    const reqStr = Memory.allocUtf8String(String(spec.request_id));
    const argsStr = Memory.allocUtf8String(String(spec.args_json || "{}"));
    const rCnt = packRoots(rootsBuf, spec.required_roots, 8);
    const oCnt = packRoots(optRootsBuf, spec.optional_roots, 4);
    genOutBuf.writeU32(0);
    const ok = submitCmdNative(
      chStr,
      spec.operation | 0,
      reqStr,
      argsStr,
      (spec.ttl_ms || 0) | 0,
      (spec.expected_version || 0) | 0,
      (spec.result_limit || 65536) >>> 0,
      rootsBuf,
      rCnt >>> 0,
      optRootsBuf,
      oCnt >>> 0,
      genOutBuf
    );
    return {
      submitted: ok === 1,
      expected_generation: genOutBuf.readU32(),
      rpc_os_thread_id: Process.getCurrentThreadId()
    };
  },
  pollCommand(expectedGen) {
    lenOutBuf.writeU32(0);
    errOutBuf.writeS32(0);
    const ready = pollCmdNative(
      expectedGen >>> 0,
      cmdCopyBuf,
      65536,
      lenOutBuf,
      errOutBuf,
      metaOutBuf,
      ticksOutBuf
    );
    if (ready !== 1) return { ready: false };
    const len = lenOutBuf.readU32();
    const err = errOutBuf.readS32();
    return {
      ready: true,
      error_code: err,
      bridge: err === 0 && len > 0 ? JSON.parse(cmdCopyBuf.readUtf8String(len)) : null,
      op_stats: {
        generation: metaOutBuf.readU32(),
        root_failure: metaOutBuf.add(4).readU32(),
        handles_allocated: metaOutBuf.add(8).readU32(),
        handles_freed: metaOutBuf.add(12).readU32(),
        os_thread_id: metaOutBuf.add(16).readU32(),
        raw_seen: metaOutBuf.add(20).readU32()
      },
      clock: {
        started_ticks: ticksOutBuf.readU64().toString(),
        finished_ticks: ticksOutBuf.add(8).readU64().toString(),
        numer: timebaseNumer,
        denom: timebaseDenom
      },
      engine: readEngineStats()
    };
  },
  shutdownEngine() {
    if (detached) return { already_detached: true, engine: readEngineStats() };
    stopNative();
    for (const l of listeners) l.detach();
    Interceptor.flush();
    listeners.length = 0;
    detached = true;
    const deadline = Date.now() + 250;
    while ((statNative(0) !== 0 || statNative(1) !== 0 || statNative(2) !== 0) && Date.now() < deadline) {
      Thread.sleep(0.005);
    }
    return { detached: true, engine: readEngineStats() };
  }
};
