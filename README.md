# Locale-Emulator-Core

This repository holds the source codes of the core libraries of the [Locale-Emulator project](https://github.com/xupefei/Locale-Emulator).

## Build

Prerequisites:

 - Microsoft Visual Studio 2013/2015

Building steps:

 1. Extract `.7z` packages in `_Compilers`, `_Libs` and `_WDK` folders.
 2. Load .sln solution file.
 3. Compile.

## Notes

 - The `_Compilers` folder contains modified toolchain taken from Microsoft Visual Studio 2015. Please compare `link.bak` and `link.exe` for the modifications.
 - The `_WDK` folder contains [Windows Driver Kit](https://en.wikipedia.org/wiki/Windows_Driver_Kit) version 7.1 and 8.0.

## License

![enter image description here](http://www.gnu.org/graphics/lgplv3-147x51.png)

All source code files in `Loader`, `LoaderDll` and `LocaleEmulator` folders are licensed under [LGPL-3.0](https://opensource.org/licenses/LGPL-3.0).

If you want make any modification on these source codes while keeping new codes not protected by LGPL-3.0, please contact me for a sublicense instead.

---

## ARM64 Windows 支持（x86-32 程序在 ARM64 上运行）

### 目标与背景

本项目的修补目标是：**让 x86-32 日语程序在 ARM64 Windows 上，通过 Locale Emulator 的 WOW64 注入路径正常运行，文字不再乱码**。

这与另一个相关项目 [LRHook](https://github.com/luojunyuan/Locale_Remulator) 的目标**完全不同**：LRHook 是为了支持原生 64 位日语程序而写的，走 Detours API 拦截路线。我们的目标是修补 LE 现有机制，使其在 ARM64 宿主上对 x86-32 进程同样生效。

### ARM64 Windows 上的关键差异：CHPE（Compiled Hybrid PE）

ARM64 Windows 上，系统 DLL（kernel32.dll、user32.dll、kernelbase.dll 等）以 **CHPE 混合二进制**形式存在：
- 导出函数（供 x86-32 调用者使用）有一层标准的 **x86 thunk**（`8B FF 55 8B EC 5D 90 E9 [rel32]`），可以正常被 x86 opcode patch 工具（如 FunctionJumpVa/Detours）处理。
- 内部实现函数是**原生 ARM64 机器码**，x86 opcode 扫描器无法识别。

LE 原本在 x86 和 x64 上大量依赖对内部函数的 opcode 扫描（尤其是 Kernel32Hook.cpp 中对 KERNELBASE.dll 调用链的追踪），这在 ARM64 CHPE 上会完全失败。

同时，x86-32 进程在 ARM64 上的执行由 **xtajit.dll**（Cross-architecture Translation Agent JIT）负责：xtajit 将 x86 指令 JIT 编译成 ARM64 代码后执行，首次执行存在编译延迟。

### 调试过程中的关键发现

通过在 ARM64 机器上运行 x86-32 探针程序，收集了以下数据：

1. **`fs:[0xC0]` 内容**（WOW64 syscall 分发入口）：在 ARM64 上为 `CD 2E C3 C3`（INT 0x2E BopCode stub），而非 x64 上的 `wow64cpu.dll` 跳转存根。
2. **NtCancelTimer stub 字节**：`B8 61 00 07 00 BA 70 A6 8D 77 FF D2 C2 08 00`（`MOV EAX, syscall#; MOV EDX, addr; CALL EDX`），调用约定与 x64 WOW64 不同（无 `call dword ptr fs:[0C0h]` 模式）。
3. **KERNELBASE.dll 入口点字节**：`F3 53 BF A9 FD 7B BE 29 ...` — ARM64 汇编（`PACIBSP; STP X19,X20,...`），x86 扫描器完全无法解析。
4. **hook 测试验证**：直接 patch 调度存根 + 调用 `NtFlushInstructionCache` 后，hook 在 ARM64 WOW64 内可以正确触发（`g_hookHit = 1`）。xtajit 通过写时监测自动失效 JIT 缓存，即使 NtFlushInstructionCache 返回 ACCESS_VIOLATION 也不影响 hook 生效。

### 六处代码修改详解

#### 1. `LocaleEmulator/HookPort.cpp` — JIT 缓存刷新

**位置**：`HookSysCall_Wow64` 和 `UnHookSysCall_Wow64` 函数内，`_mm_storeu_ps` patch 调度存根之后。

**修改**：添加 `NtFlushInstructionCache(NtCurrentProcess(), Wow64SyscallJumpStub, size)`。

**原因**：ARM64 上 xtajit.dll 对 x86 代码 JIT 编译并缓存，理论上应刷新缓存让 JIT 重新编译 patch 后的字节。实验验证 xtajit 实际上通过内存写监测自动失效，故此调用是防御性的，不影响 x64。

#### 2. `LoaderDll/LoaderDll.cpp` — FirstCallLdrLoadDll 地址处理

**位置**：`LeCreateProcess2` 函数内，`LePeb->LdrLoadDllAddress` 赋值处。

**原逻辑**：`GetCallDestination(ProcessInfo.FirstCallLdrLoadDll)` — 将 FirstCallLdrLoadDll 视为一条 `E8 rel32` CALL 指令，计算目标地址。

**新逻辑**：读取 FirstCallLdrLoadDll 的第一字节，若为 `0xE8` 走原路径；否则直接使用 FirstCallLdrLoadDll 本身作为 LdrLoadDll 地址。

**原因**：ARM64 上 ml.cpp 的 `InjectDllBeforeKernel32Loaded` 会将 `ProcInfo->FirstCallLdrLoadDll` 直接设置为 LdrLoadDll 运行时地址（非 CALL 指令地址），若仍调 GetCallDestination 会得到垃圾地址。

#### 3. `LocaleEmulator/ml.cpp` — 注入机制两处关键修复

**修复 A：绕过 CallOp 检查**

原代码在捕获 UD2 异常后，从栈顶读取返回地址，向前5字节检查是否为 `0xE8`（CALL rel32），不匹配则返回 `STATUS_NOT_SUPPORTED`。

诊断发现：ARM64 CHPE ntdll 中第一次调用 LdrLoadDll 的指令字节为 `B9 00 02 3F`（非 CALL rel32）。

修复：在 `NtGetContextThread` 成功后直接 `goto CallPatternFound`，将 `ProcInfo->FirstCallLdrLoadDll` 设为函数开头已计算好的 `LdrLoadDll` 地址，完全绕过 call-site 查找。原有查找代码保留为注释。

**修复 B：调试事件循环等待**

原代码调用 `DbgUiContinue` 后立即走到下一行（设置 NtSuspendProcess 或返回）。

诊断发现：`InjectDllToRemoteProcess` 返回成功（STATUS_SUCCESS），但 LocaleEmulator.dll 从未被加载到目标进程。原因：
- xtajit 首次执行 shellcode 需要 JIT 编译，耗时显著；
- shellcode 加载 DLL 时产生 `DbgLoadDllStateChange` 事件，若无 `DbgUiContinue` 响应则线程永久阻塞。

修复：在 DbgUiContinue 后进入一个事件循环（最多200次），每轮调用 `DbgX()` 处理一个调试事件（包括关闭 DLL 文件句柄），同时读取 InjectBuffer 头部 DWORD —— shellcode 完成时会将其清零，此时退出循环。

调试日志显示：注入时有2次 `DbgLoadDllStateChange`，分别是 LocaleEmulator.dll（`BaseOfDll=10000000`）和 kernel32.dll（`BaseOfDll=75470000`），顺序正确（LE 先于 kernel32 加载）。

#### 4. `LocaleEmulator/Hooks/Kernel32Hook.cpp` — ARM64 扫描器 + ANSI码页直接hook

**4.1 IsNativeArm64Host()**

动态解析 `IsWow64Process2`（Win10 1709+ 新增）来检测宿主是否为 ARM64。之所以不用 GetNativeSystemInfo：在 WOW64 x86 进程内调用该函数，实验证明会返回 x86 架构而非宿主 ARM64 架构。IsWow64Process2 的 NativeMachine 字段返回 `0xAA64`（IMAGE_FILE_MACHINE_ARM64）时判定为 ARM64 宿主。结果缓存到静态变量。

**4.2 GetFirstCallTargetArm64()**

ARM64 BL（Branch-with-Link）指令编码：32位固定长度，高6位为 `0b100101`（0x25），低26位为有符号字粒度（×4）PC相对偏移。扫描给定范围内的 ARM64 指令序列，返回第一条 BL 的目标地址和下一条指令地址。

**4.3 GetFirstCallTarget() 修改**

ARM64 宿主时分派到 GetFirstCallTargetArm64，跳过 x86 WalkOpCodeT 扫描器。

**4.4 GetKthCallTarget() 范围缩放**

x86 变长指令约1~7字节，ARM64 定长4字节。原常量（0x20、0x30等字节范围）在 ARM64 上只覆盖5~8条指令，而函数序言（STP/MOV 寄存器调用保存）在第一条 BL 之前通常有 10~15 条指令。ARM64 上将 parse_range_each 乘以8，提供足够扫描空间。

**4.5 HackGetACP() 新增**

核心问题：`LeSetupAnsiOemCodeHashNodes` 沿 `KERNELBASE.DLL 入口点 → KernelBaseDllInitialize → BaseDllInitialize → BaseNlsDllInitialize → NlsProcessInitialize → SetupAnsiOemCodeHashNodes` 追踪私有函数调用链，在 ARM64 上由于所有内部函数均为原生 ARM64 代码而彻底失效（无法追踪）。

替代方案：直接 hook kernel32 导出函数（这些在 ARM64 CHPE 上仍有 x86 thunk，FunctionJumpVa 可 patch）：
- `GetACP` / `GetOEMCP`：直接返回 Leb.AnsiCodePage / Leb.OemCodePage
- `WideCharToMultiByte`：将 CP_ACP/CP_OEMCP 替换为 Leb 显式码页后转发（绕过 kernelbase 内部缓存）
- `MultiByteToWideChar`：同上

验证：hook 后 `WideCharToMultiByte(CP_ACP, 0, "アメ"_sjis, ...)` 返回正确 SJIS 字节 `83 41 83 81`，而非 GBK 字节 `A5 A2 A5 E1`。

`HookKernel32Routines` 中在 HackAnsiOemCodeHashNodes 后无条件调用 HackGetACP，两者相互独立。前者在 ARM64 上总是返回 C000007A，后者成功返回 00000000。

#### 5. `LocaleEmulator/Hooks/User32Hook.cpp` — 窗口文本乱码修复

**问题根源**：ARM64 CHPE 下，`CreateWindowExA`/`SetWindowTextA`/`SendMessageA` 内部进行 ANSI→Unicode 转换时，使用 kernelbase 内部的 NLS 哈希缓存（该缓存未被 HackAnsiOemCodeHashNodes 刷新，始终使用系统默认码页 GBK 936），导致 SJIS 字节被错误解读。

**诊断路径**：
- `GetWindowTextA` 返回的字节（EUC-JP/SJIS 编码）是正确的
- `GetWindowTextW` 返回的宽字符是错误的（如 `505D 5054` 而非 `3055 304F`）
- 说明错误发生在写入 Unicode 内部存储时（ANSI→Unicode 转换）
- `IsWindowUnicode=1`（Unicode 窗口），`SendMessageA(WM_SETTEXT)` 内部对 ANSI→Unicode 的转换绕过了所有我们能 hook 到的导出函数路径

**LeSetWindowTextA**：拦截 `SetWindowTextA`，用 Leb.AnsiCodePage 转换 ANSI 字符串，直接调 `SetWindowTextW`。

**LeCreateWindowExA**：拦截 `CreateWindowExA`，先调原函数（保持 ANSI WndProc 注册等内部状态），再用 Leb.AnsiCodePage 将 lpWindowName 转为 Unicode，调 `SetWindowTextW` 覆写标题。修复窗口创建时的标题乱码。

**LeSendMessageA**：拦截 `SendMessageA`，对 `WM_SETTEXT` 发往 Unicode 窗口时，用 Leb.AnsiCodePage 重新转换 lParam，改调 `SendMessageW`。注意使用 `HookStub.StubIsWindowUnicode`（原始 API）而非 `GlobalData->IsWindowUnicode`（后者对 WindowDataA 中的窗口返回 FALSE）。

三个 hook 均已加入 `HookUser32Routines` patch 列表和 `UnHookUser32Routines` restore 列表。

#### 6. `LocaleEmulator/LocaleEmulator.h` — HookStub 结构体新增字段

```cpp
API_POINTER(SendMessageA)    StubSendMessageA;
API_POINTER(SetWindowTextA)  StubSetWindowTextA;
API_POINTER(CreateWindowExA) StubCreateWindowExA;
```

### LE 与 LRHook 的技术路线对比

| | Locale Emulator（本项目） | LRHook |
|---|---|---|
| **目标** | x86-32 日语程序在 ARM64 上正常运行 | 原生 64位日语程序的 locale 模拟 |
| **注入层级** | ntdll/PEB 层（深层 NLS 表替换）| Win32 API 导出边界（Detours） |
| **hook 范围** | NLS 表、syscall hook、ntuser 系统调用 | ~46 个 Win32 导出函数 |
| **ARM64 兼容性** | 需要额外工作（本次修复） | 天生兼容（导出函数始终有 x86 thunk） |
| **覆盖范围** | 覆盖绕过 Win32 直接调 ntdll 的代码 | 仅覆盖走标准 Win32 API 的代码 |
| **维护成本** | 高（依赖内部 opcode 扫描，随 Windows 版本变化） | 低（基于稳定导出函数） |

**为什么窗口标题修复方式不同**：LRHook 用 Detours 直接 patch `CreateWindowExA`/`SetWindowTextA`，Detours 库处理好了 ARM64 CHPE thunk 的兼容性。LE 通过 `FunctionJumpVa`（底层与 Detours 类似）patch 同样的导出函数，两者在这一点上殊途同归。LE 更深的价值在于 PEB NLS 表替换和 ntdll 层 hook，这覆盖了部分绕过 Win32 层的代码路径（LRHook 无法覆盖）。

### 已知限制和注意事项

1. **`LeSetupAnsiOemCodeHashNodes` 在 ARM64 上始终失败**：基于 opcode 追踪的 kernelbase 内部函数定位链在 ARM64 CHPE 上失效，且 ARM64 编译器对相关代码的实现方式（常量加载、调用约定等）与 x86 差异显著，逐 build 逆向成本极高。当前通过 HackGetACP 直接 hook 导出函数绕过。

2. **`HackUserDefaultLCID2` 在 ARM64 上失败**：同样依赖 opcode 扫描，同样失败。未来可考虑类似方案直接 hook。

3. **注入路径要求纯 ASCII 路径**：`LeCreateProcess2` 内部调用 `CreateProcessW` 时，若目标路径含日语字符会失败（ERROR_PATH_NOT_FOUND）。当前解决方案：用 `mklink /J` 创建 ASCII junction 指向日语路径目录，通过 junction 路径启动。示例：
   ```cmd
   mklink /J C:\mygame "C:\Users\user\Desktop\ゲーム"
   launch_jp.exe C:\mygame\game.exe
   ```

4. **诊断日志**：调试过程中在 Kernel32Hook.cpp 的 HookKernel32Routines 和 ml.cpp 中添加了 WriteLog / 调试输出。正式构建时 `ENABLE_LOG=0`（默认），相关日志会编译为空操作。

5. **launch_jp.exe 启动器**：`Loader/launch_jp.cpp` 是本次调试用的测试启动器，硬编码日语 LEB（ACP=932, LCID=0x411, JST 时区）。实际使用时应通过 LE 的前端界面（提供完整 LEB）调用 `LeCreateProcess2`。

### 构建更新

- 所有 `.vcxproj` 工具链升级：`PlatformToolset` v141/v140_xp → **v145**，`WindowsTargetPlatformVersion` → **10.0.26100.0**
- 需要 Visual Studio 2022（或更新）及对应 Build Tools
- 依赖项（`_Compilers`, `_Libs`, `_WDK` 目录下的 .7z 文件）需先解压后才能编译
