# ARM64 host support for x86 applications

This directory contains the ARM64-host execution path for x86 (I386)
applications. The existing `LeCreateProcess` path is unchanged. ARM64-aware
creation is an additional `LeCreateProcessArm64` export in `LoaderDll`; it
reuses the injector below and loads the hook directly into the suspended
process.

All binaries are Win32/x86. Windows ARM64 runs them through its x86 emulation
layer, which keeps the injector and payload in the same architecture as the
target process.

## Components

- `LEArm64Hook.dll`: locale compatibility hooks and child-process propagation.
  It uses the existing LE `Mp::FunctionJumpVa`, `PatchMemory`, and
  `RestoreMemory` implementation. Kernel32 exports are patched at their
  KernelBase implementation so API-set and direct KernelBase callers cannot
  bypass the hooks. It has no Detours dependency.
- `LEArm64Probe.exe`: checks ACP, OEMCP, LCID, CP_ACP conversion, bounded ANSI
  UI text conversion, and recursive injection through both process APIs.
- `Common/Inject.cpp`: shared x86-to-x86 remote loading used by the hook and
  by the new `LoaderDll` export.

## Build

Extract the repository's `_Compilers`, `_Libs`, and `_WDK` archives as required
by the original Core projects, then build:

```powershell
msbuild LoaderDll\LoaderDll.sln /m /p:Configuration=Release /p:Platform=Win32
msbuild Arm64\LEArm64.slnx /m /p:Configuration=Release /p:Platform=Win32
```

Outputs are written to `LoaderDll\Release` and `Arm64\bin\Release`.

## Usage

`LEProc.exe` selects `LeCreateProcessArm64` automatically on a native ARM64
host when the target is an x86 image. The package only needs `LoaderDll.dll`
and `LEArm64Hook.dll`; no helper launcher process is required.

The export rejects non-I386 PE images and non-ARM64 native hosts. Its
configuration is supplied by `LEProc` (code page, LCID, time-zone bias, and
hook DLL path).

## Hook coverage

The behavior is adapted from Locale Remulator's active LRHook path:

- ACP/OEMCP, code-page information, and ANSI/Unicode conversion
- default thread, user, system, and UI locale identity
- `GetLocaleInfoA/W` and time-zone bias
- ANSI window creation, text, message, edit, combo-box, and list-box strings
- DBCS character navigation
- ANSI font names and drawing
- ANSI file and directory paths
- ANSI dialog templates and IME composition strings
- recursive injection through `CreateProcessA/W`

LRHook functions that were no-ops, never attached, unreachable, or depended on
an unsafe callback cast were not copied. Its clipboard hooks were also omitted:
the returned temporary `HGLOBAL` has no valid owner, and the set path leaks the
caller's transferred handle. Child propagation replaces the private
`CreateProcessInternalW` and Detours helper path with the same structured remote
initialization protocol used by `LoaderDll`.

## Known boundary

When a suspended process reports an empty or partial loader list, injection
falls back to same-architecture shared system DLL mappings. This is limited to
the x86-to-x86 path enforced by `LoaderDll` and the hook DLL; other snapshot
failures are returned to the caller.

Children created with `DEBUG_PROCESS` or `DEBUG_ONLY_THIS_PROCESS` are not
injected. Synchronous remote initialization would deadlock before the caller
can receive and continue the initial debug event, so those children are
allowed to run under their debugger unchanged.
