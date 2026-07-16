#include "Hook.h"

#include "..\..\LocaleEmulator\ml.h"

namespace
{
    struct HookRecord
    {
        PVOID* Trampoline;
    };

    HookRecord hooks[64]{};
    size_t hookCount = 0;
    DWORD hookAttempt = 0;
    DWORD hookError = ERROR_SUCCESS;
}

bool AttachExport(PCWSTR moduleName, PCSTR functionName, PVOID hook, PVOID* trampoline)
{
    const DWORD attempt = ++hookAttempt;
    if (!trampoline || *trampoline || hookCount == ARRAYSIZE(hooks))
    {
        hookError = 0xE1000000 | attempt;
        return false;
    }

    // Kernel32 exports are compatibility facades on current Windows. Patch the
    // KernelBase implementation so kernel32, API-set, and direct callers agree.
    if (lstrcmpiW(moduleName, L"kernel32.dll") == 0)
        moduleName = L"kernelbase.dll";

    HMODULE module = GetModuleHandleW(moduleName);
    if (!module)
        module = LoadLibraryW(moduleName);
    if (!module)
    {
        hookError = 0xE2000000 | attempt;
        return false;
    }

    PVOID source = GetProcAddress(module, functionName);
    if (!source)
    {
        hookError = 0xE3000000 | attempt;
        return false;
    }

    auto patch = Mp::FunctionJumpVa(source, hook, trampoline);
    const NTSTATUS status = Mp::PatchMemory(&patch, 1);
    if (!NT_SUCCESS(status))
    {
        hookError = 0xE4000000 | (attempt << 16) | (static_cast<DWORD>(status) & 0xFFFF);
        return false;
    }

    hooks[hookCount++].Trampoline = trampoline;
    return true;
}

DWORD GetHookInstallError()
{
    return hookError;
}

void RemoveLeArm64Hooks()
{
    while (hookCount)
    {
        PVOID* trampoline = hooks[--hookCount].Trampoline;
        if (trampoline && *trampoline)
            Mp::RestoreMemory(*trampoline);
    }
}
