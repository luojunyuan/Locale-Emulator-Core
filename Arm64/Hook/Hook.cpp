#include "Hook.h"

#include <cwchar>

LE_ARM64_CONFIG g_LeArm64Config{};
UINT g_LeArm64OriginalCodePage = 0;
static HMODULE g_module = nullptr;
static LONG g_initialized = 0;

extern "C" __declspec(noreturn) void __cdecl __std_terminate()
{
    TerminateProcess(GetCurrentProcess(), ERROR_UNHANDLED_EXCEPTION);
    for (;;) {}
}

extern "C" DWORD WINAPI LeArm64Initialize(PVOID parameter)
{
    if (InterlockedCompareExchange(&g_initialized, 1, 0) != 0)
        return ERROR_ALREADY_INITIALIZED;
    if (!parameter)
    {
        InterlockedExchange(&g_initialized, 0);
        return ERROR_INVALID_PARAMETER;
    }

    const auto* config = static_cast<const LE_ARM64_CONFIG*>(parameter);
    if (config->Size != sizeof(*config) || config->Version != LE_ARM64_CONFIG_VERSION ||
        !IsValidCodePage(config->CodePage) || !IsValidLocale(config->LocaleId, LCID_SUPPORTED))
    {
        InterlockedExchange(&g_initialized, 0);
        return ERROR_INVALID_DATA;
    }

    g_LeArm64OriginalCodePage = GetACP();
    g_LeArm64Config = *config;
    if (!g_LeArm64Config.HookDllPath[0])
        GetModuleFileNameW(g_module, g_LeArm64Config.HookDllPath, ARRAYSIZE(g_LeArm64Config.HookDllPath));

    if (!InstallLeArm64Hooks())
    {
        RemoveLeArm64Hooks();
        InterlockedExchange(&g_initialized, 0);
        return GetHookInstallError();
    }

    return ERROR_SUCCESS;
}

BOOL WINAPI DllMain(HMODULE module, DWORD reason, PVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_module = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}
