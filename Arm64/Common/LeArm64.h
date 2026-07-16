#pragma once

#include <Windows.h>

constexpr DWORD LE_ARM64_CONFIG_VERSION = 1;
constexpr DWORD LE_ARM64_HOOK_IME = 0x00000001;
constexpr DWORD LE_ARM64_HOOK_LCID = 0x00000002;

struct LE_ARM64_CONFIG
{
    DWORD Size;
    DWORD Version;
    UINT CodePage;
    LCID LocaleId;
    LONG TimeZoneBias;
    DWORD Flags;
    WCHAR HookDllPath[MAX_PATH];
};

bool IsNativeArm64Host();
bool IsX86Image(PCWSTR path);
bool IsX86Process(HANDLE process);
bool InjectLeArm64Hook(HANDLE process, DWORD processId, const LE_ARM64_CONFIG& config, DWORD* error);
