#include "Hook.h"

#include <cwchar>

namespace
{
    decltype(&GetACP) RealGetACP = nullptr;
    decltype(&GetOEMCP) RealGetOEMCP = nullptr;
    decltype(&GetCPInfo) RealGetCPInfo = nullptr;
    decltype(&GetThreadLocale) RealGetThreadLocale = nullptr;
    decltype(&GetSystemDefaultUILanguage) RealGetSystemDefaultUILanguage = nullptr;
    decltype(&GetUserDefaultUILanguage) RealGetUserDefaultUILanguage = nullptr;
    decltype(&GetSystemDefaultLCID) RealGetSystemDefaultLCID = nullptr;
    decltype(&GetUserDefaultLCID) RealGetUserDefaultLCID = nullptr;
    decltype(&GetSystemDefaultLangID) RealGetSystemDefaultLangID = nullptr;
    decltype(&GetUserDefaultLangID) RealGetUserDefaultLangID = nullptr;
    decltype(&MultiByteToWideChar) RealMultiByteToWideChar = nullptr;
    decltype(&WideCharToMultiByte) RealWideCharToMultiByte = nullptr;
    decltype(&GetLocaleInfoA) RealGetLocaleInfoA = nullptr;
    decltype(&GetLocaleInfoW) RealGetLocaleInfoW = nullptr;
    decltype(&GetTimeZoneInformation) RealGetTimeZoneInformation = nullptr;
    decltype(&CharPrevExA) RealCharPrevExA = nullptr;
    decltype(&CharNextExA) RealCharNextExA = nullptr;
    decltype(&IsDBCSLeadByteEx) RealIsDBCSLeadByteEx = nullptr;

    UINT WINAPI HookGetACP() { return g_LeArm64Config.CodePage; }
    UINT WINAPI HookGetOEMCP() { return g_LeArm64Config.CodePage; }

    BOOL WINAPI HookGetCPInfo(UINT codePage, LPCPINFO info)
    {
        return RealGetCPInfo(EffectiveCodePage(codePage), info);
    }

    LCID WINAPI HookGetThreadLocale() { return g_LeArm64Config.LocaleId; }
    LANGID WINAPI HookGetSystemDefaultUILanguage() { return LANGIDFROMLCID(g_LeArm64Config.LocaleId); }
    LANGID WINAPI HookGetUserDefaultUILanguage() { return LANGIDFROMLCID(g_LeArm64Config.LocaleId); }
    LCID WINAPI HookGetSystemDefaultLCID() { return g_LeArm64Config.LocaleId; }
    LCID WINAPI HookGetUserDefaultLCID() { return g_LeArm64Config.LocaleId; }
    LANGID WINAPI HookGetSystemDefaultLangID() { return LANGIDFROMLCID(g_LeArm64Config.LocaleId); }
    LANGID WINAPI HookGetUserDefaultLangID() { return LANGIDFROMLCID(g_LeArm64Config.LocaleId); }

    int WINAPI HookMultiByteToWideChar(UINT codePage, DWORD flags, LPCCH input, int inputLength,
        LPWSTR output, int outputLength)
    {
        return RealMultiByteToWideChar(EffectiveCodePage(codePage), flags, input, inputLength, output, outputLength);
    }

    int WINAPI HookWideCharToMultiByte(UINT codePage, DWORD flags, LPCWCH input, int inputLength,
        LPSTR output, int outputLength, LPCCH defaultChar, LPBOOL usedDefaultChar)
    {
        return RealWideCharToMultiByte(EffectiveCodePage(codePage), flags, input, inputLength,
            output, outputLength, defaultChar, usedDefaultChar);
    }

    int WINAPI HookGetLocaleInfoA(LCID, LCTYPE type, LPSTR data, int count)
    {
        return RealGetLocaleInfoA(g_LeArm64Config.LocaleId, type, data, count);
    }

    int WINAPI HookGetLocaleInfoW(LCID, LCTYPE type, LPWSTR data, int count)
    {
        return RealGetLocaleInfoW(g_LeArm64Config.LocaleId, type, data, count);
    }

    DWORD WINAPI HookGetTimeZoneInformation(LPTIME_ZONE_INFORMATION information)
    {
        const DWORD result = RealGetTimeZoneInformation(information);
        if (result != TIME_ZONE_ID_INVALID && information)
            information->Bias = g_LeArm64Config.TimeZoneBias;
        return result;
    }

    LPSTR WINAPI HookCharPrevExA(WORD codePage, LPCSTR start, LPCSTR current, DWORD flags)
    {
        return RealCharPrevExA(static_cast<WORD>(EffectiveCodePage(codePage)), start, current, flags);
    }

    LPSTR WINAPI HookCharNextExA(WORD codePage, LPCSTR current, DWORD flags)
    {
        return RealCharNextExA(static_cast<WORD>(EffectiveCodePage(codePage)), current, flags);
    }

    BOOL WINAPI HookIsDBCSLeadByteEx(UINT codePage, BYTE value)
    {
        return RealIsDBCSLeadByteEx(EffectiveCodePage(codePage), value);
    }
}

UINT EffectiveCodePage(UINT codePage)
{
    return codePage < CP_UTF7 ? g_LeArm64Config.CodePage : codePage;
}

PWSTR AnsiToWide(PCSTR value, UINT codePage)
{
    if (!value || IS_INTRESOURCE(value))
        return reinterpret_cast<PWSTR>(const_cast<PSTR>(value));
    if (!codePage)
        codePage = g_LeArm64Config.CodePage;

    const int count = RealMultiByteToWideChar(codePage, 0, value, -1, nullptr, 0);
    if (count <= 0)
        return nullptr;
    auto result = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), 0, count * sizeof(WCHAR)));
    if (!result || !RealMultiByteToWideChar(codePage, 0, value, -1, result, count))
    {
        HeapFree(GetProcessHeap(), 0, result);
        return nullptr;
    }
    return result;
}

void FreeConvertedString(PVOID value)
{
    if (value && !IS_INTRESOURCE(value))
        HeapFree(GetProcessHeap(), 0, value);
}

bool InstallLocaleHooks()
{
#define ATTACH(module, name) AttachExport(module, #name, reinterpret_cast<PVOID>(Hook##name), reinterpret_cast<PVOID*>(&Real##name))
    bool ok =
        ATTACH(L"kernel32.dll", GetACP) &&
        ATTACH(L"kernel32.dll", GetOEMCP) &&
        ATTACH(L"kernel32.dll", GetCPInfo) &&
        ATTACH(L"kernel32.dll", MultiByteToWideChar) &&
        ATTACH(L"kernel32.dll", WideCharToMultiByte) &&
        ATTACH(L"user32.dll", CharPrevExA) &&
        ATTACH(L"user32.dll", CharNextExA) &&
        ATTACH(L"kernel32.dll", IsDBCSLeadByteEx) &&
        ATTACH(L"kernel32.dll", GetTimeZoneInformation);

    if (g_LeArm64Config.Flags & LE_ARM64_HOOK_LCID)
    {
        ok = ok &&
            ATTACH(L"kernel32.dll", GetThreadLocale) &&
            ATTACH(L"kernel32.dll", GetSystemDefaultUILanguage) &&
            ATTACH(L"kernel32.dll", GetUserDefaultUILanguage) &&
            ATTACH(L"kernel32.dll", GetSystemDefaultLCID) &&
            ATTACH(L"kernel32.dll", GetUserDefaultLCID) &&
            ATTACH(L"kernel32.dll", GetSystemDefaultLangID) &&
            ATTACH(L"kernel32.dll", GetUserDefaultLangID) &&
            ATTACH(L"kernel32.dll", GetLocaleInfoA) &&
            ATTACH(L"kernel32.dll", GetLocaleInfoW);
    }
#undef ATTACH
    return ok;
}
