#include "Hook.h"

namespace
{
    decltype(&CreateDirectoryA) RealCreateDirectoryA = nullptr;
    decltype(&CreateFileA) RealCreateFileA = nullptr;
    decltype(&CreateFontA) RealCreateFontA = nullptr;
    decltype(&CreateFontIndirectA) RealCreateFontIndirectA = nullptr;
    decltype(&CreateFontIndirectExA) RealCreateFontIndirectExA = nullptr;
    decltype(&DrawTextExA) RealDrawTextExA = nullptr;
    decltype(&CreateDialogIndirectParamA) RealCreateDialogIndirectParamA = nullptr;
    decltype(&ImmGetCompositionStringA) RealImmGetCompositionStringA = nullptr;

    void ConvertLogFont(const LOGFONTA& source, LOGFONTW* target)
    {
        target->lfHeight = source.lfHeight;
        target->lfWidth = source.lfWidth;
        target->lfEscapement = source.lfEscapement;
        target->lfOrientation = source.lfOrientation;
        target->lfWeight = source.lfWeight;
        target->lfItalic = source.lfItalic;
        target->lfUnderline = source.lfUnderline;
        target->lfStrikeOut = source.lfStrikeOut;
        target->lfCharSet = source.lfCharSet;
        target->lfOutPrecision = source.lfOutPrecision;
        target->lfClipPrecision = source.lfClipPrecision;
        target->lfQuality = source.lfQuality;
        target->lfPitchAndFamily = source.lfPitchAndFamily;
        MultiByteToWideChar(g_LeArm64Config.CodePage, 0, source.lfFaceName, -1,
            target->lfFaceName, ARRAYSIZE(target->lfFaceName));
    }

    BOOL WINAPI HookCreateDirectoryA(LPCSTR path, LPSECURITY_ATTRIBUTES attributes)
    {
        PWSTR wide = AnsiToWide(path, g_LeArm64OriginalCodePage);
        const BOOL result = wide && CreateDirectoryW(wide, attributes);
        FreeConvertedString(wide);
        return result;
    }

    HANDLE WINAPI HookCreateFileA(LPCSTR path, DWORD access, DWORD share,
        LPSECURITY_ATTRIBUTES attributes, DWORD disposition, DWORD flags, HANDLE templateFile)
    {
        PWSTR wide = AnsiToWide(path, g_LeArm64OriginalCodePage);
        HANDLE result = wide ? CreateFileW(wide, access, share, attributes, disposition, flags, templateFile) : INVALID_HANDLE_VALUE;
        FreeConvertedString(wide);
        return result;
    }

    HFONT WINAPI HookCreateFontA(int height, int width, int escapement, int orientation, int weight,
        DWORD italic, DWORD underline, DWORD strikeOut, DWORD charSet, DWORD outPrecision,
        DWORD clipPrecision, DWORD quality, DWORD pitchAndFamily, LPCSTR faceName)
    {
        PWSTR wide = AnsiToWide(faceName);
        HFONT result = CreateFontW(height, width, escapement, orientation, weight, italic, underline,
            strikeOut, charSet, outPrecision, clipPrecision, quality, pitchAndFamily, wide);
        FreeConvertedString(wide);
        return result;
    }

    HFONT WINAPI HookCreateFontIndirectA(const LOGFONTA* font)
    {
        if (!font)
            return nullptr;
        LOGFONTW wide{};
        ConvertLogFont(*font, &wide);
        return CreateFontIndirectW(&wide);
    }

    HFONT WINAPI HookCreateFontIndirectExA(const ENUMLOGFONTEXDVA* font)
    {
        if (!font)
            return nullptr;
        ENUMLOGFONTEXDVW wide{};
        ConvertLogFont(font->elfEnumLogfontEx.elfLogFont, &wide.elfEnumLogfontEx.elfLogFont);
        MultiByteToWideChar(g_LeArm64Config.CodePage, 0, reinterpret_cast<LPCSTR>(font->elfEnumLogfontEx.elfFullName), -1,
            wide.elfEnumLogfontEx.elfFullName, ARRAYSIZE(wide.elfEnumLogfontEx.elfFullName));
        MultiByteToWideChar(g_LeArm64Config.CodePage, 0, reinterpret_cast<LPCSTR>(font->elfEnumLogfontEx.elfStyle), -1,
            wide.elfEnumLogfontEx.elfStyle, ARRAYSIZE(wide.elfEnumLogfontEx.elfStyle));
        MultiByteToWideChar(g_LeArm64Config.CodePage, 0, reinterpret_cast<LPCSTR>(font->elfEnumLogfontEx.elfScript), -1,
            wide.elfEnumLogfontEx.elfScript, ARRAYSIZE(wide.elfEnumLogfontEx.elfScript));
        wide.elfDesignVector = font->elfDesignVector;
        return CreateFontIndirectExW(&wide);
    }

    int WINAPI HookDrawTextExA(HDC dc, LPSTR text, int count, LPRECT rectangle, UINT format,
        LPDRAWTEXTPARAMS parameters)
    {
        if ((format & DT_MODIFYSTRING) || count == 0 || count < -1)
            return RealDrawTextExA(dc, text, count, rectangle, format, parameters);

        const int wideCount = count < 0 ? -1 : MultiByteToWideChar(
            g_LeArm64Config.CodePage, 0, text, count, nullptr, 0);
        PWSTR wide = count < 0 ? AnsiToWide(text) : static_cast<PWSTR>(HeapAlloc(
            GetProcessHeap(), 0, wideCount * sizeof(WCHAR)));
        if (wide && count >= 0 && !MultiByteToWideChar(
            g_LeArm64Config.CodePage, 0, text, count, wide, wideCount))
        {
            HeapFree(GetProcessHeap(), 0, wide);
            wide = nullptr;
        }
        if (!wide)
            return RealDrawTextExA(dc, text, count, rectangle, format, parameters);
        const int result = DrawTextExW(dc, wide, wideCount, rectangle, format, parameters);
        if (parameters && parameters->uiLengthDrawn)
        {
            const int available = wideCount < 0 ? lstrlenW(wide) : wideCount;
            const int wideLength = parameters->uiLengthDrawn > static_cast<UINT>(available) ?
                available : static_cast<int>(parameters->uiLengthDrawn);
            const int byteLength = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide,
                wideLength, nullptr, 0, nullptr, nullptr);
            parameters->uiLengthDrawn = byteLength > 0 ? byteLength : 0;
        }
        FreeConvertedString(wide);
        return result;
    }

    HWND WINAPI HookCreateDialogIndirectParamA(HINSTANCE instance, LPCDLGTEMPLATEA templ,
        HWND parent, DLGPROC procedure, LPARAM parameter)
    {
        return CreateDialogIndirectParamW(instance, templ, parent, procedure, parameter);
    }

    LONG WINAPI HookImmGetCompositionStringA(HIMC context, DWORD index, LPVOID buffer, DWORD bufferLength)
    {
        switch (index)
        {
            case GCS_COMPSTR:
            case GCS_COMPREADSTR:
            case GCS_RESULTSTR:
            case GCS_RESULTREADSTR:
                break;
            default:
                return RealImmGetCompositionStringA(context, index, buffer, bufferLength);
        }

        const LONG wideBytes = ImmGetCompositionStringW(context, index, nullptr, 0);
        if (wideBytes < 0)
            return wideBytes;
        auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, wideBytes + sizeof(WCHAR)));
        if (!wide)
            return IMM_ERROR_GENERAL;
        const LONG result = ImmGetCompositionStringW(context, index, wide, wideBytes);
        LONG ansiBytes = result;
        if (result > wideBytes)
        {
            ansiBytes = IMM_ERROR_GENERAL;
        }
        else if (result > 0)
        {
            const int required = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide,
                result / sizeof(WCHAR), nullptr, 0, nullptr, nullptr);
            if (required <= 0)
                ansiBytes = IMM_ERROR_GENERAL;
            else if (!buffer || bufferLength < static_cast<DWORD>(required))
                ansiBytes = required;
            else
                ansiBytes = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide,
                    result / sizeof(WCHAR), static_cast<PSTR>(buffer), required, nullptr, nullptr);
        }
        HeapFree(GetProcessHeap(), 0, wide);
        return ansiBytes;
    }
}

bool InstallCompatibilityHooks()
{
#define ATTACH(module, name) AttachExport(module, #name, reinterpret_cast<PVOID>(Hook##name), reinterpret_cast<PVOID*>(&Real##name))
    bool ok =
        ATTACH(L"kernel32.dll", CreateDirectoryA) &&
        ATTACH(L"kernel32.dll", CreateFileA) &&
        ATTACH(L"gdi32.dll", CreateFontA) &&
        ATTACH(L"gdi32.dll", CreateFontIndirectA) &&
        ATTACH(L"gdi32.dll", CreateFontIndirectExA) &&
        ATTACH(L"user32.dll", DrawTextExA) &&
        ATTACH(L"user32.dll", CreateDialogIndirectParamA);

    if (ok && (g_LeArm64Config.Flags & LE_ARM64_HOOK_IME))
        ok = ATTACH(L"imm32.dll", ImmGetCompositionStringA);
#undef ATTACH
    return ok;
}
