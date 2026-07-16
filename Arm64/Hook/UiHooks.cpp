#include "Hook.h"

#include <Windowsx.h>

namespace
{
    decltype(&CreateWindowExA) RealCreateWindowExA = nullptr;
    decltype(&SendMessageA) RealSendMessageA = nullptr;
    decltype(&MessageBoxA) RealMessageBoxA = nullptr;
    decltype(&SetWindowTextA) RealSetWindowTextA = nullptr;
    decltype(&GetWindowTextA) RealGetWindowTextA = nullptr;

    int WideToAnsiBuffer(PCWSTR wide, int wideLength, PSTR output, int capacity, bool terminate)
    {
        if (!output || capacity <= 0)
            return 0;
        if (terminate)
            output[0] = '\0';

        const int byteCapacity = capacity - (terminate ? 1 : 0);
        if (!wide || wideLength <= 0 || byteCapacity <= 0)
            return 0;

        int low = 0;
        int high = wideLength;
        while (low < high)
        {
            const int middle = low + (high - low + 1) / 2;
            const int bytes = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide, middle,
                nullptr, 0, nullptr, nullptr);
            if (bytes > 0 && bytes <= byteCapacity)
                low = middle;
            else
                high = middle - 1;
        }

        if (low > 0 && low < wideLength &&
            wide[low - 1] >= 0xD800 && wide[low - 1] <= 0xDBFF &&
            wide[low] >= 0xDC00 && wide[low] <= 0xDFFF)
        {
            --low;
        }

        const int result = low > 0 ? WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide, low,
            output, byteCapacity, nullptr, nullptr) : 0;
        if (terminate)
            output[result > 0 ? result : 0] = '\0';
        return result > 0 ? result : 0;
    }

    bool UsesOwnerDrawItemData(HWND window, UINT message)
    {
        const LONG_PTR style = GetWindowLongPtrW(window, GWL_STYLE);
        switch (message)
        {
            case CB_ADDSTRING:
            case CB_INSERTSTRING:
            case CB_FINDSTRING:
            case CB_SELECTSTRING:
            case CB_FINDSTRINGEXACT:
            case CB_GETLBTEXT:
            case CB_GETLBTEXTLEN:
                return (style & (CBS_OWNERDRAWFIXED | CBS_OWNERDRAWVARIABLE)) && !(style & CBS_HASSTRINGS);

            case LB_ADDSTRING:
            case LB_INSERTSTRING:
            case LB_SELECTSTRING:
            case LB_FINDSTRING:
            case LB_FINDSTRINGEXACT:
            case LB_GETTEXT:
            case LB_GETTEXTLEN:
                return (style & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE)) && !(style & LBS_HASSTRINGS);
        }
        return false;
    }

    HWND WINAPI HookCreateWindowExA(DWORD exStyle, LPCSTR className, LPCSTR windowName, DWORD style,
        int x, int y, int width, int height, HWND parent, HMENU menu, HINSTANCE instance, LPVOID parameter)
    {
        PWSTR wideClass = AnsiToWide(className);
        PWSTR wideName = AnsiToWide(windowName);
        HWND window = CreateWindowExW(exStyle,
            wideClass ? wideClass : reinterpret_cast<PCWSTR>(className),
            wideName ? wideName : reinterpret_cast<PCWSTR>(windowName),
            style, x, y, width, height, parent, menu, instance, parameter);
        FreeConvertedString(wideClass);
        FreeConvertedString(wideName);
        return window;
    }

    int WINAPI HookMessageBoxA(HWND window, LPCSTR text, LPCSTR caption, UINT type)
    {
        PWSTR wideText = AnsiToWide(text);
        PWSTR wideCaption = AnsiToWide(caption);
        const int result = MessageBoxW(window, wideText, wideCaption, type);
        FreeConvertedString(wideText);
        FreeConvertedString(wideCaption);
        return result;
    }

    BOOL WINAPI HookSetWindowTextA(HWND window, LPCSTR text)
    {
        PWSTR wide = AnsiToWide(text);
        const BOOL result = SetWindowTextW(window, wide);
        FreeConvertedString(wide);
        return result;
    }

    int WINAPI HookGetWindowTextA(HWND window, LPSTR output, int count)
    {
        if (!output || count <= 0)
            return 0;
        output[0] = '\0';
        const int wideLength = GetWindowTextLengthW(window);
        if (wideLength <= 0 || wideLength == INT_MAX)
            return 0;
        auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
            (wideLength + 1) * sizeof(WCHAR)));
        if (!wide)
            return 0;
        const int length = GetWindowTextW(window, wide, wideLength + 1);
        const int result = WideToAnsiBuffer(wide, length, output, count, true);
        HeapFree(GetProcessHeap(), 0, wide);
        return result;
    }

    LRESULT SendInputStringW(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        PWSTR wide = AnsiToWide(reinterpret_cast<PCSTR>(lParam));
        const LRESULT result = SendMessageW(window, message, wParam, reinterpret_cast<LPARAM>(wide));
        FreeConvertedString(wide);
        return result;
    }

    LRESULT GetWindowTextMessageA(HWND window, UINT message, WPARAM capacity, LPARAM output)
    {
        if (!output || !capacity)
            return 0;
        auto ansi = reinterpret_cast<PSTR>(output);
        ansi[0] = '\0';
        const int ansiCapacity = capacity > INT_MAX ? INT_MAX : static_cast<int>(capacity);
        auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
            static_cast<SIZE_T>(ansiCapacity) * sizeof(WCHAR)));
        if (!wide)
            return 0;
        const LRESULT length = SendMessageW(window, message, ansiCapacity, reinterpret_cast<LPARAM>(wide));
        const int wideLength = length > ansiCapacity - 1 ? ansiCapacity - 1 : static_cast<int>(length);
        const int result = wideLength >= 0 ? WideToAnsiBuffer(wide, wideLength, ansi, ansiCapacity, true) : 0;
        HeapFree(GetProcessHeap(), 0, wide);
        return result;
    }

    LRESULT GetEditLineA(HWND window, WPARAM line, LPARAM output)
    {
        if (!output)
            return 0;
        auto ansi = reinterpret_cast<PSTR>(output);
        const WORD ansiCapacity = *reinterpret_cast<PWORD>(ansi);
        if (!ansiCapacity)
            return 0;

        auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), 0,
            static_cast<SIZE_T>(ansiCapacity) * sizeof(WCHAR)));
        if (!wide)
            return 0;
        *reinterpret_cast<PWORD>(wide) = ansiCapacity;

        const LRESULT length = SendMessageW(window, EM_GETLINE, line, reinterpret_cast<LPARAM>(wide));
        const int wideLength = length > ansiCapacity ? ansiCapacity : static_cast<int>(length);
        const LRESULT result = wideLength > 0 ?
            WideToAnsiBuffer(wide, wideLength, ansi, ansiCapacity, false) : length;
        HeapFree(GetProcessHeap(), 0, wide);
        return result;
    }

    LRESULT GetListTextA(HWND window, UINT message, WPARAM index, LPARAM output)
    {
        const UINT lengthMessage = message == LB_GETTEXT ? LB_GETTEXTLEN : CB_GETLBTEXTLEN;
        const LRESULT wideLength = SendMessageW(window, lengthMessage, index, 0);
        if (wideLength < 0)
            return wideLength;
        auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
            (wideLength + 1) * sizeof(WCHAR)));
        if (!wide)
            return LB_ERR;
        const LRESULT result = SendMessageW(window, message, index, reinterpret_cast<LPARAM>(wide));
        int ansiLength = 0;
        if (result >= 0)
            ansiLength = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide, -1,
                reinterpret_cast<PSTR>(output), INT_MAX, nullptr, nullptr);
        HeapFree(GetProcessHeap(), 0, wide);
        return ansiLength > 0 ? ansiLength - 1 : result;
    }

    LRESULT WINAPI HookSendMessageA(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        if (!IsWindowUnicode(window))
            return RealSendMessageA(window, message, wParam, lParam);
        if (UsesOwnerDrawItemData(window, message))
            return RealSendMessageA(window, message, wParam, lParam);

        switch (message)
        {
            case WM_SETTEXT:
            case WM_SETTINGCHANGE:
            case WM_DEVMODECHANGE:
            case EM_REPLACESEL:
            case CB_DIR:
            case LB_DIR:
            case LB_ADDFILE:
            case CB_ADDSTRING:
            case CB_INSERTSTRING:
            case CB_FINDSTRING:
            case CB_SELECTSTRING:
            case CB_FINDSTRINGEXACT:
            case LB_ADDSTRING:
            case LB_INSERTSTRING:
            case LB_SELECTSTRING:
            case LB_FINDSTRING:
            case LB_FINDSTRINGEXACT:
                return SendInputStringW(window, message, wParam, lParam);

            case WM_GETTEXT:
            case WM_ASKCBFORMATNAME:
                return GetWindowTextMessageA(window, message, wParam, lParam);

            case EM_GETLINE:
                return GetEditLineA(window, wParam, lParam);

            case WM_GETTEXTLENGTH:
            {
                const LRESULT wideLength = SendMessageW(window, WM_GETTEXTLENGTH, 0, 0);
                if (wideLength <= 0)
                    return wideLength;
                auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                    (wideLength + 1) * sizeof(WCHAR)));
                if (!wide)
                    return 0;
                SendMessageW(window, WM_GETTEXT, wideLength + 1, reinterpret_cast<LPARAM>(wide));
                const int result = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide, -1,
                    nullptr, 0, nullptr, nullptr);
                HeapFree(GetProcessHeap(), 0, wide);
                return result > 0 ? result - 1 : 0;
            }

            case CB_GETLBTEXT:
            case LB_GETTEXT:
                return GetListTextA(window, message, wParam, lParam);

            case CB_GETLBTEXTLEN:
            case LB_GETTEXTLEN:
            {
                const UINT getMessage = message == LB_GETTEXTLEN ? LB_GETTEXT : CB_GETLBTEXT;
                const LRESULT wideLength = SendMessageW(window, message, wParam, 0);
                if (wideLength < 0)
                    return wideLength;
                auto wide = static_cast<PWSTR>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                    (wideLength + 1) * sizeof(WCHAR)));
                if (!wide)
                    return 0;
                SendMessageW(window, getMessage, wParam, reinterpret_cast<LPARAM>(wide));
                const int result = WideCharToMultiByte(g_LeArm64Config.CodePage, 0, wide, -1,
                    nullptr, 0, nullptr, nullptr);
                HeapFree(GetProcessHeap(), 0, wide);
                return result > 0 ? result - 1 : 0;
            }
        }

        return RealSendMessageA(window, message, wParam, lParam);
    }
}

bool InstallUiHooks()
{
#define ATTACH(name) AttachExport(L"user32.dll", #name, reinterpret_cast<PVOID>(Hook##name), reinterpret_cast<PVOID*>(&Real##name))
    const bool result =
        ATTACH(CreateWindowExA) &&
        ATTACH(SendMessageA) &&
        ATTACH(MessageBoxA) &&
        ATTACH(SetWindowTextA) &&
        ATTACH(GetWindowTextA);
#undef ATTACH
    return result;
}
