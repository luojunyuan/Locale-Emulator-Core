#include <Windows.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>

namespace
{
    DWORD WaitForChild(PROCESS_INFORMATION* process)
    {
        DWORD result = ERROR_TIMEOUT;
        if (WaitForSingleObject(process->hProcess, 30000) == WAIT_OBJECT_0)
            GetExitCodeProcess(process->hProcess, &result);
        else
            TerminateProcess(process->hProcess, result);
        CloseHandle(process->hThread);
        CloseHandle(process->hProcess);
        return result;
    }

    bool CheckAnsiUi(const char* text, int textBytes, int firstCharacterBytes)
    {
        HWND parent = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0,
            nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        HWND edit = parent ? CreateWindowExA(0, "EDIT", text, WS_CHILD, 0, 0, 0, 0,
            parent, nullptr, GetModuleHandleW(nullptr), nullptr) : nullptr;
        if (!edit)
        {
            if (parent)
                DestroyWindow(parent);
            return false;
        }

        char full[32]{};
        char first[8]{};
        char tooSmall[8]{};
        char message[8]{};
        char line[32]{};
        const WORD lineCapacity = static_cast<WORD>(textBytes);
        memcpy(line, &lineCapacity, sizeof(lineCapacity));

        const int fullLength = GetWindowTextA(edit, full, ARRAYSIZE(full));
        const int firstLength = GetWindowTextA(edit, first, firstCharacterBytes + 1);
        const int smallLength = GetWindowTextA(edit, tooSmall, firstCharacterBytes);
        const LRESULT messageLength = SendMessageA(edit, WM_GETTEXT,
            firstCharacterBytes + 1, reinterpret_cast<LPARAM>(message));
        const LRESULT lineLength = SendMessageA(edit, EM_GETLINE, 0, reinterpret_cast<LPARAM>(line));

        DestroyWindow(edit);
        DestroyWindow(parent);
        return fullLength == textBytes && memcmp(full, text, textBytes + 1) == 0 &&
            firstLength == firstCharacterBytes && memcmp(first, text, firstCharacterBytes) == 0 &&
            first[firstCharacterBytes] == '\0' && smallLength == 0 && tooSmall[0] == '\0' &&
            messageLength == firstCharacterBytes && memcmp(message, text, firstCharacterBytes) == 0 &&
            message[firstCharacterBytes] == '\0' && lineLength == textBytes &&
            memcmp(line, text, textBytes) == 0;
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 3)
    {
        fwprintf(stderr, L"Usage: LEArm64Probe <expected-code-page> <expected-lcid> [--child]\n");
        return ERROR_INVALID_PARAMETER;
    }

    const UINT expectedCodePage = wcstoul(argv[1], nullptr, 0);
    const LCID expectedLocale = wcstoul(argv[2], nullptr, 0);
    const UINT actualCodePage = GetACP();
    const UINT actualOemCodePage = GetOEMCP();
    const LCID actualLocale = GetUserDefaultLCID();
    HMODULE kernelBase = GetModuleHandleW(L"kernelbase.dll");
    auto kernelBaseGetACP = reinterpret_cast<decltype(&GetACP)>(GetProcAddress(kernelBase, "GetACP"));
    const UINT kernelBaseCodePage = kernelBaseGetACP ? kernelBaseGetACP() : 0;
    printf("ACP=%u OEMCP=%u LCID=0x%04lx KERNELBASE.GetACP=%u\n",
        actualCodePage, actualOemCodePage, actualLocale, kernelBaseCodePage);

    WCHAR sample[] = L"\x65e5\x672c\x8a9e";
    CHAR encoded[32]{};
    const int encodedSize = WideCharToMultiByte(CP_ACP, 0, sample, -1, encoded, sizeof(encoded), nullptr, nullptr);
    printf("CP_ACP bytes:");
    for (int index = 0; index < encodedSize - 1; ++index)
        printf(" %02X", static_cast<BYTE>(encoded[index]));
    printf("\n");

    CHAR explicitlyEncoded[ARRAYSIZE(encoded)]{};
    const int explicitSize = WideCharToMultiByte(expectedCodePage, 0, sample, -1,
        explicitlyEncoded, sizeof(explicitlyEncoded), nullptr, nullptr);

    WCHAR decoded[ARRAYSIZE(sample)]{};
    const int decodedSize = MultiByteToWideChar(CP_ACP, 0, encoded, encodedSize, decoded, ARRAYSIZE(decoded));
    CPINFO utf8Info{};
    CHAR firstCharacter[8]{};
    const int firstCharacterBytes = WideCharToMultiByte(CP_ACP, 0, sample, 1,
        firstCharacter, ARRAYSIZE(firstCharacter), nullptr, nullptr);
    if (actualCodePage != expectedCodePage || actualOemCodePage != expectedCodePage ||
        kernelBaseCodePage != expectedCodePage || actualLocale != expectedLocale ||
        encodedSize != explicitSize || memcmp(encoded, explicitlyEncoded, encodedSize) != 0 ||
        decodedSize != ARRAYSIZE(sample) || wcscmp(decoded, sample) != 0 ||
        !GetCPInfo(CP_UTF8, &utf8Info) || utf8Info.MaxCharSize != 4 ||
        firstCharacterBytes <= 0 || !CheckAnsiUi(encoded, encodedSize - 1, firstCharacterBytes))
        return ERROR_INVALID_DATA;

    if (argc == 3)
    {
        WCHAR path[MAX_PATH]{};
        GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
        std::wstring command = L"\"" + std::wstring(path) + L"\" " + argv[1] + L" " + argv[2] + L" --child-w";
        STARTUPINFOW startup{ sizeof(startup) };
        PROCESS_INFORMATION process{};
        auto kernelBaseCreateProcessW = reinterpret_cast<decltype(&CreateProcessW)>(
            GetProcAddress(kernelBase, "CreateProcessW"));
        if (!kernelBaseCreateProcessW ||
            !kernelBaseCreateProcessW(path, command.data(), nullptr, nullptr, FALSE, 0,
                nullptr, nullptr, &startup, &process))
            return GetLastError();
        DWORD childExit = WaitForChild(&process);
        if (childExit != ERROR_SUCCESS)
            return childExit;

        const int pathBytes = WideCharToMultiByte(CP_ACP, 0, path, -1, nullptr, 0, nullptr, nullptr);
        const int commandBytes = WideCharToMultiByte(CP_ACP, 0, command.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string ansiPath(pathBytes, '\0');
        std::string ansiCommand(commandBytes, '\0');
        WideCharToMultiByte(CP_ACP, 0, path, -1, ansiPath.data(), pathBytes, nullptr, nullptr);
        WideCharToMultiByte(CP_ACP, 0, command.c_str(), -1, ansiCommand.data(), commandBytes, nullptr, nullptr);
        STARTUPINFOA startupA{ sizeof(startupA) };
        process = {};
        auto kernelBaseCreateProcessA = reinterpret_cast<decltype(&CreateProcessA)>(
            GetProcAddress(kernelBase, "CreateProcessA"));
        if (!kernelBaseCreateProcessA ||
            !kernelBaseCreateProcessA(ansiPath.c_str(), ansiCommand.data(), nullptr, nullptr, FALSE, 0,
                nullptr, nullptr, &startupA, &process))
            return GetLastError();
        childExit = WaitForChild(&process);
        if (childExit != ERROR_SUCCESS)
            return childExit;
    }

    return ERROR_SUCCESS;
}
