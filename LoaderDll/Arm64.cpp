#include "Arm64.h"

#include <cwchar>

namespace
{
    constexpr DWORD UnsupportedDebugFlags = DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS;

    PCWSTR UnquoteApplicationName(PCWSTR applicationName, PWSTR buffer, SIZE_T bufferCount)
    {
        if (!applicationName || applicationName[0] != L'"')
            return applicationName;

        ++applicationName;
        PCWSTR end = wcschr(applicationName, L'"');
        if (!end || static_cast<SIZE_T>(end - applicationName) + 1 >= bufferCount)
            return nullptr;

        const SIZE_T length = static_cast<SIZE_T>(end - applicationName);
        CopyMemory(buffer, applicationName, length * sizeof(WCHAR));
        buffer[length] = 0;
        return buffer;
    }

    DWORD GetValidationError(const LE_ARM64_CONFIG* config, PCWSTR applicationName)
    {
        if (!config || config->Size != sizeof(*config) ||
            config->Version != LE_ARM64_CONFIG_VERSION || !config->HookDllPath[0])
            return ERROR_INVALID_PARAMETER;

        if (!IsNativeArm64Host())
            return ERROR_NOT_SUPPORTED;

        if (!IsValidCodePage(config->CodePage) ||
            !IsValidLocale(config->LocaleId, LCID_SUPPORTED))
            return ERROR_INVALID_PARAMETER;

        if (!applicationName || !IsX86Image(applicationName))
            return ERROR_BAD_EXE_FORMAT;

        if (GetFileAttributesW(config->HookDllPath) == INVALID_FILE_ATTRIBUTES)
            return GetLastError();

        return ERROR_SUCCESS;
    }

    void CloseFailedProcess(LPPROCESS_INFORMATION process, DWORD error)
    {
        if (process->hThread)
            CloseHandle(process->hThread);
        if (process->hProcess)
            CloseHandle(process->hProcess);
        ZeroMemory(process, sizeof(*process));
        SetLastError(error);
    }
}

extern "C"
DWORD
WINAPI
LeCreateProcessArm64(
    const LE_ARM64_CONFIG* Config,
    LPCWSTR ApplicationName,
    LPWSTR CommandLine,
    LPCWSTR CurrentDirectory,
    DWORD CreationFlags,
    LPSTARTUPINFOW StartupInfo,
    LPPROCESS_INFORMATION ProcessInformation,
    LPSECURITY_ATTRIBUTES ProcessAttributes,
    LPSECURITY_ATTRIBUTES ThreadAttributes,
    LPVOID Environment,
    HANDLE Token
)
{
    WCHAR unquotedApplicationName[MAX_PATH];
    PCWSTR imageName = UnquoteApplicationName(ApplicationName, unquotedApplicationName,
                                               ARRAYSIZE(unquotedApplicationName));
    if (!imageName)
        return ERROR_INVALID_PARAMETER;

    DWORD error = GetValidationError(Config, imageName);
    if (error != ERROR_SUCCESS)
        return error;

    if (CreationFlags & UnsupportedDebugFlags)
        return ERROR_NOT_SUPPORTED;

    if (ProcessInformation)
        ZeroMemory(ProcessInformation, sizeof(*ProcessInformation));

    STARTUPINFOW startup{};
    if (StartupInfo)
        startup = *StartupInfo;
    if (startup.cb == 0)
        startup.cb = sizeof(startup);

    PROCESS_INFORMATION process{};
    const DWORD createFlags = CreationFlags | CREATE_SUSPENDED;
    BOOL created;
    if (Token)
    {
        created = CreateProcessAsUserW(
            Token,
            imageName,
            CommandLine,
            ProcessAttributes,
            ThreadAttributes,
            FALSE,
            createFlags,
            Environment,
            CurrentDirectory,
            &startup,
            &process
        );
    }
    else
    {
        created = CreateProcessW(
            imageName,
            CommandLine,
            ProcessAttributes,
            ThreadAttributes,
            FALSE,
            createFlags,
            Environment,
            CurrentDirectory,
            &startup,
            &process
        );
    }

    if (!created)
        return GetLastError();

    if (!IsX86Process(process.hProcess))
    {
        error = ERROR_BAD_EXE_FORMAT;
        TerminateProcess(process.hProcess, error);
        CloseFailedProcess(&process, error);
        return error;
    }

    if (!InjectLeArm64Hook(process.hProcess, process.dwProcessId, *Config, &error))
    {
        TerminateProcess(process.hProcess, error);
        CloseFailedProcess(&process, error);
        return error;
    }

    if (!(CreationFlags & CREATE_SUSPENDED) &&
        ResumeThread(process.hThread) == static_cast<DWORD>(-1))
    {
        error = GetLastError();
        TerminateProcess(process.hProcess, error);
        CloseFailedProcess(&process, error);
        return error;
    }

    if (ProcessInformation)
    {
        *ProcessInformation = process;
    }
    else
    {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }

    return ERROR_SUCCESS;
}
