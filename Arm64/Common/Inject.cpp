#include "LeArm64.h"

#include <TlHelp32.h>
#include <cwchar>

#ifndef IMAGE_FILE_MACHINE_ARM64
#define IMAGE_FILE_MACHINE_ARM64 0xAA64
#endif

namespace
{
    using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);

    HMODULE FindRemoteModule(DWORD processId, PCWSTR moduleName, bool* loaderNotReady)
    {
        *loaderNotReady = false;
        HANDLE snapshot = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt != 8; ++attempt)
        {
            snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, processId);
            if (snapshot != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH)
                break;
        }

        if (snapshot == INVALID_HANDLE_VALUE)
        {
            if (GetLastError() == ERROR_PARTIAL_COPY)
            {
                *loaderNotReady = true;
                SetLastError(ERROR_SUCCESS);
            }
            return nullptr;
        }

        MODULEENTRY32W entry{ sizeof(entry) };
        HMODULE result = nullptr;
        if (!Module32FirstW(snapshot, &entry))
        {
            const DWORD error = GetLastError();
            CloseHandle(snapshot);
            if (error == ERROR_NO_MORE_FILES || error == ERROR_PARTIAL_COPY)
            {
                *loaderNotReady = true;
                SetLastError(ERROR_SUCCESS);
            }
            else
            {
                SetLastError(error);
            }
            return nullptr;
        }

        do
        {
            if (_wcsicmp(entry.szModule, moduleName) == 0)
            {
                result = entry.hModule;
                break;
            }
        } while (Module32NextW(snapshot, &entry));

        const DWORD enumerationError = result ? ERROR_SUCCESS : GetLastError();
        CloseHandle(snapshot);
        if (!result)
        {
            if (enumerationError == ERROR_NO_MORE_FILES || enumerationError == ERROR_PARTIAL_COPY)
            {
                *loaderNotReady = true;
                SetLastError(ERROR_SUCCESS);
            }
            else
            {
                SetLastError(enumerationError);
            }
        }
        return result;
    }

    PTHREAD_START_ROUTINE FindRemoteLoadLibraryW(DWORD processId)
    {
        auto loadLibrary = reinterpret_cast<PBYTE>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
        if (!loadLibrary)
            return nullptr;

        MEMORY_BASIC_INFORMATION memory{};
        if (!VirtualQuery(loadLibrary, &memory, sizeof(memory)))
            return nullptr;

        auto localModule = static_cast<HMODULE>(memory.AllocationBase);
        WCHAR localPath[MAX_PATH]{};
        if (!GetModuleFileNameW(localModule, localPath, ARRAYSIZE(localPath)))
            return nullptr;

        PCWSTR moduleName = wcsrchr(localPath, L'\\');
        moduleName = moduleName ? moduleName + 1 : localPath;

        bool loaderNotReady = false;
        auto remoteModule = FindRemoteModule(processId, moduleName, &loaderNotReady);
        if (!remoteModule)
        {
            if (!loaderNotReady)
                return nullptr;
            // A CREATE_SUSPENDED process may not have populated its loader list yet.
            // System DLL mappings are shared between same-architecture processes.
            return reinterpret_cast<PTHREAD_START_ROUTINE>(loadLibrary);
        }

        return reinterpret_cast<PTHREAD_START_ROUTINE>(
            reinterpret_cast<PBYTE>(remoteModule) + (loadLibrary - reinterpret_cast<PBYTE>(localModule)));
    }

    bool RunRemoteThread(HANDLE process, PTHREAD_START_ROUTINE routine, PVOID parameter,
        DWORD* exitCode, bool* parameterInUse)
    {
        *parameterInUse = false;
        HANDLE thread = CreateRemoteThread(process, nullptr, 0, routine, parameter, 0, nullptr);
        if (!thread)
            return false;

        *parameterInUse = true;
        const DWORD wait = WaitForSingleObject(thread, 30000);
        DWORD error = ERROR_SUCCESS;
        bool success = false;
        if (wait == WAIT_OBJECT_0)
        {
            *parameterInUse = false;
            success = GetExitCodeThread(thread, exitCode) != FALSE;
            if (!success)
                error = GetLastError();
        }
        else if (wait == WAIT_TIMEOUT)
        {
            error = ERROR_TIMEOUT;
        }
        else
        {
            error = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
        }
        CloseHandle(thread);
        if (!success)
            SetLastError(error);
        return success;
    }
}

bool IsNativeArm64Host()
{
    auto function = reinterpret_cast<IsWow64Process2Fn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (!function)
        return false;

    USHORT processMachine = 0;
    USHORT nativeMachine = 0;
    return function(GetCurrentProcess(), &processMachine, &nativeMachine) &&
        nativeMachine == IMAGE_FILE_MACHINE_ARM64;
}

bool IsX86Image(PCWSTR path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;

    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    bool isX86 = false;
    if (ReadFile(file, &dos, sizeof(dos), &read, nullptr) &&
        read == sizeof(dos) && dos.e_magic == IMAGE_DOS_SIGNATURE &&
        SetFilePointer(file, dos.e_lfanew, nullptr, FILE_BEGIN) != INVALID_SET_FILE_POINTER)
    {
        DWORD signature = 0;
        IMAGE_FILE_HEADER header{};
        if (ReadFile(file, &signature, sizeof(signature), &read, nullptr) &&
            signature == IMAGE_NT_SIGNATURE &&
            ReadFile(file, &header, sizeof(header), &read, nullptr) && read == sizeof(header))
        {
            isX86 = header.Machine == IMAGE_FILE_MACHINE_I386;
        }
    }

    CloseHandle(file);
    return isX86;
}

bool IsX86Process(HANDLE process)
{
    auto function = reinterpret_cast<IsWow64Process2Fn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (!function)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return false;
    }
    USHORT processMachine = 0;
    USHORT nativeMachine = 0;
    if (!function(process, &processMachine, &nativeMachine))
        return false;
    SetLastError(ERROR_SUCCESS);
    return processMachine == IMAGE_FILE_MACHINE_I386;
}

bool InjectLeArm64Hook(HANDLE process, DWORD processId, const LE_ARM64_CONFIG& config, DWORD* error)
{
    DWORD localError = ERROR_SUCCESS;
    PVOID remotePath = nullptr;
    PVOID remoteConfig = nullptr;
    bool remotePathInUse = false;
    bool remoteConfigInUse = false;
    HMODULE localHook = nullptr;
    PTHREAD_START_ROUTINE remoteLoadLibrary = nullptr;
    DWORD remoteModule = 0;
    PBYTE localInitialize = nullptr;
    PTHREAD_START_ROUTINE remoteInitialize = nullptr;
    DWORD initializeResult = ERROR_GEN_FAILURE;

    const SIZE_T pathBytes = (wcslen(config.HookDllPath) + 1) * sizeof(WCHAR);
    remotePath = VirtualAllocEx(process, nullptr, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePath || !WriteProcessMemory(process, remotePath, config.HookDllPath, pathBytes, nullptr))
    {
        localError = GetLastError();
        goto Cleanup;
    }

    remoteLoadLibrary = FindRemoteLoadLibraryW(processId);
    if (!remoteLoadLibrary)
    {
        localError = GetLastError();
        if (localError == ERROR_SUCCESS)
            localError = ERROR_MOD_NOT_FOUND;
        goto Cleanup;
    }

    if (!RunRemoteThread(process, remoteLoadLibrary, remotePath, &remoteModule, &remotePathInUse))
    {
        localError = GetLastError();
        goto Cleanup;
    }
    if (!remoteModule)
    {
        localError = ERROR_DLL_INIT_FAILED;
        goto Cleanup;
    }

    localHook = LoadLibraryExW(config.HookDllPath, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!localHook)
    {
        localError = GetLastError();
        goto Cleanup;
    }

    localInitialize = reinterpret_cast<PBYTE>(GetProcAddress(localHook, "LeArm64Initialize"));
    if (!localInitialize)
    {
        localError = ERROR_PROC_NOT_FOUND;
        goto Cleanup;
    }

    remoteConfig = VirtualAllocEx(process, nullptr, sizeof(config), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteConfig || !WriteProcessMemory(process, remoteConfig, &config, sizeof(config), nullptr))
    {
        localError = GetLastError();
        goto Cleanup;
    }

    remoteInitialize = reinterpret_cast<PTHREAD_START_ROUTINE>(
        remoteModule + (localInitialize - reinterpret_cast<PBYTE>(localHook)));
    if (!RunRemoteThread(process, remoteInitialize, remoteConfig, &initializeResult, &remoteConfigInUse))
    {
        localError = GetLastError();
        goto Cleanup;
    }

    localError = initializeResult;

Cleanup:
    if (localHook)
        FreeLibrary(localHook);
    if (remoteConfig && !remoteConfigInUse)
        VirtualFreeEx(process, remoteConfig, 0, MEM_RELEASE);
    if (remotePath && !remotePathInUse)
        VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);
    if (error)
        *error = localError;
    SetLastError(localError);
    return localError == ERROR_SUCCESS;
}
