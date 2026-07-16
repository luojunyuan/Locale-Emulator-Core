#include "Hook.h"

namespace
{
    decltype(&CreateProcessA) RealCreateProcessA = nullptr;
    decltype(&CreateProcessW) RealCreateProcessW = nullptr;

    bool FailCreatedProcess(LPPROCESS_INFORMATION process, DWORD error)
    {
        TerminateProcess(process->hProcess, error);
        CloseHandle(process->hThread);
        CloseHandle(process->hProcess);
        ZeroMemory(process, sizeof(*process));
        SetLastError(error);
        return false;
    }

    bool ResumeCreatedProcess(DWORD requestedFlags, LPPROCESS_INFORMATION process)
    {
        if ((requestedFlags & CREATE_SUSPENDED) ||
            ResumeThread(process->hThread) != static_cast<DWORD>(-1))
        {
            return true;
        }
        return FailCreatedProcess(process, GetLastError());
    }

    bool FinishCreateProcess(DWORD requestedFlags, LPPROCESS_INFORMATION process)
    {
        if (requestedFlags & (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS))
        {
            // A synchronous remote thread would block on debug events before the
            // caller has received the PROCESS_INFORMATION needed to continue them.
            return ResumeCreatedProcess(requestedFlags, process);
        }

        if (!IsX86Process(process->hProcess))
        {
            const DWORD error = GetLastError();
            return error == ERROR_SUCCESS ? ResumeCreatedProcess(requestedFlags, process) :
                FailCreatedProcess(process, error);
        }

        DWORD error = ERROR_SUCCESS;
        if (!InjectLeArm64Hook(process->hProcess, process->dwProcessId, g_LeArm64Config, &error))
            return FailCreatedProcess(process, error);

        return ResumeCreatedProcess(requestedFlags, process);
    }

    BOOL WINAPI HookCreateProcessW(LPCWSTR applicationName, LPWSTR commandLine,
        LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes,
        BOOL inheritHandles, DWORD creationFlags, LPVOID environment, LPCWSTR currentDirectory,
        LPSTARTUPINFOW startup, LPPROCESS_INFORMATION process)
    {
        if (!RealCreateProcessW(applicationName, commandLine, processAttributes, threadAttributes,
            inheritHandles, creationFlags | CREATE_SUSPENDED, environment, currentDirectory, startup, process))
        {
            return FALSE;
        }
        return FinishCreateProcess(creationFlags, process);
    }

    BOOL WINAPI HookCreateProcessA(LPCSTR applicationName, LPSTR commandLine,
        LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes,
        BOOL inheritHandles, DWORD creationFlags, LPVOID environment, LPCSTR currentDirectory,
        LPSTARTUPINFOA startup, LPPROCESS_INFORMATION process)
    {
        if (!RealCreateProcessA(applicationName, commandLine, processAttributes, threadAttributes,
            inheritHandles, creationFlags | CREATE_SUSPENDED, environment, currentDirectory, startup, process))
        {
            return FALSE;
        }
        return FinishCreateProcess(creationFlags, process);
    }
}

bool InstallProcessHooks()
{
    return AttachExport(L"kernel32.dll", "CreateProcessW", reinterpret_cast<PVOID>(HookCreateProcessW),
               reinterpret_cast<PVOID*>(&RealCreateProcessW)) &&
           AttachExport(L"kernel32.dll", "CreateProcessA", reinterpret_cast<PVOID>(HookCreateProcessA),
               reinterpret_cast<PVOID*>(&RealCreateProcessA));
}
