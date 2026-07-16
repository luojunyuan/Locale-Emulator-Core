#pragma once

#include "../Arm64/Common/LeArm64.h"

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
);
