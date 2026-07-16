#pragma once

#include "..\Common\LeArm64.h"

#include <Windows.h>
#include <imm.h>

extern LE_ARM64_CONFIG g_LeArm64Config;
extern UINT g_LeArm64OriginalCodePage;

bool InstallLeArm64Hooks();
void RemoveLeArm64Hooks();
bool AttachExport(PCWSTR module, PCSTR name, PVOID hook, PVOID* trampoline);
DWORD GetHookInstallError();

UINT EffectiveCodePage(UINT codePage);
PWSTR AnsiToWide(PCSTR value, UINT codePage = 0);
void FreeConvertedString(PVOID value);
