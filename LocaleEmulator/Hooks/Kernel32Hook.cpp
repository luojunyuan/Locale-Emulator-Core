#include "stdafx.h"

using namespace Mp;

//
// LocaleName
// sCountry
// sList
// sDecimal
// sThousand
//

LCID NTAPI LeGetUserDefaultLCID()
{
    return LeGetGlobalData()->GetLeb()->LocaleID;
}

NTSTATUS LeGlobalData::HackUserDefaultLCID(PVOID Kernel32)
{
    LCID        Lcid;
    PVOID       gNlsProcessLocalCache;
    PLDR_MODULE Kernel;
    API_POINTER(GetUserDefaultLCID) GetUserDefaultLCID;

    *(PVOID *)&GetUserDefaultLCID = LookupExportTable(Kernel32, KERNEL32_GetUserDefaultLCID);
    Lcid = GetUserDefaultLCID();

    Kernel = FindLdrModuleByName(&USTR(L"KERNELBASE.dll"));
    if (Kernel == nullptr)
        Kernel = FindLdrModuleByHandle(Kernel32);

    gNlsProcessLocalCache = nullptr;

    WalkRelocTableT(Kernel->DllBase,
        WalkRelocCallbackM(ImageBase, RelocationEntry, Offset, Context)
        {
            SEH_TRY
            {
                PULONG_PTR Memory = *(PULONG_PTR *)PtrAdd(ImageBase, RelocationEntry->VirtualAddress + Offset->Offset);
                if (*(PLCID)Memory[2] == Lcid)
                {
                    gNlsProcessLocalCache = Memory;
                    return STATUS_UNSUCCESSFUL;
                }
            }
            SEH_EXCEPT(EXCEPTION_EXECUTE_HANDLER)
            {
            }
            return STATUS_SUCCESS;
        }
    );

    //if (gNlsProcessLocalCache != nullptr)
        //*(PLCID)(((PULONG_PTR)gNlsProcessLocalCache)[2]) = GetLeb()->LocaleID;

    return STATUS_SUCCESS;
}

PVOID (FASTCALL *StubGetNamedLocaleHashNode)(PWSTR LocaleName, LANGID Lcid);

PVOID FASTCALL LeGetNamedLocaleHashNode(PWSTR LocaleName, LANGID LangId)
{
    PLDR_MODULE Kernel;
    API_POINTER(LCIDToLocaleName) LCIDToLocaleName;
    PLeGlobalData GlobalData = LeGetGlobalData();

    Kernel = FindLdrModuleByName(&USTR(L"KERNELBASE.dll"));
    if (Kernel == nullptr)
        Kernel = GetKernel32Ldr();

    if (!IN_RANGE((ULONG_PTR)Kernel->DllBase, (ULONG_PTR)LocaleName, (ULONG_PTR)PtrAdd(Kernel->DllBase, Kernel->SizeOfImage)))
    {
        return StubGetNamedLocaleHashNode(LocaleName, LangId);
    }

    *(PVOID *)&LCIDToLocaleName = LookupExportTable(Kernel->DllBase, KERNEL32_LCIDToLocaleName);

    LocaleName[-1] = (USHORT)(LCIDToLocaleName(GlobalData->GetLeb()->LocaleID, LocaleName, 0xAC, 0) - 1);

    return StubGetNamedLocaleHashNode(LocaleName, LangId);
}

NTSTATUS LeGlobalData::HackUserDefaultLCID2(PVOID Kernel32)
{
    PVOID GetNLSVersionEx, GetNamedLocaleHashNode;
    PLDR_MODULE Kernel;
    API_POINTER(GetUserDefaultLCID) GetUserDefaultLCID;

    Kernel = FindLdrModuleByName(&USTR(L"KERNELBASE.dll"));
    if (Kernel == nullptr)
        Kernel = FindLdrModuleByHandle(Kernel32);

    *(PVOID *)&GetNLSVersionEx = LookupExportTable(Kernel->DllBase, KERNEL32_GetNLSVersionEx);

    GetNamedLocaleHashNode = nullptr;

    WalkOpCodeT(GetNLSVersionEx, 0x20,
        WalkOpCodeM(Buffer, OpLength, Ret)
        {
            if (Buffer[0] != CALL)
                return STATUS_NOT_FOUND;

            *(PVOID *)&GetNamedLocaleHashNode = GetCallDestination(Buffer);
            return STATUS_SUCCESS;
        }
    );

    if (GetNamedLocaleHashNode == nullptr)
        return STATUS_PROCEDURE_NOT_FOUND;

    PATCH_MEMORY_DATA p[] =
    {
        FunctionJumpVa(GetNamedLocaleHashNode, LeGetNamedLocaleHashNode, &StubGetNamedLocaleHashNode),
    };

    PatchMemory(p, countof(p));

    *(PVOID *)&GetUserDefaultLCID = LookupExportTable(Kernel32, KERNEL32_GetUserDefaultLCID);
    GetUserDefaultLCID();

    RestoreMemory(StubGetNamedLocaleHashNode);

    return STATUS_SUCCESS;
}

// On ARM64 Windows, KERNELBASE.dll (and other system DLLs) ship as CHPE
// hybrid binaries: internal functions like the entry point are native ARM64
// machine code, not x86. An x86 opcode scanner can't walk that code at all.
// Detect this once and use an ARM64 BL-instruction scanner instead.
// Detect ARM64 host via IsWow64Process2 (Win10 1709+), resolved dynamically
// since the SDK headers bundled with this project predate its declaration.
// GetNativeSystemInfo is unreliable here: querying it from inside a WOW64
// x86 process on ARM64 has been observed to report the emulated architecture
// rather than the true native one.
typedef BOOL (WINAPI *PFN_IsWow64Process2)(HANDLE, USHORT *, USHORT *);

#ifndef IMAGE_FILE_MACHINE_ARM64
#define IMAGE_FILE_MACHINE_ARM64 0xAA64
#endif

BOOL IsNativeArm64Host()
{
    static int cached = -1;
    if (cached < 0)
    {
        cached = 0;

        HMODULE hK32 = GetModuleHandleA("kernel32.dll");
        PFN_IsWow64Process2 pIsWow64Process2 =
            (PFN_IsWow64Process2)GetProcAddress(hK32, "IsWow64Process2");

        if (pIsWow64Process2 != nullptr)
        {
            USHORT ProcessMachine = 0, NativeMachine = 0;
            if (pIsWow64Process2(GetCurrentProcess(), &ProcessMachine, &NativeMachine))
            {
                cached = (NativeMachine == IMAGE_FILE_MACHINE_ARM64) ? 1 : 0;
            }
        }
    }
    return (BOOL)cached;
}

// ARM64 BL (branch-with-link, the ARM64 equivalent of x86 CALL) is a fixed
// 4-byte instruction: top 6 bits are 100101, low 26 bits are a signed
// word-granular (*4) offset from the instruction address.
void* GetFirstCallTargetArm64(void* start_offset, DWORD parse_range, void **next)
{
    PULONG Instr = (PULONG)start_offset;
    ULONG_PTR Count = parse_range / 4;

    for (ULONG_PTR i = 0; i < Count; ++i)
    {
        ULONG Op = Instr[i];
        if ((Op >> 26) == 0x25) // 100101 — BL
        {
            LONG Imm26 = (LONG)(Op & 0x03FFFFFF);
            if (Imm26 & 0x02000000) // sign-extend 26-bit field
                Imm26 |= 0xFC000000;

            PVOID Target = (PBYTE)&Instr[i] + ((LONG_PTR)Imm26 * 4);
            *next = &Instr[i + 1];
            return Target;
        }
    }
    return nullptr;
}

void* GetFirstCallTarget(void* start_offset, DWORD parse_range, void **next) {
    if (IsNativeArm64Host())
        return GetFirstCallTargetArm64(start_offset, parse_range, next);

    void* res = nullptr;
    WalkOpCodeT(start_offset, parse_range,
        WalkOpCodeM(Buffer, OpLength, Ret)
    {
        if (Buffer[0] != CALL) {
            return STATUS_NOT_FOUND;
        }

        res = GetCallDestination(Buffer);
        *next = &Buffer[OpLength];
        return STATUS_SUCCESS;
    }
    );
    return res;
}

void* GetKthCallTarget(void* start_offset, DWORD parse_range_each, int K) {
// returns nullptr if K == 0
    if (start_offset == nullptr)
        return nullptr;

    // The parse_range_each constants below were tuned for variable-length x86
    // opcodes, where a CALL typically shows up within a handful of bytes.
    // ARM64 instructions are fixed 4-byte width and these functions carry a
    // full prologue (STP/SUB/MOV register shuffling) before the first BL, so
    // the same byte range covers far fewer instructions. Scale it up on ARM64
    // hosts so GetFirstCallTargetArm64 has enough room to find the BL.
    if (IsNativeArm64Host())
        parse_range_each *= 8;

    void *next, *res = nullptr;
    while (K >= 1) {
        res = GetFirstCallTarget(start_offset, parse_range_each, &next);
        if (res == nullptr)
            return nullptr;
        start_offset = next;
        --K;
    }
    return res;
}

typedef DWORD(__stdcall* pSetupAnsiOemCodeHashNodes)();

NTSTATUS LeSetupAnsiOemCodeHashNodes() {

    RTL_OSVERSIONINFOW osvi;

    ZeroMemory(&osvi, sizeof(RTL_OSVERSIONINFOW));
    osvi.dwOSVersionInfoSize = sizeof(RTL_OSVERSIONINFOW);

    RtlGetVersion(&osvi);
    if (osvi.dwMajorVersion < 10 || osvi.dwBuildNumber < 19042)
        return STATUS_SUCCESS; // does not need this trick for older versions.


    PLDR_MODULE Kernel = FindLdrModuleByName(&USTR(L"KERNELBASE.dll"));
    if (Kernel == nullptr) {
        WriteLog(L"[LE] KERNELBASE.dll not found\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }
    WriteLog(L"[LE] KERNELBASE EntryPoint: %p\n", Kernel->EntryPoint);

    WriteLog(L"[LE] IsNativeArm64Host: %d\n", IsNativeArm64Host());

    void* pKernelBaseDllInitialize = GetKthCallTarget(Kernel->EntryPoint, 0x30, 1);
    if (pKernelBaseDllInitialize == nullptr) {
        WriteLog(L"[LE] pKernelBaseDllInitialize NOT FOUND\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    WriteLog(L"KernelBaseDllInitialize: %p\n", pKernelBaseDllInitialize);

    void* pKernelBaseBaseDllInitialize = GetKthCallTarget(pKernelBaseDllInitialize, 0x20, 2);
    if (pKernelBaseBaseDllInitialize == nullptr) {
        WriteLog(L"[LE] pKernelBaseBaseDllInitialize NOT FOUND\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    WriteLog(L"KernelBaseBaseDllInitialize: %p\n", pKernelBaseBaseDllInitialize);

    void* pBaseNlsDllInitialize = nullptr;
    void* _;
    WalkOpCodeT(pKernelBaseBaseDllInitialize, 0x400,
        WalkOpCodeM(Buffer, OpLength, Ret)
    {
        if (Buffer[0] != 0xB8 || *((DWORD*)&Buffer[1]) != 0x190) {
            // locate first `mov eax, 0x190`
            return STATUS_NOT_FOUND;
        }
        _ = Buffer;
        pBaseNlsDllInitialize = GetKthCallTarget(_, 0x20, 1);
        return STATUS_SUCCESS;
    }
    );
    if (pBaseNlsDllInitialize == nullptr) {
        WriteLog(L"[LE] pBaseNlsDllInitialize NOT FOUND\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    WriteLog(L"BaseNlsDllInitialize: %p\n", pBaseNlsDllInitialize);

    void* pNlsProcessInitialize = GetKthCallTarget(pBaseNlsDllInitialize, 0x30, 1);
    if (pNlsProcessInitialize == nullptr) {
        WriteLog(L"[LE] pNlsProcessInitialize NOT FOUND\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    WriteLog(L"NlsProcessInitialize: %p\n", pNlsProcessInitialize);

    auto the_func = (pSetupAnsiOemCodeHashNodes)GetKthCallTarget(pNlsProcessInitialize, 0x30, 3);
    if (the_func == nullptr) {
        WriteLog(L"[LE] SetupAnsiOemCodeHashNodes NOT FOUND\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    WriteLog(L"SetupAnsiOemCodeHashNodes: %p\n", the_func);

    the_func();
}

NTSTATUS LeGlobalData::HackAnsiOemCodeHashNodes() {
    PLeGlobalData GlobalData = LeGetGlobalData();

    unsigned char* pTeb = (unsigned char*)(__readfsdword(48));
    *(short*)(pTeb + 0x228) = GlobalData->GetLeb()->AnsiCodePage;
    *(short*)(pTeb + 0x22a) = GlobalData->GetLeb()->OemCodePage;

    return LeSetupAnsiOemCodeHashNodes();
}

// On ARM64 (CHPE) systems, KERNELBASE.dll's internal NLS-cache refresh chain
// (LeSetupAnsiOemCodeHashNodes and friends) is native ARM64 machine code that
// the x86 opcode scanner above cannot walk, so that whole mechanism cannot be
// reused there. Rather than reverse-engineer the ARM64 codegen for it (which
// changes per Windows build and offers no stable anchor), hook the exported
// entry points directly: they carry a thin x86 thunk that FunctionJumpVa can
// patch like any other function, regardless of what runs on the far side of
// that thunk (native ARM64, in this case).
//
// GetACP()/GetOEMCP() alone are not enough: WideCharToMultiByte/MultiByteToWideChar
// don't consult them on every call — CP_ACP/CP_OEMCP resolve through the same
// internal hash-node cache that the (failed, on ARM64) SetupAnsiOemCodeHashNodes
// call would refresh. So intercept the conversion functions themselves and
// rewrite CP_ACP/CP_OEMCP to the Leb's explicit code page before forwarding
// to the real implementation — bypassing that cache entirely.
UINT (WINAPI *StubGetACP)();
UINT (WINAPI *StubGetOEMCP)();

int (WINAPI *StubWideCharToMultiByte)(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL);
int (WINAPI *StubMultiByteToWideChar)(UINT, DWORD, LPCCH, int, LPWSTR, int);

UINT WINAPI LeGetACP()
{
    return LeGetGlobalData()->GetLeb()->AnsiCodePage;
}

UINT WINAPI LeGetOEMCP()
{
    return LeGetGlobalData()->GetLeb()->OemCodePage;
}

int WINAPI LeWideCharToMultiByte(
    UINT CodePage, DWORD dwFlags, LPCWCH lpWideCharStr, int cchWideChar,
    LPSTR lpMultiByteStr, int cbMultiByte, LPCCH lpDefaultChar, LPBOOL lpUsedDefaultChar)
{
    PLeGlobalData GlobalData = LeGetGlobalData();

    if (CodePage == CP_ACP)
        CodePage = GlobalData->GetLeb()->AnsiCodePage;
    else if (CodePage == CP_OEMCP)
        CodePage = GlobalData->GetLeb()->OemCodePage;

    return StubWideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar,
                                    lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);
}

int WINAPI LeMultiByteToWideChar(
    UINT CodePage, DWORD dwFlags, LPCCH lpMultiByteStr, int cbMultiByte,
    LPWSTR lpWideCharStr, int cchWideChar)
{
    PLeGlobalData GlobalData = LeGetGlobalData();

    if (CodePage == CP_ACP)
        CodePage = GlobalData->GetLeb()->AnsiCodePage;
    else if (CodePage == CP_OEMCP)
        CodePage = GlobalData->GetLeb()->OemCodePage;

    return StubMultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte,
                                    lpWideCharStr, cchWideChar);
}

NTSTATUS LeGlobalData::HackGetACP(PVOID Kernel32)
{
    PVOID GetACPAddr, GetOEMCPAddr, WideCharToMultiByteAddr, MultiByteToWideCharAddr;

    GetACPAddr   = LookupExportTable(Kernel32, KERNEL32_GetACP);
    GetOEMCPAddr = LookupExportTable(Kernel32, KERNEL32_GetOEMCP);
    WideCharToMultiByteAddr = LookupExportTable(Kernel32, KERNEL32_WideCharToMultiByte);
    MultiByteToWideCharAddr = LookupExportTable(Kernel32, KERNEL32_MultiByteToWideChar);

    if (GetACPAddr == nullptr || GetOEMCPAddr == nullptr ||
        WideCharToMultiByteAddr == nullptr || MultiByteToWideCharAddr == nullptr)
        return STATUS_PROCEDURE_NOT_FOUND;

    PATCH_MEMORY_DATA p[] =
    {
        FunctionJumpVa(GetACPAddr, LeGetACP, &StubGetACP),
        FunctionJumpVa(GetOEMCPAddr, LeGetOEMCP, &StubGetOEMCP),
        FunctionJumpVa(WideCharToMultiByteAddr, LeWideCharToMultiByte, &StubWideCharToMultiByte),
        FunctionJumpVa(MultiByteToWideCharAddr, LeMultiByteToWideChar, &StubMultiByteToWideChar),
    };

    return PatchMemory(p, countof(p));
}

NTSTATUS LeGlobalData::HookKernel32Routines(PVOID Kernel32)
{
    NTSTATUS Status;

    this->HackUserDefaultLCID2(Kernel32);

    Status = this->HackAnsiOemCodeHashNodes();
    WriteLog(L"[LE] HackAnsiOemCodeHashNodes: %08X\n", Status);

    // Independent of whether the hash-node hack above succeeded (it silently
    // fails on ARM64 CHPE hosts), directly hooking the exported GetACP/GetOEMCP
    // entry points covers ANSI/OEM-dependent code that queries them explicitly.
    this->HackGetACP(Kernel32);

    {
