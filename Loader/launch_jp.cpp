#pragma comment(linker, "/ENTRY:main")
#define LE_LOADER_DLL 1
#include "../LoaderDll/LoaderDll.cpp"

int __cdecl main(Long_Ptr argc, wchar_t **argv)
{
    getargsW(&argc, &argv);

    if (argc < 2) {
        PrintConsoleW(L"Usage: launch_jp.exe <exe_path>\n");
        ReleaseArgv(argv);
        Ps::ExitProcess(0);
    }

    static WCHAR FaceName[]     = L"MS Gothic";
    static WCHAR StandardName[] = L"@tzres.dll,-632";
    static WCHAR DaylightName[] = L"@tzres.dll,-631";
    LEB Leb = {};
    Leb.AnsiCodePage   = 932;
    Leb.OemCodePage    = 932;
    Leb.LocaleID       = 0x411;
    Leb.DefaultCharset = 128;
    Leb.NumberOfRegistryRedirectionEntries = 0;
    CopyStruct(Leb.DefaultFaceName, FaceName, sizeof(FaceName));
    NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)44,
                             &Leb.Timezone, sizeof(Leb.Timezone), nullptr);
    Leb.Timezone.Bias = -540;
    CopyStruct(Leb.Timezone.StandardName, StandardName, sizeof(StandardName));
    CopyStruct(Leb.Timezone.DaylightName, DaylightName, sizeof(DaylightName));

    UNICODE_STRING TargetPath;
    RtlCreateUnicodeString(&TargetPath, argv[1]);
    *findnamew(TargetPath.Buffer) = 0;
    PCWSTR CurrentDir = TargetPath.Buffer[0] ? TargetPath.Buffer : NULL;

    NTSTATUS Status = LeCreateProcess2(&Leb, argv[1], NULL, CurrentDir);
    PrintConsoleW(L"LeCreateProcess2: %08X\n", Status);

    Ps::Sleep(2000);
    RtlFreeUnicodeString(&TargetPath);
    ReleaseArgv(argv);
    Ps::ExitProcess(0);
}
