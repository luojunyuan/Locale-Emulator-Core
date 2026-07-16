#include "Hook.h"

bool InstallLocaleHooks();
bool InstallUiHooks();
bool InstallCompatibilityHooks();
bool InstallProcessHooks();

bool InstallLeArm64Hooks()
{
    return InstallLocaleHooks() &&
        InstallUiHooks() &&
        InstallCompatibilityHooks() &&
        InstallProcessHooks();
}
