#include <windows.h>

extern bool InitProxy();
extern void ApplyPatch();

DWORD WINAPI MainThread(LPVOID)
{
    if (!InitProxy())
        return 1;

    ApplyPatch();

    return 0;
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(module);
        CreateThread(nullptr, 0, MainThread, nullptr, 0, nullptr);
    }
    return TRUE;
}
