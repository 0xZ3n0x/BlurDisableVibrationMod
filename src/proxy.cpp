#include <windows.h>

using GetFileVersionInfoSizeW_t = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
static HMODULE g_realDll = nullptr;
static GetFileVersionInfoSizeW_t fpGetFileVersionInfoSizeW = nullptr;

bool InitProxy()
{
    wchar_t sysPath[MAX_PATH]{};

    if (!GetSystemDirectoryW(sysPath, MAX_PATH))
        return false;

    wcscat_s(sysPath, L"\\version.dll");

    g_realDll = LoadLibraryW(sysPath);
    if (!g_realDll)
        return false;

    fpGetFileVersionInfoSizeW = reinterpret_cast<GetFileVersionInfoSizeW_t>(GetProcAddress(g_realDll, "GetFileVersionInfoSizeW"));

    if (!fpGetFileVersionInfoSizeW)
        return false;

    return true;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeW(LPCWSTR fileName, LPDWORD handle)
{
    while (!fpGetFileVersionInfoSizeW)
        Sleep(10);

    return fpGetFileVersionInfoSizeW(fileName, handle);
}

extern "C" DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR fileName, LPDWORD handle)
{
    return Proxy_GetFileVersionInfoSizeW(fileName, handle);
}