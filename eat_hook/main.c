#include <windows.h>
#include <stdio.h>

typedef int (*UNHOOK)();


typedef int (WINAPI *MBA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *MBW)(HWND, LPCWSTR, LPCWSTR, UINT);
typedef LPVOID (WINAPI *VA)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL (WINAPI *VP)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOL (WINAPI* IDP)();

/*
typedef int (WINAPI* MESSAGEBOXA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (*UNHOOK)(PVOID, LPCSTR, DWORD);

int main() {
    HMODULE u32Mod = GetModuleHandleA("user32.dll");
    PVOID omb = GetProcAddress(u32Mod, "MessageBoxA");
    printf("[*] Original MessageBoxA address: 0x%p\n", omb);

    LoadLibrary("hook.dll");
    MessageBoxA(NULL, "Test", "Test", MB_OK);

    PVOID mb = GetProcAddress(u32Mod, "MessageBoxA");
    printf("[*] New MessageBoxA address: 0x%p\n", mb);
    ((MESSAGEBOXA)mb)(NULL, "Test", "Test", MB_OK);

    DWORD stubRVA = (DWORD)(omb - (PVOID)u32Mod);
    PVOID unhook = GetProcAddress(GetModuleHandleA("hook.dll"), "InitializeEatHookByName");
    if (unhook == NULL) {
        printf("failed to find unhook func\n");
        return 0;
    }
    
    int ret = ((UNHOOK)unhook)(u32Mod, "MessageBoxA", stubRVA);
    if (ret != 0) {
        printf("failed to unhook (%d)\n", ret);
        return 0;
    }
    mb = GetProcAddress(u32Mod, "MessageBoxA");
    printf("[*] Unhooked MessageBoxA address: 0x%p\n", mb);
    
    ((MESSAGEBOXA)mb)(NULL, "Test", "Test", MB_OK);
}
*/

void PrintTestFuncAddresses() {
    HMODULE u32 = GetModuleHandle("user32.dll");
    HMODULE k32 = GetModuleHandle("kernel32.dll");

    FARPROC mba = GetProcAddress(u32, "MessageBoxA");
    FARPROC mbw = GetProcAddress(u32, "MessageBoxW");
    FARPROC va = GetProcAddress(k32, "VirtualAlloc");
    FARPROC vp = GetProcAddress(k32, "VirtualProtect");
    FARPROC idp = GetProcAddress(k32, "IsDebuggerPresent");

    printf("\tMessageBoxA address: %p\n", mba);
    printf("\tMessageBoxW address: %p\n", mbw);
    printf("\tVirtualProtect address: %p\n", vp);
    printf("\tVirtualAlloc address: %p\n", va);
    printf("\tIsDebuggerPresent address: %p\n", idp);
}

void CallTestFunctions() {
    HMODULE u32 = GetModuleHandle("user32.dll");
    HMODULE k32 = GetModuleHandle("kernel32.dll");

    FARPROC mba = GetProcAddress(u32, "MessageBoxA");
    FARPROC mbw = GetProcAddress(u32, "MessageBoxW");
    FARPROC va = GetProcAddress(k32, "VirtualAlloc");
    FARPROC vp = GetProcAddress(k32, "VirtualProtect");
    FARPROC idp = GetProcAddress(k32, "IsDebuggerPresent");

    ((MBA)mba)(NULL, "TestA", "TestA", MB_OK);
    ((MBW)mbw)(NULL, L"TestW", L"TestW", MB_OK);

    LPVOID buf = ((VA)va)(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (buf != NULL) {
        DWORD old;
        BOOL ok = ((VP)vp)(buf, 64, PAGE_EXECUTE_READ, &old);
        if (!ok) {
            printf("VirtualProtect failed\n");
        }
    } else {
        printf("VirtualAlloc failed (error code %d) (%p)\n", GetLastError(), va);
    }

    if (buf != NULL) VirtualFree(buf, 0, MEM_RELEASE);

    BOOL dbgr = ((IDP)idp)();
    printf("[dbg] IsDebuggerPresent returned ");
    (dbgr) ? printf("TRUE\n") : printf("FALSE\n");
}

int main() {
    LoadLibrary("user32.dll");

    printf("=====================================\n");
    CallTestFunctions();
    printf("Function addresses at start:\n");
    PrintTestFuncAddresses();
    printf("\n");

    HMODULE hmod = LoadLibrary("hook.dll");
    if (hmod == NULL) {
        printf("[!] failed to load hook.dll (error code %d)\n", GetLastError());
        return 1;
    }
    printf("[+] Loaded hook.dll\n\n");

    printf("=====================================\n");
    CallTestFunctions();
    printf("Function addresses after hooking:\n");
    PrintTestFuncAddresses();
    printf("\n");

    printf("=====================================\n");
    printf("\n");
    FARPROC unhook = GetProcAddress(hmod, "UninstallEatHooks");
    if (unhook == NULL) {
        printf("failed to get unhook address (error code %d)\n", GetLastError());
        return 1;
    } else {
        printf("[+] got unhook func (%p)\n", unhook);
    }
    ((UNHOOK)unhook)();

    CallTestFunctions();
    printf("Function addresses after unhooking:\n");
    PrintTestFuncAddresses();
    printf("\n");
}