#include <windows.h>
#include <stdio.h>

typedef int (*UNHOOK)();

typedef int (WINAPI *MBA)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *MBW)(HWND, LPCWSTR, LPCWSTR, UINT);
typedef LPVOID (WINAPI *VA)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL (WINAPI *VP)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOL (WINAPI* IDP)();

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

void CallTestFunctionsEat() {
    HMODULE u32 = GetModuleHandle("user32.dll");
    HMODULE k32 = GetModuleHandle("kernel32.dll");

    FARPROC mba = GetProcAddress(u32, "MessageBoxA");
    FARPROC mbw = GetProcAddress(u32, "MessageBoxW");
    FARPROC va = GetProcAddress(k32, "VirtualAlloc");
    FARPROC vp = GetProcAddress(k32, "VirtualProtect");
    FARPROC idp = GetProcAddress(k32, "IsDebuggerPresent");

    ((MBA)mba)(NULL, "TestA (EAT)", "TestA (EAT)", MB_OK);
    ((MBW)mbw)(NULL, L"TestW (EAT)", L"TestW (EAT)", MB_OK);

    LPVOID buf = ((VA)va)(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (buf != NULL) {
        printf("[EAT] VirtualAlloc SUCCESS\n");
        DWORD old;
        BOOL ok = ((VP)vp)(buf, 64, PAGE_EXECUTE_READ, &old);
        if (!ok) {
            printf("VirtualProtect (EAT) failed\n");
        } else {
            printf("[EAT] VirtualProtect SUCCESS\n");
        }
    } else {
        printf("VirtualAlloc (EAT) failed (error code %d) (%p)\n", GetLastError(), va);
    }

    if (buf != NULL) VirtualFree(buf, 0, MEM_RELEASE);
}

void CallTestFunctionsIat() {
    MessageBoxA(NULL, "TestA (IAT)", "TestA (IAT)", MB_OK);
    MessageBoxW(NULL, L"TestW (IAT)", L"TestW (IAT)", MB_OK);

    LPVOID buf = VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buf != NULL) {
        printf("[IAT] VirtualAlloc SUCCESS\n");
        DWORD old;
        BOOL ok = VirtualProtect(buf, 64, PAGE_EXECUTE_READ, &old);
        if (!ok) {
            printf("[IAT] VirtualProtect FAILED\n");
        } else {
            printf("[IAT] VirtualProtect SUCCESS\n");
        }
    } else {
        printf("[IAT] VirtualAlloc FAILED (error code %d)\n", GetLastError());
    }

    if (buf != NULL) VirtualFree(buf, 0, MEM_RELEASE);
}


int main() {
    LoadLibrary("user32.dll");

    printf("=====================================\n");
    CallTestFunctionsIat();
    CallTestFunctionsEat();
    printf("Function addresses at start (from EAT):\n");
    PrintTestFuncAddresses();
    printf("\n");

    HMODULE hmod = LoadLibrary("hook.dll");
    if (hmod == NULL) {
        printf("[!] failed to load hook.dll (error code %d)\n", GetLastError());
        return 1;
    }
    printf("[+] Loaded hook.dll\n\n");

    printf("=====================================\n");
    CallTestFunctionsIat();
    CallTestFunctionsEat();
    printf("Function addresses after hooking (from EAT):\n");
    PrintTestFuncAddresses();
    printf("\n");

    printf("=====================================\n");
    printf("\n");
    FARPROC unhook = GetProcAddress(hmod, "UninstallHooks");
    if (unhook == NULL) {
        printf("failed to get unhook address (error code %d)\n", GetLastError());
        return 1;
    } else {
        printf("[+] got unhook func (%p)\n", unhook);
    }
    ((UNHOOK)unhook)();

    Sleep(500);
    printf("[+] unhooked\n");
    Sleep(500);

    CallTestFunctionsIat();
    CallTestFunctionsEat();
    printf("Function addresses after unhooking (from EAT):\n");
    PrintTestFuncAddresses();
    printf("\n");
}