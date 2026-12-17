#include <windows.h>
#include <stdio.h>

typedef int (*UNHOOK)();

void CallTestFunctions() {
    MessageBoxA(NULL, "TestA", "TestA", MB_OK);
    MessageBoxW(NULL, L"TestW", L"TestW", MB_OK);

    LPVOID buf = VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buf != NULL) {
        printf("VirtualAlloc SUCCESS\n");
        DWORD old;
        BOOL ok = VirtualProtect(buf, 64, PAGE_EXECUTE_READ, &old);
        if (!ok) {
            printf("VirtualProtect FAILED\n");
        } else {
            printf("VirtualProtect SUCCESS\n");
        }
    } else {
        printf("VirtualAlloc FAILED (error code %d)\n", GetLastError());
    }

    if (buf != NULL) VirtualFree(buf, 0, MEM_RELEASE);

    BOOL dbgr = IsDebuggerPresent();
    printf("[dbg] IsDebuggerPresent returned ");
    (dbgr) ? printf("TRUE\n") : printf("FALSE\n");
}


int main() {
    printf("=====================[ START ]====================\n\n");
    CallTestFunctions();
    HMODULE hmod = LoadLibrary("hook.dll");
    if (hmod == NULL) {
        printf("[!] failed to load hook.dll (error code %d)\n", GetLastError());
        return 1;
    }
    printf("[+] Loaded hook.dll\n\n");


    printf("=====================[ HOOKED ]====================\n\n");
    
    CallTestFunctions();

    printf("====================[ UNHOOKED ]====================\n\n");

    FARPROC unhook = GetProcAddress(hmod, "UninstallIatHooks");
    if (unhook == NULL) {
        printf("failed to get unhook address (error code %d)\n", GetLastError());
        return 1;
    } else {
        printf("[+] got unhook func (%p)\n", unhook);
    }
    ((UNHOOK)unhook)();
   
    CallTestFunctions();
}
