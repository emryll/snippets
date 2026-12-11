#include <windows.h>
#include <stdio.h>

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

