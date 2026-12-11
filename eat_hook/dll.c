#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "hook.h"

int HookHandler(HWND arg1, LPCSTR arg2, LPCSTR arg3, UINT arg4) {
    printf("Hello from hook\n");
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:
            HMODULE u32Mod = GetModuleHandle("user32.dll");
            LPVOID trampoline = SetTrampolineInModule((ULONG_PTR)u32Mod, (LPVOID)HookHandler);
            printf("[i] trampoline at 0x%p\n", trampoline);
            DWORD trampolineRVA = (DWORD)(trampoline - (LPVOID)u32Mod);
            int ret = InitializeEatHookByName(u32Mod, "MessageBoxA", trampolineRVA);
            if (ret != 0) {
                printf("failed: %d\n", ret);
            }
            break;
    }
    return TRUE;
}