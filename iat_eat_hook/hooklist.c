#include <windows.h>
#include <stdio.h>
#include "hook.h"

HookEntry HookList[] = {
    { "MessageBoxA", "user32.dll", NULL, NULL, NULL,         (FARPROC)MessageBoxA_HandlerI, (FARPROC)MessageBoxA_HandlerE, NULL, 0 },
    { "MessageBoxW", "user32.dll", NULL, NULL, NULL,         (FARPROC)MessageBoxW_HandlerI, (FARPROC)MessageBoxW_HandlerE, NULL, 0 },
    { "VirtualProtect", "kernel32.dll", NULL, NULL, NULL,    (FARPROC)VirtualProtect_HandlerI, (FARPROC)VirtualProtect_HandlerE, NULL, 0 },
    { "VirtualAlloc", "kernel32.dll", NULL, NULL, NULL,      (FARPROC)VirtualAlloc_HandlerI, (FARPROC)VirtualAlloc_HandlerE, NULL, 0 },
    { "IsDebuggerPresent", "kernel32.dll", NULL, NULL, NULL, (FARPROC)IsDebuggerPresent_HandlerI, (FARPROC)IsDebuggerPresent_HandlerE, NULL, 0 },
};

Module TrackedModules[] = {
    { "kernel32.dll", NULL, {0} },
    { "user32.dll",   NULL, {0} },
};

const size_t HookListSize = sizeof(HookList) / sizeof(HookEntry); 
const size_t NumTrackedModules = sizeof(TrackedModules) / sizeof(Module); 

void InitializeModuleList() {
    for (size_t i = 0; i < NumTrackedModules; i++) {
        TrackedModules[i].base = GetModuleHandle(TrackedModules[i].name);
    }
}

int InitializeHookList() {
    InitializeModuleList();
    // pre-fill base addresses of each tracked module onto a list
    for (size_t i = 0; i < HookListSize; i++) {
        // fill moduleBase from previously loaded list of module addresses
        for (size_t j = 0; j < NumTrackedModules; j++) {
            if (strcmp(HookList[i].moduleName, TrackedModules[j].name) == 0) {
                HookList[i].moduleBase = TrackedModules[j].base;
            }
        }
        HookList[i].originalFuncI = GetProcAddress((HMODULE)HookList[i].moduleBase, HookList[i].funcName);
    }
    return 0;
}


BOOL VirtualProtect_HandlerI(LPVOID lpAddress, SIZE_T dwSize, DWORD  flNewProtect, PDWORD lpflOldProtect) {
    printf("[dbg] inside VirtualProtect IAT hook handler. (%p)\n", (VIRTUALPROTECT)HookList[HOOK_VIRTUAL_PROTECT].originalFuncI);
    return ((VIRTUALPROTECT)HookList[HOOK_VIRTUAL_PROTECT].originalFuncI)(lpAddress, dwSize, flNewProtect, lpflOldProtect);
}

BOOL VirtualProtect_HandlerE(LPVOID lpAddress, SIZE_T dwSize, DWORD  flNewProtect, PDWORD lpflOldProtect) {
    printf("[dbg] inside VirtualProtect EAT hook handler.\n");
    return ((VIRTUALPROTECT)HookList[HOOK_VIRTUAL_PROTECT].originalFuncE)(lpAddress, dwSize, flNewProtect, lpflOldProtect);
}

LPVOID VirtualAlloc_HandlerI(LPVOID lpAddress, SIZE_T dwSize, DWORD  flAllocationType, DWORD  flProtect) {
    printf("[dbg] inside VirtualAlloc IAT hook handler.\n");
    return ((VIRTUALALLOC)HookList[HOOK_VIRTUAL_ALLOC].originalFuncI)(lpAddress, dwSize, flAllocationType, flProtect);
}

LPVOID VirtualAlloc_HandlerE(LPVOID lpAddress, SIZE_T dwSize, DWORD  flAllocationType, DWORD  flProtect) {
    printf("[dbg] inside VirtualAlloc EAT hook handler.\n");
    return ((VIRTUALALLOC)HookList[HOOK_VIRTUAL_ALLOC].originalFuncE)(lpAddress, dwSize, flAllocationType, flProtect);
}

int MessageBoxA_HandlerI(HWND hWnd, LPCSTR caption, LPCSTR text, UINT type) {
    printf("[dbg] inside MessageBoxA IAT hook handler.\n");
    return ((MESSAGEBOXA)HookList[HOOK_MESSAGE_BOX_A].originalFuncI)(hWnd, caption, text, type);
}

int MessageBoxA_HandlerE(HWND hWnd, LPCSTR caption, LPCSTR text, UINT type) {
    printf("[dbg] inside MessageBoxA EAT hook handler.\n");
    return ((MESSAGEBOXA)HookList[HOOK_MESSAGE_BOX_A].originalFuncE)(hWnd, caption, text, type);
}

int MessageBoxW_HandlerI(HWND hWnd, LPCWSTR caption, LPCWSTR text, UINT type) {
    printf("[dbg] inside MessageBoxW IAT hook handler.\n");
    return ((MESSAGEBOXW)HookList[HOOK_MESSAGE_BOX_W].originalFuncI)(hWnd, caption, text, type);
}

int MessageBoxW_HandlerE(HWND hWnd, LPCWSTR caption, LPCWSTR text, UINT type) {
    printf("[dbg] inside MessageBoxW EAT hook handler.\n");
    return ((MESSAGEBOXW)HookList[HOOK_MESSAGE_BOX_W].originalFuncE)(hWnd, caption, text, type);
}

BOOL IsDebuggerPresent_HandlerI() {
    printf("[dbg] inside IsDebuggerPresent IAT hook handler.\n");
    return ((ISDEBUGGERPRESENT)HookList[HOOK_IS_DBGR_PRESENT].originalFuncI)();
}

BOOL IsDebuggerPresent_HandlerE() {
    printf("[dbg] inside IsDebuggerPresent EAT hook handler.\n");
    return ((ISDEBUGGERPRESENT)HookList[HOOK_IS_DBGR_PRESENT].originalFuncE)();
}