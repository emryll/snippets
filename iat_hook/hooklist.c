#include <windows.h>
#include <stdio.h>
#include "hook.h"

HookEntry HookList[] = {
    { "MessageBoxA", "user32.dll", NULL, NULL,         (FARPROC)MessageBoxA_Handler, NULL, 0 },
    { "MessageBoxW", "user32.dll", NULL, NULL,         (FARPROC)MessageBoxW_Handler, NULL, 0 },
    { "VirtualProtect", "kernel32.dll", NULL, NULL,    (FARPROC)VirtualProtect_Handler, NULL, 0 },
    { "VirtualAlloc", "kernel32.dll", NULL, NULL,      (FARPROC)VirtualAlloc_Handler, NULL, 0 },
    { "IsDebuggerPresent", "kernel32.dll", NULL, NULL, (FARPROC)IsDebuggerPresent_Handler, NULL, 0 },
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
        HookList[i].originalFunc = GetProcAddress((HMODULE)HookList[i].moduleBase, HookList[i].funcName);
        fprintf(stderr, "function %s\n\tmodulebase: %p\n\taddress: %p\n", HookList[i].funcName, HookList[i].moduleBase, HookList[i].originalFunc);
    }
    return 0;
}


BOOL VirtualProtect_Handler(LPVOID lpAddress, SIZE_T dwSize, DWORD  flNewProtect, PDWORD lpflOldProtect) {
    printf("[dbg] inside VirtualProtect hook handler.\n");
    return ((VIRTUALPROTECT)HookList[HOOK_VIRTUAL_PROTECT].originalFunc)(lpAddress, dwSize, flNewProtect, lpflOldProtect);
}

LPVOID VirtualAlloc_Handler(LPVOID lpAddress, SIZE_T dwSize, DWORD  flAllocationType, DWORD  flProtect) {
    printf("[dbg] inside VirtualAlloc hook handler.\n");
    return ((VIRTUALALLOC)HookList[HOOK_VIRTUAL_ALLOC].originalFunc)(lpAddress, dwSize, flAllocationType, flProtect);
}

int MessageBoxA_Handler(HWND hWnd, LPCSTR caption, LPCSTR text, UINT type) {
    printf("[dbg] inside MessageBoxA hook handler.\n");
    return ((MESSAGEBOXA)HookList[HOOK_MESSAGE_BOX_A].originalFunc)(hWnd, caption, text, type);
}

int MessageBoxW_Handler(HWND hWnd, LPCWSTR caption, LPCWSTR text, UINT type) {
    printf("[dbg] inside MessageBoxW hook handler.\n");
    return ((MESSAGEBOXW)HookList[HOOK_MESSAGE_BOX_W].originalFunc)(hWnd, caption, text, type);
}

BOOL IsDebuggerPresent_Handler() {
    printf("[dbg] inside IsDebuggerPresent hook handler.\n");
    return ((ISDEBUGGERPRESENT)HookList[HOOK_IS_DBGR_PRESENT].originalFunc)();
}