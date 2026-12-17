#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "hook.h"

int InitializeHooks() {
    InitializeIatHooks();
    InitializeEatHooks();
    return 0;
}

__declspec(dllexport) int UninstallHooks() {
    UninstallEatHooks();
    UninstallIatHooks();
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:

            InitializeHookList();
            InitializeHookMap();
            InitializeHooks();
            break;
    }
    return TRUE;
}