#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "hook.h"

BOOL WINAPI DllMain(HINSTANCE hInst, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:
            printf("[hook] DLLMAIN\n");
            InitializeHookList();
            printf("[hook] after hooklist init\n");
            InitializeHookMap();
            printf("[hook] after hookmap init\n");
            InitializeIatHooks();
            printf("[hook] after iat hook init\n");
            break;
    }
    return TRUE;
}