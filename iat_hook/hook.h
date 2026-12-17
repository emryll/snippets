#ifndef IHOOK_H
#define IHOOK_H

#define PE_SIGNATURE 0x4550
#define UM_MAX_ADDRESS 0x7FFFFFFFFFFF

#define TRAMPOLINE_SIZE 12
#define MAX_HOOKS_PER_MOD 200

#define ERROR_MODULE_NOT_FOUND 2
#define ERROR_NO_SPACE_FOR_STUB 3
#define ERROR_TOO_MANY_HOOKS 4
#define ERROR_FAILED_PROTECT 5

#include <windows.h>
#include <winternl.h>

typedef struct {
    LPCSTR funcName;
    LPCSTR moduleName;
    LPVOID moduleBase;
    FARPROC originalFunc;
    FARPROC handler;
    LPVOID trampoline;
    DWORD indexInMod; // determines trampoline offset
} HookEntry;

typedef struct {
    LPCSTR name;
    LPVOID base;
    LPVOID trampolines;
} Module;

PIMAGE_IMPORT_DESCRIPTOR GetImportDescriptor(LPVOID);
PPEB getPEB();


int InitializeIatHooks();
int InitializeIatHooksInModule(LPVOID);
int UninstallIatHooksInModule(LPVOID);

#ifdef __cplusplus
extern "C" {
#endif
int UninstallIatHooks();
#ifdef __cplusplus
}
#endif
int SetTrampolinesInModule(LPCSTR, LPVOID*);
BYTE* BuildTrampolineStub(HookEntry*);

// hooklist.c
void InitializeModuleList();
int InitializeHookList();

extern HookEntry HookList[];
extern Module TrackedModules[];
extern const size_t HookListSize;
extern const size_t NumTrackedModules;

// utils.cpp
#ifdef __cplusplus
extern "C" {
#endif
    void InitializeHookMap();
    HookEntry** GetHooksInModule(LPCSTR, size_t*);
    HookEntry* FindHookEntry(LPCSTR, LPCSTR);
    BOOL IsModuleTracked(LPCSTR);
#ifdef __cplusplus
}
#endif

typedef enum {
    HOOK_MESSAGE_BOX_A,
    HOOK_MESSAGE_BOX_W,
    HOOK_VIRTUAL_PROTECT,
    HOOK_VIRTUAL_ALLOC,
    HOOK_IS_DBGR_PRESENT,
} HOOK_INDEX;


typedef int (WINAPI *MESSAGEBOXA)(HWND, LPCSTR, LPCSTR, UINT);
int MessageBoxA_Handler(HWND, LPCSTR, LPCSTR, UINT);

typedef int (WINAPI *MESSAGEBOXW)(HWND, LPCWSTR, LPCWSTR, UINT);
int MessageBoxW_Handler(HWND, LPCWSTR, LPCWSTR, UINT);

typedef BOOL (WINAPI *VIRTUALPROTECT)(LPVOID, SIZE_T, DWORD, PDWORD);
BOOL VirtualProtect_Handler(LPVOID, SIZE_T, DWORD, PDWORD);

typedef LPVOID (WINAPI *VIRTUALALLOC)(LPVOID, SIZE_T, DWORD, DWORD);
LPVOID VirtualAlloc_Handler(LPVOID, SIZE_T, DWORD, DWORD);

typedef BOOL (WINAPI* ISDEBUGGERPRESENT)();
BOOL IsDebuggerPresent_Handler();

#endif