#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "hook.h"

/*int InitializeEatHooksByList(HookList hooks) {
    //TODO: find base of every module

    //TODO: iterate each module


}*/

__declspec(dllexport) int InitializeEatHookByName(PVOID moduleBase, LPCSTR funcName, DWORD stub) {
    if (moduleBase == NULL || funcName == NULL) {
        return -1;
    }

    //* Parse PE headers to find EAT of given module
    PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
    if (ntHeaders->Signature != PE_SIGNATURE) {
        printf("[!] Incorrect PE signature!\n");
        return 1;
    }

    PIMAGE_EXPORT_DIRECTORY exportsDirectory = (PIMAGE_EXPORT_DIRECTORY)(
        (ULONG_PTR)moduleBase + ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    if (!exportsDirectory) {
        printf("[!] No export directory found.\n");
        return 2;
    }

    DWORD NumberOfNames = exportsDirectory->NumberOfNames;
    PDWORD AddressOfFunctions = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfFunctions);
    PDWORD AddressOfNames = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNames);
    PDWORD AddressOfNameOrdinals = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNameOrdinals);

    //? Loop through AddressOfNames until you find funcName (at AddressOfNames[i])
    //? The address of the function can be found at AddressOfFunctions[ordinal], with ordinal at AddressOfNameOrdinals[i]
    for (DWORD i = 0; i < NumberOfNames; i++) {
        char* fName = (char*)((unsigned char*)moduleBase + AddressOfNames[i]);
        if (strcmp(fName, funcName) == 0) {
            //? AddressOf_[n] does not work, have to do it this way
            WORD ordinal = *((WORD*)((ULONG_PTR)AddressOfNameOrdinals + i*sizeof(WORD)));
			DWORD* pfRVA = ((DWORD*)((ULONG_PTR)AddressOfFunctions + ordinal*sizeof(DWORD)));

            DWORD oldProtect;
            if (!VirtualProtect(pfRVA, sizeof(DWORD), PAGE_READWRITE, &oldProtect)) {
                return 4;
            }
            *pfRVA = stub;
            if (!VirtualProtect(pfRVA, sizeof(DWORD), oldProtect, &oldProtect)) {
                printf("[!] failed to restore protection (error code: 0x%X)\n", GetLastError());
            }

            printf("[*] Hook set!\n");
            return 0;
        }
    }
    return 3;
}

LPVOID SetTrampolineInModule(ULONG_PTR moduleBase, LPVOID handler) {
    size_t stubSize;
    BYTE* trampoline = BuildTrampolineStub(handler, &stubSize);

    //* now find a place for the stub, which is
    //* above module base but within 4GiB (32-bit RVA)
    PVOID stubBuffer = NULL;
    ULONG_PTR searchMax = moduleBase + 0xFFFFFFFF;
    if (searchMax > UM_ADDRESS_MAX || searchMax < moduleBase) { 
        printf("[i] searchMax past max um limit: %p\n", searchMax);
        searchMax = UM_ADDRESS_MAX;
    }

    // 64KB step, because that is the
    // memory allocation granularity
    const ULONG_PTR step = 0x10000;

    for (ULONG_PTR addr = moduleBase; addr < searchMax; addr += step) {
        stubBuffer = VirtualAlloc((PVOID)addr, stubSize,
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (stubBuffer != NULL) break;
    }

    if (stubBuffer == NULL) {
        free(trampoline);
        return NULL;
    }

    memcpy(stubBuffer, trampoline, stubSize);
    free(trampoline);

    DWORD oldProtect; // unused, virtualprotect fails without
    if (!VirtualProtect(stubBuffer, stubSize, PAGE_EXECUTE_READ, &oldProtect)) {
        VirtualFree(stubBuffer, 0, MEM_RELEASE);
        return NULL;
    }

    FlushInstructionCache(GetCurrentProcess(), stubBuffer, stubSize);
    return stubBuffer;
}

BYTE* BuildTrampolineStub(LPVOID address, size_t* size) {
    *size = 12;
    BYTE* buf = (BYTE*)malloc(*size);
    if (buf == NULL) return NULL;

    // below is the simple trampoline,
    // which saves the address in RAX
    // and then jumps to that (full) address
    buf[0] = 0x48;
    buf[1] = 0xB8; // mov rax, imm64
    *(ULONG_PTR*)(buf + 2) = (ULONG_PTR)address;
    buf[10] = 0xFF;
    buf[11] = 0xE0; // jmp rax

    return buf;
}

