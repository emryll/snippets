#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "hook.h"

int InitializeIatHooks() {
    PPEB pPeb = getPEB();
    PEB_LDR_DATA* Ldr = pPeb->Ldr;
 
    PLIST_ENTRY firstFlink = Ldr->InMemoryOrderModuleList.Flink;
    PLIST_ENTRY currentFlink = firstFlink;

    LDR_DATA_TABLE_ENTRY* firstEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)firstFlink - 0x10);
    LDR_DATA_TABLE_ENTRY* currentEntry = firstEntry;

    do {
        UNICODE_STRING* modNameUc = (UNICODE_STRING*)((ULONG_PTR)currentEntry + 0x58); // BaseDllName
        if (modNameUc == NULL) printf("name pointer is NULL\n");
        printf("\t[hook init] mod start (%ls)\n", modNameUc->Buffer);
        LPVOID moduleBase = *(LPVOID*)((ULONG_PTR)currentEntry + 0x30); // DllBase
        InitializeIatHooksInModule(moduleBase);

        currentFlink = currentFlink->Flink;
        currentEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)currentFlink - 0x10);
    } while (currentFlink != firstFlink);

    return 0;
}

int InitializeIatHooksInModule(LPVOID moduleBase) {
    PIMAGE_IMPORT_DESCRIPTOR importDescriptor = GetImportDescriptor(moduleBase);
    if (importDescriptor == NULL) return -1;

	LPCSTR moduleName = NULL;
	PIMAGE_IMPORT_BY_NAME fName = NULL;
    
    while (importDescriptor->Name != 0) {
		moduleName = (LPCSTR)((DWORD_PTR)importDescriptor->Name + (DWORD_PTR)moduleBase);
        
        PIMAGE_THUNK_DATA originalFirstThunk = NULL, firstThunk = NULL;
        originalFirstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->OriginalFirstThunk);
        firstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->FirstThunk);
        
        while (originalFirstThunk->u1.AddressOfData != 0) {
            //printf("[hook init] inside loop\n");
            //? do you need to check if originalFirstThunk or firstThunk is NULL?
            fName = (PIMAGE_IMPORT_BY_NAME)((DWORD_PTR)moduleBase + originalFirstThunk->u1.AddressOfData);

            //printf("[hook init] after fName\n");
            
            if (IMAGE_SNAP_BY_ORDINAL64(originalFirstThunk->u1.Ordinal)) {
                /*printf("[hook init] ordinal import: %llu\n",
                    (unsigned long long)IMAGE_ORDINAL64(
                        originalFirstThunk->u1.Ordinal
                    ));*/
                originalFirstThunk++;
                firstThunk++;
                continue;
            }


            // skip null function entry
            if (firstThunk->u1.Function == 0) {
                originalFirstThunk++;
                firstThunk++;
                continue;
            }

            //printf("[hook init] FindHookEntry taking in %s!%s\n", moduleName, fName->Name);
            HookEntry* hook = FindHookEntry(moduleName, fName->Name);
            if (hook != NULL) {
                DWORD oldProtect;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, PAGE_READWRITE, &oldProtect);

                printf("[hook init] function %s (%p)\n", fName->Name, firstThunk->u1.Function);

                //hook->originalFuncI = (FARPROC)(ULONG_PTR)firstThunk->u1.Function;
                //printf("[dbg] original iat func (%s) %p\n", hook->funcName, hook->originalFuncI);
                DWORD_PTR newAddress = (DWORD_PTR)hook->handlerI;
                //if (hook->trampoline != NULL) newAddress = (DWORD_PTR)hook->trampoline;

                firstThunk->u1.Function = newAddress;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, oldProtect, &oldProtect);
            }

            originalFirstThunk++;
            firstThunk++;
        }
        importDescriptor++;
    }
    return 0;
}

__declspec(dllexport) int UninstallIatHooks() {
    PPEB pPeb = getPEB();
    PEB_LDR_DATA* Ldr = pPeb->Ldr;
 
    PLIST_ENTRY firstFlink = Ldr->InMemoryOrderModuleList.Flink;
    PLIST_ENTRY currentFlink = firstFlink;

    LDR_DATA_TABLE_ENTRY* firstEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)firstFlink - 0x10);
    LDR_DATA_TABLE_ENTRY* currentEntry = firstEntry;

    UNICODE_STRING* modNameUc = (UNICODE_STRING*)((ULONG_PTR)firstEntry + 0x58); // BaseDllName

    do {
        LPVOID moduleBase = *(LPVOID*)((ULONG_PTR)currentEntry + 0x30); // DllBase
        UninstallIatHooksInModule(moduleBase);

        currentFlink = currentFlink->Flink;
        currentEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)currentFlink - 0x10);
    } while (currentFlink != firstFlink);

    return 0;
}

int UninstallIatHooksInModule(LPVOID moduleBase) {
    PIMAGE_IMPORT_DESCRIPTOR importDescriptor = GetImportDescriptor(moduleBase);
    if (importDescriptor == NULL) return -1;

	LPCSTR moduleName = NULL;
	PIMAGE_IMPORT_BY_NAME fName = NULL;
    
    while (importDescriptor->Name != 0) {
		moduleName = (LPCSTR)((DWORD_PTR)importDescriptor->Name + (DWORD_PTR)moduleBase);
        if (!IsModuleTracked(moduleName)) {
            importDescriptor++;
            continue;
        }
        
        PIMAGE_THUNK_DATA originalFirstThunk = NULL, firstThunk = NULL;
        originalFirstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->OriginalFirstThunk);
        firstThunk = (PIMAGE_THUNK_DATA)((DWORD_PTR)moduleBase + importDescriptor->FirstThunk);
        
        while (originalFirstThunk->u1.AddressOfData != 0) {
            //? do you need to check if originalFirstThunk or firstThunk is NULL?
            fName = (PIMAGE_IMPORT_BY_NAME)((DWORD_PTR)moduleBase + originalFirstThunk->u1.AddressOfData);


            if (IMAGE_SNAP_BY_ORDINAL64(originalFirstThunk->u1.Ordinal)) {
                /*printf("[hook init] ordinal import: %llu\n",
                    (unsigned long long)IMAGE_ORDINAL64(
                        originalFirstThunk->u1.Ordinal
                    ));*/
                originalFirstThunk++;
                firstThunk++;
                continue;
            }


            // skip null function entry
            if (firstThunk->u1.Function == 0) {
                originalFirstThunk++;
                firstThunk++;
                continue;
            }
           
            // unhook if its hooked
            HookEntry* hook = FindHookEntry(moduleName, fName->Name);
            if (hook != NULL) {
                DWORD oldProtect;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, PAGE_READWRITE, &oldProtect);
                printf("[dbg] unhooking %s!%s\n", moduleName, fName->Name);
                firstThunk->u1.Function = (DWORD_PTR)hook->originalFuncI;
                VirtualProtect((LPVOID)(&firstThunk->u1.Function), 8, oldProtect, &oldProtect);
            }

            originalFirstThunk++;
            firstThunk++;
        }
        importDescriptor++;
    }
    return 0;
}

PIMAGE_IMPORT_DESCRIPTOR GetImportDescriptor(LPVOID moduleBase) {
    if (moduleBase == NULL) return NULL;
    PIMAGE_DOS_HEADER dosHeaders = (PIMAGE_DOS_HEADER)moduleBase;
    PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)moduleBase + dosHeaders->e_lfanew);
    if (ntHeaders->Signature != PE_SIGNATURE) {
        printf("invalid PE signature\n");
        return NULL;
    }

	PIMAGE_IMPORT_DESCRIPTOR importDescriptor = NULL;
	IMAGE_DATA_DIRECTORY importsDirectory = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	
    if (importsDirectory.Size == 0) {
        printf("[dbg] import dir size 0\n");
        return NULL;
    }
    if (importsDirectory.VirtualAddress == 0) {
        printf("[dbg] import dir address 0\n");
        return NULL;
    }
    
    importDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(importsDirectory.VirtualAddress + (DWORD_PTR)moduleBase);
	
    return importDescriptor;
}

PPEB getPEB() {
    return (PPEB)__readgsqword(0x60);  // For x64
}
