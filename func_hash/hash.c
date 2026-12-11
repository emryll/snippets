#include <windows.h>
#include <openssl/evp.h>
#include "hash.h"

PPEB getPEB() {
    return (PPEB)__readgsqword(0x60);  // For x64
}

void GetFunctionHashes() {
    //TODO: currently just hashes them and prints, does not save,
    //TODO: should instead take in array of pointers and fill the buffers
    PPEB pPeb = getPEB();
    PEB_LDR_DATA *Ldr = pPeb->Ldr;

    PLIST_ENTRY firstFlink = Ldr->InMemoryOrderModuleList.Flink;
    PLIST_ENTRY currentFlink = firstFlink;

    LDR_DATA_TABLE_ENTRY* firstEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)firstFlink-0x10); // Flink doesn't point to start of table
    LDR_DATA_TABLE_ENTRY* currentEntry = firstEntry;

    UNICODE_STRING* modName = (UNICODE_STRING *)((ULONG_PTR)firstEntry + 0x58); // BaseDllName

    int i = 0;
    do {
        if (i == 0) {
            i++;
            currentFlink = currentFlink->Flink;
            currentEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)currentFlink - 0x10);
            modName = (UNICODE_STRING*)((ULONG_PTR)currentEntry + 0x58);
            continue;
        }
        i++;
        printf("[+] module %ls\n", modName->Buffer);
        PVOID imageBase = *(PVOID*)((ULONG_PTR)currentEntry + 0x30); // DllBase
        GetFunctionHashesOfModule(imageBase);

        // move to next one
        currentFlink = currentFlink->Flink;
        currentEntry = (LDR_DATA_TABLE_ENTRY*)((ULONG_PTR)currentFlink - 0x10);
        modName = (UNICODE_STRING*)((ULONG_PTR)currentEntry + 0x58);
    } while (currentFlink != firstFlink);
}

int GetFunctionHashesOfModule(PVOID moduleBase) {
    //TODO: currently just hashes them and prints, does not save,
    //TODO: should instead take in array of pointers and fill the buffers

    if (moduleBase == NULL) {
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

    printf("[dbg] exportsdir: %p\n", exportsDirectory);

    DWORD NumberOfNames = exportsDirectory->NumberOfNames;
    PDWORD AddressOfFunctions = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfFunctions);
    PDWORD AddressOfNames = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNames);
    PDWORD AddressOfNameOrdinals = (PDWORD)((ULONG_PTR)moduleBase+(ULONG_PTR)exportsDirectory->AddressOfNameOrdinals);

    //? Loop through AddressOfNames until you find funcName (at AddressOfNames[i])
    //? The address of the function can be found at AddressOfFunctions[ordinal], with ordinal at AddressOfNameOrdinals[i]
    for (DWORD i = 0; i < NumberOfNames; i++) {
        char* fName = (char*)((unsigned char*)moduleBase + AddressOfNames[i]);

        //? AddressOf_[n] does not work, have to do it this way
        WORD ordinal = *((WORD*)((ULONG_PTR)AddressOfNameOrdinals + i*sizeof(WORD)));
        DWORD fRVA = *((DWORD*)((ULONG_PTR)AddressOfFunctions + ordinal*sizeof(DWORD)));

        printf("[dbg] before hash\n");

        //TODO: alloc buffer
        unsigned char hash[EVP_MAX_MD_SIZE];
        int ret = GetSha256Hash(hash, moduleBase + fRVA, FUNC_HASH_LENGTH);
        if (ret != 0) {
            printf("failed to get hash of %s (ret %d)\n", fName, ret);
        } else {
            printf("%s hash:\n\t", fName);
            for (int i = 0; i < EVP_MAX_MD_SIZE; i++) {
                printf("%02X ", hash[i]);
            }
            printf("\n");
        }
    }
    return 0;
}

int GetSha256Hash(unsigned char* output, LPVOID address, size_t hashLen) {
    if (output == NULL) {
        //TODO: allocate it instead
        return -1;
    }

    printf("[dbg] address to hash: %p\n", address);
    printf("[dbg] hash buffer address: %p\n", output);

    printf("[dbg] 1\n");
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_MD_CTX_new() failed\n");
        return -1;
    }
    printf("[dbg] 2\n");

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        fprintf(stderr, "Error initializing digest\n");
        EVP_MD_CTX_free(ctx);
        return -2;
    }
    printf("[dbg] 3\n");

    if (EVP_DigestUpdate(ctx, address, hashLen) != 1) {
        fprintf(stderr, "Error updating digest\n");
        EVP_MD_CTX_free(ctx);
        return -3;
    }
    printf("[dbg] 4\n");

    unsigned int len = 0;
    if (EVP_DigestFinal_ex(ctx, output, &len) != 1) {
        fprintf(stderr, "Error finalizing digest\n");
        EVP_MD_CTX_free(ctx);
        return -3;
    }
    printf("[dbg] 5\n");
    EVP_MD_CTX_free(ctx);

    return 0;
}