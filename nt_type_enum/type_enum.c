#include <stdio.h>
#include <windows.h>
#include <ntstatus.h>
#include <winternl.h>
#include "handles.h"


#define MAX_BUFFER_SIZE 10000000 // 10MB

NTSTATUS GetHandleTypesInformation(POBJECT_TYPES_INFORMATION* ObjectTypes) {
    NTSTATUS status;
    ULONG bufferSize = 0x1000;
    ULONG returnLength;

    PVOID buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bufferSize);

    while ((status = NtQueryObject(
        NULL,
        ObjectTypesInformation,
        buffer,
        bufferSize,
        &returnLength
    )) == STATUS_INFO_LENGTH_MISMATCH) {
        HeapFree(GetProcessHeap(), 0, buffer);
        bufferSize *= 2;
        buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bufferSize);

        if (bufferSize > MAX_BUFFER_SIZE) {
            return STATUS_BUFFER_OVERFLOW;
        }
    }

    if (status != STATUS_SUCCESS) {
        HeapFree(GetProcessHeap(), 0, buffer);
        return status;
    }

    printf("[dbg] data size %dB\n", returnLength);

    *ObjectTypes = (POBJECT_TYPES_INFORMATION)buffer;
    return status;
}

int main() {
    POBJECT_TYPES_INFORMATION typesInfo = NULL;
    NTSTATUS status = GetHandleTypesInformation(&typesInfo);
    if (status != STATUS_SUCCESS) {
        printf("NtQueryObject failed with NTSTATUS 0x%X\n", status);
        return 1;
    }

    printf("[dbg] NumberOfTypes %d\n", typesInfo->NumberOfTypes);
    
    POBJECT_TYPE_INFORMATION2 type = PH_FIRST_OBJECT_TYPE(typesInfo);
    for (ULONG i = 0; i < typesInfo->NumberOfTypes; i++) {
        wprintf(L"(id %d) %.*ls , %u objects, %u handles\n",
            type->TypeIndex, type->TypeName.Length / sizeof(WCHAR), type->TypeName.Buffer,
            type->TotalNumberOfObjects, type->TotalNumberOfHandles);

        type = PH_NEXT_OBJECT_TYPE(type);
    }

    HeapFree(GetProcessHeap(), 0, typesInfo);
}