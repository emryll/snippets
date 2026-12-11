#ifndef EHOOK_H
#define EHOOK_H

#define PE_SIGNATURE 0x4550
#define UM_ADDRESS_MAX 0x7FFFFFFFFFFF

#include <windows.h>

int InitializeEatHookByName(PVOID, LPCSTR, DWORD);
LPVOID SetTrampolineInModule(ULONG_PTR, LPVOID);
BYTE* BuildTrampolineStub(LPVOID, size_t*);

#endif