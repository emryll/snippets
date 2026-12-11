#ifndef HASH_H
#define HASH_H

#define FUNC_HASH_LENGTH 256
#define EVP_MAX_MD_SIZE 64
#define PE_SIGNATURE 0x4550

#include <windows.h>
#include <winternl.h>

PPEB getPEB();
void GetFunctionHashes();
int GetFunctionHashesOfModule(PVOID);
int GetSha256Hash(unsigned char*, LPVOID, size_t);


#endif
