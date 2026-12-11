#include <stdio.h>
#include "hash.h"


int main() {
    GetModuleHandleA("user32.dll");
    MessageBoxA(NULL, "Test", "Test", MB_OK);
    GetFunctionHashes();
    printf("exit\n");
}