#include <windows.h>
#include <stdio.h>

char* NtPathToDosPathA(const char* ntPath) {
    char drives[512];
    char *drive;

    if (!ntPath || !GetLogicalDriveStringsA(sizeof(drives), drives)) {
        return NULL;
    }

    for (drive = drives; *drive; drive += strlen(drive) + 1) {
        char device[3] = { drive[0], drive[1], '\0' };
        char target[MAX_PATH];
        size_t targetLen;
        char next;

        if (!QueryDosDeviceA(device, target, sizeof(target)))
            continue;

        targetLen = strlen(target);
        if (_strnicmp(ntPath, target, targetLen) != 0)
            continue;

        next = ntPath[targetLen];
        if (next != '\\' && next != '\0') continue;

        const char *remainder = ntPath + targetLen;
        size_t len = strlen(device) + strlen(remainder) + 1;
        char *result = malloc(len);
        if (!result)
            return NULL;

        snprintf(result, len, "%s%s", device, remainder);
        return result;
    }

    return NULL; // no matching drive
}


int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Not enough args. Usage: %s <pid>\n", argv[0]);
        return 1;
    }

    DWORD pid = atoi(argv[1]);
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        printf("Failed to open handle to process. Error code %d\n", GetLastError());
        return 2;
    }

    DWORD pathLen = 1026;
    char* path = malloc(sizeof(char) * pathLen);

    BOOL success = QueryFullProcessImageNameA(hProcess, PROCESS_NAME_NATIVE, path, &pathLen);
    if (!success) {
        printf("Failed to query process image path. Error code %d\n", GetLastError());
    } else {
        char* w32path = NtPathToDosPathA(path);
        if (w32path != NULL) {
            printf("Process image path: %s\n", w32path);
            free(w32path);
        }
    }

    free(path);
    return 0;
}