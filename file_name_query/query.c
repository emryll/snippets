#include <windows.h>
#include <stdio.h>
/*
char* NtPathToDosPath(char* path) {
    if (strnicmp(path, "\\Device\\", strlen("\\Device\\")) != 0) {
        return NULL;
    }

    char deviceName[512];
    for (WCHAR drive = 'A'; drive <= 'Z'; ++drive) {
        char dosDrive[] = { drive, ':', '\0'};

        DWORD n = QueryDosDeviceA(dosDrive, deviceName, 512);
        if (n == 0) continue;

        if (strnicmp(path, dosDrive, n) == 0) &&
                (path[n] == '\\' || path[n] == '\0') {
            
            char* newPath = malloc();
            if (snprintf(
                newPath,
                pathBufLen,
                "%s%s",
                deviceName,
                
            ) > 0) {
                return newPath;
            }
            free(newPath);
        }
    }
    return NULL;
}
*/

/*
 * NtPathToDosPathA
 *
 * Converts an NT-style device path (e.g. "\Device\HarddiskVolume3\Windows\System32\notepad.exe")
 * into a malloc'd DOS path (e.g. "C:\Windows\System32\notepad.exe").
 *
 * Returns a malloc'd string on success (caller must free()), or NULL on failure.
 */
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
        printf("Not enough args. Need target file\n");
        return 0;
    }

    char* path = NtPathToDosPathA(argv[1]);
    if (path == NULL) {
        printf("NULL\n");
        return 0;
    }
    printf("%s\n", path);
    free(path);
    return 0;
}