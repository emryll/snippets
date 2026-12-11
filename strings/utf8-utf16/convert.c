#include <stdio.h>
#include <windows.h>

// wideStr must be null-terminated.
// Caller is responsible for freeing resulting string buffer
char* WideToAnsi(const wchar_t* wideStr) {
    if (!wideStr) return NULL;

    int len = WideCharToMultiByte(CP_UTF8, 0, wideStr, -1, NULL, 0, NULL, NULL);
    if (len <= 0) return NULL;

    char* out = (char*)malloc(len);
    if (!out) return NULL;

    WideCharToMultiByte(CP_UTF8, 0, wideStr, -1, out, len, NULL, NULL);
    return out;
}

//TODO: ansi to wide

char* UnicodeToAnsi(UNICODE_STRING ustr) {
    if (ustr.Length == 0 || ustr.Buffer == NULL) return NULL;
    
    size_t bufSize = ustr.Length / sizeof(wchar_t);
    char* out = (char*)malloc(bufSize);
    WideCharToMultiByte(CP_UTF8, 0, ustr.Buffer, bufSize, out, bufSize, NULL, NULL);
    return out;
}