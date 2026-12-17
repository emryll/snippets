#include <unordered_map>
#include <unordered_set>
#include <bits/stdc++.h>
#include <string>
#include "hook.h"

// c++ just for maps and sets, used for setting up hooks

//? std::string used instead of LPCSTR, so that the comparison happens
//? on the string content, instead of comparing pointer addresses

static std::unordered_map<std::string, std::unordered_map<std::string, HookEntry*>> hookMap;

extern "C" {
    void InitializeHookMap(void) {
        hookMap.clear();
        for (size_t i = 0; i < HookListSize; i++) {
            std::string modKey = HookList[i].moduleName;
            std::string funcKey = HookList[i].funcName;
            hookMap[modKey][funcKey] = &HookList[i];
        }
    }

    // Caller must free the result
    HookEntry** GetHooksInModule(LPCSTR modName, size_t* amt) {
        std::string modKey = modName;
        auto modEntryIt = hookMap.find(modKey);
        if (modEntryIt == hookMap.end()) return NULL;

        *amt = modEntryIt->second.size();
        if (*amt == 0) return NULL;

        size_t i = 0;
        HookEntry** result = (HookEntry**)malloc((*amt) * sizeof(HookEntry*));
        for (const auto& [key, val] : modEntryIt->second) {
            result[i++] = val;
        }

        return result;
    }

    HookEntry* FindHookEntry(LPCSTR modName, LPCSTR funcName) {
        std::string modKey = modName;
        std::string funcKey = funcName;

        transform(modKey.begin(), modKey.end(), modKey.begin(), ::tolower);
        auto modEntryIt = hookMap.find(modKey);
        if (modEntryIt == hookMap.end()) return NULL;

        auto funcEntryIt = modEntryIt->second.find(funcKey);
        if (funcEntryIt != modEntryIt->second.end()) {
            return funcEntryIt->second;
        }
        return NULL;
    }

    BOOL IsModuleTracked(LPCSTR modName) {
        std::string key = modName;
        transform(key.begin(), key.end(), key.begin(), ::tolower);
        auto modEntryIt = hookMap.find(key);
        if (modEntryIt == hookMap.end()) return FALSE;
        return TRUE;
    }
}
