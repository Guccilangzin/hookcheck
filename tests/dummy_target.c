#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

__declspec(dllimport) int TargetFuncClean(int x);
__declspec(dllimport) int TargetFuncInline(int x);
__declspec(dllimport) int TargetFuncIat(int x);

static int detour_inline(int x) {
    return x + 1337;
}

static int detour_iat(int x) {
    return x + 4242;
}

static bool install_inline_hook(void *target_fn, void *detour_fn) {
    /* 48 B8 <imm64> FF E0  =>  mov rax, detour_fn; jmp rax */
    uint8_t stub[12];
    uint64_t dst = (uint64_t)(uintptr_t)detour_fn;
    stub[0] = 0x48;
    stub[1] = 0xB8;
    memcpy(stub + 2, &dst, sizeof(dst));
    stub[10] = 0xFF;
    stub[11] = 0xE0;

    DWORD old_prot = 0;
    if (!VirtualProtect(target_fn, sizeof(stub), PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    memcpy(target_fn, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), target_fn, sizeof(stub));
    VirtualProtect(target_fn, sizeof(stub), old_prot, &old_prot);
    return true;
}

static bool install_iat_hook(const char *dll_name, const char *func_name, void *detour_fn) {
    uint8_t *base = (uint8_t *)GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY imp_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dd.VirtualAddress == 0) return false;

    IMAGE_IMPORT_DESCRIPTOR *desc = (IMAGE_IMPORT_DESCRIPTOR *)(base + imp_dd.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char *name = (const char *)(base + desc->Name);
        if (_stricmp(name, dll_name) != 0) continue;

        IMAGE_THUNK_DATA64 *orig = (IMAGE_THUNK_DATA64 *)(base + desc->OriginalFirstThunk);
        IMAGE_THUNK_DATA64 *iat = (IMAGE_THUNK_DATA64 *)(base + desc->FirstThunk);

        for (; orig->u1.AddressOfData != 0; ++orig, ++iat) {
            if (orig->u1.Ordinal & IMAGE_ORDINAL_FLAG64) continue;
            IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(base + orig->u1.AddressOfData);
            if (strcmp((const char *)ibn->Name, func_name) == 0) {
                DWORD old_prot = 0;
                if (!VirtualProtect(&iat->u1.Function, sizeof(uint64_t), PAGE_READWRITE, &old_prot)) {
                    return false;
                }
                iat->u1.Function = (ULONGLONG)(uintptr_t)detour_fn;
                VirtualProtect(&iat->u1.Function, sizeof(uint64_t), old_prot, &old_prot);
                return true;
            }
        }
    }
    return false;
}

int main(int argc, char **argv) {
    int a = TargetFuncClean(1);
    int b = TargetFuncInline(1);
    int c = TargetFuncIat(1);
    (void)a;
    (void)b;
    (void)c;

    HMODULE hLib = GetModuleHandleA("hook_lib.dll");
    if (!hLib) {
        fprintf(stderr, "[dummy] hook_lib.dll not loaded\n");
        return 1;
    }

    void *pInline = (void *)GetProcAddress(hLib, "TargetFuncInline");
    if (!pInline || !install_inline_hook(pInline, (void *)detour_inline)) {
        fprintf(stderr, "[dummy] failed to install inline hook\n");
        return 1;
    }

    if (!install_iat_hook("hook_lib.dll", "TargetFuncIat", (void *)detour_iat)) {
        fprintf(stderr, "[dummy] failed to install IAT hook\n");
        return 1;
    }

    printf("PID=%lu\n", (unsigned long)GetCurrentProcessId());
    fflush(stdout);

    if (argc > 1 && strcmp(argv[1], "--wait") == 0) {
        Sleep(20000);
    } else {
        printf("[dummy] Hooks active. Press Enter to exit...\n");
        fflush(stdout);
        getchar();
    }
    return 0;
}
