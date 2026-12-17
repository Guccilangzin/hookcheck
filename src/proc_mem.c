#include "proc_mem.h"
#include "pe_parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tlhelp32.h>

static bool read_mem(HANDLE hProc, uint64_t addr, void *buf, size_t len) {
    SIZE_T got = 0;
    return ReadProcessMemory(hProc, (LPCVOID)(uintptr_t)addr, buf, len, &got) && got == len;
}

static bool read_cstr(HANDLE hProc, uint64_t addr, char *out, size_t out_sz) {
    if (out_sz == 0) return false;
    size_t i = 0;
    while (i + 1 < out_sz) {
        char c = 0;
        if (!read_mem(hProc, addr + i, &c, 1)) {
            out[i] = '\0';
            return false;
        }
        out[i] = c;
        if (c == '\0') return true;
        i++;
    }
    out[out_sz - 1] = '\0';
    return true;
}

bool proc_enum_modules(DWORD pid, proc_module_list_t *out) {
    memset(out, 0, sizeof(*out));

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        return false;
    }

    MODULEENTRY32 me;
    me.dwSize = sizeof(me);

    if (!Module32First(snap, &me)) {
        CloseHandle(snap);
        return false;
    }

    do {
        if (out->count == out->capacity) {
            size_t new_cap = out->capacity ? out->capacity * 2 : 32;
            proc_module_t *grown = (proc_module_t *)realloc(out->items, new_cap * sizeof(proc_module_t));
            if (!grown) {
                CloseHandle(snap);
                proc_free_modules(out);
                return false;
            }
            out->items = grown;
            out->capacity = new_cap;
        }

        proc_module_t *m = &out->items[out->count++];
        memset(m, 0, sizeof(*m));
        snprintf(m->name, sizeof(m->name), "%s", me.szModule);
        snprintf(m->path, sizeof(m->path), "%s", me.szExePath);
        m->base = (uint64_t)(uintptr_t)me.modBaseAddr;
        m->size = (uint32_t)me.modBaseSize;
    } while (Module32Next(snap, &me));

    CloseHandle(snap);
    return out->count > 0;
}

void proc_free_modules(proc_module_list_t *list) {
    if (!list) return;
    free(list->items);
    memset(list, 0, sizeof(*list));
}

const proc_module_t *proc_find_module_by_name(const proc_module_list_t *list, const char *name) {
    if (!list || !name) return NULL;
    for (size_t i = 0; i < list->count; ++i) {
        if (_stricmp(list->items[i].name, name) == 0) {
            return &list->items[i];
        }
    }
    return NULL;
}

const proc_module_t *proc_find_module_by_addr(const proc_module_list_t *list, uint64_t addr) {
    if (!list || addr == 0) return NULL;
    for (size_t i = 0; i < list->count; ++i) {
        uint64_t start = list->items[i].base;
        uint64_t end = start + (uint64_t)list->items[i].size;
        if (addr >= start && addr < end) {
            return &list->items[i];
        }
    }
    return NULL;
}

void proc_format_addr(const proc_module_list_t *list, uint64_t addr, char *buf, size_t buf_sz) {
    const proc_module_t *m = proc_find_module_by_addr(list, addr);
    if (m) {
        uint64_t off = addr - m->base;
        snprintf(buf, buf_sz, "%s+0x%llX", m->name, (unsigned long long)off);
    } else {
        snprintf(buf, buf_sz, "<unbacked 0x%llX>", (unsigned long long)addr);
    }
}

void report_init(scan_report_t *rep) {
    memset(rep, 0, sizeof(*rep));
}

void report_free(scan_report_t *rep) {
    if (!rep) return;
    free(rep->inline_items);
    free(rep->iat_items);
    memset(rep, 0, sizeof(*rep));
}

static bool report_push_inline(scan_report_t *rep, const inline_finding_t *f) {
    if (rep->inline_count == rep->inline_cap) {
        size_t new_cap = rep->inline_cap ? rep->inline_cap * 2 : 64;
        inline_finding_t *grown = (inline_finding_t *)realloc(
            rep->inline_items, new_cap * sizeof(inline_finding_t));
        if (!grown) return false;
        rep->inline_items = grown;
        rep->inline_cap = new_cap;
    }
    rep->inline_items[rep->inline_count++] = *f;
    return true;
}

static bool report_push_iat(scan_report_t *rep, const iat_finding_t *f) {
    if (rep->iat_count == rep->iat_cap) {
        size_t new_cap = rep->iat_cap ? rep->iat_cap * 2 : 64;
        iat_finding_t *grown = (iat_finding_t *)realloc(
            rep->iat_items, new_cap * sizeof(iat_finding_t));
        if (!grown) return false;
        rep->iat_items = grown;
        rep->iat_cap = new_cap;
    }
    rep->iat_items[rep->iat_count++] = *f;
    return true;
}

static void classify_inline_hook(
    HANDLE hProc,
    const proc_module_list_t *all_mods,
    uint64_t va,
    const uint8_t *mem,
    size_t len,
    char *hook_type,
    size_t hook_type_sz,
    char *target,
    size_t target_sz
) {
    snprintf(target, target_sz, "-");

    /* E9 rel32 : near relative JMP */
    if (len >= 5 && mem[0] == 0xE9) {
        int32_t rel = 0;
        memcpy(&rel, mem + 1, sizeof(rel));
        uint64_t dst = (uint64_t)((int64_t)(va + 5) + (int64_t)rel);
        snprintf(hook_type, hook_type_sz, "INLINE_JMP_REL32");
        proc_format_addr(all_mods, dst, target, target_sz);
        return;
    }

    /* EB rel8 : short relative JMP */
    if (len >= 2 && mem[0] == 0xEB) {
        int8_t rel = (int8_t)mem[1];
        uint64_t dst = (uint64_t)((int64_t)(va + 2) + (int64_t)rel);
        snprintf(hook_type, hook_type_sz, "INLINE_JMP_REL8");
        proc_format_addr(all_mods, dst, target, target_sz);
        return;
    }

    /* FF 25 disp32 : RIP-relative indirect JMP [rip+disp32] */
    if (len >= 6 && mem[0] == 0xFF && mem[1] == 0x25) {
        int32_t disp = 0;
        memcpy(&disp, mem + 2, sizeof(disp));
        uint64_t ptr_addr = (uint64_t)((int64_t)(va + 6) + (int64_t)disp);
        uint64_t dst = 0;
        snprintf(hook_type, hook_type_sz, "INLINE_JMP_RIP");
        if (read_mem(hProc, ptr_addr, &dst, sizeof(dst))) {
            proc_format_addr(all_mods, dst, target, target_sz);
        }
        return;
    }

    /* 48 B8 <imm64> FF E0 : mov rax, imm64; jmp rax */
    if (len >= 12 && mem[0] == 0x48 && mem[1] == 0xB8 &&
        mem[10] == 0xFF && mem[11] == 0xE0) {
        uint64_t dst = 0;
        memcpy(&dst, mem + 2, sizeof(dst));
        snprintf(hook_type, hook_type_sz, "INLINE_MOV_RAX_JMP");
        proc_format_addr(all_mods, dst, target, target_sz);
        return;
    }

    /* 49 BB <imm64> 41 FF E3 : mov r11, imm64; jmp r11 */
    if (len >= 13 && mem[0] == 0x49 && mem[1] == 0xBB &&
        mem[10] == 0x41 && mem[11] == 0xFF && mem[12] == 0xE3) {
        uint64_t dst = 0;
        memcpy(&dst, mem + 2, sizeof(dst));
        snprintf(hook_type, hook_type_sz, "INLINE_MOV_R11_JMP");
        proc_format_addr(all_mods, dst, target, target_sz);
        return;
    }

    /* 68 <imm32> C3 : push imm32; ret */
    if (len >= 6 && mem[0] == 0x68 && mem[5] == 0xC3) {
        uint32_t dst32 = 0;
        memcpy(&dst32, mem + 1, sizeof(dst32));
        snprintf(hook_type, hook_type_sz, "INLINE_PUSH_RET");
        proc_format_addr(all_mods, (uint64_t)dst32, target, target_sz);
        return;
    }

    snprintf(hook_type, hook_type_sz, "INLINE_PATCH");
}

bool scan_module_inline_hooks(
    HANDLE hProc,
    const proc_module_list_t *all_mods,
    const proc_module_t *target_mod,
    scan_report_t *rep
) {
    pe_image_t disk;
    if (!pe_load_disk(target_mod->path, &disk)) {
        return false;
    }

    pe_export_t *exports = NULL;
    size_t exp_count = 0;
    if (!pe_get_exports(&disk, &exports, &exp_count)) {
        pe_free(&disk);
        return false;
    }

    for (size_t i = 0; i < exp_count; ++i) {
        const pe_export_t *e = &exports[i];
        size_t avail_disk = (e->file_offset < disk.size) ? (disk.size - e->file_offset) : 0;
        size_t cmp_len = avail_disk < HOOKCHECK_PROLOGUE_LEN ? avail_disk : HOOKCHECK_PROLOGUE_LEN;
        if (cmp_len < 5) continue;

        uint64_t va = target_mod->base + (uint64_t)e->rva;
        uint8_t mem_bytes[HOOKCHECK_PROLOGUE_LEN] = {0};
        if (!read_mem(hProc, va, mem_bytes, cmp_len)) {
            continue;
        }

        const uint8_t *disk_bytes = disk.data + e->file_offset;
        bool hooked = (memcmp(disk_bytes, mem_bytes, cmp_len) != 0);

        inline_finding_t f;
        memset(&f, 0, sizeof(f));
        snprintf(f.module_name, sizeof(f.module_name), "%s", target_mod->name);
        snprintf(f.func_name, sizeof(f.func_name), "%s", e->name);
        f.rva = e->rva;
        f.va = va;
        f.hooked = hooked;
        f.cmp_len = cmp_len;
        memcpy(f.disk_bytes, disk_bytes, cmp_len);
        memcpy(f.mem_bytes, mem_bytes, cmp_len);

        if (hooked) {
            classify_inline_hook(
                hProc, all_mods, va, mem_bytes, cmp_len,
                f.hook_type, sizeof(f.hook_type),
                f.target, sizeof(f.target)
            );
            rep->inline_hooks_found++;
        } else {
            snprintf(f.hook_type, sizeof(f.hook_type), "CLEAN");
            snprintf(f.target, sizeof(f.target), "-");
        }

        rep->exports_checked++;
        report_push_inline(rep, &f);
    }

    free(exports);
    pe_free(&disk);
    return true;
}

static bool is_apiset_dll(const char *name) {
    return (_strnicmp(name, "api-ms-win-", 11) == 0 ||
            _strnicmp(name, "ext-ms-win-", 11) == 0);
}

static bool is_known_windows_forward_host(const char *resolved_mod_name) {
    return (_stricmp(resolved_mod_name, "ntdll.dll") == 0 ||
            _stricmp(resolved_mod_name, "kernelbase.dll") == 0 ||
            _stricmp(resolved_mod_name, "kernel32.dll") == 0 ||
            _stricmp(resolved_mod_name, "ucrtbase.dll") == 0 ||
            _stricmp(resolved_mod_name, "msvcrt.dll") == 0 ||
            _stricmp(resolved_mod_name, "win32u.dll") == 0 ||
            _stricmp(resolved_mod_name, "sechost.dll") == 0 ||
            _stricmp(resolved_mod_name, "rpcrt4.dll") == 0 ||
            _stricmp(resolved_mod_name, "combase.dll") == 0 ||
            _stricmp(resolved_mod_name, "user32.dll") == 0);
}

static bool is_system_forward_source(const char *import_dll) {
    return is_apiset_dll(import_dll) ||
           _stricmp(import_dll, "kernel32.dll") == 0 ||
           _stricmp(import_dll, "advapi32.dll") == 0 ||
           _stricmp(import_dll, "user32.dll") == 0 ||
           _stricmp(import_dll, "gdi32.dll") == 0 ||
           _stricmp(import_dll, "msvcrt.dll") == 0 ||
           _stricmp(import_dll, "ucrtbase.dll") == 0 ||
           _stricmp(import_dll, "ws2_32.dll") == 0 ||
           _stricmp(import_dll, "shell32.dll") == 0 ||
           _stricmp(import_dll, "ole32.dll") == 0;
}

bool scan_module_iat_hooks(
    HANDLE hProc,
    const proc_module_list_t *all_mods,
    const proc_module_t *main_mod,
    scan_report_t *rep
) {
    IMAGE_DOS_HEADER dos;
    if (!read_mem(hProc, main_mod->base, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }

    IMAGE_NT_HEADERS64 nt;
    if (!read_mem(hProc, main_mod->base + (uint64_t)dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const IMAGE_DATA_DIRECTORY *imp_dd =
        &nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dd->VirtualAddress == 0 || imp_dd->Size == 0) {
        return true;
    }

    uint64_t desc_va = main_mod->base + (uint64_t)imp_dd->VirtualAddress;
    for (size_t d = 0; d < 512; ++d) {
        IMAGE_IMPORT_DESCRIPTOR desc;
        if (!read_mem(hProc, desc_va + d * sizeof(desc), &desc, sizeof(desc))) {
            break;
        }
        if (desc.Name == 0 && desc.FirstThunk == 0) {
            break;
        }

        char dll_name[MAX_PATH] = {0};
        if (!read_cstr(hProc, main_mod->base + (uint64_t)desc.Name, dll_name, sizeof(dll_name))) {
            continue;
        }

        const proc_module_t *expected_mod = proc_find_module_by_name(all_mods, dll_name);
        uint32_t int_rva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        uint32_t iat_rva = desc.FirstThunk;

        for (size_t idx = 0; idx < 4096; ++idx) {
            uint64_t iat_slot_va = main_mod->base + (uint64_t)iat_rva + idx * sizeof(uint64_t);
            uint64_t resolved_va = 0;
            if (!read_mem(hProc, iat_slot_va, &resolved_va, sizeof(resolved_va)) || resolved_va == 0) {
                break;
            }

            char func_name[256] = {0};
            if (desc.OriginalFirstThunk != 0) {
                uint64_t thunk_val = 0;
                uint64_t int_slot_va = main_mod->base + (uint64_t)int_rva + idx * sizeof(uint64_t);
                if (read_mem(hProc, int_slot_va, &thunk_val, sizeof(thunk_val))) {
                    if (thunk_val & IMAGE_ORDINAL_FLAG64) {
                        snprintf(func_name, sizeof(func_name), "Ordinal#%llu",
                                 (unsigned long long)(thunk_val & 0xFFFF));
                    } else if (thunk_val != 0) {
                        /* IMAGE_IMPORT_BY_NAME: 2-byte Hint followed by ASCII Name */
                        read_cstr(hProc, main_mod->base + thunk_val + 2, func_name, sizeof(func_name));
                    }
                }
            }
            if (func_name[0] == '\0') {
                snprintf(func_name, sizeof(func_name), "IAT[%zu]", idx);
            }

            const proc_module_t *actual_mod = proc_find_module_by_addr(all_mods, resolved_va);
            bool hooked = false;

            if (actual_mod == NULL) {
                /* Points to unbacked memory (shellcode / manual map / VirtualAlloc) */
                hooked = true;
            } else if (expected_mod != NULL) {
                if (actual_mod->base != expected_mod->base) {
                    if (!(is_system_forward_source(dll_name) &&
                          is_known_windows_forward_host(actual_mod->name))) {
                        hooked = true;
                    }
                }
            } else if (is_apiset_dll(dll_name)) {
                /* API-set DLLs should never resolve back into the main EXE */
                if (actual_mod->base == main_mod->base) {
                    hooked = true;
                }
            } else {
                /* Non-apiset DLL not found in loaded list, yet IAT slot points somewhere */
                hooked = true;
            }

            iat_finding_t f;
            memset(&f, 0, sizeof(f));
            snprintf(f.owner_module, sizeof(f.owner_module), "%s", main_mod->name);
            snprintf(f.import_dll, sizeof(f.import_dll), "%s", dll_name);
            snprintf(f.func_name, sizeof(f.func_name), "%s", func_name);
            f.iat_slot_va = iat_slot_va;
            f.resolved_va = resolved_va;
            f.hooked = hooked;
            proc_format_addr(all_mods, resolved_va, f.target, sizeof(f.target));

            rep->iat_checked++;
            if (hooked) {
                rep->iat_hooks_found++;
            }
            report_push_iat(rep, &f);
        }
    }

    return true;
}
