#ifndef HOOKCHECK_PROC_MEM_H
#define HOOKCHECK_PROC_MEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>

#define HOOKCHECK_PROLOGUE_LEN 16

typedef struct {
    char name[MAX_PATH];
    char path[MAX_PATH];
    uint64_t base;
    uint32_t size;
} proc_module_t;

typedef struct {
    proc_module_t *items;
    size_t count;
    size_t capacity;
} proc_module_list_t;

typedef struct {
    char module_name[MAX_PATH];
    char func_name[256];
    uint32_t rva;
    uint64_t va;
    bool hooked;
    uint8_t disk_bytes[HOOKCHECK_PROLOGUE_LEN];
    uint8_t mem_bytes[HOOKCHECK_PROLOGUE_LEN];
    size_t cmp_len;
    char hook_type[32];
    char target[320];
} inline_finding_t;

typedef struct {
    char owner_module[MAX_PATH];
    char import_dll[MAX_PATH];
    char func_name[256];
    uint64_t iat_slot_va;
    uint64_t resolved_va;
    bool hooked;
    char target[320];
} iat_finding_t;

typedef struct {
    inline_finding_t *inline_items;
    size_t inline_count;
    size_t inline_cap;
    size_t exports_checked;
    size_t inline_hooks_found;

    iat_finding_t *iat_items;
    size_t iat_count;
    size_t iat_cap;
    size_t iat_checked;
    size_t iat_hooks_found;
} scan_report_t;

bool proc_enum_modules(DWORD pid, proc_module_list_t *out);
void proc_free_modules(proc_module_list_t *list);

const proc_module_t *proc_find_module_by_name(const proc_module_list_t *list, const char *name);
const proc_module_t *proc_find_module_by_addr(const proc_module_list_t *list, uint64_t addr);
void proc_format_addr(const proc_module_list_t *list, uint64_t addr, char *buf, size_t buf_sz);

void report_init(scan_report_t *rep);
void report_free(scan_report_t *rep);

bool scan_module_inline_hooks(
    HANDLE hProc,
    const proc_module_list_t *all_mods,
    const proc_module_t *target_mod,
    scan_report_t *rep
);

bool scan_module_iat_hooks(
    HANDLE hProc,
    const proc_module_list_t *all_mods,
    const proc_module_t *main_mod,
    scan_report_t *rep
);

#endif /* HOOKCHECK_PROC_MEM_H */
