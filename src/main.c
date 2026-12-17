#include "proc_mem.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
        "hookcheck - Read-only Windows x64 Inline & IAT Hook Detector (C11)\n\n"
        "Usage:\n"
        "  %s --pid <PID> [options]\n\n"
        "Options:\n"
        "  --pid <PID>             Target process ID (required)\n"
        "  --modules <m1,m2,...>   Comma-separated DLLs for inline scan\n"
        "                          (default: ntdll.dll,kernel32.dll)\n"
        "  --iat                   Scan main executable Import Address Table\n"
        "  --all                   Include CLEAN entries in output\n"
        "  --json                  Emit structured JSON output\n"
        "  -h, --help              Show this help message\n",
        prog);
}

static void format_hex(const uint8_t *bytes, size_t len, char *out, size_t out_sz) {
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 4 < out_sz; ++i) {
        int n = snprintf(out + pos, out_sz - pos, "%s%02X", i ? " " : "", bytes[i]);
        if (n <= 0) break;
        pos += (size_t)n;
    }
    out[pos] = '\0';
}

static void print_json_escaped(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        switch (*p) {
            case '"':  fputs("\\\"", stdout); break;
            case '\\': fputs("\\\\", stdout); break;
            case '\b': fputs("\\b", stdout); break;
            case '\f': fputs("\\f", stdout); break;
            case '\n': fputs("\\n", stdout); break;
            case '\r': fputs("\\r", stdout); break;
            case '\t': fputs("\\t", stdout); break;
            default:
                if (*p < 0x20) {
                    printf("\\u%04x", *p);
                } else {
                    putchar(*p);
                }
                break;
        }
    }
    putchar('"');
}

static void print_table_report(
    DWORD pid,
    const proc_module_t *main_mod,
    const scan_report_t *rep,
    bool show_all,
    bool iat_enabled
) {
    printf("[target] %s (PID %lu, x64)\n", main_mod->name, (unsigned long)pid);

    /* Inline Hooks table */
    bool printed_inline_header = false;
    for (size_t i = 0; i < rep->inline_count; ++i) {
        const inline_finding_t *f = &rep->inline_items[i];
        if (!show_all && !f->hooked) continue;

        if (!printed_inline_header) {
            printf("\n[inline hooks]\n");
            printf("  %-7s %-16s %-26s %-10s %-19s %-19s %-18s %s\n",
                   "STATUS", "MODULE", "FUNCTION", "RVA", "DISK BYTES", "MEMORY BYTES", "TYPE", "TARGET");
            printf("  %-7s %-16s %-26s %-10s %-19s %-19s %-18s %s\n",
                   "------", "------", "--------", "---", "----------", "------------", "----", "------");
            printed_inline_header = true;
        }

        char disk_hex[64] = {0};
        char mem_hex[64] = {0};
        size_t preview_len = f->cmp_len < 6 ? f->cmp_len : 6;
        format_hex(f->disk_bytes, preview_len, disk_hex, sizeof(disk_hex));
        format_hex(f->mem_bytes, preview_len, mem_hex, sizeof(mem_hex));

        printf("  %-7s %-16s %-26s 0x%08X %-19s %-19s %-18s %s\n",
               f->hooked ? "HOOKED" : "CLEAN",
               f->module_name,
               f->func_name,
               f->rva,
               disk_hex,
               mem_hex,
               f->hook_type,
               f->target);
    }

    /* IAT Hooks table */
    if (iat_enabled) {
        bool printed_iat_header = false;
        for (size_t i = 0; i < rep->iat_count; ++i) {
            const iat_finding_t *f = &rep->iat_items[i];
            if (!show_all && !f->hooked) continue;

            if (!printed_iat_header) {
                printf("\n[iat hooks] (%s)\n", main_mod->name);
                printf("  %-8s %-20s %-28s %-18s %s\n",
                       "STATUS", "IMPORT DLL", "FUNCTION", "IAT SLOT", "RESOLVED TARGET");
                printf("  %-8s %-20s %-28s %-18s %s\n",
                       "------", "----------", "--------", "--------", "---------------");
                printed_iat_header = true;
            }

            printf("  %-8s %-20s %-28s 0x%016llX %s\n",
                   f->hooked ? "IAT_HOOK" : "CLEAN",
                   f->import_dll,
                   f->func_name,
                   (unsigned long long)f->iat_slot_va,
                   f->target);
        }
    }

    printf("\n[summary] %zu exports checked | %zu inline hooks",
           rep->exports_checked, rep->inline_hooks_found);
    if (iat_enabled) {
        printf(" | %zu IAT entries checked | %zu IAT hooks",
               rep->iat_checked, rep->iat_hooks_found);
    }
    printf("\n");
}

static void print_json_report(
    DWORD pid,
    const proc_module_t *main_mod,
    const scan_report_t *rep,
    bool show_all,
    bool iat_enabled
) {
    printf("{\n");
    printf("  \"target\": { \"pid\": %lu, \"name\": ", (unsigned long)pid);
    print_json_escaped(main_mod->name);
    printf(", \"arch\": \"x64\" },\n");

    printf("  \"inline_findings\": [");
    bool first = true;
    for (size_t i = 0; i < rep->inline_count; ++i) {
        const inline_finding_t *f = &rep->inline_items[i];
        if (!show_all && !f->hooked) continue;

        char disk_hex[64] = {0};
        char mem_hex[64] = {0};
        format_hex(f->disk_bytes, f->cmp_len, disk_hex, sizeof(disk_hex));
        format_hex(f->mem_bytes, f->cmp_len, mem_hex, sizeof(mem_hex));

        printf("%s\n    { \"status\": \"%s\", \"module\": ",
               first ? "" : ",", f->hooked ? "HOOKED" : "CLEAN");
        print_json_escaped(f->module_name);
        printf(", \"function\": ");
        print_json_escaped(f->func_name);
        printf(", \"rva\": \"0x%08X\", \"va\": \"0x%016llX\", \"type\": ",
               f->rva, (unsigned long long)f->va);
        print_json_escaped(f->hook_type);
        printf(", \"disk_bytes\": \"%s\", \"mem_bytes\": \"%s\", \"target\": ",
               disk_hex, mem_hex);
        print_json_escaped(f->target);
        printf(" }");
        first = false;
    }
    printf("%s],\n", first ? "" : "\n  ");

    printf("  \"iat_findings\": [");
    first = true;
    if (iat_enabled) {
        for (size_t i = 0; i < rep->iat_count; ++i) {
            const iat_finding_t *f = &rep->iat_items[i];
            if (!show_all && !f->hooked) continue;

            printf("%s\n    { \"status\": \"%s\", \"owner\": ",
                   first ? "" : ",", f->hooked ? "IAT_HOOK" : "CLEAN");
            print_json_escaped(f->owner_module);
            printf(", \"import_dll\": ");
            print_json_escaped(f->import_dll);
            printf(", \"function\": ");
            print_json_escaped(f->func_name);
            printf(", \"iat_slot\": \"0x%016llX\", \"resolved_va\": \"0x%016llX\", \"target\": ",
                   (unsigned long long)f->iat_slot_va,
                   (unsigned long long)f->resolved_va);
            print_json_escaped(f->target);
            printf(" }");
            first = false;
        }
    }
    printf("%s],\n", first ? "" : "\n  ");

    printf("  \"summary\": {\n");
    printf("    \"exports_checked\": %zu,\n", rep->exports_checked);
    printf("    \"inline_hooks\": %zu,\n", rep->inline_hooks_found);
    printf("    \"iat_checked\": %zu,\n", rep->iat_checked);
    printf("    \"iat_hooks\": %zu\n", rep->iat_hooks_found);
    printf("  }\n");
    printf("}\n");
}

int main(int argc, char **argv) {
    DWORD pid = 0;
    bool has_pid = false;
    bool iat_enabled = false;
    bool show_all = false;
    bool json_mode = false;
    const char *modules_arg = "ntdll.dll,kernel32.dll";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long val = strtoul(argv[++i], &end, 10);
            if (!end || *end != '\0' || val == 0) {
                fprintf(stderr, "[!] Invalid PID: %s\n", argv[i]);
                return 1;
            }
            pid = (DWORD)val;
            has_pid = true;
        } else if (strcmp(argv[i], "--modules") == 0 && i + 1 < argc) {
            modules_arg = argv[++i];
        } else if (strcmp(argv[i], "--iat") == 0) {
            iat_enabled = true;
        } else if (strcmp(argv[i], "--all") == 0) {
            show_all = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_mode = true;
        } else {
            fprintf(stderr, "[!] Unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!has_pid) {
        fprintf(stderr, "[!] Missing required --pid argument.\n\n");
        print_usage(argv[0]);
        return 1;
    }

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) {
        fprintf(stderr, "[!] OpenProcess(PID %lu) failed (error %lu). Try running as Administrator.\n",
                (unsigned long)pid, (unsigned long)GetLastError());
        return 1;
    }

    BOOL is_wow64 = FALSE;
    if (IsWow64Process(hProc, &is_wow64) && is_wow64) {
        fprintf(stderr, "[!] Target PID %lu is a 32-bit (WoW64) process. Only x64 (PE32+) is supported.\n",
                (unsigned long)pid);
        CloseHandle(hProc);
        return 1;
    }

    proc_module_list_t mods;
    if (!proc_enum_modules(pid, &mods)) {
        fprintf(stderr, "[!] Failed to enumerate modules for PID %lu (error %lu).\n",
                (unsigned long)pid, (unsigned long)GetLastError());
        CloseHandle(hProc);
        return 1;
    }

    scan_report_t rep;
    report_init(&rep);

    /* Parse comma-separated module list */
    char *mods_copy = _strdup(modules_arg);
    if (!mods_copy) {
        fprintf(stderr, "[!] Out of memory.\n");
        report_free(&rep);
        proc_free_modules(&mods);
        CloseHandle(hProc);
        return 1;
    }

    char *ctx = NULL;
    char *tok = strtok_s(mods_copy, ",", &ctx);
    while (tok) {
        while (*tok == ' ' || *tok == '\t') tok++;
        if (*tok != '\0') {
            const proc_module_t *m = proc_find_module_by_name(&mods, tok);
            if (!m) {
                if (!json_mode) {
                    fprintf(stderr, "[!] Module '%s' not loaded in PID %lu, skipping.\n",
                            tok, (unsigned long)pid);
                }
            } else {
                if (!scan_module_inline_hooks(hProc, &mods, m, &rep) && !json_mode) {
                    fprintf(stderr, "[!] Failed to scan inline hooks for %s (%s)\n", m->name, m->path);
                }
            }
        }
        tok = strtok_s(NULL, ",", &ctx);
    }
    free(mods_copy);

    if (iat_enabled) {
        if (!scan_module_iat_hooks(hProc, &mods, &mods.items[0], &rep) && !json_mode) {
            fprintf(stderr, "[!] Failed to scan IAT for %s\n", mods.items[0].name);
        }
    }

    if (json_mode) {
        print_json_report(pid, &mods.items[0], &rep, show_all, iat_enabled);
    } else {
        print_table_report(pid, &mods.items[0], &rep, show_all, iat_enabled);
    }

    report_free(&rep);
    proc_free_modules(&mods);
    CloseHandle(hProc);
    return 0;
}
