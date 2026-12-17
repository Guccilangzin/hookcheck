#include "pe_parser.h"

#include <stdlib.h>
#include <string.h>

bool pe_load_disk(const char *path, pe_image_t *out) {
    memset(out, 0, sizeof(*out));

    HANDLE hFile = CreateFileA(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(hFile, &file_size) || file_size.QuadPart < (LONGLONG)sizeof(IMAGE_DOS_HEADER) ||
        file_size.QuadPart > (LONGLONG)(256ULL * 1024ULL * 1024ULL)) {
        CloseHandle(hFile);
        return false;
    }

    size_t sz = (size_t)file_size.QuadPart;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) {
        CloseHandle(hFile);
        return false;
    }

    size_t total_read = 0;
    while (total_read < sz) {
        DWORD chunk = 0;
        DWORD to_read = (sz - total_read > 0x7FFFFFFF) ? 0x7FFFFFFF : (DWORD)(sz - total_read);
        if (!ReadFile(hFile, buf + total_read, to_read, &chunk, NULL) || chunk == 0) {
            free(buf);
            CloseHandle(hFile);
            return false;
        }
        total_read += chunk;
    }
    CloseHandle(hFile);

    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) {
        free(buf);
        return false;
    }

    size_t nt_off = (size_t)dos->e_lfanew;
    if (nt_off + sizeof(IMAGE_NT_HEADERS64) > sz) {
        free(buf);
        return false;
    }

    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(buf + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        free(buf);
        return false;
    }

    uint16_t num_sections = nt->FileHeader.NumberOfSections;
    size_t sec_off = nt_off + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                     nt->FileHeader.SizeOfOptionalHeader;
    if (sec_off + (size_t)num_sections * sizeof(IMAGE_SECTION_HEADER) > sz) {
        free(buf);
        return false;
    }

    out->data = buf;
    out->size = sz;
    out->nt = nt;
    out->sections = (const IMAGE_SECTION_HEADER *)(buf + sec_off);
    out->num_sections = num_sections;
    return true;
}

void pe_free(pe_image_t *img) {
    if (!img) return;
    free(img->data);
    memset(img, 0, sizeof(*img));
}

bool pe_rva_to_offset(const pe_image_t *img, uint32_t rva, uint32_t *out_offset) {
    if (!img || !img->data || !out_offset) return false;

    if (rva < img->nt->OptionalHeader.SizeOfHeaders && rva < img->size) {
        *out_offset = rva;
        return true;
    }

    for (uint16_t i = 0; i < img->num_sections; ++i) {
        const IMAGE_SECTION_HEADER *sec = &img->sections[i];
        uint32_t va = sec->VirtualAddress;
        uint32_t vsize = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (rva >= va && rva < va + vsize) {
            uint32_t delta = rva - va;
            if (delta >= sec->SizeOfRawData) {
                return false;
            }
            uint32_t off = sec->PointerToRawData + delta;
            if (off >= img->size) {
                return false;
            }
            *out_offset = off;
            return true;
        }
    }
    return false;
}

bool pe_rva_is_executable(const pe_image_t *img, uint32_t rva) {
    if (!img || !img->data) return false;

    for (uint16_t i = 0; i < img->num_sections; ++i) {
        const IMAGE_SECTION_HEADER *sec = &img->sections[i];
        uint32_t va = sec->VirtualAddress;
        uint32_t vsize = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (rva >= va && rva < va + vsize) {
            return (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
    }
    return false;
}

bool pe_get_exports(const pe_image_t *img, pe_export_t **out_exports, size_t *out_count) {
    *out_exports = NULL;
    *out_count = 0;

    if (!img || !img->data) return false;

    const IMAGE_DATA_DIRECTORY *exp_dd =
        &img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dd->VirtualAddress == 0 || exp_dd->Size == 0) {
        return true;
    }

    uint32_t exp_off = 0;
    if (!pe_rva_to_offset(img, exp_dd->VirtualAddress, &exp_off) ||
        exp_off + sizeof(IMAGE_EXPORT_DIRECTORY) > img->size) {
        return false;
    }

    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(img->data + exp_off);
    if (exp->NumberOfNames == 0 || exp->NumberOfFunctions == 0) {
        return true;
    }

    uint32_t names_off = 0, ords_off = 0, funcs_off = 0;
    if (!pe_rva_to_offset(img, exp->AddressOfNames, &names_off) ||
        !pe_rva_to_offset(img, exp->AddressOfNameOrdinals, &ords_off) ||
        !pe_rva_to_offset(img, exp->AddressOfFunctions, &funcs_off)) {
        return false;
    }

    if ((size_t)names_off + (size_t)exp->NumberOfNames * sizeof(uint32_t) > img->size ||
        (size_t)ords_off + (size_t)exp->NumberOfNames * sizeof(uint16_t) > img->size ||
        (size_t)funcs_off + (size_t)exp->NumberOfFunctions * sizeof(uint32_t) > img->size) {
        return false;
    }

    const uint32_t *names = (const uint32_t *)(img->data + names_off);
    const uint16_t *ords = (const uint16_t *)(img->data + ords_off);
    const uint32_t *funcs = (const uint32_t *)(img->data + funcs_off);

    pe_export_t *list = (pe_export_t *)calloc(exp->NumberOfNames, sizeof(pe_export_t));
    if (!list) return false;

    size_t count = 0;
    uint32_t exp_start = exp_dd->VirtualAddress;
    uint32_t exp_end = exp_start + exp_dd->Size;

    for (uint32_t i = 0; i < exp->NumberOfNames; ++i) {
        uint16_t ord_idx = ords[i];
        if (ord_idx >= exp->NumberOfFunctions) continue;

        uint32_t func_rva = funcs[ord_idx];
        /* Skip forwarded exports (RVA points inside the export directory) */
        if (func_rva >= exp_start && func_rva < exp_end) continue;

        /* Skip non-executable exported data symbols */
        if (!pe_rva_is_executable(img, func_rva)) continue;

        uint32_t func_off = 0;
        if (!pe_rva_to_offset(img, func_rva, &func_off)) continue;

        uint32_t name_off = 0;
        if (!pe_rva_to_offset(img, names[i], &name_off)) continue;

        /* Ensure export name is null-terminated within image bounds */
        const char *name_ptr = (const char *)(img->data + name_off);
        size_t max_len = img->size - name_off;
        if (memchr(name_ptr, '\0', max_len) == NULL) continue;

        list[count].name = name_ptr;
        list[count].rva = func_rva;
        list[count].file_offset = func_off;
        list[count].ordinal = (uint16_t)(exp->Base + ord_idx);
        count++;
    }

    *out_exports = list;
    *out_count = count;
    return true;
}
