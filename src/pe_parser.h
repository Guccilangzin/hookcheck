#ifndef HOOKCHECK_PE_PARSER_H
#define HOOKCHECK_PE_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>

typedef struct {
    uint8_t *data;
    size_t size;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_SECTION_HEADER *sections;
    uint16_t num_sections;
} pe_image_t;

typedef struct {
    const char *name;
    uint32_t rva;
    uint32_t file_offset;
    uint16_t ordinal;
} pe_export_t;

bool pe_load_disk(const char *path, pe_image_t *out);
void pe_free(pe_image_t *img);

bool pe_rva_to_offset(const pe_image_t *img, uint32_t rva, uint32_t *out_offset);
bool pe_rva_is_executable(const pe_image_t *img, uint32_t rva);

bool pe_get_exports(const pe_image_t *img, pe_export_t **out_exports, size_t *out_count);

#endif /* HOOKCHECK_PE_PARSER_H */
