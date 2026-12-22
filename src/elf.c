#include "rae.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define SHT_NULL 0
#define SHT_PROGBITS 1
#define SHT_SYMTAB 2
#define SHT_STRTAB 3
#define SHT_RELA 4
#define SHT_NOBITS 8
#define SHF_WRITE 1
#define SHF_ALLOC 2
#define SHF_EXECINSTR 4
#define STB_LOCAL 0
#define STB_GLOBAL 1
#define STT_NOTYPE 0
#define STT_OBJECT 1

static void put_u16_at(Bytes *b, size_t off, unsigned v)
{
    b->data[off] = (unsigned char)(v & 0xff);
    b->data[off + 1] = (unsigned char)((v >> 8) & 0xff);
}

static void put_u32_at(Bytes *b, size_t off, uint32_t v)
{
    b->data[off] = (unsigned char)(v & 0xff);
    b->data[off + 1] = (unsigned char)((v >> 8) & 0xff);
    b->data[off + 2] = (unsigned char)((v >> 16) & 0xff);
    b->data[off + 3] = (unsigned char)((v >> 24) & 0xff);
}

static void put_u64_at(Bytes *b, size_t off, uint64_t v)
{
    put_u32_at(b, off, (uint32_t)v);
    put_u32_at(b, off + 4, (uint32_t)(v >> 32));
}

static int add_string(Bytes *strtab, const char *s)
{
    int off = (int)strtab->len;
    bytes_put(strtab, s, strlen(s) + 1);
    return off;
}

static int write_file(const char *path, const unsigned char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "%s: cannot write '%s': %s\n", g_prog_name, path,
                strerror(errno));
        return 0;
    }
    int ok = (len == 0 || fwrite(data, 1, len, f) == len);
    if (fclose(f) != 0)
        ok = 0;
    if (!ok)
        fprintf(stderr, "%s: failed writing '%s'\n", g_prog_name, path);
    return ok;
}

typedef struct {
    uint32_t name;
    uint64_t type;
    uint64_t flags;
    uint64_t offset;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t align;
    uint64_t entsize;
} Shdr;

static void put_shdr(Bytes *b, const Shdr *s)
{
    bytes_put32(b, s->name);
    bytes_put32(b, (uint32_t)s->type);
    bytes_put64(b, s->flags);
    bytes_put64(b, 0); /* sh_addr */
    bytes_put64(b, s->offset);
    bytes_put64(b, s->size);
    bytes_put32(b, s->link);
    bytes_put32(b, s->info);
    bytes_put64(b, s->align);
    bytes_put64(b, s->entsize);
}

static unsigned section_index_for(SectionId sec)
{
    switch (sec) {
    case SEC_TEXT: return 1;
    case SEC_RODATA: return 2;
    case SEC_DATA: return 3;
    case SEC_BSS: return 4;
    default: return 0;
    }
}

int write_elf_object(const Program *p, const Assembly *a, const char *path)
{
    int nsyms_total = p->syms.count;
    int nloc = 0, nglob = 0;
    for (int i = 0; i < nsyms_total; i++) {
        SymKind k = p->syms.items[i].kind;
        if (k == SYM_CONST)
            continue;
        if (p->syms.items[i].is_global)
            nglob++;
        else
            nloc++;
    }
    int nsyms = 1 + nloc + nglob;
    int *order = xmalloc((size_t)nsyms * sizeof(int));
    int *elfidx = xmalloc((size_t)(nsyms_total ? nsyms_total : 1) * sizeof(int));
    for (int i = 0; i < nsyms_total; i++)
        elfidx[i] = -1;
    order[0] = -1;
    int pos = 1;
    for (int i = 0; i < nsyms_total; i++) {
        if (p->syms.items[i].kind == SYM_CONST ||
            p->syms.items[i].is_global)
            continue;
        order[pos] = i;
        elfidx[i] = pos;
        pos++;
    }
    int first_global = pos;
    for (int i = 0; i < nsyms_total; i++) {
        if (p->syms.items[i].kind == SYM_CONST ||
            !p->syms.items[i].is_global)
            continue;
        order[pos] = i;
        elfidx[i] = pos;
        pos++;
    }

    Bytes strtab, symtab;
    bytes_init(&strtab);
    bytes_init(&symtab);
    bytes_put8(&strtab, 0); /* index 0 is the empty string */
    bytes_reserve(&symtab, 24);
    memset(symtab.data, 0, 24);
    symtab.len = 24; /* null symbol */

    for (int i = 1; i < nsyms; i++) {
        const Symbol *s = &p->syms.items[order[i]];
        uint32_t nameoff = (uint32_t)add_string(&strtab, s->name);
        unsigned binding = s->is_global ? STB_GLOBAL : STB_LOCAL;
        unsigned type = s->kind == SYM_REGION ? STT_OBJECT : STT_NOTYPE;
        unsigned shndx = 0;
        uint64_t value = 0, size = 0;
        if (s->kind == SYM_LABEL || s->kind == SYM_REGION) {
            shndx = section_index_for(s->sec);
            value = s->offset;
            size = s->kind == SYM_REGION ? s->size : 0;
        }
        bytes_put32(&symtab, nameoff);
        bytes_put8(&symtab, (binding << 4) | type);
        bytes_put8(&symtab, 0); /* st_other */
        bytes_put16(&symtab, shndx);
        bytes_put64(&symtab, value);
        bytes_put64(&symtab, size);
    }

    int has_rela = a->nrelocs > 0;
    int shnum = has_rela ? 10 : 9;
    int sec_rela = has_rela ? 6 : -1;
    int sec_symtab = has_rela ? 7 : 6;
    int sec_strtab = sec_symtab + 1;
    int sec_shstrtab = sec_strtab + 1;

    Bytes rela;
    bytes_init(&rela);
    for (int i = 0; i < a->nrelocs; i++) {
        const Reloc *r = &a->relocs[i];
        int si = sym_find(&p->syms, r->sym);
        if (si < 0 || elfidx[si] < 0)
            fatal("internal error: relocation for unknown symbol '%s'", r->sym);
        uint64_t info = ((uint64_t)(uint32_t)elfidx[si] << 32) |
                        (uint32_t)r->type;
        bytes_put64(&rela, r->offset);
        bytes_put64(&rela, info);
        bytes_put64(&rela, (uint64_t)r->addend);
    }

    Bytes shstr;
    bytes_init(&shstr);
    bytes_put8(&shstr, 0);
    int n_text = add_string(&shstr, ".text");
    int n_rodata = add_string(&shstr, ".rodata");
    int n_data = add_string(&shstr, ".data");
    int n_bss = add_string(&shstr, ".bss");
    int n_note = add_string(&shstr, ".note.GNU-stack");
    int n_rela = add_string(&shstr, ".rela.text");
    int n_symtab = add_string(&shstr, ".symtab");
    int n_strtab = add_string(&shstr, ".strtab");
    int n_shstrtab = add_string(&shstr, ".shstrtab");

    Bytes file;
    bytes_init(&file);
    bytes_reserve(&file, 64);
    memset(file.data, 0, 64);
    file.len = 64; /* ELF header placeholder */

    Shdr sh[10];
    memset(sh, 0, sizeof(sh));

    uint64_t text_off = file.len;
    bytes_put(&file, p->text.data, p->text.len);
    bytes_pad(&file, 16);
    uint64_t ro_off = file.len;
    bytes_put(&file, p->rodata.data, p->rodata.len);
    bytes_pad(&file, 16);
    uint64_t data_off = file.len;
    bytes_put(&file, p->data.data, p->data.len);
    bytes_pad(&file, 16);
    uint64_t bss_off = file.len;
    uint64_t note_off = file.len;
    uint64_t rela_off = 0;
    if (has_rela) {
        bytes_pad(&file, 8);
        rela_off = file.len;
        bytes_put(&file, rela.data, rela.len);
    }
    bytes_pad(&file, 8);
    uint64_t symtab_off = file.len;
    bytes_put(&file, symtab.data, symtab.len);
    uint64_t strtab_off = file.len;
    bytes_put(&file, strtab.data, strtab.len);
    uint64_t shstr_off = file.len;
    bytes_put(&file, shstr.data, shstr.len);
    bytes_pad(&file, 8);
    uint64_t shoff = file.len;

    sh[1] = (Shdr){0, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_off,
                   p->text.len, 0, 0, 16, 0};
    sh[1].name = (uint32_t)n_text;
    sh[2] = (Shdr){0, SHT_PROGBITS, SHF_ALLOC, ro_off, p->rodata.len,
                   0, 0, 16, 0};
    sh[2].name = (uint32_t)n_rodata;
    sh[3] = (Shdr){0, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_off,
                   p->data.len, 0, 0, 16, 0};
    sh[3].name = (uint32_t)n_data;
    sh[4] = (Shdr){0, SHT_NOBITS, SHF_ALLOC | SHF_WRITE, bss_off,
                   p->bss_size, 0, 0, 16, 0};
    sh[4].name = (uint32_t)n_bss;
    sh[5] = (Shdr){0, SHT_PROGBITS, 0, note_off, 0, 0, 0, 1, 0};
    sh[5].name = (uint32_t)n_note;
    if (has_rela) {
        sh[sec_rela] = (Shdr){0, SHT_RELA, 0, rela_off, rela.len,
                              (uint32_t)sec_symtab, 1, 8, 24};
        sh[sec_rela].name = (uint32_t)n_rela;
    }
    sh[sec_symtab] = (Shdr){0, SHT_SYMTAB, 0, symtab_off, symtab.len,
                            (uint32_t)sec_strtab, (uint32_t)first_global,
                            8, 24};
    sh[sec_symtab].name = (uint32_t)n_symtab;
    sh[sec_strtab] = (Shdr){0, SHT_STRTAB, 0, strtab_off, strtab.len,
                            0, 0, 1, 0};
    sh[sec_strtab].name = (uint32_t)n_strtab;
    sh[sec_shstrtab] = (Shdr){0, SHT_STRTAB, 0, shstr_off, shstr.len,
                              0, 0, 1, 0};
    sh[sec_shstrtab].name = (uint32_t)n_shstrtab;

    for (int i = 0; i < shnum; i++)
        put_shdr(&file, &sh[i]);

    /* ELF64 header */
    memset(file.data, 0, 64);
    file.data[0] = 0x7f;
    file.data[1] = 'E';
    file.data[2] = 'L';
    file.data[3] = 'F';
    file.data[4] = 2; /* ELFCLASS64 */
    file.data[5] = 1; /* ELFDATA2LSB */
    file.data[6] = 1; /* EV_CURRENT */
    put_u16_at(&file, 16, 1);       /* ET_REL */
    put_u16_at(&file, 18, 62);      /* EM_X86_64 */
    put_u32_at(&file, 20, 1);       /* EV_CURRENT */
    put_u64_at(&file, 24, 0);       /* e_entry */
    put_u64_at(&file, 32, 0);       /* e_phoff */
    put_u64_at(&file, 40, shoff);   /* e_shoff */
    put_u32_at(&file, 48, 0);       /* e_flags */
    put_u16_at(&file, 52, 64);      /* e_ehsize */
    put_u16_at(&file, 54, 0);       /* e_phentsize */
    put_u16_at(&file, 56, 0);       /* e_phnum */
    put_u16_at(&file, 58, 64);      /* e_shentsize */
    put_u16_at(&file, 60, (unsigned)shnum); /* e_shnum */
    put_u16_at(&file, 62, (unsigned)sec_shstrtab); /* e_shstrndx */

    int ok = write_file(path, file.data, file.len);
    bytes_free(&file);
    bytes_free(&shstr);
    bytes_free(&rela);
    bytes_free(&symtab);
    bytes_free(&strtab);
    xfree(order);
    xfree(elfidx);
    return ok;
}

static uint64_t align_up(uint64_t v, uint64_t align)
{
    return (v + align - 1) & ~(align - 1);
}

int write_flat_binary(const Program *p, const Assembly *a, const char *path)
{
    uint64_t text_off = 0;
    uint64_t ro_off = align_up(p->text.len, 16);
    uint64_t data_off = align_up(ro_off + p->rodata.len, 16);
    uint64_t bss_off = align_up(data_off + p->data.len, 16);
    uint64_t total = bss_off + p->bss_size;

    Bytes image;
    bytes_init(&image);
    bytes_put(&image, p->text.data, p->text.len);
    bytes_pad(&image, 16);
    bytes_put(&image, p->rodata.data, p->rodata.len);
    bytes_pad(&image, 16);
    bytes_put(&image, p->data.data, p->data.len);
    bytes_pad(&image, 16);
    bytes_reserve(&image, (size_t)p->bss_size);
    for (uint64_t i = 0; i < p->bss_size; i++)
        bytes_put8(&image, 0);

    int ok = (image.len == total);
    for (int i = 0; ok && i < a->nrelocs; i++) {
        const Reloc *r = &a->relocs[i];
        int si = sym_find(&p->syms, r->sym);
        if (si < 0) {
            error_line(p->src, r->line, "flat binary cannot resolve symbol '%s'",
                       r->sym);
            ok = 0;
            break;
        }
        const Symbol *s = &p->syms.items[si];
        if ((s->kind != SYM_LABEL && s->kind != SYM_REGION) || !s->defined) {
            error_line(p->src, r->line,
                       "flat binary cannot reference external symbol '%s'",
                       r->sym);
            ok = 0;
            break;
        }
        uint64_t base;
        switch (s->sec) {
        case SEC_TEXT: base = text_off; break;
        case SEC_RODATA: base = ro_off; break;
        case SEC_DATA: base = data_off; break;
        case SEC_BSS: base = bss_off; break;
        default: base = 0; break;
        }
        uint64_t sym_addr = base + s->offset;
        if (r->type == REL_PC32 || r->type == REL_PLT32) {
            int64_t val = (int64_t)sym_addr + r->addend -
                          (int64_t)r->offset;
            if (val < INT32_MIN || val > INT32_MAX) {
                error_line(p->src, r->line,
                           "flat binary relocation for '%s' is out of range",
                           r->sym);
                ok = 0;
                break;
            }
            bytes_patch32(&image, (size_t)r->offset, (uint32_t)(int32_t)val);
        } else if (r->type == REL_64) {
            uint64_t val = sym_addr + (uint64_t)r->addend;
            bytes_patch64(&image, (size_t)r->offset, val);
        } else {
            error_line(p->src, r->line, "unsupported relocation in flat binary");
            ok = 0;
            break;
        }
    }
    if (ok)
        ok = write_file(path, image.data, image.len);
    bytes_free(&image);
    return ok;
}