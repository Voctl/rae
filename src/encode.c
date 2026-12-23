#include "rae.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* ---- registers ---- */

static const RegInfo reg_table[] = {
    {"rax", 0, 8, 0}, {"rcx", 1, 8, 0}, {"rdx", 2, 8, 0}, {"rbx", 3, 8, 0},
    {"rsp", 4, 8, 0}, {"rbp", 5, 8, 0}, {"rsi", 6, 8, 0}, {"rdi", 7, 8, 0},
    {"r8", 8, 8, 0}, {"r9", 9, 8, 0}, {"r10", 10, 8, 0},
    {"r11", 11, 8, 0}, {"r12", 12, 8, 0}, {"r13", 13, 8, 0},
    {"r14", 14, 8, 0}, {"r15", 15, 8, 0},

    {"eax", 0, 4, 0}, {"ecx", 1, 4, 0}, {"edx", 2, 4, 0}, {"ebx", 3, 4, 0},
    {"esp", 4, 4, 0}, {"ebp", 5, 4, 0}, {"esi", 6, 4, 0}, {"edi", 7, 4, 0},
    {"r8d", 8, 4, 0}, {"r9d", 9, 4, 0}, {"r10d", 10, 4, 0},
    {"r11d", 11, 4, 0}, {"r12d", 12, 4, 0}, {"r13d", 13, 4, 0},
    {"r14d", 14, 4, 0}, {"r15d", 15, 4, 0},

    {"ax", 0, 2, 0}, {"cx", 1, 2, 0}, {"dx", 2, 2, 0}, {"bx", 3, 2, 0},
    {"sp", 4, 2, 0}, {"bp", 5, 2, 0}, {"si", 6, 2, 0}, {"di", 7, 2, 0},
    {"r8w", 8, 2, 0}, {"r9w", 9, 2, 0}, {"r10w", 10, 2, 0},
    {"r11w", 11, 2, 0}, {"r12w", 12, 2, 0}, {"r13w", 13, 2, 0},
    {"r14w", 14, 2, 0}, {"r15w", 15, 2, 0},

    {"al", 0, 1, 0}, {"cl", 1, 1, 0}, {"dl", 2, 1, 0}, {"bl", 3, 1, 0},
    {"spl", 4, 1, 1}, {"bpl", 5, 1, 1}, {"sil", 6, 1, 1},
    {"dil", 7, 1, 1}, {"r8b", 8, 1, 0}, {"r9b", 9, 1, 0},
    {"r10b", 10, 1, 0}, {"r11b", 11, 1, 0}, {"r12b", 12, 1, 0},
    {"r13b", 13, 1, 0}, {"r14b", 14, 1, 0}, {"r15b", 15, 1, 0},
    {NULL, 0, 0, 0}
};

const RegInfo *reg_lookup(const char *name, size_t len)
{
    for (int i = 0; reg_table[i].name; i++) {
        if (strlen(reg_table[i].name) == len &&
            memcmp(reg_table[i].name, name, len) == 0)
            return &reg_table[i];
    }
    return NULL;
}

/* ---- mnemonics ---- */

typedef struct {
    const char *name;
    Mnemonic mn;
} MnEntry;

static const MnEntry mn_table[] = {
    {"mov", MN_MOV}, {"movzx", MN_MOVZX}, {"movsx", MN_MOVSX},
    {"lea", MN_LEA}, {"push", MN_PUSH}, {"pop", MN_POP},
    {"add", MN_ADD}, {"adc", MN_ADC}, {"sbb", MN_SBB}, {"sub", MN_SUB}, {"and", MN_AND}, {"or", MN_OR},
    {"xor", MN_XOR}, {"cmp", MN_CMP}, {"test", MN_TEST},
    {"inc", MN_INC}, {"dec", MN_DEC}, {"neg", MN_NEG}, {"not", MN_NOT},
    {"imul", MN_IMUL}, {"mul", MN_MUL}, {"div", MN_DIV}, {"idiv", MN_IDIV},
    {"xchg", MN_XCHG}, {"movsxd", MN_MOVSXD},
    {"shl", MN_SHL}, {"sal", MN_SHL}, {"shr", MN_SHR}, {"sar", MN_SAR},
    {"rol", MN_ROL}, {"ror", MN_ROR}, {"rcl", MN_RCL}, {"rcr", MN_RCR},
    {"jmp", MN_JMP}, {"call", MN_CALL},
    {"je", MN_JE}, {"jz", MN_JE}, {"jne", MN_JNE}, {"jnz", MN_JNE},
    {"jl", MN_JL}, {"jle", MN_JLE}, {"jg", MN_JG}, {"jge", MN_JGE},
    {"jb", MN_JB}, {"jbe", MN_JBE}, {"ja", MN_JA}, {"jae", MN_JAE},
    {"bt", MN_BT}, {"bts", MN_BTS}, {"btr", MN_BTR}, {"btc", MN_BTC},
    {"bsf", MN_BSF}, {"bsr", MN_BSR}, {"bswap", MN_BSWAP},
    {"ret", MN_RET}, {"syscall", MN_SYSCALL}, {"nop", MN_NOP},
    {NULL, MN_NOP}
};

int lookup_mnemonic(const char *name, Mnemonic *out)
{
    for (int i = 0; mn_table[i].name; i++) {
        if (strcmp(mn_table[i].name, name) == 0) {
            *out = mn_table[i].mn;
            return 1;
        }
    }
    return 0;
}

/* ---- encoder state ---- */

typedef struct {
    uint64_t patch[2];
    int npatch;
    int line;
    const char *region;
} TrapSite;

typedef struct {
    Program *p;
    Assembly *a;
    TrapSite *traps;
    int ntraps;
    int traps_cap;
} Enc;

static void eerr(Enc *e, int line, const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    error_line(e->p->src, line, "%s", buf);
}

static void add_reloc(Enc *e, RelType type, uint64_t off, const char *sym,
                      int64_t addend, int line)
{
    Assembly *a = e->a;
    if (a->nrelocs == a->relocs_cap) {
        a->relocs_cap = a->relocs_cap ? a->relocs_cap * 2 : 16;
        a->relocs = xrealloc(a->relocs,
                             (size_t)a->relocs_cap * sizeof(Reloc));
    }
    Reloc *r = &a->relocs[a->nrelocs++];
    r->type = type;
    r->offset = off;
    r->sym = sym;
    r->addend = addend;
    r->file = e->p->input_path;
    r->line = line;
}

static void add_fixup(Enc *e, RelType type, uint64_t off, const char *sym,
                      int64_t addend, int line, int unsafe, int is_branch,
                      int is_call, int conditional)
{
    Assembly *a = e->a;
    if (a->nfixups == a->fixups_cap) {
        a->fixups_cap = a->fixups_cap ? a->fixups_cap * 2 : 16;
        a->fixups = xrealloc(a->fixups,
                             (size_t)a->fixups_cap * sizeof(Fixup));
    }
    Fixup *f = &a->fixups[a->nfixups++];
    f->type = type;
    f->offset = off;
    f->sym = sym;
    f->addend = addend;
    f->line = line;
    f->unsafe = unsafe;
    f->is_branch = is_branch;
    f->is_call = is_call;
    f->conditional = conditional;
}

static int new_trap(Enc *e, int line, const char *region)
{
    if (e->ntraps == e->traps_cap) {
        e->traps_cap = e->traps_cap ? e->traps_cap * 2 : 8;
        e->traps = xrealloc(e->traps,
                            (size_t)e->traps_cap * sizeof(TrapSite));
    }
    int i = e->ntraps++;
    e->traps[i].npatch = 0;
    e->traps[i].line = line;
    e->traps[i].region = region;
    return i;
}

/* ---- low-level encoding helpers ---- */

static Bytes *outb(Enc *e)
{
    return &e->p->text;
}

static void put8(Enc *e, unsigned v)
{
    bytes_put8(outb(e), v);
}

static void put32(Enc *e, uint32_t v)
{
    bytes_put32(outb(e), v);
}

static void put64(Enc *e, uint64_t v)
{
    bytes_put64(outb(e), v);
}

static void put_rex_bits(Enc *e, int w, int r, int x, int b, int force)
{
    if (!w && !r && !x && !b && !force)
        return;
    put8(e, 0x40u | ((unsigned)w << 3) | ((unsigned)r << 2) |
            ((unsigned)x << 1) | (unsigned)b);
}

static void put_prefix_width(Enc *e, int width)
{
    if (width == 2)
        put8(e, 0x66);
}

static void emit_push_reg(Enc *e, int code)
{
    if (code >= 8)
        put8(e, 0x41);
    put8(e, 0x50 + (unsigned)(code & 7));
}

static void emit_pop_reg(Enc *e, int code)
{
    if (code >= 8)
        put8(e, 0x41);
    put8(e, 0x58 + (unsigned)(code & 7));
}

/* Memory plans describe how a memory operand is encoded and checked. */
typedef struct {
    int has_sym;
    int dynamic;
    const Symbol *region;
    int width;
    int64_t disp;
    int64_t lo;
    int64_t hi;
    int scale;
    int scratch;
} MemPlan;

static void emit_modrm_mem(Enc *e, int regfield, int base, int has_index,
                           int index, int scale, int64_t disp)
{
    int mod;
    int dsize;
    if (disp == 0 && (base & 7) != 5) {
        mod = 0;
        dsize = 0;
    } else if (disp >= -128 && disp <= 127) {
        mod = 1;
        dsize = 1;
    } else {
        mod = 2;
        dsize = 4;
    }
    int need_sib = has_index || (base & 7) == 4;
    int rm = need_sib ? 4 : (base & 7);
    put8(e, (unsigned)((mod << 6) | ((regfield & 7) << 3) | rm));
    if (need_sib) {
        int scale_bits = 0;
        if (scale == 2) scale_bits = 1;
        else if (scale == 4) scale_bits = 2;
        else if (scale == 8) scale_bits = 3;
        int idx_field = has_index ? (index & 7) : 4;
        put8(e, (unsigned)((scale_bits << 6) | (idx_field << 3) | (base & 7)));
    }
    if (dsize == 1)
        put8(e, (unsigned)(disp & 0xff));
    else if (dsize == 4)
        put32(e, (uint32_t)(int32_t)disp);
}

static void emit_mem_operand(Enc *e, int regfield, const Operand *m,
                             MemPlan *mp, int line)
{
    if (mp->has_sym && !mp->dynamic) {
        /* RIP-relative: relocation resolves region + disp - 4. */
        put8(e, (unsigned)(((regfield & 7) << 3) | 5));
        uint64_t off = outb(e)->len;
        put32(e, 0);
        add_reloc(e, REL_PC32, off, m->sym, mp->disp - 4, line);
        return;
    }
    if (mp->has_sym) {
        emit_modrm_mem(e, regfield, mp->scratch, m->mem_has_index,
                       m->mem_has_index ? m->mem_index.reg->code : 0,
                       m->mem_has_index ? m->mem_scale : 1, mp->disp);
    } else {
        emit_modrm_mem(e, regfield, m->mem_base.reg->code, m->mem_has_index,
                       m->mem_has_index ? m->mem_index.reg->code : 0,
                       m->mem_has_index ? m->mem_scale : 1, mp->disp);
    }
}

static void emit_rex_rm(Enc *e, int width_bit, int regcode,
                        const Operand *rm, const MemPlan *mp, int force)
{
    int r = (regcode >> 3) & 1;
    int x = 0, b = 0;
    if (rm->kind == OP_REG) {
        b = (rm->reg.reg->code >> 3) & 1;
    } else if (rm->kind == OP_MEM) {
        if (mp->has_sym && !mp->dynamic) {
            x = 0;
            b = 0;
        } else if (mp->has_sym) {
            b = (mp->scratch >> 3) & 1;
            if (rm->mem_has_index)
                x = (rm->mem_index.reg->code >> 3) & 1;
        } else {
            b = (rm->mem_base.reg->code >> 3) & 1;
            if (rm->mem_has_index)
                x = (rm->mem_index.reg->code >> 3) & 1;
        }
    }
    put_rex_bits(e, width_bit, r, x, b, force);
}

static void emit_rm_operand(Enc *e, int regfield, const Operand *rm,
                            MemPlan *mp, int line)
{
    if (rm->kind == OP_REG) {
        put8(e, (unsigned)(0xC0 | ((regfield & 7) << 3) |
                           (rm->reg.reg->code & 7)));
    } else {
        emit_mem_operand(e, regfield, rm, mp, line);
    }
}

static int op_reg_force(const Operand *op)
{
    return op->kind == OP_REG && op->reg.reg->width == 1 &&
           op->reg.reg->need_rex;
}

static int imm_fits(uint64_t v, int width)
{
    int64_t s = (int64_t)v;
    switch (width) {
    case 1: return s >= -128 && s <= 255;
    case 2: return s >= -32768 && s <= 65535;
    case 4: return s >= INT32_MIN && s <= (int64_t)0xffffffffLL;
    case 8: return 1;
    default: return 0;
    }
}

static int imm_fits_alu(uint64_t v, int width)
{
    if (width == 8) {
        int64_t s = (int64_t)v;
        return s >= INT32_MIN && s <= INT32_MAX;
    }
    return imm_fits(v, width);
}

static void emit_imm(Enc *e, uint64_t v, int width)
{
    switch (width) {
    case 1: put8(e, (unsigned)v); break;
    case 2: bytes_put16(outb(e), (unsigned)v); break;
    case 4: put32(e, (uint32_t)v); break;
    case 8: put64(e, v); break;
    }
}

/* ---- memory safety analysis and instrumentation ---- */

static int plan_memory(Enc *e, const Instr *ins, const Operand *m, int width,
                       int write, int is_lea, MemPlan *mp)
{
    memset(mp, 0, sizeof(*mp));
    mp->scratch = -1;
    mp->disp = m->mem_disp;
    mp->width = width;

    if (m->mem_has_sym && m->mem_has_base) {
        eerr(e, ins->line, "memory operand has both a region and a base register");
        return 0;
    }
    if (m->mem_has_sym) {
        int idx = sym_find(&e->p->syms, m->sym);
        if (idx < 0) {
            eerr(e, ins->line, "unknown symbol '%s' in memory operand", m->sym);
            return 0;
        }
        Symbol *s = &e->p->syms.items[idx];
        if (s->kind != SYM_REGION) {
            eerr(e, ins->line,
                 "memory base '%s' is not a region; register-based addressing requires unsafe",
                 m->sym);
            return 0;
        }
        mp->has_sym = 1;
        mp->region = s;
        if (is_lea) {
            if (!ins->unsafe && !s->is_stack) {
                eerr(e, ins->line, "lea requires unsafe");
                return 0;
            }
            if (m->mem_has_index) {
                eerr(e, ins->line,
                     "lea with a region and an index register is not supported");
                return 0;
            }
            if (mp->disp < 0 || (uint64_t)mp->disp > s->size) {
                eerr(e, ins->line,
                     "address offset %lld out of bounds for region '%s' of size %llu",
                     (long long)mp->disp, s->name,
                     (unsigned long long)s->size);
                return 0;
            }
            mp->dynamic = 0;
            return 1;
        }
        if (write && s->perm != PERM_RW) {
            eerr(e, ins->line,
                 "write to read-only region '%s'", s->name);
            return 0;
        }
        if (width <= 0 || width > 8) {
            eerr(e, ins->line, "invalid memory access width");
            return 0;
        }
        if (m->mem_has_index) {
            mp->dynamic = 1;
            int scale = m->mem_scale;
            if (scale != 1 && scale != 2 && scale != 4 && scale != 8) {
                eerr(e, ins->line, "invalid index scale %d", scale);
                return 0;
            }
            mp->scale = scale;
            int64_t d = mp->disp;
            if (d < INT32_MIN || d > INT32_MAX) {
                eerr(e, ins->line,
                     "displacement %lld does not fit in 32 bits",
                     (long long)d);
                return 0;
            }
            int64_t len = (int64_t)s->size;
            int64_t w = width;
            if (len < w) {
                eerr(e, ins->line,
                     "access width %d cannot fit in region '%s' of size %lld",
                     width, s->name, (long long)len);
                return 0;
            }
            int64_t hi_num = len - w - d;
            if (hi_num < 0) {
                eerr(e, ins->line,
                     "memory access can never be in bounds for region '%s' (offset %lld, width %d, size %lld)",
                     s->name, (long long)d, width, (long long)len);
                return 0;
            }
            int64_t lo = 0;
            if (d < 0)
                lo = ((-d) + scale - 1) / scale;
            int64_t hi = hi_num / scale;
            if (lo > hi) {
                eerr(e, ins->line,
                     "memory access can never be in bounds for region '%s' (offset %lld, width %d, size %lld)",
                     s->name, (long long)d, width, (long long)len);
                return 0;
            }
            if (lo > INT32_MAX || hi - lo > INT32_MAX) {
                eerr(e, ins->line,
                     "bounds for region '%s' are too large for a runtime check (offset %lld)",
                     s->name, (long long)d);
                return 0;
            }
            mp->lo = lo;
            mp->hi = hi;
            return 1;
        }
        mp->dynamic = 0;
        int64_t d = mp->disp;
        if (d < 0 || (uint64_t)d + (uint64_t)width > s->size) {
            eerr(e, ins->line,
                 "memory access out of bounds for region '%s': offset %lld width %d, region size %llu",
                 s->name, (long long)d, width, (unsigned long long)s->size);
            return 0;
        }
        return 1;
    }
    if (m->mem_has_base) {
        if (is_lea) {
            if (!ins->unsafe) {
                eerr(e, ins->line, "lea requires unsafe");
                return 0;
            }
        } else if (!ins->unsafe) {
            eerr(e, ins->line,
                 "register-based memory operand requires unsafe");
            return 0;
        }
        if (mp->disp < INT32_MIN || mp->disp > INT32_MAX) {
            eerr(e, ins->line, "displacement %lld does not fit in 32 bits",
                 (long long)mp->disp);
            return 0;
        }
        return 1;
    }
    eerr(e, ins->line, "invalid memory operand");
    return 0;
}

static int choose_scratch(Enc *e, const Instr *ins, int line)
{
    int used[16];
    memset(used, 0, sizeof(used));
    for (int i = 0; i < ins->nops; i++) {
        const Operand *op = &ins->ops[i];
        if (op->kind == OP_REG)
            used[op->reg.reg->code] = 1;
        if (op->kind == OP_MEM) {
            if (op->mem_has_base)
                used[op->mem_base.reg->code] = 1;
            if (op->mem_has_index)
                used[op->mem_index.reg->code] = 1;
        }
    }
    static const int cand[] = {10, 11, 9, 8, 0, 1, 2, 3, 6, 7};
    for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++) {
        if (!used[cand[i]])
            return cand[i];
    }
    eerr(e, line, "no scratch register available for bounds check");
    return -1;
}

static void emit_trap_jump(Enc *e, int site, unsigned opcode)
{
    put8(e, 0x0F);
    put8(e, opcode);
    uint64_t off = outb(e)->len;
    put32(e, 0);
    TrapSite *ts = &e->traps[site];
    ts->patch[ts->npatch++] = off;
}

static int begin_mem(Enc *e, const Instr *ins, const Operand *m, int width,
                     int write, int is_lea, MemPlan *mp)
{
    if (!plan_memory(e, ins, m, width, write, is_lea, mp))
        return 0;
    if (!mp->dynamic)
        return 1;

    int scratch = choose_scratch(e, ins, ins->line);
    if (scratch < 0)
        return 0;
    for (int i = 0; i < ins->nops; i++) {
        const Operand *op = &ins->ops[i];
        if ((op->kind == OP_REG && op->reg.reg->code == 4) ||
            (op->kind == OP_MEM && op->mem_has_base &&
             op->mem_base.reg->code == 4)) {
            eerr(e, ins->line,
                 "rsp cannot be referenced by an instruction with a dynamic bounds check");
            return 0;
        }
    }
    mp->scratch = scratch;

    int idx = m->mem_index.reg->code;
    int site = new_trap(e, ins->line, mp->region->name);
    uint64_t span = (uint64_t)(mp->hi - mp->lo);

    /*
     * Save the scratch register below the saved flags so that flags can be
     * restored before the actual instruction (which may set flags itself).
     */
    emit_push_reg(e, scratch);
    put8(e, 0x9C); /* pushfq */

    /* scratch = index; the index is an unsigned 64-bit value. */
    put_rex_bits(e, 1, (scratch >> 3) & 1, 0, (idx >> 3) & 1, 0);
    put8(e, 0x8B); /* mov scratch, index */
    put8(e, (unsigned)(0xC0 | ((scratch & 7) << 3) | (idx & 7)));

    /*
     * Checking (index - lo) <= (hi - lo) with one unsigned compare rejects
     * both index < lo (wraps to a huge value) and index > hi, and keeps the
     * immediate within a non-negative signed 32-bit value.
     */
    if (mp->lo > 0) {
        put_rex_bits(e, 1, 0, 0, (scratch >> 3) & 1, 0);
        put8(e, 0x81); /* sub scratch, imm32 */
        put8(e, (unsigned)(0xC0 | (5 << 3) | (scratch & 7)));
        put32(e, (uint32_t)mp->lo);
    }
    put_rex_bits(e, 1, 0, 0, (scratch >> 3) & 1, 0);
    put8(e, 0x81); /* cmp scratch, span */
    put8(e, (unsigned)(0xC0 | (7 << 3) | (scratch & 7)));
    put32(e, (uint32_t)span);
    emit_trap_jump(e, site, 0x87); /* ja trap */

    put8(e, 0x9D); /* popfq */

    /* Form the region base address; the old scratch value stays on stack. */
    put_rex_bits(e, 1, (scratch >> 3) & 1, 0, 0, 0);
    put8(e, 0x8D); /* lea scratch, [rip + region] */
    put8(e, (unsigned)(((scratch & 7) << 3) | 5));
    uint64_t off = outb(e)->len;
    put32(e, 0);
    add_reloc(e, REL_PC32, off, mp->region->name, -4, ins->line);
    return 1;
}

static void end_mem(Enc *e, const MemPlan *mp)
{
    if (mp->dynamic)
        emit_pop_reg(e, mp->scratch);
}

/*
 * RIP-relative displacements are relative to the end of the whole
 * instruction. When an immediate follows the displacement field, the
 * relocation on that field needs a larger negative addend.
 */
static void adjust_trailing_imm_reloc(Enc *e, const MemPlan *mp, int nbytes)
{
    if (!mp->has_sym || mp->dynamic || nbytes <= 0 || e->a->nrelocs <= 0)
        return;
    e->a->relocs[e->a->nrelocs - 1].addend -= nbytes;
}

/* ---- instruction encoders ---- */

static int need_nops(Enc *e, const Instr *ins, int n)
{
    if (ins->nops != n) {
        eerr(e, ins->line, "instruction takes %d operand%s, found %d", n,
             n == 1 ? "" : "s", ins->nops);
        return 0;
    }
    return 1;
}

static int mem_matches(Enc *e, const Operand *m, int width, int line)
{
    if (m->mem_size != 0 && m->mem_size != width) {
        eerr(e, line, "memory operand size is %d byte%s but register width is %d",
             m->mem_size, m->mem_size == 1 ? "" : "s", width);
        return 0;
    }
    return 1;
}

static void emit_mov_reg_imm(Enc *e, int code, int width, uint64_t v)
{
    put_prefix_width(e, width);
    int force = width == 1 && code >= 4 && code <= 7;
    put_rex_bits(e, width == 8, 0, 0, (code >> 3) & 1, force);
    put8(e, (unsigned)((width == 1 ? 0xB0 : 0xB8) + (code & 7)));
    emit_imm(e, v, width);
}

static void encode_mov(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];

    if (d->kind == OP_REG) {
        int w = d->reg.reg->width;
        int dcode = d->reg.reg->code;
        if (s->kind == OP_REG) {
            if (s->reg.reg->width != w) {
                eerr(e, ins->line, "mov operand widths differ (%d and %d bytes)",
                     w, s->reg.reg->width);
                return;
            }
            int scode = s->reg.reg->code;
            put_prefix_width(e, w);
            int force = op_reg_force(d) || op_reg_force(s);
            emit_rex_rm(e, w == 8, dcode, s, NULL, force);
            put8(e, w == 1 ? 0x8A : 0x8B);
            put8(e, (unsigned)(0xC0 | ((dcode & 7) << 3) | (scode & 7)));
            return;
        }
        if (s->kind == OP_MEM) {
            if (!mem_matches(e, s, w, ins->line))
                return;
            MemPlan mp;
            if (!begin_mem(e, ins, s, w, 0, 0, &mp))
                return;
            put_prefix_width(e, w);
            emit_rex_rm(e, w == 8, dcode, s, &mp, op_reg_force(d));
            put8(e, w == 1 ? 0x8A : 0x8B);
            emit_rm_operand(e, dcode, s, &mp, ins->line);
            end_mem(e, &mp);
            return;
        }
        if (s->kind == OP_IMM) {
            if (!imm_fits(s->imm, w)) {
                eerr(e, ins->line,
                     "immediate %llu does not fit in a %d-byte register",
                     (unsigned long long)s->imm, w);
                return;
            }
            emit_mov_reg_imm(e, dcode, w, s->imm);
            return;
        }
        if (s->kind == OP_SYM) {
            if (w != 8) {
                eerr(e, ins->line,
                     "symbol address can only be loaded into a 64-bit register");
                return;
            }
            if (!ins->unsafe) {
                eerr(e, ins->line,
                     "loading address of '%s' requires unsafe", s->sym);
                return;
            }
            put_rex_bits(e, 1, 0, 0, (dcode >> 3) & 1, 0);
            put8(e, (unsigned)(0xB8 + (dcode & 7)));
            uint64_t off = outb(e)->len;
            put64(e, 0);
            add_fixup(e, REL_64, off, s->sym, 0, ins->line, ins->unsafe, 0, 0, 0);
            return;
        }
        eerr(e, ins->line, "invalid source operand for mov");
        return;
    }

    if (d->kind == OP_MEM) {
        if (s->kind == OP_REG) {
            int w = s->reg.reg->width;
            int scode = s->reg.reg->code;
            if (!mem_matches(e, d, w, ins->line))
                return;
            MemPlan mp;
            if (!begin_mem(e, ins, d, w, 1, 0, &mp))
                return;
            put_prefix_width(e, w);
            emit_rex_rm(e, w == 8, scode, d, &mp, op_reg_force(s));
            put8(e, w == 1 ? 0x88 : 0x89);
            emit_rm_operand(e, scode, d, &mp, ins->line);
            end_mem(e, &mp);
            return;
        }
        if (s->kind == OP_IMM) {
            if (d->mem_size == 0) {
                eerr(e, ins->line,
                     "memory destination for immediate mov requires an explicit size (byte, word, dword or qword)");
                return;
            }
            int w = d->mem_size;
            int ok;
            if (w == 8) {
                int64_t sv = (int64_t)s->imm;
                ok = sv >= INT32_MIN && sv <= INT32_MAX;
            } else {
                ok = imm_fits(s->imm, w);
            }
            if (!ok) {
                eerr(e, ins->line,
                     "immediate %llu does not fit in a %d-byte memory store",
                     (unsigned long long)s->imm, w);
                return;
            }
            MemPlan mp;
            if (!begin_mem(e, ins, d, w, 1, 0, &mp))
                return;
            put_prefix_width(e, w);
            emit_rex_rm(e, w == 8, 0, d, &mp, 0);
            put8(e, w == 1 ? 0xC6 : 0xC7);
            emit_rm_operand(e, 0, d, &mp, ins->line);
            int isz = w == 8 ? 4 : w;
            emit_imm(e, s->imm, isz);
            adjust_trailing_imm_reloc(e, &mp, isz);
            end_mem(e, &mp);
            return;
        }
        if (s->kind == OP_SYM)
            eerr(e, ins->line, "cannot store a symbol address into memory");
        else
            eerr(e, ins->line, "invalid source operand for mov");
        return;
    }
    eerr(e, ins->line, "invalid destination operand for mov");
}

typedef struct {
    int rm8, reg8, rmw, regw, digit;
} AluInfo;

static int alu_info(Mnemonic mn, AluInfo *ai)
{
    switch (mn) {
    case MN_ADD: *ai = (AluInfo){0x00, 0x02, 0x01, 0x03, 0}; return 1;
    case MN_OR:  *ai = (AluInfo){0x08, 0x0A, 0x09, 0x0B, 1}; return 1;
    case MN_AND: *ai = (AluInfo){0x20, 0x22, 0x21, 0x23, 4}; return 1;
    case MN_ADC: *ai = (AluInfo){0x10, 0x12, 0x11, 0x13, 2}; return 1;
    case MN_SBB: *ai = (AluInfo){0x18, 0x1A, 0x19, 0x1B, 3}; return 1;
    case MN_SUB: *ai = (AluInfo){0x28, 0x2A, 0x29, 0x2B, 5}; return 1;
    case MN_XOR: *ai = (AluInfo){0x30, 0x32, 0x31, 0x33, 6}; return 1;
    case MN_CMP: *ai = (AluInfo){0x38, 0x3A, 0x39, 0x3B, 7}; return 1;
    default: return 0;
    }
}

static void encode_alu(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    AluInfo ai;
    alu_info(ins->mn, &ai);
    int is_cmp = ins->mn == MN_CMP;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];

    if (d->kind == OP_MEM && s->kind == OP_MEM) {
        eerr(e, ins->line, "instruction cannot have two memory operands");
        return;
    }
    if (d->kind == OP_REG && s->kind == OP_REG) {
        int w = d->reg.reg->width;
        if (s->reg.reg->width != w) {
            eerr(e, ins->line, "operand widths differ (%d and %d bytes)", w,
                 s->reg.reg->width);
            return;
        }
        int dcode = d->reg.reg->code, scode = s->reg.reg->code;
        put_prefix_width(e, w);
        int force = op_reg_force(d) || op_reg_force(s);
        emit_rex_rm(e, w == 8, scode, d, NULL, force);
        put8(e, (unsigned)(w == 1 ? ai.rm8 : ai.rmw));
        put8(e, (unsigned)(0xC0 | ((scode & 7) << 3) | (dcode & 7)));
        return;
    }
    if (d->kind == OP_MEM && s->kind == OP_REG) {
        int w = s->reg.reg->width;
        int scode = s->reg.reg->code;
        if (!mem_matches(e, d, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, d, w, !is_cmp, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, scode, d, &mp, op_reg_force(s));
        put8(e, (unsigned)(w == 1 ? ai.rm8 : ai.rmw));
        emit_rm_operand(e, scode, d, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    if (d->kind == OP_REG && s->kind == OP_MEM) {
        int w = d->reg.reg->width;
        int dcode = d->reg.reg->code;
        if (!mem_matches(e, s, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, s, w, 0, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, dcode, s, &mp, op_reg_force(d));
        put8(e, (unsigned)(w == 1 ? ai.reg8 : ai.regw));
        emit_rm_operand(e, dcode, s, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    if (s->kind == OP_IMM) {
        int w;
        if (d->kind == OP_REG) {
            w = d->reg.reg->width;
        } else if (d->kind == OP_MEM) {
            if (d->mem_size == 0) {
                eerr(e, ins->line,
                     "memory operand with immediate requires an explicit size (byte, word, dword or qword)");
                return;
            }
            w = d->mem_size;
        } else {
            eerr(e, ins->line, "invalid destination operand");
            return;
        }
        if (!imm_fits_alu(s->imm, w)) {
            if (w == 8)
                eerr(e, ins->line,
                     "immediate %llu does not fit in a sign-extended 32-bit field",
                     (unsigned long long)s->imm);
            else
                eerr(e, ins->line,
                     "immediate %llu does not fit in a %d-byte operand",
                     (unsigned long long)s->imm, w);
            return;
        }
        MemPlan mp;
        int has_plan = 0;
        if (d->kind == OP_MEM) {
            if (!begin_mem(e, ins, d, w, !is_cmp, 0, &mp))
                return;
            has_plan = 1;
        }
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, ai.digit, d, has_plan ? &mp : NULL,
                    d->kind == OP_REG ? op_reg_force(d) : 0);
        put8(e, w == 1 ? 0x80 : 0x81);
        emit_rm_operand(e, ai.digit, d, has_plan ? &mp : NULL, ins->line);
        if (w == 1)
            put8(e, (unsigned)s->imm);
        else if (w == 2)
            bytes_put16(outb(e), (unsigned)s->imm);
        else
            put32(e, (uint32_t)s->imm);
        if (has_plan) {
            adjust_trailing_imm_reloc(e, &mp, w == 1 ? 1 : (w == 2 ? 2 : 4));
            end_mem(e, &mp);
        }
        return;
    }
    if (s->kind == OP_SYM) {
        eerr(e, ins->line,
             "symbol '%s' cannot be used as an arithmetic immediate", s->sym);
        return;
    }
    eerr(e, ins->line, "invalid operands");
}

static void encode_test(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];

    if (d->kind == OP_MEM && s->kind == OP_MEM) {
        eerr(e, ins->line, "instruction cannot have two memory operands");
        return;
    }
    if (d->kind == OP_REG && s->kind == OP_REG) {
        int w = d->reg.reg->width;
        if (s->reg.reg->width != w) {
            eerr(e, ins->line, "test operand widths differ");
            return;
        }
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, s->reg.reg->code, d, NULL,
                    op_reg_force(d) || op_reg_force(s));
        put8(e, w == 1 ? 0x84 : 0x85);
        put8(e, (unsigned)(0xC0 | ((s->reg.reg->code & 7) << 3) |
                           (d->reg.reg->code & 7)));
        return;
    }
    if (d->kind == OP_REG && s->kind == OP_MEM) {
        int w = d->reg.reg->width;
        if (!mem_matches(e, s, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, s, w, 0, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, d->reg.reg->code, s, &mp,
                    op_reg_force(d));
        put8(e, w == 1 ? 0x84 : 0x85);
        emit_rm_operand(e, d->reg.reg->code, s, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    if (d->kind == OP_MEM && s->kind == OP_REG) {
        int w = s->reg.reg->width;
        if (!mem_matches(e, d, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, d, w, 0, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, s->reg.reg->code, d, &mp,
                    op_reg_force(s));
        put8(e, w == 1 ? 0x84 : 0x85);
        emit_rm_operand(e, s->reg.reg->code, d, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    if (s->kind == OP_IMM) {
        int w;
        if (d->kind == OP_REG) {
            w = d->reg.reg->width;
        } else if (d->kind == OP_MEM) {
            if (d->mem_size == 0) {
                eerr(e, ins->line,
                     "test with immediate and memory requires an explicit memory size");
                return;
            }
            w = d->mem_size;
        } else {
            eerr(e, ins->line, "invalid operands to test");
            return;
        }
        if (!imm_fits_alu(s->imm, w)) {
            eerr(e, ins->line, "immediate %llu does not fit in test operand",
                 (unsigned long long)s->imm);
            return;
        }
        MemPlan mp;
        int has_plan = 0;
        if (d->kind == OP_MEM) {
            if (!begin_mem(e, ins, d, w, 0, 0, &mp))
                return;
            has_plan = 1;
        }
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, 0, d, has_plan ? &mp : NULL,
                    d->kind == OP_REG ? op_reg_force(d) : 0);
        put8(e, w == 1 ? 0xF6 : 0xF7);
        emit_rm_operand(e, 0, d, has_plan ? &mp : NULL, ins->line);
        if (w == 1)
            put8(e, (unsigned)s->imm);
        else if (w == 2)
            bytes_put16(outb(e), (unsigned)s->imm);
        else
            put32(e, (uint32_t)s->imm);
        if (has_plan) {
            adjust_trailing_imm_reloc(e, &mp, w == 1 ? 1 : (w == 2 ? 2 : 4));
            end_mem(e, &mp);
        }
        return;
    }
    if (s->kind == OP_SYM)
        eerr(e, ins->line, "symbol '%s' cannot be used with test", s->sym);
    else
        eerr(e, ins->line, "invalid operands to test");
}

static void encode_unary(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 1))
        return;
    const Operand *d = &ins->ops[0];
    int w;
    if (d->kind == OP_REG) {
        w = d->reg.reg->width;
    } else if (d->kind == OP_MEM) {
        if (d->mem_size == 0) {
            eerr(e, ins->line,
                 "memory operand requires an explicit size (byte, word, dword or qword)");
            return;
        }
        w = d->mem_size;
    } else {
        eerr(e, ins->line, "invalid operand");
        return;
    }
    int digit, op8, opw;
    switch (ins->mn) {
    case MN_INC: digit = 0; op8 = 0xFE; opw = 0xFF; break;
    case MN_DEC: digit = 1; op8 = 0xFE; opw = 0xFF; break;
    case MN_NOT: digit = 2; op8 = 0xF6; opw = 0xF7; break;
    default:     digit = 3; op8 = 0xF6; opw = 0xF7; break;
    }
    MemPlan mp;
    int has_plan = 0;
    if (d->kind == OP_MEM) {
        if (!begin_mem(e, ins, d, w, 1, 0, &mp))
            return;
        has_plan = 1;
    }
    put_prefix_width(e, w);
    emit_rex_rm(e, w == 8, digit, d, has_plan ? &mp : NULL,
                d->kind == OP_REG ? op_reg_force(d) : 0);
    put8(e, (unsigned)(w == 1 ? op8 : opw));
    emit_rm_operand(e, digit, d, has_plan ? &mp : NULL, ins->line);
    if (has_plan)
        end_mem(e, &mp);
}

static void encode_imul(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG || (d->reg.reg->width != 2 &&
                               d->reg.reg->width != 4 &&
                               d->reg.reg->width != 8)) {
        eerr(e, ins->line,
             "two-operand imul destination must be a 16, 32 or 64-bit register");
        return;
    }
    int w = d->reg.reg->width;
    if (s->kind == OP_REG) {
        if (s->reg.reg->width != w) {
            eerr(e, ins->line, "imul operand widths differ");
            return;
        }
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, d->reg.reg->code, s, NULL, 0);
        put8(e, 0x0F);
        put8(e, 0xAF);
        put8(e, (unsigned)(0xC0 | ((d->reg.reg->code & 7) << 3) |
                           (s->reg.reg->code & 7)));
        return;
    }
    if (s->kind == OP_MEM) {
        if (!mem_matches(e, s, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, s, w, 0, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, d->reg.reg->code, s, &mp, 0);
        put8(e, 0x0F);
        put8(e, 0xAF);
        emit_rm_operand(e, d->reg.reg->code, s, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    eerr(e, ins->line, "invalid operands to imul");
}

static void encode_movx(Enc *e, const Instr *ins, int sign_extend)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG || (d->reg.reg->width != 4 &&
                               d->reg.reg->width != 8)) {
        eerr(e, ins->line,
             "destination of %s must be a 32 or 64-bit register",
             sign_extend ? "movsx" : "movzx");
        return;
    }
    int sw;
    if (s->kind == OP_REG) {
        sw = s->reg.reg->width;
        if (sw != 1 && sw != 2) {
            eerr(e, ins->line,
                 "source of %s must be a byte or word register",
                 sign_extend ? "movsx" : "movzx");
            return;
        }
    } else if (s->kind == OP_MEM) {
        if (s->mem_size == 0) {
            eerr(e, ins->line,
                 "memory source of %s requires a byte or word size prefix",
                 sign_extend ? "movsx" : "movzx");
            return;
        }
        sw = s->mem_size;
        if (sw != 1 && sw != 2) {
            eerr(e, ins->line,
                 "source of %s must be a byte or word",
                 sign_extend ? "movsx" : "movzx");
            return;
        }
    } else {
        eerr(e, ins->line, "invalid source operand for %s",
             sign_extend ? "movsx" : "movzx");
        return;
    }
    MemPlan mp;
    int has_plan = 0;
    if (s->kind == OP_MEM) {
        if (!begin_mem(e, ins, s, sw, 0, 0, &mp))
            return;
        has_plan = 1;
    }
    int dcode = d->reg.reg->code;
    int force = (s->kind == OP_REG && sw == 1 && s->reg.reg->need_rex);
    emit_rex_rm(e, d->reg.reg->width == 8, dcode, s, has_plan ? &mp : NULL,
                force);
    put8(e, 0x0F);
    if (sw == 1)
        put8(e, sign_extend ? 0xBE : 0xB6);
    else
        put8(e, sign_extend ? 0xBF : 0xB7);
    emit_rm_operand(e, dcode, s, has_plan ? &mp : NULL, ins->line);
    if (has_plan)
        end_mem(e, &mp);
}

static void encode_lea(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG || (d->reg.reg->width != 4 &&
                               d->reg.reg->width != 8)) {
        eerr(e, ins->line, "lea destination must be a 32 or 64-bit register");
        return;
    }
    if (s->kind != OP_MEM) {
        eerr(e, ins->line, "lea requires a memory operand");
        return;
    }
    if (s->mem_size != 0) {
        eerr(e, ins->line, "lea memory operand does not take a size prefix");
        return;
    }
    MemPlan mp;
    if (!begin_mem(e, ins, s, 0, 0, 1, &mp))
        return;
    int dcode = d->reg.reg->code;
    emit_rex_rm(e, d->reg.reg->width == 8, dcode, s, &mp, 0);
    put8(e, 0x8D);
    emit_rm_operand(e, dcode, s, &mp, ins->line);
    end_mem(e, &mp);
}

/* ---- bounded stack enforcement ---- */

typedef struct {
    int base;   /* scratch register holding the stack base address */
    int end;    /* scratch register holding base + size */
    int tmp;    /* scratch register for the access slot */
} StackScratch;

/* Find three scratch registers that do not overlap the instruction operands
 * and are not rsp or rbp (frame pointers are meaningful). */
static int pick_stack_regs(const Instr *ins, int regs[3])
{
    int used[16];
    memset(used, 0, sizeof(used));
    for (int i = 0; i < ins->nops; i++) {
        const Operand *op = &ins->ops[i];
        if (op->kind == OP_REG)
            used[op->reg.reg->code] = 1;
        if (op->kind == OP_MEM) {
            if (op->mem_has_base)
                used[op->mem_base.reg->code] = 1;
            if (op->mem_has_index)
                used[op->mem_index.reg->code] = 1;
        }
    }
    static const int cand[] = {10, 11, 12, 13, 14, 15, 8, 9, 6, 7, 0, 1, 2, 3};
    int n = 0;
    for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]) && n < 3; i++) {
        int r = cand[i];
        if (r == 4 || r == 5 || used[r])
            continue;
        regs[n++] = r;
    }
    return n == 3 ? 3 : 0;
}

static int stack_symbol(Enc *e, const Instr *ins, Symbol **out)
{
    if (ins->unsafe)
        return 1;
    Program *p = e->p;
    if (p->stack_count == 0) {
        eerr(e, ins->line,
             "safe stack operation requires a 'stack NAME : SIZE' declaration (or unsafe)");
        return 0;
    }
    int idx = sym_find(&p->syms, p->stack_name);
    if (idx < 0) {
        eerr(e, ins->line, "declared stack '%s' is not defined", p->stack_name);
        return 0;
    }
    Symbol *st = &p->syms.items[idx];
    if (!st->is_stack) {
        eerr(e, ins->line, "'%s' is not a stack region", p->stack_name);
        return 0;
    }
    *out = st;
    return 1;
}

/* Emit a bounds check for the 8-byte slot at rsp_orig + slot_delta, where
 * rsp_orig is the stack pointer as it will be when the real instruction
 * executes.  Three scratch registers and flags are saved on the stack (32
 * bytes) and restored before the real instruction runs.  The room check
 * guarantees those temporary pushes stay inside the declared bounds, and the
 * slot check guarantees the real access does as well, so the instrumentation
 * never touches memory outside the stack. */
static int emit_stack_check(Enc *e, const Instr *ins, Symbol *st, int slot_delta,
                            int need_align)
{
    int regs[3];
    if (pick_stack_regs(ins, regs) != 3) {
        eerr(e, ins->line,
             "not enough scratch registers for stack bounds check (use unsafe)");
        return 0;
    }
    int base = regs[0], end = regs[1], tmp = regs[2];
    const char *sname = st->name;
    uint64_t size = st->size;
    int line = ins->line;

    /* scratch1 = base, scratch2 = end - 8 (last valid slot start) */
    put_rex_bits(e, 1, (base >> 3) & 1, 0, 0, 0);
    put8(e, 0x8D); /* lea base, [rip + stack] */
    put8(e, (unsigned)((base & 7) << 3) | 5);
    uint64_t off = outb(e)->len;
    put32(e, 0);
    add_reloc(e, REL_PC32, off, sname, -4, line);

    put_rex_bits(e, 1, (end >> 3) & 1, 0, (base >> 3) & 1, 0);
    put8(e, 0x8D); /* lea end, [base + (size - 8)] */
    put8(e, (unsigned)(0x80 | ((end & 7) << 3) | (base & 7)));
    put32(e, (uint32_t)(size - 8));

    /* Room check: rsp - 32 must be at least base (temporary saves). */
    put_rex_bits(e, 1, (tmp >> 3) & 1, 0, 0, 0);
    put8(e, 0x8B); /* mov tmp, rsp */
    put8(e, (unsigned)(0xC0 | ((tmp & 7) << 3) | (4 & 7)));
    put_rex_bits(e, 1, 0, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x81); /* sub tmp, 32 */
    put8(e, (unsigned)(0xC0 | (5 << 3) | (tmp & 7)));
    put32(e, 32);
    put_rex_bits(e, 1, (base >> 3) & 1, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x39); /* cmp tmp, base */
    put8(e, (unsigned)(0xC0 | ((base & 7) << 3) | (tmp & 7)));
    int site_room = new_trap(e, line, "stack temporary overflow");
    emit_trap_jump(e, site_room, 0x82); /* jb underflow */

    /* Save scratch registers and flags. */
    emit_push_reg(e, tmp);
    emit_push_reg(e, end);
    emit_push_reg(e, base);
    put8(e, 0x9C); /* pushfq */

    /* tmp = rsp + 32 (undo saves) + slot_delta */
    put_rex_bits(e, 1, (tmp >> 3) & 1, 0, 0, 0);
    put8(e, 0x8B); /* mov tmp, rsp */
    put8(e, (unsigned)(0xC0 | ((tmp & 7) << 3) | (4 & 7)));
    put_rex_bits(e, 1, 0, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x81); /* add tmp, 32 + slot_delta */
    put8(e, (unsigned)(0xC0 | (0 << 3) | (tmp & 7)));
    put32(e, (uint32_t)(32));

    if (need_align) {
        /* rsp_orig must be 16-byte aligned before the call. */
        put_rex_bits(e, 1, 0, 0, (tmp >> 3) & 1, 0);
        put8(e, 0x81); /* and tmp, 15 (group /4) */
        put8(e, (unsigned)(0xC0 | (4 << 3) | (tmp & 7)));
        put32(e, 15);
        int site_align = new_trap(e, line, "stack alignment");
        emit_trap_jump(e, site_align, 0x85); /* jnz misaligned */
    }

    /* tmp = rsp_orig + slot_delta (reload rsp_orig; the alignment test
     * above may have clobbered tmp with the masked value). */
    put_rex_bits(e, 1, (tmp >> 3) & 1, 0, 0, 0);
    put8(e, 0x8B); /* mov tmp, rsp */
    put8(e, (unsigned)(0xC0 | ((tmp & 7) << 3) | (4 & 7)));
    put_rex_bits(e, 1, 0, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x81); /* add tmp, 32 */
    put8(e, (unsigned)(0xC0 | (0 << 3) | (tmp & 7)));
    put32(e, 32);
    put_rex_bits(e, 1, 0, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x81); /* add tmp, slot_delta */
    put8(e, (unsigned)(0xC0 | (0 << 3) | (tmp & 7)));
    put32(e, (uint32_t)slot_delta);

    int site_lo = new_trap(e, line, "stack underflow");
    int site_hi = new_trap(e, line, "stack overflow");
    put_rex_bits(e, 1, (base >> 3) & 1, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x39); /* cmp tmp, base (tmp - base) */
    put8(e, (unsigned)(0xC0 | ((base & 7) << 3) | (tmp & 7)));
    emit_trap_jump(e, site_lo, 0x82); /* jb underflow */
    put_rex_bits(e, 1, (end >> 3) & 1, 0, (tmp >> 3) & 1, 0);
    put8(e, 0x39); /* cmp tmp, end (tmp - end) */
    put8(e, (unsigned)(0xC0 | ((end & 7) << 3) | (tmp & 7)));
    emit_trap_jump(e, site_hi, 0x87); /* ja overflow */

    /* Restore scratch registers and flags before the real instruction. */
    put8(e, 0x9D); /* popfq */
    emit_pop_reg(e, base);
    emit_pop_reg(e, end);
    emit_pop_reg(e, tmp);
    return 1;
}

static void encode_push_pop(Enc *e, const Instr *ins, int is_push)
{
    if (!need_nops(e, ins, 1))
        return;
    const Operand *op = &ins->ops[0];
    if (op->kind != OP_REG || op->reg.reg->width != 8) {
        eerr(e, ins->line, "%s requires a 64-bit register",
             is_push ? "push" : "pop");
        return;
    }
    if (ins->unsafe) {
        if (is_push)
            emit_push_reg(e, op->reg.reg->code);
        else
            emit_pop_reg(e, op->reg.reg->code);
        return;
    }
    Symbol *st;
    if (!stack_symbol(e, ins, &st))
        return;
    /* The operand slot is rsp-8 for push, rsp for pop. */
    if (!emit_stack_check(e, ins, st, is_push ? -8 : 0, 0))
        return;
    if (is_push)
        emit_push_reg(e, op->reg.reg->code);
    else
        emit_pop_reg(e, op->reg.reg->code);
}

static void encode_shift(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    int w;
    if (d->kind == OP_REG) {
        w = d->reg.reg->width;
    } else if (d->kind == OP_MEM) {
        if (d->mem_size == 0) {
            eerr(e, ins->line,
                 "memory operand of shift requires an explicit size (byte, word, dword or qword)");
            return;
        }
        w = d->mem_size;
    } else {
        eerr(e, ins->line, "invalid destination operand for shift");
        return;
    }
    int digit;
    switch (ins->mn) {
    case MN_ROL: digit = 0; break;
    case MN_ROR: digit = 1; break;
    case MN_RCL: digit = 2; break;
    case MN_RCR: digit = 3; break;
    case MN_SHL: digit = 4; break;
    case MN_SHR: digit = 5; break;
    default: digit = 7; break; /* SAR */
    }
    int by_cl = 0;
    uint64_t count = 0;
    if (s->kind == OP_IMM) {
        if (s->imm > 255) {
            eerr(e, ins->line, "shift count %llu is out of range (0..255)",
                 (unsigned long long)s->imm);
            return;
        }
        count = s->imm;
    } else if (s->kind == OP_REG) {
        if (s->reg.reg->width != 1 || s->reg.reg->code != 1) {
            eerr(e, ins->line, "variable shift count must use register cl");
            return;
        }
        by_cl = 1;
    } else {
        eerr(e, ins->line, "shift count must be an immediate or cl");
        return;
    }
    MemPlan mp;
    int has_plan = 0;
    if (d->kind == OP_MEM) {
        if (!begin_mem(e, ins, d, w, 1, 0, &mp))
            return;
        has_plan = 1;
    }
    put_prefix_width(e, w);
    emit_rex_rm(e, w == 8, digit, d, has_plan ? &mp : NULL,
                d->kind == OP_REG ? op_reg_force(d) : 0);
    if (by_cl)
        put8(e, w == 1 ? 0xD2 : 0xD3);
    else
        put8(e, w == 1 ? 0xC0 : 0xC1);
    emit_rm_operand(e, digit, d, has_plan ? &mp : NULL, ins->line);
    if (!by_cl)
        put8(e, (unsigned)count);
    if (has_plan) {
        if (!by_cl)
            adjust_trailing_imm_reloc(e, &mp, 1);
        end_mem(e, &mp);
    }
}

static void encode_branch(Enc *e, const Instr *ins, int cc_opcode)
{
    if (!need_nops(e, ins, 1))
        return;
    const Operand *t = &ins->ops[0];
    if (t->kind != OP_SYM) {
        eerr(e, ins->line, "branch target must be a label or symbol name");
        return;
    }
    int is_call = ins->mn == MN_CALL;
    int is_jmp = ins->mn == MN_JMP;
    int conditional = !is_call && !is_jmp;
    if (is_call && !ins->unsafe) {
        int si = sym_find(&e->p->syms, t->sym);
        if (si >= 0) {
            Symbol *ts = &e->p->syms.items[si];
            if (ts->kind == SYM_EXTERN && !ts->defined) {
                eerr(e, ins->line,
                     "call or jump to external symbol '%s' requires unsafe",
                     t->sym);
                return;
            }
        }
        Symbol *st;
        if (!stack_symbol(e, ins, &st))
            return;
        if (!emit_stack_check(e, ins, st, -8, 1))
            return;
    }
    if (is_jmp)
        put8(e, 0xE9);
    else if (is_call)
        put8(e, 0xE8);
    else {
        put8(e, 0x0F);
        put8(e, (unsigned)cc_opcode);
    }
    uint64_t off = outb(e)->len;
    put32(e, 0);
    add_fixup(e, REL_NONE, off, t->sym, -4, ins->line, ins->unsafe, 1,
              is_call, conditional);
}

static void encode_simple(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 0))
        return;
    if (ins->mn == MN_RET && !ins->unsafe) {
        Symbol *st;
        if (!stack_symbol(e, ins, &st))
            return;
        if (!emit_stack_check(e, ins, st, 0, 0))
            return;
    }
    switch (ins->mn) {
    case MN_RET: put8(e, 0xC3); break;
    case MN_NOP: put8(e, 0x90); break;
    case MN_SYSCALL:
        if (!ins->unsafe) {
            eerr(e, ins->line, "syscall requires unsafe");
            return;
        }
        put8(e, 0x0F);
        put8(e, 0x05);
        break;
    default: break;
    }
}

/* In safe mode, the only permitted write to rsp is initializing it from a
 * stack region base with a constant displacement.  Every other direct
 * modification (mov/add/.../lea with a register or other base) requires
 * unsafe, so the bounds checks above always observe a stack the program
 * deliberately set up. */
static int is_stack_init_lea(Enc *e, const Instr *ins)
{
    if (ins->mn != MN_LEA)
        return 0;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG || d->reg.reg->code != 4)
        return 0;
    if (s->kind != OP_MEM || s->mem_has_index || s->mem_has_base ||
        !s->mem_has_sym)
        return 0;
    int si = sym_find(&e->p->syms, s->sym);
    if (si < 0)
        return 0;
    return e->p->syms.items[si].is_stack;
}

static int writes_rsp(const Instr *ins)
{
    switch (ins->mn) {
    case MN_MOV: case MN_MOVZX: case MN_MOVSX: case MN_LEA:
    case MN_ADD: case MN_ADC: case MN_SBB: case MN_SUB: case MN_AND: case MN_OR: case MN_XOR:
    case MN_IMUL: case MN_SHL: case MN_SHR: case MN_SAR:
    case MN_ROL: case MN_ROR: case MN_RCL: case MN_RCR:
    case MN_SETCC: case MN_CMOVCC:
    case MN_BSF: case MN_BSR: case MN_BSWAP: case MN_BTS: case MN_BTR: case MN_BTC:
    case MN_XCHG: case MN_MOVSXD:
    case MN_INC: case MN_DEC: case MN_NEG: case MN_NOT:
        break;
    default:
        return 0;
    }
    /* code 4 is the rsp register family (rsp/esp/sp/spl); any of them
     * modifies the stack pointer. */
    return ins->nops > 0 && ins->ops[0].kind == OP_REG &&
           ins->ops[0].reg.reg->code == 4;
}

static void check_rsp_write(Enc *e, const Instr *ins)
{
    if (ins->unsafe || !writes_rsp(ins))
        return;
    if (is_stack_init_lea(e, ins))
        return;
    eerr(e, ins->line,
         "direct rsp modification requires unsafe (initialize rsp with "
         "lea rsp, [stack + offset] instead)");
}

static void encode_setcc(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 1))
        return;
    const Operand *d = &ins->ops[0];
    if (d->kind == OP_REG) {
        if (d->reg.reg->width != 1) {
            eerr(e, ins->line, "setcc destination must be an 8-bit register");
            return;
        }
        int code = d->reg.reg->code;
        put_rex_bits(e, 0, 0, 0, (code >> 3) & 1, code >= 4 && code <= 7);
        put8(e, 0x0F);
        put8(e, 0x90 + ins->cc);
        put8(e, (unsigned)(0xC0 | (code & 7)));
        return;
    }
    if (d->kind == OP_MEM) {
        MemPlan mp;
        if (!begin_mem(e, ins, d, 1, 1, 0, &mp))
            return;
        emit_rex_rm(e, 0, 0, d, &mp, 0);
        put8(e, 0x0F);
        put8(e, 0x90 + ins->cc);
        emit_rm_operand(e, 0, d, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    eerr(e, ins->line, "setcc destination must be a register or memory");
}

static void encode_cmovcc(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG) {
        eerr(e, ins->line, "cmovcc destination must be a register");
        return;
    }
    int w = d->reg.reg->width;
    if (w != 2 && w != 4 && w != 8) {
        eerr(e, ins->line, "cmovcc width must be 16, 32 or 64 bits");
        return;
    }
    int dcode = d->reg.reg->code;
    if (s->kind == OP_REG) {
        if (s->reg.reg->width != w) {
            eerr(e, ins->line, "operand widths differ (%d and %d bytes)", w,
                 s->reg.reg->width);
            return;
        }
        int scode = s->reg.reg->code;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, dcode, s, NULL,
                    op_reg_force(d) || op_reg_force(s));
        put8(e, 0x0F);
        put8(e, 0x40 + ins->cc);
        put8(e, (unsigned)(0xC0 | ((dcode & 7) << 3) | (scode & 7)));
        return;
    }
    if (s->kind == OP_MEM) {
        if (!mem_matches(e, s, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, s, w, 0, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, dcode, s, &mp, op_reg_force(d));
        put8(e, 0x0F);
        put8(e, 0x40 + ins->cc);
        emit_rm_operand(e, dcode, s, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    eerr(e, ins->line, "invalid cmovcc source operand");
}

static void encode_bs(Enc *e, const Instr *ins, int opcode)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG) {
        eerr(e, ins->line, "bsf/bsr destination must be a register");
        return;
    }
    int w = d->reg.reg->width;
    if (w != 2 && w != 4 && w != 8) {
        eerr(e, ins->line, "bsf/bsr width must be 16, 32 or 64 bits");
        return;
    }
    int dcode = d->reg.reg->code;
    if (s->kind == OP_REG) {
        if (s->reg.reg->width != w) {
            eerr(e, ins->line, "operand widths differ (%d and %d bytes)", w,
                 s->reg.reg->width);
            return;
        }
        int scode = s->reg.reg->code;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, dcode, s, NULL,
                    op_reg_force(d) || op_reg_force(s));
        put8(e, 0x0F);
        put8(e, opcode);
        put8(e, (unsigned)(0xC0 | ((dcode & 7) << 3) | (scode & 7)));
        return;
    }
    if (s->kind == OP_MEM) {
        if (!mem_matches(e, s, w, ins->line))
            return;
        MemPlan mp;
        if (!begin_mem(e, ins, s, w, 0, 0, &mp))
            return;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, dcode, s, &mp, op_reg_force(d));
        put8(e, 0x0F);
        put8(e, opcode);
        emit_rm_operand(e, dcode, s, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    eerr(e, ins->line, "invalid bsf/bsr source operand");
}

static void encode_bswap(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 1))
        return;
    const Operand *d = &ins->ops[0];
    if (d->kind != OP_REG) {
        eerr(e, ins->line, "bswap operand must be a register");
        return;
    }
    int w = d->reg.reg->width;
    if (w != 4 && w != 8) {
        eerr(e, ins->line, "bswap width must be 32 or 64 bits");
        return;
    }
    int code = d->reg.reg->code;
    put_rex_bits(e, w == 8, 0, 0, (code >> 3) & 1, 0);
    put8(e, 0x0F);
    put8(e, 0xC8 | (code & 7));
}

static void encode_bit(Enc *e, const Instr *ins, int kind)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    int w;
    if (d->kind == OP_REG)
        w = d->reg.reg->width;
    else if (d->kind == OP_MEM) {
        if (d->mem_size == 0) {
            eerr(e, ins->line,
                 "bit operation memory operand requires an explicit size");
            return;
        }
        w = d->mem_size;
    } else {
        eerr(e, ins->line, "bit operation first operand must be a register or memory");
        return;
    }
    if (w < 1 || w > 8) {
        eerr(e, ins->line, "invalid bit operation width");
        return;
    }
    int write = (kind != MN_BT); /* bt reads; bts/btr/btc are read-modify-write */
    if (s->kind == OP_IMM) {
        if (kind == MN_BT) {
            eerr(e, ins->line, "bt requires a register bit offset, not an immediate");
            return;
        }
        if (s->imm > 255) {
            eerr(e, ins->line, "bit offset immediate out of range (0..255)");
            return;
        }
        int regfield = kind == MN_BTS ? 5 : kind == MN_BTR ? 6 : 7;
        MemPlan mp;
        int has = 0;
        if (d->kind == OP_MEM) {
            if (!begin_mem(e, ins, d, w, write, 0, &mp))
                return;
            has = 1;
        }
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, regfield, d, has ? &mp : NULL, 0);
        put8(e, 0x0F);
        put8(e, 0xBA);
        emit_rm_operand(e, regfield, d, has ? &mp : NULL, ins->line);
        put8(e, (unsigned)s->imm);
        if (has)
            end_mem(e, &mp);
        return;
    }
    if (s->kind != OP_REG) {
        eerr(e, ins->line, "bit offset must be a register or immediate");
        return;
    }
    int bitcode = s->reg.reg->code;
    int opcode = kind == MN_BT ? 0xA3 : kind == MN_BTS ? 0xAB
               : kind == MN_BTR ? 0xB3 : 0xBB;
    MemPlan mp;
    int has = 0;
    if (d->kind == OP_MEM) {
        if (!begin_mem(e, ins, d, w, write, 0, &mp))
            return;
        has = 1;
    }
    put_prefix_width(e, w);
    emit_rex_rm(e, w == 8, bitcode, d, has ? &mp : NULL, op_reg_force(s));
    put8(e, 0x0F);
    put8(e, opcode);
    if (has)
        emit_rm_operand(e, bitcode, d, &mp, ins->line);
    else
        put8(e, (unsigned)(0xC0 | ((bitcode & 7) << 3) |
                          (d->reg.reg->code & 7)));
    if (has)
        end_mem(e, &mp);
}

static void encode_mul_div(Enc *e, const Instr *ins, int regfield)
{
    if (!need_nops(e, ins, 1))
        return;
    const Operand *o = &ins->ops[0];
    int w;
    if (o->kind == OP_REG)
        w = o->reg.reg->width;
    else if (o->kind == OP_MEM) {
        if (o->mem_size == 0) {
            eerr(e, ins->line,
                 "mul/div memory operand requires an explicit size");
            return;
        }
        w = o->mem_size;
    } else {
        eerr(e, ins->line, "operand must be a register or memory");
        return;
    }
    if (w != 2 && w != 4 && w != 8) {
        eerr(e, ins->line, "operand width must be 16, 32 or 64 bits");
        return;
    }
    if (o->kind == OP_REG) {
        int code = o->reg.reg->code;
        put_prefix_width(e, w);
        put_rex_bits(e, w == 8, 0, 0, (code >> 3) & 1, 0);
        put8(e, 0xF7);
        put8(e, (unsigned)(0xC0 | ((regfield & 7) << 3) | (code & 7)));
        return;
    }
    MemPlan mp;
    if (!begin_mem(e, ins, o, w, 0, 0, &mp))
        return; /* reads the operand; writes rdx:rax implicitly */
    put_prefix_width(e, w);
    emit_rex_rm(e, w == 8, regfield, o, &mp, 0);
    put8(e, 0xF7);
    emit_rm_operand(e, regfield, o, &mp, ins->line);
    end_mem(e, &mp);
}

static void encode_xchg(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    int w;
    if (d->kind == OP_REG) w = d->reg.reg->width;
    else if (d->kind == OP_MEM) {
        if (d->mem_size == 0) { eerr(e, ins->line, "xchg memory operand requires an explicit size"); return; }
        w = d->mem_size;
    } else { eerr(e, ins->line, "xchg operands must be registers or memory"); return; }
    int sw = (s->kind == OP_REG) ? s->reg.reg->width : w;
    if (sw != w) { eerr(e, ins->line, "xchg operand widths differ (%d and %d)", w, sw); return; }
    if (w < 1 || w > 8) { eerr(e, ins->line, "invalid xchg width"); return; }
    int opcode = (w == 1) ? 0x86 : 0x87;
    if (s->kind == OP_REG && d->kind == OP_REG) {
        int dcode = d->reg.reg->code, scode = s->reg.reg->code;
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, scode, d, NULL,
                    op_reg_force(d) || op_reg_force(s));
        put8(e, opcode);
        put8(e, (unsigned)(0xC0 | ((scode & 7) << 3) | (dcode & 7)));
        return;
    }
    if (s->kind == OP_REG && d->kind == OP_MEM) {
        MemPlan mp;
        if (!begin_mem(e, ins, d, w, 1, 0, &mp)) return; /* read-modify-write */
        put_prefix_width(e, w);
        emit_rex_rm(e, w == 8, s->reg.reg->code, d, &mp, op_reg_force(s));
        put8(e, opcode);
        emit_rm_operand(e, s->reg.reg->code, d, &mp, ins->line);
        end_mem(e, &mp);
        return;
    }
    eerr(e, ins->line, "xchg supports reg,reg and mem,reg forms");
}

static void encode_movsxd(Enc *e, const Instr *ins)
{
    if (!need_nops(e, ins, 2))
        return;
    const Operand *d = &ins->ops[0];
    const Operand *s = &ins->ops[1];
    if (d->kind != OP_REG || d->reg.reg->width != 8) {
        eerr(e, ins->line, "movsxd destination must be a 64-bit register");
        return;
    }
    int sw;
    if (s->kind == OP_REG) sw = s->reg.reg->width;
    else if (s->kind == OP_MEM) sw = s->mem_size;
    else { eerr(e, ins->line, "movsxd source must be a register or memory"); return; }
    if (sw != 4) {
        eerr(e, ins->line, "movsxd source must be 32 bits");
        return;
    }
    int dcode = d->reg.reg->code;
    put_prefix_width(e, 8);
    if (s->kind == OP_REG) {
        int scode = s->reg.reg->code;
        emit_rex_rm(e, 1, dcode, s, NULL, op_reg_force(d) || op_reg_force(s));
        put8(e, 0x63);
        put8(e, (unsigned)(0xC0 | ((dcode & 7) << 3) | (scode & 7)));
        return;
    }
    MemPlan mp;
    if (!begin_mem(e, ins, s, 4, 0, 0, &mp)) return; /* read */
    emit_rex_rm(e, 1, dcode, s, &mp, op_reg_force(d));
    put8(e, 0x63);
    emit_rm_operand(e, dcode, s, &mp, ins->line);
    end_mem(e, &mp);
}

static void encode_instr(Enc *e, const Instr *ins)
{
    check_rsp_write(e, ins);
    switch (ins->mn) {
    case MN_MOV: encode_mov(e, ins); break;
    case MN_MOVZX: encode_movx(e, ins, 0); break;
    case MN_MOVSX: encode_movx(e, ins, 1); break;
    case MN_LEA: encode_lea(e, ins); break;
    case MN_PUSH: encode_push_pop(e, ins, 1); break;
    case MN_POP: encode_push_pop(e, ins, 0); break;
    case MN_ADD: case MN_ADC: case MN_SBB: case MN_SUB: case MN_AND: case MN_OR:
    case MN_XOR: case MN_CMP:
        encode_alu(e, ins);
        break;
    case MN_TEST: encode_test(e, ins); break;
    case MN_INC: case MN_DEC: case MN_NEG: case MN_NOT:
        encode_unary(e, ins);
        break;
    case MN_IMUL:
        if (ins->nops == 1)
            encode_mul_div(e, ins, 5); /* one-operand imul: rdx:rax */
        else
            encode_imul(e, ins);
        break;
    case MN_MUL: encode_mul_div(e, ins, 4); break;
    case MN_DIV: encode_mul_div(e, ins, 6); break;
    case MN_IDIV: encode_mul_div(e, ins, 7); break;
    case MN_XCHG: encode_xchg(e, ins); break;
    case MN_MOVSXD: encode_movsxd(e, ins); break;
    case MN_SHL: case MN_SHR: case MN_SAR:
    case MN_ROL: case MN_ROR: case MN_RCL: case MN_RCR:
        encode_shift(e, ins);
        break;
    case MN_SETCC: encode_setcc(e, ins); break;
    case MN_CMOVCC: encode_cmovcc(e, ins); break;
    case MN_BSF: encode_bs(e, ins, 0xBC); break;
    case MN_BSR: encode_bs(e, ins, 0xBD); break;
    case MN_BSWAP: encode_bswap(e, ins); break;
    case MN_BT: encode_bit(e, ins, MN_BT); break;
    case MN_BTS: encode_bit(e, ins, MN_BTS); break;
    case MN_BTR: encode_bit(e, ins, MN_BTR); break;
    case MN_BTC: encode_bit(e, ins, MN_BTC); break;
    case MN_JMP: encode_branch(e, ins, 0); break;
    case MN_CALL: encode_branch(e, ins, 0); break;
    case MN_JE: encode_branch(e, ins, 0x84); break;
    case MN_JNE: encode_branch(e, ins, 0x85); break;
    case MN_JL: encode_branch(e, ins, 0x8C); break;
    case MN_JLE: encode_branch(e, ins, 0x8E); break;
    case MN_JG: encode_branch(e, ins, 0x8F); break;
    case MN_JGE: encode_branch(e, ins, 0x8D); break;
    case MN_JB: encode_branch(e, ins, 0x82); break;
    case MN_JBE: encode_branch(e, ins, 0x86); break;
    case MN_JA: encode_branch(e, ins, 0x87); break;
    case MN_JAE: encode_branch(e, ins, 0x83); break;
    case MN_RET: case MN_SYSCALL: case MN_NOP:
        encode_simple(e, ins);
        break;
    }
}

static void apply_globals(Enc *e)
{
    Program *p = e->p;
    for (int i = 0; i < p->nglobals; i++) {
        GlobalRef *g = &p->globals[i];
        int idx = sym_find(&p->syms, g->name);
        if (idx < 0) {
            eerr(e, g->line, "global symbol '%s' is not defined", g->name);
            continue;
        }
        Symbol *s = &p->syms.items[idx];
        if (s->kind == SYM_CONST) {
            eerr(e, g->line, "constant '%s' cannot be declared global", g->name);
            continue;
        }
        s->is_global = 1;
    }
}

static void emit_traps(Enc *e)
{
    Bytes *out = outb(e);
    for (int i = 0; i < e->ntraps; i++) {
        TrapSite *ts = &e->traps[i];
        uint64_t stub = out->len;
        for (int j = 0; j < ts->npatch; j++) {
            uint64_t po = ts->patch[j];
            int64_t rel = (int64_t)stub - (int64_t)(po + 4);
            if (rel < INT32_MIN || rel > INT32_MAX) {
                eerr(e, ts->line, "bounds trap relocation out of range");
                continue;
            }
            bytes_patch32(out, po, (uint32_t)(int32_t)rel);
        }
        char msg[640];
        int mlen = snprintf(msg, sizeof(msg),
                            "rae: bounds trap at %s:%d in region '%s'\n",
                            e->p->input_path, ts->line, ts->region);
        if (mlen < 0 || (size_t)mlen >= sizeof(msg))
            mlen = (int)strlen(msg);

        put8(e, 0xB8); put32(e, 1);          /* mov eax, 1 (write) */
        put8(e, 0xBF); put32(e, 2);          /* mov edi, 2 (stderr) */
        put8(e, 0x48); put8(e, 0x8D); put8(e, 0x35);
        uint64_t lea_off = out->len;
        put32(e, 0);                          /* lea rsi, [rip + msg] */
        put8(e, 0xBA); put32(e, (uint32_t)mlen); /* mov edx, mlen */
        put8(e, 0x0F); put8(e, 0x05);        /* syscall */
        put8(e, 0xB8); put32(e, 60);         /* mov eax, 60 (exit) */
        put8(e, 0xBF); put32(e, 71);         /* mov edi, 71 */
        put8(e, 0x0F); put8(e, 0x05);        /* syscall */
        uint64_t msg_off = out->len;
        bytes_put(out, msg, (size_t)mlen);
        uint64_t next_ip = lea_off + 4;
        bytes_patch32(out, lea_off, (uint32_t)(int32_t)(msg_off - next_ip));
    }
}

void encode_program(Program *p, Assembly *a)
{
    memset(a, 0, sizeof(*a));
    Enc e;
    memset(&e, 0, sizeof(e));
    e.p = p;
    e.a = a;

    for (int i = 0; i < p->nitems; i++) {
        Item *it = &p->items[i];
        if (it->is_label) {
            int idx = sym_find(&p->syms, it->label);
            if (idx >= 0) {
                eerr(&e, it->line, "duplicate definition of '%s'", it->label);
                continue;
            }
            idx = sym_add(&p->syms, it->label, SYM_LABEL, it->line);
            Symbol *s = &p->syms.items[idx];
            s->defined = 1;
            s->sec = SEC_TEXT;
            s->offset = p->text.len;
        } else {
            encode_instr(&e, &it->instr);
        }
    }
    apply_globals(&e);
    emit_traps(&e);
    a->trap_count = e.ntraps;
    xfree(e.traps);
}

static void add_reloc_raw(Program *p, Assembly *a, RelType type,
                          uint64_t off, const char *sym, int64_t addend,
                          int line)
{
    if (a->nrelocs == a->relocs_cap) {
        a->relocs_cap = a->relocs_cap ? a->relocs_cap * 2 : 16;
        a->relocs = xrealloc(a->relocs,
                             (size_t)a->relocs_cap * sizeof(Reloc));
    }
    Reloc *r = &a->relocs[a->nrelocs++];
    r->type = type;
    r->offset = off;
    r->sym = sym;
    r->addend = addend;
    r->file = p->input_path;
    r->line = line;
}

void resolve_fixups(Program *p, Assembly *a)
{
    for (int i = 0; i < a->nfixups; i++) {
        Fixup *f = &a->fixups[i];
        int idx = sym_find(&p->syms, f->sym);
        if (idx < 0) {
            error_line(p->src, f->line, "undefined symbol '%s'", f->sym);
            continue;
        }
        Symbol *s = &p->syms.items[idx];
        if (f->is_branch) {
            if (s->kind == SYM_LABEL && s->defined) {
                int64_t rel = (int64_t)s->offset - (int64_t)(f->offset + 4);
                if (rel < INT32_MIN || rel > INT32_MAX) {
                    error_line(p->src, f->line,
                               "branch target '%s' is out of range", f->sym);
                    continue;
                }
                bytes_patch32(&p->text, f->offset, (uint32_t)(int32_t)rel);
            } else if (s->kind == SYM_EXTERN && !s->defined) {
                if (f->conditional) {
                    error_line(p->src, f->line,
                               "conditional branch to external symbol '%s' is not supported",
                               f->sym);
                    continue;
                }
                if (!f->unsafe) {
                    error_line(p->src, f->line,
                               "call or jump to external symbol '%s' requires unsafe",
                               f->sym);
                    continue;
                }
                add_reloc_raw(p, a, REL_PLT32, f->offset, s->name, -4,
                              f->line);
            } else if (s->kind == SYM_CONST) {
                error_line(p->src, f->line,
                           "branch target '%s' is a constant, not a label",
                           f->sym);
            } else if (s->kind == SYM_REGION) {
                error_line(p->src, f->line,
                           "branch target '%s' is a region, not a label", f->sym);
            } else {
                error_line(p->src, f->line,
                           "branch target '%s' is not a defined label", f->sym);
            }
        } else if (f->type == REL_64) {
            if (s->kind == SYM_CONST) {
                error_line(p->src, f->line,
                           "symbol '%s' is a constant, not an address", f->sym);
                continue;
            }
            if (s->kind != SYM_LABEL && s->kind != SYM_REGION &&
                s->kind != SYM_EXTERN) {
                error_line(p->src, f->line, "'%s' has no address", f->sym);
                continue;
            }
            if (!f->unsafe) {
                error_line(p->src, f->line,
                           "loading the address of '%s' requires unsafe", f->sym);
                continue;
            }
            add_reloc_raw(p, a, REL_64, f->offset, s->name, 0, f->line);
        }
    }
}

void assembly_release(Assembly *a)
{
    xfree(a->relocs);
    xfree(a->fixups);
    memset(a, 0, sizeof(*a));
}
