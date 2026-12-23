#ifndef RAE_H
#define RAE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define RAE_VERSION "0.1.0"

/* ---- memory utilities (util.c) ---- */

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
void xfree(void *p);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);

void *arena_alloc(size_t n);
char *arena_strndup(const char *s, size_t n);
void arena_release(void);

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} Bytes;

void bytes_init(Bytes *b);
void bytes_free(Bytes *b);
void bytes_reserve(Bytes *b, size_t extra);
void bytes_put8(Bytes *b, unsigned v);
void bytes_put16(Bytes *b, unsigned v);
void bytes_put32(Bytes *b, uint32_t v);
void bytes_put64(Bytes *b, uint64_t v);
void bytes_put(Bytes *b, const void *p, size_t n);
void bytes_pad(Bytes *b, size_t align);
void bytes_patch32(Bytes *b, size_t off, uint32_t v);
void bytes_patch64(Bytes *b, size_t off, uint64_t v);

/* ---- diagnostics ---- */

typedef struct {
    const char *path;
    const char *src;
    size_t len;
} Source;

extern const char *g_prog_name;
extern int g_error_count;
extern FILE *g_diag_out; /* NULL means stderr */

void error_at(const Source *s, int line, int col, const char *fmt, ...);
void error_line(const Source *s, int line, const char *fmt, ...);
void fatal(const char *fmt, ...);

/* ---- tokens (lex.c) ---- */

typedef enum {
    TK_EOF,
    TK_NEWLINE,
    TK_IDENT,
    TK_INT,
    TK_STRING,
    TK_CHAR,
    TK_COLON,
    TK_COMMA,
    TK_LBRACK,
    TK_RBRACK,
    TK_LBRACE,
    TK_RBRACE,
    TK_LPAREN,
    TK_RPAREN,
    TK_PLUS,
    TK_MINUS,
    TK_STAR,
    TK_SLASH,
    TK_PERCENT,
    TK_AMP,
    TK_PIPE,
    TK_CARET,
    TK_TILDE,
    TK_SHL,
    TK_SHR,
    TK_ASSIGN
} TokKind;

typedef struct {
    TokKind kind;
    int line;
    int col;
    const char *s;      /* identifier text or decoded string bytes */
    size_t len;         /* identifier/string length */
    uint64_t val;       /* integer or char value */
} Token;

typedef struct {
    Token *items;
    size_t count;
    size_t cap;
} TokList;

void lex_source(const Source *s, TokList *out);

/* ---- architecture (encode.c) ---- */

typedef struct {
    const char *name;
    int code;
    int width;   /* 1, 2, 4, 8 */
    int need_rex;/* 8-bit spl/bpl/sil/dil need a REX prefix */
} RegInfo;

const RegInfo *reg_lookup(const char *name, size_t len);

typedef enum {
    OP_NONE,
    OP_REG,
    OP_IMM,
    OP_SYM,
    OP_MEM
} OpKind;

typedef struct {
    const RegInfo *reg;
} Reg;

typedef struct {
    OpKind kind;
    int line;
    int col;
    Reg reg;
    uint64_t imm;          /* OP_IMM */
    const char *sym;       /* OP_SYM; also memory base symbol */
    int mem_size;          /* 0 = unspecified, else 1/2/4/8 */
    int mem_has_sym;
    int mem_has_base;
    Reg mem_base;
    int mem_has_index;
    Reg mem_index;
    int mem_scale;
    int64_t mem_disp;
} Operand;

typedef enum {
    MN_MOV,
    MN_MOVZX,
    MN_MOVSX,
    MN_LEA,
    MN_PUSH,
    MN_POP,
    MN_ADD,
    MN_ADC,
    MN_SBB,
    MN_SUB,
    MN_AND,
    MN_OR,
    MN_XOR,
    MN_CMP,
    MN_TEST,
    MN_INC,
    MN_DEC,
    MN_NEG,
    MN_NOT,
    MN_IMUL,
    MN_SHL,
    MN_SHR,
    MN_SAR,
    MN_ROL,
    MN_ROR,
    MN_RCL,
    MN_RCR,
    MN_SETCC,
    MN_CMOVCC,
    MN_BSF,
    MN_BSR,
    MN_BSWAP,
    MN_BT,
    MN_BTS,
    MN_BTR,
    MN_BTC,
    MN_MUL,
    MN_DIV,
    MN_IDIV,
    MN_XCHG,
    MN_MOVSXD,
    MN_JMP,
    MN_CALL,
    MN_JE,
    MN_JNE,
    MN_JL,
    MN_JLE,
    MN_JG,
    MN_JGE,
    MN_JB,
    MN_JBE,
    MN_JA,
    MN_JAE,
    MN_RET,
    MN_SYSCALL,
    MN_NOP
} Mnemonic;

int lookup_mnemonic(const char *name, Mnemonic *out);

typedef struct {
    Mnemonic mn;
    int cc;         /* condition code for SETcc/CMOVcc */
    int line;
    int unsafe;
    int nops;
    Operand ops[2];
} Instr;

/* ---- symbols ---- */

typedef enum {
    SEC_TEXT = 0,
    SEC_RODATA = 1,
    SEC_DATA = 2,
    SEC_BSS = 3,
    SEC_NONE = -1
} SectionId;

typedef enum {
    PERM_RO = 0,
    PERM_RW = 1
} Perm;

typedef enum {
    SYM_LABEL,
    SYM_REGION,
    SYM_CONST,
    SYM_EXTERN
} SymKind;

typedef struct {
    const char *name;
    SymKind kind;
    SectionId sec;
    uint64_t offset;
    uint64_t size;
    Perm perm;
    uint64_t value;       /* SYM_CONST */
    int line;
    int is_global;
    int defined;
    int is_stack;         /* declared stack region */
    int is_internal;      /* assembler-owned scratch symbol */
    int elfsym;           /* filled by ELF writer */
} Symbol;

typedef struct {
    Symbol *items;
    int count;
    int cap;
    int *slots;           /* open-addressing hash table, -1 empty */
    int slot_cap;
} SymTable;

void sym_init(SymTable *t);
void sym_release(SymTable *t);
int sym_find(const SymTable *t, const char *name);
int sym_add(SymTable *t, const char *name, SymKind kind, int line);
void sym_define(SymTable *t, Symbol *s);

/* ---- program representation ---- */

typedef struct {
    const char *name;
    SectionId sec;
    Perm perm;
    uint64_t size;
    unsigned char *init;
    size_t init_len;
    int line;
    int is_stack;         /* stack region backed by .bss */
} RegionDecl;

typedef struct {
    int is_label;
    const char *label;
    int line;
    Instr instr;
} Item;

typedef struct {
    const char *name;
    int line;
} NameRef;

typedef struct {
    const char *name;
    int line;
} GlobalRef;

typedef struct {
    Bytes text;
    Bytes rodata;
    Bytes data;
    Bytes bss;            /* only size matters; kept empty */
    uint64_t bss_size;
    SymTable syms;
    RegionDecl *regions;
    int nregions;
    int regions_cap;
    Item *items;
    int nitems;
    int items_cap;
    GlobalRef *globals;
    int nglobals;
    int globals_cap;
    const char *input_path;
    const Source *src;
    int trap_count;
    int stack_count;
    const char *stack_name;
    int stack_line;
} Program;

typedef struct {
    int line;
    int col;
} Loc;

typedef struct {
    const char *name;
    const char *file;
    int line;
} DiagSite;

void parse_source(const Source *src, Program *p);

/* ---- encoding and fixups ---- */

typedef enum {
    REL_NONE,
    REL_PC32 = 2,    /* R_X86_64_PC32 */
    REL_PLT32 = 4,   /* R_X86_64_PLT32 */
    REL_64 = 1       /* R_X86_64_64 */
} RelType;

typedef struct {
    RelType type;
    uint64_t offset;      /* in .text */
    const char *sym;
    int64_t addend;
    const char *file;
    int line;
} Reloc;

typedef struct {
    RelType type;
    uint64_t offset;
    const char *sym;
    int64_t addend;
    int line;
    int unsafe;
    int is_branch;
    int is_call;
    int conditional;
} Fixup;

typedef struct {
    Reloc *relocs;
    int nrelocs;
    int relocs_cap;
    Fixup *fixups;
    int nfixups;
    int fixups_cap;
    int trap_count;
} Assembly;

void encode_program(Program *p, Assembly *a);
void resolve_fixups(Program *p, Assembly *a);
void assembly_release(Assembly *a);

/* ---- ELF and flat output (elf.c) ---- */

int write_elf_object(const Program *p, const Assembly *a, const char *path);
int write_flat_binary(const Program *p, const Assembly *a, const char *path);

#endif
