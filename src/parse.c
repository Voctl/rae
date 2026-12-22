#include "rae.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_REGION_SIZE (1ull << 30)

typedef struct {
    const Source *src;
    Token *toks;
    size_t ntoks;
    size_t pos;
    Program *prog;
    SectionId sec;
    int unsafe_depth;
} Parser;

static Token *tok_at(Parser *p, size_t i)
{
    if (i >= p->ntoks)
        i = p->ntoks ? p->ntoks - 1 : 0;
    return &p->toks[i];
}

static Token *cur(Parser *p)
{
    return tok_at(p, p->pos);
}

static Token *next_tok(Parser *p)
{
    return tok_at(p, p->pos + 1);
}

static int at_eof(Parser *p)
{
    return cur(p)->kind == TK_EOF;
}

static int at_line_end(Parser *p)
{
    return cur(p)->kind == TK_NEWLINE || cur(p)->kind == TK_EOF;
}

static void advance(Parser *p)
{
    if (p->pos + 1 < p->ntoks)
        p->pos++;
}

static int accept(Parser *p, TokKind k)
{
    if (cur(p)->kind == k) {
        advance(p);
        return 1;
    }
    return 0;
}

static const char *kind_name(TokKind k)
{
    switch (k) {
    case TK_EOF: return "end of file";
    case TK_NEWLINE: return "newline";
    case TK_IDENT: return "identifier";
    case TK_INT: return "integer";
    case TK_STRING: return "string";
    case TK_CHAR: return "character";
    case TK_COLON: return "':'";
    case TK_COMMA: return "','";
    case TK_LBRACK: return "'['";
    case TK_RBRACK: return "']'";
    case TK_LBRACE: return "'{'";
    case TK_RBRACE: return "'}'";
    case TK_LPAREN: return "'('";
    case TK_RPAREN: return "')'";
    case TK_PLUS: return "'+'";
    case TK_MINUS: return "'-'";
    case TK_STAR: return "'*'";
    case TK_SLASH: return "'/'";
    case TK_PERCENT: return "'%'";
    case TK_AMP: return "'&'";
    case TK_PIPE: return "'|'";
    case TK_CARET: return "'^'";
    case TK_TILDE: return "'~'";
    case TK_SHL: return "'<<'";
    case TK_SHR: return "'>>'";
    case TK_ASSIGN: return "'='";
    }
    return "token";
}

static void skip_line(Parser *p)
{
    while (!at_eof(p) && cur(p)->kind != TK_NEWLINE)
        advance(p);
    accept(p, TK_NEWLINE);
}

static int expect(Parser *p, TokKind k)
{
    if (cur(p)->kind == k) {
        advance(p);
        return 1;
    }
    error_at(p->src, cur(p)->line, cur(p)->col, "expected %s, found %s",
             kind_name(k), cur(p)->kind == TK_IDENT ? "identifier" :
             kind_name(cur(p)->kind));
    skip_line(p);
    return 0;
}

static int expect_line_end(Parser *p)
{
    if (at_line_end(p)) {
        accept(p, TK_NEWLINE);
        return 1;
    }
    error_at(p->src, cur(p)->line, cur(p)->col,
             "unexpected %s at end of statement", kind_name(cur(p)->kind));
    skip_line(p);
    return 0;
}

static int kw(Token *t, const char *s)
{
    return t->kind == TK_IDENT && strcmp(t->s, s) == 0;
}

static int is_reserved(const char *name)
{
    static const char *const words[] = {
        "section", "region", "stack", "const", "global", "extern", "unsafe",
        "text", "rodata", "data", "bss", "ro", "rw",
        "byte", "word", "dword", "qword", NULL
    };
    if (reg_lookup(name, strlen(name)))
        return 1;
    Mnemonic mn;
    if (lookup_mnemonic(name, &mn))
        return 1;
    for (int i = 0; words[i]; i++)
        if (strcmp(words[i], name) == 0)
            return 1;
    return 0;
}

/* ---- constant expressions ---- */

static uint64_t parse_expr(Parser *p, int min_prec);

static uint64_t parse_unary(Parser *p)
{
    Token *t = cur(p);
    if (accept(p, TK_PLUS))
        return parse_unary(p);
    if (accept(p, TK_MINUS))
        return 0 - parse_unary(p);
    if (accept(p, TK_TILDE))
        return ~parse_unary(p);
    if (accept(p, TK_LPAREN)) {
        uint64_t v = parse_expr(p, 1);
        expect(p, TK_RPAREN);
        return v;
    }
    if (t->kind == TK_INT || t->kind == TK_CHAR) {
        advance(p);
        return t->val;
    }
    if (t->kind == TK_IDENT) {
        int idx = sym_find(&p->prog->syms, t->s);
        if (idx >= 0 && p->prog->syms.items[idx].kind == SYM_CONST) {
            advance(p);
            return p->prog->syms.items[idx].value;
        }
        error_at(p->src, t->line, t->col, "unknown constant '%s'", t->s);
        advance(p);
        return 0;
    }
    error_at(p->src, t->line, t->col, "expected constant expression, found %s",
             kind_name(t->kind));
    if (!at_eof(p))
        advance(p);
    return 0;
}

static int binop_prec(TokKind k, int *op)
{
    switch (k) {
    case TK_PIPE: *op = 0; return 1;
    case TK_CARET: *op = 1; return 2;
    case TK_AMP: *op = 2; return 3;
    case TK_SHL: *op = 3; return 4;
    case TK_SHR: *op = 4; return 4;
    case TK_PLUS: *op = 5; return 5;
    case TK_MINUS: *op = 6; return 5;
    case TK_STAR: *op = 7; return 6;
    case TK_SLASH: *op = 8; return 6;
    case TK_PERCENT: *op = 9; return 6;
    default: return 0;
    }
}

static uint64_t apply_binop(Parser *p, int op, uint64_t a, uint64_t b, int line,
                            int col)
{
    switch (op) {
    case 0: return a | b;
    case 1: return a ^ b;
    case 2: return a & b;
    case 3: {
        if (b >= 64) {
            error_at(p->src, line, col, "shift count %llu is out of range (0..63)",
                     (unsigned long long)b);
            return 0;
        }
        return a << b;
    }
    case 4: {
        if (b >= 64) {
            error_at(p->src, line, col, "shift count %llu is out of range (0..63)",
                     (unsigned long long)b);
            return 0;
        }
        return (uint64_t)((int64_t)a >> b);
    }
    case 5: return a + b;
    case 6: return a - b;
    case 7: return a * b;
    case 8: {
        int64_t sa = (int64_t)a, sb = (int64_t)b;
        if (sb == 0) {
            error_at(p->src, line, col, "division by zero in constant expression");
            return 0;
        }
        if (sa == INT64_MIN && sb == -1)
            return (uint64_t)INT64_MIN;
        return (uint64_t)(sa / sb);
    }
    case 9: {
        int64_t sa = (int64_t)a, sb = (int64_t)b;
        if (sb == 0) {
            error_at(p->src, line, col, "division by zero in constant expression");
            return 0;
        }
        if (sa == INT64_MIN && sb == -1)
            return 0;
        return (uint64_t)(sa % sb);
    }
    default: return 0;
    }
}

static uint64_t parse_expr_prec(Parser *p, int min_prec)
{
    uint64_t lhs = parse_unary(p);
    for (;;) {
        int op;
        int prec = binop_prec(cur(p)->kind, &op);
        if (!prec || prec < min_prec)
            break;
        Token *t = cur(p);
        advance(p);
        uint64_t rhs = parse_expr_prec(p, prec + 1);
        lhs = apply_binop(p, op, lhs, rhs, t->line, t->col);
    }
    return lhs;
}

static uint64_t parse_expr(Parser *p, int min_prec)
{
    return parse_expr_prec(p, min_prec);
}

/* ---- names and directives ---- */

static const char *parse_name(Parser *p, const char *what)
{
    Token *t = cur(p);
    if (t->kind != TK_IDENT) {
        error_at(p->src, t->line, t->col, "expected %s, found %s", what,
                 kind_name(t->kind));
        return NULL;
    }
    advance(p);
    if (is_reserved(t->s)) {
        error_at(p->src, t->line, t->col, "'%s' is a reserved name", t->s);
        return NULL;
    }
    return t->s;
}

static int parse_section_name(const char *s, SectionId *out)
{
    if (strcmp(s, "text") == 0) *out = SEC_TEXT;
    else if (strcmp(s, "rodata") == 0) *out = SEC_RODATA;
    else if (strcmp(s, "data") == 0) *out = SEC_DATA;
    else if (strcmp(s, "bss") == 0) *out = SEC_BSS;
    else return 0;
    return 1;
}

static void parse_section(Parser *p)
{
    Token *t = cur(p);
    if (t->kind != TK_IDENT) {
        error_at(p->src, t->line, t->col, "expected section name");
        skip_line(p);
        return;
    }
    SectionId sec;
    if (!parse_section_name(t->s, &sec)) {
        error_at(p->src, t->line, t->col,
                 "unknown section '%s' (expected text, rodata, data or bss)",
                 t->s);
        skip_line(p);
        return;
    }
    advance(p);
    if (expect_line_end(p))
        p->sec = sec;
}

static void parse_const(Parser *p)
{
    if (p->sec != SEC_NONE) {
        /* constants are allowed anywhere; no restriction */
    }
    Token *nt = cur(p);
    const char *name = parse_name(p, "constant name");
    if (!name) {
        skip_line(p);
        return;
    }
    if (!expect(p, TK_ASSIGN))
        return;
    uint64_t v = parse_expr(p, 1);
    if (!expect_line_end(p))
        return;
    int idx = sym_find(&p->prog->syms, name);
    if (idx >= 0) {
        error_at(p->src, nt->line, nt->col,
                 "duplicate definition of '%s'", name);
        return;
    }
    idx = sym_add(&p->prog->syms, name, SYM_CONST, nt->line);
    p->prog->syms.items[idx].value = v;
    p->prog->syms.items[idx].defined = 1;
}

static void parse_name_list(Parser *p, int is_extern)
{
    Token *t = cur(p);
    const char *name = parse_name(p, "symbol name");
    if (!name) {
        skip_line(p);
        return;
    }
    Program *pr = p->prog;
    if (is_extern) {
        int idx = sym_find(&pr->syms, name);
        if (idx >= 0) {
            if (pr->syms.items[idx].kind != SYM_EXTERN) {
                error_at(p->src, t->line, t->col,
                         "extern '%s' conflicts with existing symbol", name);
            }
        } else {
            idx = sym_add(&pr->syms, name, SYM_EXTERN, t->line);
            pr->syms.items[idx].is_global = 1;
        }
    } else {
        if (pr->nglobals == pr->globals_cap) {
            pr->globals_cap = pr->globals_cap ? pr->globals_cap * 2 : 8;
            pr->globals = xrealloc(pr->globals,
                                   (size_t)pr->globals_cap * sizeof(GlobalRef));
        }
        pr->globals[pr->nglobals].name = name;
        pr->globals[pr->nglobals].line = t->line;
        pr->nglobals++;
    }
    while (accept(p, TK_COMMA)) {
        t = cur(p);
        const char *more = parse_name(p, "symbol name");
        if (!more) {
            skip_line(p);
            return;
        }
        if (is_extern) {
            int idx = sym_find(&pr->syms, more);
            if (idx >= 0) {
                if (pr->syms.items[idx].kind != SYM_EXTERN)
                    error_at(p->src, t->line, t->col,
                             "extern '%s' conflicts with existing symbol", more);
            } else {
                idx = sym_add(&pr->syms, more, SYM_EXTERN, t->line);
                pr->syms.items[idx].is_global = 1;
            }
        } else {
            if (pr->nglobals == pr->globals_cap) {
                pr->globals_cap = pr->globals_cap ? pr->globals_cap * 2 : 8;
                pr->globals = xrealloc(pr->globals,
                                       (size_t)pr->globals_cap * sizeof(GlobalRef));
            }
            pr->globals[pr->nglobals].name = more;
            pr->globals[pr->nglobals].line = t->line;
            pr->nglobals++;
        }
    }
    expect_line_end(p);
}

static void parse_region(Parser *p)
{
    Token *nt = cur(p);
    const char *name = parse_name(p, "region name");
    if (!name) {
        skip_line(p);
        return;
    }
    if (!expect(p, TK_COLON))
        return;
    Token *pt = cur(p);
    Perm perm;
    if (kw(pt, "ro")) {
        perm = PERM_RO;
    } else if (kw(pt, "rw")) {
        perm = PERM_RW;
    } else {
        error_at(p->src, pt->line, pt->col,
                 "expected region permission 'ro' or 'rw'");
        skip_line(p);
        return;
    }
    advance(p);
    if (!expect(p, TK_COMMA))
        return;
    uint64_t size = parse_expr(p, 1);
    if (size == 0 || size > MAX_REGION_SIZE) {
        error_at(p->src, pt->line, pt->col,
                 "region size must be between 1 and %llu bytes",
                 (unsigned long long)MAX_REGION_SIZE);
        size = 1;
    }
    unsigned char *init = NULL;
    size_t init_len = 0;
    if (accept(p, TK_ASSIGN)) {
        if (cur(p)->kind == TK_STRING) {
            Token *st = cur(p);
            advance(p);
            if (st->len > size) {
                error_at(p->src, st->line, st->col,
                         "initializer is %zu bytes but region is %llu bytes",
                         st->len, (unsigned long long)size);
            } else {
                init = xcalloc((size_t)size, 1);
                memcpy(init, st->s, st->len);
                init_len = (size_t)size;
            }
        } else if (accept(p, TK_LBRACE)) {
            init = xcalloc((size_t)size, 1);
            init_len = (size_t)size;
            size_t count = 0;
            if (cur(p)->kind == TK_RBRACE) {
                advance(p);
            } else {
                for (;;) {
                    Token *et = cur(p);
                    uint64_t v = parse_expr(p, 1);
                    if (count >= size) {
                        error_at(p->src, et->line, et->col,
                                 "too many initializer elements for region '%s'",
                                 name);
                    } else {
                        if (v > 255) {
                            error_at(p->src, et->line, et->col,
                                     "initializer value %llu does not fit in a byte",
                                     (unsigned long long)v);
                        }
                        init[count] = (unsigned char)(v & 0xff);
                    }
                    count++;
                    if (accept(p, TK_COMMA)) {
                        if (cur(p)->kind == TK_RBRACE)
                            break;
                        continue;
                    }
                    break;
                }
                expect(p, TK_RBRACE);
            }
        } else {
            error_at(p->src, cur(p)->line, cur(p)->col,
                     "expected string or '{' initializer after '='");
            skip_line(p);
        }
    }
    if (!expect_line_end(p)) {
        xfree(init);
        return;
    }
    Program *pr = p->prog;
    if (pr->nregions == pr->regions_cap) {
        pr->regions_cap = pr->regions_cap ? pr->regions_cap * 2 : 8;
        pr->regions = xrealloc(pr->regions,
                               (size_t)pr->regions_cap * sizeof(RegionDecl));
    }
    RegionDecl *r = &pr->regions[pr->nregions++];
    r->name = name;
    r->sec = p->sec;
    r->perm = perm;
    r->size = size;
    r->init = init;
    r->init_len = init_len;
    r->line = nt->line;
    r->is_stack = 0;
}

/* ---- bounded stack declaration ---- */

static void parse_stack(Parser *p)
{
    Token *nt = cur(p);
    const char *name = parse_name(p, "stack name");
    if (!name) {
        skip_line(p);
        return;
    }
    if (!expect(p, TK_COLON))
        return;
    uint64_t size = parse_expr(p, 1);
    if (size < 16 || size > MAX_REGION_SIZE || (size & 15u) != 0) {
        error_at(p->src, nt->line, nt->col,
                 "stack size must be a multiple of 16 between 16 and %llu bytes",
                 (unsigned long long)MAX_REGION_SIZE);
        size = 16;
    }
    if (!expect_line_end(p))
        return;
    Program *pr = p->prog;
    if (pr->stack_count > 0) {
        error_at(p->src, nt->line, nt->col,
                 "multiple stack declarations (first at line %d)",
                 pr->stack_line);
        return;
    }
    if (pr->nregions == pr->regions_cap) {
        pr->regions_cap = pr->regions_cap ? pr->regions_cap * 2 : 8;
        pr->regions = xrealloc(pr->regions,
                               (size_t)pr->regions_cap * sizeof(RegionDecl));
    }
    RegionDecl *r = &pr->regions[pr->nregions++];
    r->name = name;
    r->sec = SEC_BSS;
    r->perm = PERM_RW;
    r->size = size;
    r->init = NULL;
    r->init_len = 0;
    r->line = nt->line;
    r->is_stack = 1;
    pr->stack_count = 1;
    pr->stack_name = name;
    pr->stack_line = nt->line;
}

/* ---- operands and instructions ---- */

static int size_keyword(const char *s)
{
    if (strcmp(s, "byte") == 0) return 1;
    if (strcmp(s, "word") == 0) return 2;
    if (strcmp(s, "dword") == 0) return 4;
    if (strcmp(s, "qword") == 0) return 8;
    return 0;
}

static int operand_end(Token *t)
{
    return t->kind == TK_COMMA || t->kind == TK_NEWLINE || t->kind == TK_EOF;
}

static Operand parse_operand(Parser *p)
{
    Operand op;
    memset(&op, 0, sizeof(op));
    op.line = cur(p)->line;
    op.col = cur(p)->col;

    if (cur(p)->kind == TK_IDENT && size_keyword(cur(p)->s) &&
        next_tok(p)->kind == TK_LBRACK) {
        op.mem_size = size_keyword(cur(p)->s);
        advance(p);
    }

    if (accept(p, TK_LBRACK)) {
        op.kind = OP_MEM;
        Token *t = cur(p);
        if (t->kind != TK_IDENT) {
            error_at(p->src, t->line, t->col,
                     "expected register or region name in memory operand");
            while (!at_eof(p) && cur(p)->kind != TK_RBRACK &&
                   cur(p)->kind != TK_NEWLINE)
                advance(p);
            accept(p, TK_RBRACK);
            return op;
        }
        const RegInfo *ri = reg_lookup(t->s, t->len);
        if (ri) {
            if (ri->width != 8) {
                error_at(p->src, t->line, t->col,
                         "memory base register must be 64-bit");
                op.mem_has_base = 0;
            } else {
                op.mem_has_base = 1;
                op.mem_base.reg = ri;
            }
            advance(p);
        } else {
            if (is_reserved(t->s)) {
                error_at(p->src, t->line, t->col,
                         "'%s' is not a valid memory base", t->s);
            }
            op.mem_has_sym = 1;
            op.sym = t->s;
            advance(p);
        }

        while (cur(p)->kind == TK_PLUS || cur(p)->kind == TK_MINUS) {
            int sign = cur(p)->kind == TK_PLUS ? 1 : -1;
            Token *st = cur(p);
            advance(p);
            if (sign == 1 && cur(p)->kind == TK_IDENT &&
                reg_lookup(cur(p)->s, cur(p)->len) &&
                !op.mem_has_index &&
                (next_tok(p)->kind == TK_STAR ||
                 next_tok(p)->kind == TK_PLUS ||
                 next_tok(p)->kind == TK_MINUS ||
                 next_tok(p)->kind == TK_RBRACK)) {
                Token *it = cur(p);
                const RegInfo *ir = reg_lookup(it->s, it->len);
                if (ir->width != 8) {
                    error_at(p->src, it->line, it->col,
                             "index register must be 64-bit");
                    advance(p);
                    continue;
                }
                if (ir->code == 4) {
                    error_at(p->src, it->line, it->col,
                             "rsp cannot be used as an index register");
                    advance(p);
                    continue;
                }
                op.mem_has_index = 1;
                op.mem_index.reg = ir;
                op.mem_scale = 1;
                advance(p);
                if (accept(p, TK_STAR)) {
                    Token *sv = cur(p);
                    if (sv->kind != TK_INT) {
                        error_at(p->src, sv->line, sv->col,
                                 "expected scale 1, 2, 4 or 8");
                    } else {
                        if (sv->val != 1 && sv->val != 2 &&
                            sv->val != 4 && sv->val != 8) {
                            error_at(p->src, sv->line, sv->col,
                                     "invalid scale %llu (expected 1, 2, 4 or 8)",
                                     (unsigned long long)sv->val);
                        } else {
                            op.mem_scale = (int)sv->val;
                        }
                        advance(p);
                    }
                }
                continue;
            }
            /* displacement term; an additive expression must be parenthesized */
            uint64_t term = parse_expr(p, 6);
            if (sign < 0)
                term = 0 - term;
            op.mem_disp = (int64_t)((uint64_t)op.mem_disp + term);
            (void)st;
        }
        if (!accept(p, TK_RBRACK)) {
            error_at(p->src, cur(p)->line, cur(p)->col,
                     "expected ']' to close memory operand");
            while (!at_eof(p) && cur(p)->kind != TK_RBRACK &&
                   cur(p)->kind != TK_NEWLINE)
                advance(p);
            accept(p, TK_RBRACK);
        }
        if (!op.mem_has_base && !op.mem_has_sym) {
            /* error was reported above */
        }
        return op;
    }

    Token *t = cur(p);
    if (t->kind == TK_IDENT) {
        const RegInfo *ri = reg_lookup(t->s, t->len);
        if (ri) {
            op.kind = OP_REG;
            op.reg.reg = ri;
            advance(p);
            return op;
        }
        if (operand_end(next_tok(p))) {
            int idx = sym_find(&p->prog->syms, t->s);
            if (idx >= 0 && p->prog->syms.items[idx].kind == SYM_CONST) {
                op.kind = OP_IMM;
                op.imm = p->prog->syms.items[idx].value;
            } else {
                op.kind = OP_SYM;
                op.sym = t->s;
            }
            advance(p);
            return op;
        }
        if (is_reserved(t->s)) {
            error_at(p->src, t->line, t->col,
                     "'%s' cannot appear in an expression", t->s);
            advance(p);
            return op;
        }
    }
    op.kind = OP_IMM;
    op.imm = parse_expr(p, 1);
    return op;
}

/* Map a condition-code suffix to its 4-bit value, or -1. */
static int cc_suffix(const char *s)
{
    static const struct { const char *name; int cc; } t[] = {
        {"o", 0}, {"no", 1}, {"b", 2}, {"c", 2}, {"ae", 3}, {"nc", 3},
        {"e", 4}, {"z", 4}, {"ne", 5}, {"nz", 5}, {"be", 6}, {"na", 6},
        {"a", 7}, {"nb", 7}, {"s", 8}, {"ns", 9}, {"p", 10}, {"np", 11},
        {"l", 12}, {"ge", 13}, {"le", 14}, {"g", 15},
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (strcmp(s, t[i].name) == 0)
            return t[i].cc;
    return -1;
}

static void parse_instruction(Parser *p)
{
    Token *mt = cur(p);
    Mnemonic mn;
    int cc = -1;
    size_t nlen = strlen(mt->s);
    if (nlen > 3 && strncmp(mt->s, "set", 3) == 0 &&
        (cc = cc_suffix(mt->s + 3)) >= 0) {
        mn = MN_SETCC;
    } else if (nlen > 4 && strncmp(mt->s, "cmov", 4) == 0 &&
               (cc = cc_suffix(mt->s + 4)) >= 0) {
        mn = MN_CMOVCC;
    } else if (!lookup_mnemonic(mt->s, &mn)) {
        error_at(p->src, mt->line, mt->col, "unknown instruction '%s'", mt->s);
        skip_line(p);
        return;
    }
    advance(p);
    Instr ins;
    memset(&ins, 0, sizeof(ins));
    ins.mn = mn;
    ins.cc = cc;
    ins.line = mt->line;
    ins.unsafe = p->unsafe_depth > 0;
    if (!at_line_end(p)) {
        for (;;) {
            if (ins.nops == 2) {
                error_at(p->src, cur(p)->line, cur(p)->col,
                         "too many operands for instruction");
                skip_line(p);
                return;
            }
            Operand op = parse_operand(p);
            ins.ops[ins.nops++] = op;
            if (accept(p, TK_COMMA))
                continue;
            break;
        }
    }
    if (!at_line_end(p)) {
        error_at(p->src, cur(p)->line, cur(p)->col,
                 "unexpected %s after operands", kind_name(cur(p)->kind));
        skip_line(p);
        return;
    }
    accept(p, TK_NEWLINE);
    Program *pr = p->prog;
    if (pr->nitems == pr->items_cap) {
        pr->items_cap = pr->items_cap ? pr->items_cap * 2 : 64;
        pr->items = xrealloc(pr->items, (size_t)pr->items_cap * sizeof(Item));
    }
    Item *it = &pr->items[pr->nitems++];
    memset(it, 0, sizeof(*it));
    it->is_label = 0;
    it->line = mt->line;
    it->instr = ins;
}

static void parse_statement(Parser *p)
{
    /* label definition at start of statement */
    while (cur(p)->kind == TK_IDENT && next_tok(p)->kind == TK_COLON) {
        Token *lt = cur(p);
        if (is_reserved(lt->s)) {
            error_at(p->src, lt->line, lt->col, "'%s' is a reserved name",
                     lt->s);
        } else if (p->sec != SEC_TEXT) {
            error_at(p->src, lt->line, lt->col,
                     "labels are only allowed in section text");
        } else {
            Program *pr = p->prog;
            if (pr->nitems == pr->items_cap) {
                pr->items_cap = pr->items_cap ? pr->items_cap * 2 : 64;
                pr->items = xrealloc(pr->items,
                                     (size_t)pr->items_cap * sizeof(Item));
            }
            Item *it = &pr->items[pr->nitems++];
            memset(it, 0, sizeof(*it));
            it->is_label = 1;
            it->label = lt->s;
            it->line = lt->line;
        }
        advance(p);
        advance(p);
        if (at_line_end(p)) {
            accept(p, TK_NEWLINE);
            return;
        }
    }

    if (at_line_end(p)) {
        accept(p, TK_NEWLINE);
        return;
    }

    Token *t = cur(p);
    if (t->kind == TK_IDENT) {
        if (strcmp(t->s, "section") == 0) {
            advance(p);
            parse_section(p);
            return;
        }
        if (strcmp(t->s, "region") == 0) {
            advance(p);
            parse_region(p);
            return;
        }
        if (strcmp(t->s, "stack") == 0) {
            advance(p);
            parse_stack(p);
            return;
        }
        if (strcmp(t->s, "const") == 0) {
            advance(p);
            parse_const(p);
            return;
        }
        if (strcmp(t->s, "global") == 0) {
            advance(p);
            parse_name_list(p, 0);
            return;
        }
        if (strcmp(t->s, "extern") == 0) {
            advance(p);
            parse_name_list(p, 1);
            return;
        }
        if (strcmp(t->s, "unsafe") == 0) {
            advance(p);
            if (!accept(p, TK_LBRACE)) {
                error_at(p->src, cur(p)->line, cur(p)->col,
                         "expected '{' after unsafe");
                skip_line(p);
                return;
            }
            if (!expect_line_end(p))
                return;
            p->unsafe_depth++;
            return;
        }
        if (p->sec != SEC_TEXT) {
            error_at(p->src, t->line, t->col,
                     "instructions are only allowed in section text");
            skip_line(p);
            return;
        }
        parse_instruction(p);
        return;
    }
    if (t->kind == TK_RBRACE) {
        if (p->unsafe_depth == 0) {
            error_at(p->src, t->line, t->col, "unexpected '}'");
            skip_line(p);
            return;
        }
        advance(p);
        p->unsafe_depth--;
        expect_line_end(p);
        return;
    }
    error_at(p->src, t->line, t->col, "unexpected %s at start of statement",
             kind_name(t->kind));
    skip_line(p);
}

/* ---- region layout pass ---- */

static void layout_regions(Program *p, const Source *src)
{
    for (int i = 0; i < p->nregions; i++) {
        RegionDecl *r = &p->regions[i];
        int idx = sym_find(&p->syms, r->name);
        if (idx >= 0) {
            error_line(src, r->line, "duplicate definition of '%s'", r->name);
            xfree(r->init);
            r->init = NULL;
            continue;
        }
        idx = sym_add(&p->syms, r->name, SYM_REGION, r->line);
        Symbol *s = &p->syms.items[idx];
        s->defined = 1;
        s->perm = r->perm;
        s->sec = r->sec;
        s->size = r->size;
        s->offset = 0;
        s->is_stack = r->is_stack;

        if (r->sec == SEC_TEXT || r->sec == SEC_NONE) {
            error_line(src, r->line,
                       "region '%s' must be declared in section rodata, data or bss",
                       r->name);
            xfree(r->init);
            r->init = NULL;
            r->size = 0;
            continue;
        }
        if (r->sec == SEC_RODATA && r->perm != PERM_RO) {
            error_line(src, r->line,
                       "region '%s' in section rodata must have permission ro",
                       r->name);
        }
        if ((r->sec == SEC_DATA || r->sec == SEC_BSS) &&
            r->perm != PERM_RW) {
            error_line(src, r->line,
                       "region '%s' in section %s must have permission rw",
                       r->name, r->sec == SEC_DATA ? "data" : "bss");
        }
        if (r->sec == SEC_DATA && r->init == NULL) {
            error_line(src, r->line,
                       "region '%s' in section data requires an initializer",
                       r->name);
        }
        if (r->sec == SEC_BSS && r->init != NULL) {
            error_line(src, r->line,
                       "region '%s' in section bss cannot have an initializer",
                       r->name);
        }
        if (r->sec == SEC_RODATA && r->init == NULL) {
            error_line(src, r->line,
                       "region '%s' in section rodata requires an initializer",
                       r->name);
        }

        if (r->sec == SEC_RODATA) {
            s->offset = p->rodata.len;
            bytes_put(&p->rodata, r->init, r->init_len);
        } else if (r->sec == SEC_DATA) {
            s->offset = p->data.len;
            bytes_put(&p->data, r->init, r->init_len);
        } else {
            if (r->is_stack)
                p->bss_size = (p->bss_size + 15u) & ~(uint64_t)15u;
            s->offset = p->bss_size;
            p->bss_size += r->size;
            if (r->is_stack)
                p->bss_size = (p->bss_size + 15u) & ~(uint64_t)15u;
        }
        xfree(r->init);
        r->init = NULL;
    }
}

void parse_source(const Source *src, Program *p)
{
    TokList toks;
    lex_source(src, &toks);

    memset(p, 0, sizeof(*p));
    p->input_path = src->path;
    p->src = src;
    sym_init(&p->syms);
    bytes_init(&p->text);
    bytes_init(&p->rodata);
    bytes_init(&p->data);
    bytes_init(&p->bss);

    Parser ps;
    memset(&ps, 0, sizeof(ps));
    ps.src = src;
    ps.toks = toks.items;
    ps.ntoks = toks.count;
    ps.pos = 0;
    ps.prog = p;
    ps.sec = SEC_NONE;
    ps.unsafe_depth = 0;

    while (!at_eof(&ps)) {
        if (cur(&ps)->kind == TK_NEWLINE) {
            advance(&ps);
            continue;
        }
        parse_statement(&ps);
    }
    if (ps.unsafe_depth > 0) {
        error_at(src, cur(&ps)->line, cur(&ps)->col,
                 "unterminated unsafe block");
    }
    layout_regions(p, src);
    xfree(toks.items);
}
