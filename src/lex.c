#include "rae.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const Source *src;
    size_t pos;
    int line;
    int col;
    TokList *out;
} Lexer;

static void tok_push(TokList *l, Token t)
{
    if (l->count == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 256;
        l->items = xrealloc(l->items, l->cap * sizeof(Token));
    }
    l->items[l->count++] = t;
}

static int at_end(const Lexer *lx)
{
    return lx->pos >= lx->src->len;
}

static char peek(const Lexer *lx)
{
    return at_end(lx) ? '\0' : lx->src->src[lx->pos];
}

static char peek2(const Lexer *lx)
{
    return lx->pos + 1 >= lx->src->len ? '\0' : lx->src->src[lx->pos + 1];
}

static char advance(Lexer *lx)
{
    char c = lx->src->src[lx->pos++];
    if (c == '\n') {
        lx->line++;
        lx->col = 1;
    } else {
        lx->col++;
    }
    return c;
}

static void skip_comment(Lexer *lx)
{
    while (!at_end(lx) && peek(lx) != '\n')
        advance(lx);
}

static int is_ident_start(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
           c == '.';
}

static int is_ident_char(char c)
{
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Reads one escape after the backslash. Returns decoded byte or -1. */
static int read_escape(Lexer *lx, int *had_error)
{
    if (at_end(lx)) {
        error_at(lx->src, lx->line, lx->col, "unterminated escape sequence");
        *had_error = 1;
        return 0;
    }
    char e = advance(lx);
    switch (e) {
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    case '0': return '\0';
    case '\\': return '\\';
    case '"': return '"';
    case '\'': return '\'';
    case 'x': {
        int h1 = hexval(peek(lx));
        if (h1 < 0) {
            error_at(lx->src, lx->line, lx->col,
                     "\\x escape requires two hex digits");
            *had_error = 1;
            return 0;
        }
        advance(lx);
        int h2 = hexval(peek(lx));
        if (h2 < 0) {
            error_at(lx->src, lx->line, lx->col,
                     "\\x escape requires two hex digits");
            *had_error = 1;
            return h1;
        }
        advance(lx);
        return h1 * 16 + h2;
    }
    default:
        error_at(lx->src, lx->line, lx->col, "unknown escape sequence '\\%c'",
                 e);
        *had_error = 1;
        return 0;
    }
}

static void lex_string(Lexer *lx)
{
    int line = lx->line, col = lx->col;
    advance(lx); /* opening quote */
    size_t cap = 32, len = 0;
    unsigned char *buf = xmalloc(cap);
    int bad = 0;
    for (;;) {
        if (at_end(lx) || peek(lx) == '\n') {
            error_at(lx->src, line, col, "unterminated string literal");
            bad = 1;
            break;
        }
        if (peek(lx) == '"') {
            advance(lx);
            break;
        }
        int c;
        if (peek(lx) == '\\') {
            advance(lx);
            c = read_escape(lx, &bad);
        } else {
            c = (unsigned char)advance(lx);
        }
        if (len == cap) {
            cap *= 2;
            buf = xrealloc(buf, cap);
        }
        buf[len++] = (unsigned char)c;
    }
    if (!bad) {
        char *s = arena_alloc(len + 1);
        memcpy(s, buf, len);
        s[len] = '\0';
        Token t = {0};
        t.kind = TK_STRING;
        t.line = line;
        t.col = col;
        t.s = s;
        t.len = len;
        tok_push(lx->out, t);
    }
    xfree(buf);
}

static void lex_char(Lexer *lx)
{
    int line = lx->line, col = lx->col;
    advance(lx);
    int bad = 0;
    int c;
    if (at_end(lx) || peek(lx) == '\n') {
        error_at(lx->src, line, col, "unterminated character literal");
        return;
    }
    if (peek(lx) == '\\') {
        advance(lx);
        c = read_escape(lx, &bad);
    } else if (peek(lx) == '\'') {
        error_at(lx->src, line, col, "empty character literal");
        advance(lx);
        return;
    } else {
        c = (unsigned char)advance(lx);
    }
    if (at_end(lx) || peek(lx) != '\'') {
        error_at(lx->src, line, col, "unterminated character literal");
        while (!at_end(lx) && peek(lx) != '\n' && peek(lx) != '\'')
            advance(lx);
        if (peek(lx) == '\'')
            advance(lx);
        return;
    }
    advance(lx);
    if (bad)
        return;
    Token t = {0};
    t.kind = TK_CHAR;
    t.line = line;
    t.col = col;
    t.val = (uint64_t)c;
    tok_push(lx->out, t);
}

static void lex_number(Lexer *lx)
{
    int line = lx->line, col = lx->col;
    unsigned base = 10;
    int digits = 0;
    int overflow = 0;
    if (peek(lx) == '0' && (peek2(lx) == 'x' || peek2(lx) == 'X')) {
        advance(lx);
        advance(lx);
        base = 16;
    } else if (peek(lx) == '0' && (peek2(lx) == 'b' || peek2(lx) == 'B')) {
        advance(lx);
        advance(lx);
        base = 2;
    }
    uint64_t v = 0;
    for (;;) {
        char c = peek(lx);
        int d;
        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (c >= 'a' && c <= 'f')
            d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            d = c - 'A' + 10;
        else
            break;
        if ((unsigned)d >= base)
            break;
        advance(lx);
        digits++;
        if (v > (UINT64_MAX - (uint64_t)d) / base)
            overflow = 1;
        else
            v = v * base + (uint64_t)d;
    }
    if (is_ident_start(peek(lx)) && digits > 0) {
        error_at(lx->src, lx->line, lx->col, "invalid character in numeric literal");
        while (is_ident_char(peek(lx)))
            advance(lx);
    }
    if (digits == 0) {
        error_at(lx->src, line, col, "numeric literal has no digits");
    } else if (overflow) {
        error_at(lx->src, line, col, "integer literal out of range");
        v = 0;
    }
    Token t = {0};
    t.kind = TK_INT;
    t.line = line;
    t.col = col;
    t.val = v;
    tok_push(lx->out, t);
}

static void lex_ident(Lexer *lx)
{
    int line = lx->line, col = lx->col;
    size_t start = lx->pos;
    while (is_ident_char(peek(lx)))
        advance(lx);
    size_t len = lx->pos - start;
    Token t = {0};
    t.kind = TK_IDENT;
    t.line = line;
    t.col = col;
    t.s = arena_strndup(lx->src->src + start, len);
    t.len = len;
    tok_push(lx->out, t);
}

void lex_source(const Source *src, TokList *out)
{
    memset(out, 0, sizeof(*out));
    Lexer lx = {src, 0, 1, 1, out};
    for (;;) {
        char c = peek(&lx);
        if (c == '\0' && at_end(&lx))
            break;
        if (c == ' ' || c == '\t' || c == '\r') {
            advance(&lx);
            continue;
        }
        if (c == ';') {
            skip_comment(&lx);
            continue;
        }
        if (c == '\n') {
            Token t = {0};
            t.kind = TK_NEWLINE;
            t.line = lx.line;
            t.col = lx.col;
            advance(&lx);
            tok_push(out, t);
            continue;
        }
        if (c == '"') {
            lex_string(&lx);
            continue;
        }
        if (c == '\'') {
            lex_char(&lx);
            continue;
        }
        if (c >= '0' && c <= '9') {
            lex_number(&lx);
            continue;
        }
        if (is_ident_start(c)) {
            lex_ident(&lx);
            continue;
        }
        int line = lx.line, col = lx.col;
        advance(&lx);
        Token t = {0};
        t.line = line;
        t.col = col;
        switch (c) {
        case ':': t.kind = TK_COLON; break;
        case ',': t.kind = TK_COMMA; break;
        case '[': t.kind = TK_LBRACK; break;
        case ']': t.kind = TK_RBRACK; break;
        case '{': t.kind = TK_LBRACE; break;
        case '}': t.kind = TK_RBRACE; break;
        case '(': t.kind = TK_LPAREN; break;
        case ')': t.kind = TK_RPAREN; break;
        case '+': t.kind = TK_PLUS; break;
        case '-': t.kind = TK_MINUS; break;
        case '*': t.kind = TK_STAR; break;
        case '/': t.kind = TK_SLASH; break;
        case '%': t.kind = TK_PERCENT; break;
        case '&': t.kind = TK_AMP; break;
        case '|': t.kind = TK_PIPE; break;
        case '^': t.kind = TK_CARET; break;
        case '~': t.kind = TK_TILDE; break;
        case '=': t.kind = TK_ASSIGN; break;
        case '<':
            if (peek(&lx) == '<') {
                advance(&lx);
                t.kind = TK_SHL;
            } else {
                error_at(src, line, col, "unexpected character '<' (expected '<<')");
                continue;
            }
            break;
        case '>':
            if (peek(&lx) == '>') {
                advance(&lx);
                t.kind = TK_SHR;
            } else {
                error_at(src, line, col, "unexpected character '>' (expected '>>')");
                continue;
            }
            break;
        default:
            error_at(src, line, col, "unexpected character '%c'", c);
            continue;
        }
        tok_push(out, t);
    }
    Token eof = {0};
    eof.kind = TK_EOF;
    eof.line = lx.line;
    eof.col = lx.col;
    tok_push(out, eof);
}
