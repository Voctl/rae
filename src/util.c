#include "rae.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *g_prog_name = "rae";
int g_error_count = 0;

/* ---- tracked heap allocation ---- */

typedef struct Alloc {
    struct Alloc *next;
    struct Alloc *prev;
    size_t size;
} Alloc;

static Alloc *alloc_head;

static void release_all_allocs(void)
{
    Alloc *a = alloc_head;
    alloc_head = NULL;
    while (a) {
        Alloc *next = a->next;
        free(a);
        a = next;
    }
}

static void track_init(void)
{
    static int done;
    if (!done) {
        atexit(release_all_allocs);
        done = 1;
    }
}

static Alloc *alloc_new(size_t n)
{
    track_init();
    Alloc *a = malloc(sizeof(*a) + (n ? n : 1));
    if (!a) {
        fprintf(stderr, "%s: out of memory\n", g_prog_name);
        exit(2);
    }
    a->size = n;
    a->prev = NULL;
    a->next = alloc_head;
    if (alloc_head)
        alloc_head->prev = a;
    alloc_head = a;
    return a;
}

static void alloc_unlink(Alloc *a)
{
    if (a->prev)
        a->prev->next = a->next;
    else
        alloc_head = a->next;
    if (a->next)
        a->next->prev = a->prev;
    free(a);
}

void *xmalloc(size_t n)
{
    return alloc_new(n) + 1;
}

void *xcalloc(size_t n, size_t sz)
{
    if (sz && n > SIZE_MAX / sz)
        fatal("allocation size overflow");
    void *p = xmalloc(n * sz);
    memset(p, 0, n * sz);
    return p;
}

void *xrealloc(void *p, size_t n)
{
    if (!p)
        return xmalloc(n);
    Alloc *old = (Alloc *)p - 1;
    Alloc *fresh = alloc_new(n);
    size_t copy = old->size < n ? old->size : n;
    if (copy)
        memcpy(fresh + 1, p, copy);
    alloc_unlink(old);
    return fresh + 1;
}

void xfree(void *p)
{
    if (!p)
        return;
    alloc_unlink((Alloc *)p - 1);
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s);
    return xstrndup(s, n);
}

char *xstrndup(const char *s, size_t n)
{
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

/* ---- arena ---- */

typedef struct ArenaChunk {
    struct ArenaChunk *next;
    size_t used;
    size_t cap;
    unsigned char data[];
} ArenaChunk;

typedef struct ArenaBig {
    struct ArenaBig *next;
    void *ptr;
} ArenaBig;

static ArenaChunk *arena_head;
static ArenaBig *arena_big;

void *arena_alloc(size_t n)
{
    size_t need = (n + 15) & ~(size_t)15;
    if (need == 0)
        need = 16;
    if (!arena_head || arena_head->cap - arena_head->used < need) {
        size_t cap = need > 65536 ? need : 65536;
        ArenaChunk *c = malloc(sizeof(*c) + cap);
        if (!c) {
            fprintf(stderr, "%s: out of memory\n", g_prog_name);
            exit(2);
        }
        c->next = arena_head;
        c->used = 0;
        c->cap = cap;
        arena_head = c;
    }
    void *p = arena_head->data + arena_head->used;
    arena_head->used += need;
    return p;
}

char *arena_strndup(const char *s, size_t n)
{
    char *p = arena_alloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

void arena_release(void)
{
    while (arena_head) {
        ArenaChunk *n = arena_head->next;
        free(arena_head);
        arena_head = n;
    }
    while (arena_big) {
        ArenaBig *n = arena_big->next;
        free(arena_big->ptr);
        free(arena_big);
        arena_big = n;
    }
}

/* ---- byte buffers ---- */

void bytes_init(Bytes *b)
{
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void bytes_free(Bytes *b)
{
    xfree(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void bytes_reserve(Bytes *b, size_t extra)
{
    if (b->len + extra <= b->cap)
        return;
    size_t cap = b->cap ? b->cap * 2 : 256;
    while (cap < b->len + extra)
        cap *= 2;
    b->data = xrealloc(b->data, cap);
    b->cap = cap;
}

void bytes_put8(Bytes *b, unsigned v)
{
    bytes_reserve(b, 1);
    b->data[b->len++] = (unsigned char)v;
}

void bytes_put16(Bytes *b, unsigned v)
{
    bytes_put8(b, v & 0xff);
    bytes_put8(b, (v >> 8) & 0xff);
}

void bytes_put32(Bytes *b, uint32_t v)
{
    bytes_put8(b, v & 0xff);
    bytes_put8(b, (v >> 8) & 0xff);
    bytes_put8(b, (v >> 16) & 0xff);
    bytes_put8(b, (v >> 24) & 0xff);
}

void bytes_put64(Bytes *b, uint64_t v)
{
    bytes_put32(b, (uint32_t)v);
    bytes_put32(b, (uint32_t)(v >> 32));
}

void bytes_put(Bytes *b, const void *p, size_t n)
{
    if (!n)
        return;
    bytes_reserve(b, n);
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

void bytes_pad(Bytes *b, size_t align)
{
    if (align <= 1)
        return;
    size_t rem = b->len % align;
    if (rem)
        bytes_reserve(b, align - rem);
    while (b->len % align)
        bytes_put8(b, 0);
}

void bytes_patch32(Bytes *b, size_t off, uint32_t v)
{
    if (off + 4 > b->len)
        fatal("internal error: patch32 out of range");
    b->data[off] = (unsigned char)(v & 0xff);
    b->data[off + 1] = (unsigned char)((v >> 8) & 0xff);
    b->data[off + 2] = (unsigned char)((v >> 16) & 0xff);
    b->data[off + 3] = (unsigned char)((v >> 24) & 0xff);
}

void bytes_patch64(Bytes *b, size_t off, uint64_t v)
{
    bytes_patch32(b, off, (uint32_t)v);
    bytes_patch32(b, off + 4, (uint32_t)(v >> 32));
}

/* ---- diagnostics ---- */

FILE *g_diag_out;

static FILE *diag(void)
{
    return g_diag_out ? g_diag_out : stderr;
}

static void print_source_line(const Source *s, int line, int col)
{
    FILE *out = diag();
    if (!s || !s->src)
        return;
    size_t start = 0;
    int cur = 1;
    while (cur < line && start < s->len) {
        if (s->src[start] == '\n')
            cur++;
        start++;
    }
    if (cur != line)
        return;
    size_t end = start;
    while (end < s->len && s->src[end] != '\n')
        end++;
    if (end > start && s->src[end - 1] == '\r')
        end--;
    fprintf(out, "%.*s\n", (int)(end - start), s->src + start);
    if (col < 1)
        col = 1;
    for (int i = 1; i < col; i++)
        fputc(' ', out);
    fputs("^\n", out);
}

static void verror(const Source *s, int line, int col, const char *fmt,
                   va_list ap)
{
    FILE *out = diag();
    g_error_count++;
    if (s && s->path)
        fprintf(out, "%s:", s->path);
    else
        fprintf(out, "%s:", g_prog_name);
    if (line > 0)
        fprintf(out, "%d:%d: ", line, col > 0 ? col : 1);
    else
        fputc(' ', out);
    fputs("error: ", out);
    vfprintf(out, fmt, ap);
    fputc('\n', out);
    if (s && line > 0)
        print_source_line(s, line, col);
}

void error_at(const Source *s, int line, int col, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    verror(s, line, col, fmt, ap);
    va_end(ap);
}

void error_line(const Source *s, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    verror(s, line, 1, fmt, ap);
    va_end(ap);
}

void fatal(const char *fmt, ...)
{
    va_list ap;
    FILE *out = diag();
    fprintf(out, "%s: fatal: ", g_prog_name);
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fputc('\n', out);
    exit(2);
}

/* ---- symbol table ---- */

static uint32_t hash_str(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 16777619u;
    }
    return h;
}

void sym_init(SymTable *t)
{
    memset(t, 0, sizeof(*t));
    t->slot_cap = 64;
    t->slots = xmalloc((size_t)t->slot_cap * sizeof(int));
    for (int i = 0; i < t->slot_cap; i++)
        t->slots[i] = -1;
}

void sym_release(SymTable *t)
{
    xfree(t->items);
    xfree(t->slots);
    memset(t, 0, sizeof(*t));
}

static void sym_rehash(SymTable *t)
{
    int ncap = t->slot_cap * 2;
    int *nslots = xmalloc((size_t)ncap * sizeof(int));
    for (int i = 0; i < ncap; i++)
        nslots[i] = -1;
    for (int i = 0; i < t->count; i++) {
        uint32_t h = hash_str(t->items[i].name) & (uint32_t)(ncap - 1);
        while (nslots[h] != -1)
            h = (h + 1) & (uint32_t)(ncap - 1);
        nslots[h] = i;
    }
    xfree(t->slots);
    t->slots = nslots;
    t->slot_cap = ncap;
}

int sym_find(const SymTable *t, const char *name)
{
    if (!t->slots || !name)
        return -1;
    uint32_t h = hash_str(name) & (uint32_t)(t->slot_cap - 1);
    while (t->slots[h] != -1) {
        if (strcmp(t->items[t->slots[h]].name, name) == 0)
            return t->slots[h];
        h = (h + 1) & (uint32_t)(t->slot_cap - 1);
    }
    return -1;
}

int sym_add(SymTable *t, const char *name, SymKind kind, int line)
{
    if (sym_find(t, name) >= 0)
        return -1;
    if (t->count + 1 > t->slot_cap / 2)
        sym_rehash(t);
    if (t->count == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 32;
        t->items = xrealloc(t->items, (size_t)t->cap * sizeof(Symbol));
    }
    int idx = t->count++;
    Symbol *s = &t->items[idx];
    memset(s, 0, sizeof(*s));
    s->name = arena_strndup(name, strlen(name));
    s->kind = kind;
    s->sec = SEC_NONE;
    s->line = line;
    s->elfsym = -1;
    uint32_t h = hash_str(name) & (uint32_t)(t->slot_cap - 1);
    while (t->slots[h] != -1)
        h = (h + 1) & (uint32_t)(t->slot_cap - 1);
    t->slots[h] = idx;
    return idx;
}

void sym_define(SymTable *t, Symbol *s)
{
    (void)t;
    s->defined = 1;
}
