#include "testutil.h"
#include "rae.h"

#include <elf.h>
#include <stdarg.h>

static const char *g_rae = "./rae";
static char *g_work;
static char *g_src_path;
static const char *g_cur_test = "";
static int g_failures;
static int g_checks;

static void failf(const char *fmt, ...)
{
    va_list ap;
    g_failures++;
    fprintf(stderr, "FAIL %s: ", g_cur_test);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

#define CHECK_MSG(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        fprintf(stderr, "FAIL %s (%s:%d): ", g_cur_test, __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } \
} while (0)

#define CHECK(cond) CHECK_MSG(cond, "%s", #cond)

static RunResult run_rae5(const char *a, const char *b, const char *c,
                          const char *d, const char *e)
{
    const char *argv[8];
    int n = 0;
    argv[n++] = g_rae;
    if (a) argv[n++] = a;
    if (b) argv[n++] = b;
    if (c) argv[n++] = c;
    if (d) argv[n++] = d;
    if (e) argv[n++] = e;
    argv[n] = NULL;
    RunResult r;
    if (!run_cmd(argv, &r, 15000)) {
        memset(&r, 0, sizeof(r));
        r.out = malloc(1);
        r.err = malloc(32);
        if (r.out) r.out[0] = '\0';
        if (r.err) strcpy(r.err, "run_cmd failed");
    }
    return r;
}

static void write_src(const char *src)
{
    if (!write_text(g_src_path, src))
        failf("cannot write temporary source %s", g_src_path);
}

static int file_exists(const char *path)
{
    return access(path, F_OK) == 0;
}

/* ---- ELF readers used by the object tests ---- */

typedef struct {
    unsigned char *data;
    size_t size;
    uint64_t shoff;
    uint16_t shnum;
    uint16_t shstrndx;
} ElfFile;

static uint16_t le16(const unsigned char *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t le64(const unsigned char *p)
{
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static void elf_close(ElfFile *e)
{
    free(e->data);
    memset(e, 0, sizeof(*e));
}

static int elf_open(const char *path, ElfFile *e)
{
    memset(e, 0, sizeof(*e));
    if (!read_file(path, &e->data, &e->size))
        return 0;
    if (e->size < 64 || memcmp(e->data, "\x7f" "ELF", 4) != 0) {
        elf_close(e);
        return 0;
    }
    if (e->data[4] != 2 || e->data[5] != 1) {
        elf_close(e);
        return 0;
    }
    e->shoff = le64(e->data + 40);
    uint16_t shentsize = le16(e->data + 58);
    e->shnum = le16(e->data + 60);
    e->shstrndx = le16(e->data + 62);
    if (shentsize != 64 || e->shnum == 0 || e->shstrndx >= e->shnum ||
        e->shoff > e->size ||
        (uint64_t)e->shnum * 64 > e->size - e->shoff) {
        elf_close(e);
        return 0;
    }
    return 1;
}

static void elf_shdr(const ElfFile *e, int idx, Elf64_Shdr *s)
{
    const unsigned char *p = e->data + e->shoff + (size_t)idx * 64;
    memset(s, 0, sizeof(*s));
    s->sh_name = le32(p);
    s->sh_type = le32(p + 4);
    s->sh_flags = le64(p + 8);
    s->sh_addr = le64(p + 16);
    s->sh_offset = le64(p + 24);
    s->sh_size = le64(p + 32);
    s->sh_link = le32(p + 40);
    s->sh_info = le32(p + 44);
    s->sh_addralign = le64(p + 48);
    s->sh_entsize = le64(p + 56);
}

static int elf_find(const ElfFile *e, const char *name, int *idx_out,
                    Elf64_Shdr *sh_out)
{
    Elf64_Shdr str;
    elf_shdr(e, e->shstrndx, &str);
    if (str.sh_offset > e->size || str.sh_size > e->size - str.sh_offset)
        return 0;
    const char *names = (const char *)(e->data + str.sh_offset);
    for (int i = 1; i < e->shnum; i++) {
        Elf64_Shdr s;
        elf_shdr(e, i, &s);
        if (s.sh_name < str.sh_size &&
            strcmp(names + s.sh_name, name) == 0) {
            if (idx_out)
                *idx_out = i;
            if (sh_out)
                *sh_out = s;
            return 1;
        }
    }
    return 0;
}

static const unsigned char *elf_data(const ElfFile *e, const Elf64_Shdr *s)
{
    if (s->sh_offset > e->size || s->sh_size > e->size - s->sh_offset)
        return NULL;
    return e->data + s->sh_offset;
}

static void print_bytes(const char *label, const unsigned char *p, size_t n)
{
    fprintf(stderr, "  %s (%zu bytes):", label, n);
    for (size_t i = 0; i < n && i < 64; i++)
        fprintf(stderr, " %02x", p[i]);
    if (n > 64)
        fprintf(stderr, " ...");
    fputc('\n', stderr);
}

/* ---- common test operations ---- */

static void expect_check_ok(const char *src)
{
    write_src(src);
    RunResult r = run_rae5("--check", g_src_path, NULL, NULL, NULL);
    CHECK_MSG(r.ran && r.exited && r.code == 0,
              "--check failed (code=%d sig=%d timed_out=%d)\n%s",
              r.code, r.sig, r.timed_out, r.err ? r.err : "");
    if (r.exited && r.code == 0) {
        CHECK_MSG(r.out && r.out[0] == '\0', "--check wrote to stdout: %s",
                  r.out ? r.out : "");
        CHECK_MSG(r.err && r.err[0] == '\0', "--check wrote to stderr: %s",
                  r.err ? r.err : "");
    }
    run_result_free(&r);
}

static void expect_check_err(const char *src, const char *needle)
{
    write_src(src);
    RunResult r = run_rae5("--check", g_src_path, NULL, NULL, NULL);
    CHECK_MSG(r.ran && r.exited && r.code == 1,
              "expected assembly exit 1, got code=%d sig=%d timed_out=%d\nstderr: %s",
              r.code, r.sig, r.timed_out, r.err ? r.err : "");
    CHECK_MSG(r.err && contains(r.err, ": error: "),
              "diagnostic lacks 'file:line:col: error:' prefix:\n%s",
              r.err ? r.err : "");
    CHECK_MSG(r.err && contains(r.err, needle),
              "diagnostic lacks '%s':\n%s", needle, r.err ? r.err : "");
    run_result_free(&r);
}

static void expect_run(const char *label, const char *src, int want_code,
                       const char *want_err)
{
    write_src(src);
    char *exe = join_path(g_work, "prog.exe");
    RunResult a = run_rae5("-o", exe, g_src_path, NULL, NULL);
    CHECK_MSG(a.ran && a.exited && a.code == 0,
              "[%s] assemble/link failed (code=%d sig=%d timed_out=%d)\n%s",
              label, a.code, a.sig, a.timed_out, a.err ? a.err : "");
    if (a.exited && a.code == 0) {
        const char *argv[] = {exe, NULL};
        RunResult r;
        run_cmd(argv, &r, 5000);
        CHECK_MSG(r.ran && r.exited && r.code == want_code,
                  "[%s] program exit code %d, expected %d (sig=%d timed_out=%d)\nstderr: %s",
                  label, r.code, want_code, r.sig, r.timed_out,
                  r.err ? r.err : "");
        if (want_err) {
            CHECK_MSG(r.err && contains(r.err, want_err),
                      "[%s] stderr lacks '%s':\n%s", label, want_err,
                      r.err ? r.err : "");
        } else {
            CHECK_MSG(r.err && r.err[0] == '\0',
                      "[%s] unexpected stderr:\n%s", label,
                      r.err ? r.err : "");
        }
        run_result_free(&r);
    }
    run_result_free(&a);
    free(exe);
}

static void expect_trap(const char *label, const char *src, const char *needle)
{
    write_src(src);
    char *exe = join_path(g_work, "prog.exe");
    RunResult a = run_rae5("-o", exe, g_src_path, NULL, NULL);
    CHECK_MSG(a.ran && a.exited && a.code == 0,
              "[%s] assemble/link failed (code=%d sig=%d)\n%s", label,
              a.code, a.sig, a.err ? a.err : "");
    if (a.exited && a.code == 0) {
        const char *argv[] = {exe, NULL};
        RunResult r;
        run_cmd(argv, &r, 5000);
        CHECK_MSG(r.ran && r.exited && r.code == 71,
                  "[%s] expected trap exit 71, got %d (sig=%d)\nstderr: %s",
                  label, r.code, r.sig, r.err ? r.err : "");
        CHECK_MSG(r.err && contains(r.err, needle),
                  "[%s] stderr lacks '%s':\n%s", label, needle,
                  r.err ? r.err : "");
        run_result_free(&r);
    }
    run_result_free(&a);
    free(exe);
}

static void expect_text(const char *label, const char *src,
                        const unsigned char *want, size_t want_len)
{
    write_src(src);
    char *out = join_path(g_work, "enc.o");
    RunResult r = run_rae5("-c", "-o", out, g_src_path, NULL);
    if (!(r.ran && r.exited && r.code == 0)) {
        failf("[%s] assembly failed (code=%d sig=%d)\n%s", label, r.code,
              r.sig, r.err ? r.err : "");
        run_result_free(&r);
        free(out);
        return;
    }
    ElfFile e;
    if (!elf_open(out, &e)) {
        failf("[%s] output is not a valid ELF object", label);
        run_result_free(&r);
        free(out);
        return;
    }
    Elf64_Shdr text;
    const unsigned char *data = NULL;
    int found = elf_find(&e, ".text", NULL, &text);
    if (found)
        data = elf_data(&e, &text);
    g_checks++;
    if (!found || !data || text.sh_size != want_len ||
        (want_len && memcmp(data, want, want_len) != 0)) {
        g_failures++;
        fprintf(stderr, "FAIL %s [%s]: .text mismatch\n", g_cur_test, label);
        print_bytes("want", want, want_len);
        if (data)
            print_bytes("got ", data, (size_t)text.sh_size);
        else
            fprintf(stderr, "  .text section missing or truncated\n");
    }
    elf_close(&e);
    run_result_free(&r);
    free(out);
}

static int quiet_stderr(void)
{
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    int dn = open("/dev/null", O_WRONLY);
    if (saved >= 0 && dn >= 0)
        dup2(dn, STDERR_FILENO);
    if (dn >= 0)
        close(dn);
    return saved;
}

static void unquiet_stderr(int saved)
{
    fflush(stderr);
    if (saved >= 0) {
        dup2(saved, STDERR_FILENO);
        close(saved);
    }
}

static void test_lexer(void)
{
    const char *text =
        "; comment\n"
        "start:\n"
        "mov rax, 0x1f\n"
        "add eax, 0b1010 - 7\n"
        "shl rax, 3; tail\n"
        "region msg : ro, 5 = \"A\\n\\x42\\0\"\n"
        "const C = ~'\\x41' | 'Z' ^ 1 & 2 << 2 >> 1\n";
    Source src = {"mem.rae", text, strlen(text)};
    TokList toks;
    g_error_count = 0;
    lex_source(&src, &toks);
    CHECK(g_error_count == 0);

    static const TokKind kinds[] = {
        TK_NEWLINE,
        TK_IDENT, TK_COLON, TK_NEWLINE,
        TK_IDENT, TK_IDENT, TK_COMMA, TK_INT, TK_NEWLINE,
        TK_IDENT, TK_IDENT, TK_COMMA, TK_INT, TK_MINUS, TK_INT,
        TK_NEWLINE,
        TK_IDENT, TK_IDENT, TK_COMMA, TK_INT, TK_NEWLINE,
        TK_IDENT, TK_IDENT, TK_COLON, TK_IDENT, TK_COMMA, TK_INT,
        TK_ASSIGN, TK_STRING, TK_NEWLINE,
        TK_IDENT, TK_IDENT, TK_ASSIGN, TK_TILDE, TK_CHAR, TK_PIPE,
        TK_CHAR, TK_CARET, TK_INT, TK_AMP, TK_INT, TK_SHL, TK_INT,
        TK_SHR, TK_INT, TK_NEWLINE,
        TK_EOF
    };
    size_t nkinds = sizeof(kinds) / sizeof(kinds[0]);
    CHECK_MSG(toks.count == nkinds, "token count %zu, expected %zu",
              toks.count, nkinds);
    for (size_t i = 0; i < nkinds && i < toks.count; i++) {
        CHECK_MSG(toks.items[i].kind == kinds[i],
                  "token %zu kind %d, expected %d", i, toks.items[i].kind,
                  kinds[i]);
    }
    if (toks.count == nkinds) {
        Token *t = toks.items;
        CHECK(t[1].line == 2 && t[1].col == 1 && t[1].len == 5 &&
              memcmp(t[1].s, "start", 5) == 0);
        CHECK(t[7].line == 3 && t[7].col == 10 && t[7].val == 31);
        CHECK(t[12].val == 10 && t[13].kind == TK_MINUS && t[14].val == 7);
        CHECK(t[28].line == 6 && t[28].len == 4 &&
              memcmp(t[28].s, "A\nB\0", 4) == 0);
        CHECK(t[30].len == 5 && memcmp(t[30].s, "const", 5) == 0);
        CHECK(t[31].len == 1 && t[31].s[0] == 'C');
        CHECK(t[34].val == 0x41 && t[36].val == 'Z');
        CHECK(t[41].kind == TK_SHL && t[43].kind == TK_SHR);
        CHECK(t[46].line == 8);
    }
    xfree(toks.items);
    arena_release();
    g_error_count = 0;

    static const char *const bad[] = {
        "@\n",
        "0x\n",
        "0b2\n",
        "18446744073709551616\n",
        "0x1g\n",
        "\"abc\n",
        "\"\\q\"\n",
        "'ab'\n",
        "'\\x1'\n",
        "''\n",
        "\"a\" $\n"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        Source bs = {"bad.rae", bad[i], strlen(bad[i])};
        TokList bt;
        g_error_count = 0;
        int saved = quiet_stderr();
        lex_source(&bs, &bt);
        unquiet_stderr(saved);
        CHECK_MSG(g_error_count > 0, "lexer accepted bad input #%zu: %s", i,
                  bad[i]);
        xfree(bt.items);
        arena_release();
        g_error_count = 0;
    }

    /* Escapes and character constants are decoded, other bytes pass through. */
    const char *esc =
        "\"" "\\r" "\\t" "\\\\" "\\\"" "\\'" "\""
        " " "'\\0'" "\n";
    Source es = {"esc.rae", esc, strlen(esc)};
    TokList et;
    g_error_count = 0;
    lex_source(&es, &et);
    CHECK(g_error_count == 0);
    CHECK(et.count == 4 && et.items[0].kind == TK_STRING &&
          et.items[0].len == 5 &&
          memcmp(et.items[0].s, "\r\t\\\"'", 5) == 0 &&
          et.items[1].kind == TK_CHAR && et.items[1].val == 0 &&
          et.items[2].kind == TK_NEWLINE && et.items[3].kind == TK_EOF);
    xfree(et.items);
    arena_release();
    g_error_count = 0;
}

static void test_arch_tables(void)
{
    static const char *const r64[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    static const char *const r32[16] = {
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
    };
    static const char *const r16[16] = {
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
        "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"
    };
    static const char *const r8[16] = {
        "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
        "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
    };
    const char *const *groups[4] = {r64, r32, r16, r8};
    int widths[4] = {8, 4, 2, 1};
    for (int g = 0; g < 4; g++) {
        for (int i = 0; i < 16; i++) {
            const RegInfo *ri = reg_lookup(groups[g][i], strlen(groups[g][i]));
            CHECK_MSG(ri != NULL, "register %s missing", groups[g][i]);
            if (ri) {
                CHECK_MSG(ri->code == i && ri->width == widths[g],
                          "register %s: code %d width %d", groups[g][i],
                          ri->code, ri->width);
                int want_rex = (g == 3 && i >= 4 && i <= 7);
                CHECK_MSG(ri->need_rex == want_rex,
                          "register %s need_rex %d", groups[g][i],
                          ri->need_rex);
            }
        }
    }
    CHECK(reg_lookup("rax", 4) == NULL);
    CHECK(reg_lookup("RAX", 3) == NULL);
    CHECK(reg_lookup("r16", 3) == NULL);
    CHECK(reg_lookup("ah", 2) == NULL);
    CHECK(reg_lookup("", 0) == NULL);

    struct { const char *name; Mnemonic mn; } mns[] = {
        {"mov", MN_MOV}, {"movzx", MN_MOVZX}, {"movsx", MN_MOVSX},
        {"lea", MN_LEA}, {"push", MN_PUSH}, {"pop", MN_POP},
        {"add", MN_ADD}, {"sub", MN_SUB}, {"and", MN_AND}, {"or", MN_OR},
        {"xor", MN_XOR}, {"cmp", MN_CMP}, {"test", MN_TEST},
        {"inc", MN_INC}, {"dec", MN_DEC}, {"neg", MN_NEG}, {"not", MN_NOT},
        {"imul", MN_IMUL}, {"shl", MN_SHL}, {"sal", MN_SHL},
        {"shr", MN_SHR}, {"sar", MN_SAR}, {"jmp", MN_JMP}, {"call", MN_CALL},
        {"je", MN_JE}, {"jz", MN_JE}, {"jne", MN_JNE}, {"jnz", MN_JNE},
        {"jl", MN_JL}, {"jle", MN_JLE}, {"jg", MN_JG}, {"jge", MN_JGE},
        {"jb", MN_JB}, {"jbe", MN_JBE}, {"ja", MN_JA}, {"jae", MN_JAE},
        {"ret", MN_RET}, {"syscall", MN_SYSCALL}, {"nop", MN_NOP}
    };
    for (size_t i = 0; i < sizeof(mns) / sizeof(mns[0]); i++) {
        Mnemonic mn = MN_NOP;
        int ok = lookup_mnemonic(mns[i].name, &mn);
        CHECK_MSG(ok && mn == mns[i].mn, "mnemonic %s lookup failed",
                  mns[i].name);
    }
    Mnemonic bad = MN_NOP;
    CHECK(!lookup_mnemonic("frobnicate", &bad));
    CHECK(!lookup_mnemonic("MOV", &bad));
    CHECK(!lookup_mnemonic("jz2", &bad));
}

static void check_text_body(const char *label, const char *body,
                            const unsigned char *want, size_t want_len)
{
    char src[8192];
    int stacky = strstr(body, "push") || strstr(body, "pop") ||
                 strstr(body, "call") || strstr(body, "ret") ||
                 strstr(body, "rsp") || strstr(body, "spl") ||
                 strstr(body, "esp");
    int n;
    if (stacky)
        n = snprintf(src, sizeof(src),
                     "section text\nglobal _start\n_start:\nunsafe {\n%s\n}\n", body);
    else
        n = snprintf(src, sizeof(src),
                     "section text\nglobal _start\n_start:\n%s\n", body);
    if (n < 0 || (size_t)n >= sizeof(src)) {
        failf("test source '%s' does not fit buffer", label);
        return;
    }
    expect_text(label, src, want, want_len);
}

static void test_encoding(void)
{
    static const unsigned char b_simple[] = {0x90, 0xC3};
    check_text_body("nop-ret", "nop\nret\n", b_simple, sizeof(b_simple));

    static const unsigned char b_mov_imm[] = {
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x49, 0xB8, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    check_text_body("mov-imm64", "mov rax, 0x1122334455667788\nmov r8, 0x99\n",
                    b_mov_imm, sizeof(b_mov_imm));

    static const unsigned char b_mov_imm32[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x41, 0xB8, 0x02, 0x00, 0x00, 0x00
    };
    check_text_body("mov-imm32", "mov eax, 1\nmov r8d, 2\n", b_mov_imm32,
                    sizeof(b_mov_imm32));

    static const unsigned char b_mov_imm16[] = {
        0x66, 0xB8, 0x03, 0x00,
        0x66, 0x41, 0xB8, 0x04, 0x00
    };
    check_text_body("mov-imm16", "mov ax, 3\nmov r8w, 4\n", b_mov_imm16,
                    sizeof(b_mov_imm16));

    static const unsigned char b_mov_imm8[] = {
        0xB0, 0x05, 0x40, 0xB4, 0x06, 0x41, 0xB0, 0x07
    };
    check_text_body("mov-imm8", "mov al, 5\nmov spl, 6\nmov r8b, 7\n",
                    b_mov_imm8, sizeof(b_mov_imm8));

    static const unsigned char b_mov_reg[] = {
        0x48, 0x8B, 0xC3,
        0x4D, 0x8B, 0xC1,
        0x8B, 0xC1,
        0x40, 0x8A, 0xE5
    };
    check_text_body("mov-reg",
                    "mov rax, rbx\nmov r8, r9\nmov eax, ecx\nmov spl, bpl\n",
                    b_mov_reg, sizeof(b_mov_reg));

    static const unsigned char b_alu_reg[] = {
        0x48, 0x01, 0xD8,
        0x29, 0xC8,
        0x4D, 0x21, 0xC8,
        0x08, 0xC8
    };
    check_text_body("alu-reg",
                    "add rax, rbx\nsub eax, ecx\nand r8, r9\nor al, cl\n",
                    b_alu_reg, sizeof(b_alu_reg));

    static const unsigned char b_alu_imm[] = {
        0x48, 0x81, 0xC0, 0x05, 0x00, 0x00, 0x00,
        0x49, 0x81, 0xE8, 0x08, 0x00, 0x00, 0x00,
        0x48, 0x81, 0xFA, 0x07, 0x00, 0x00, 0x00
    };
    check_text_body("alu-imm",
                    "add rax, 5\nsub r8, 8\ncmp rdx, 7\n",
                    b_alu_imm, sizeof(b_alu_imm));

    static const unsigned char b_test[] = {
        0x48, 0x85, 0xD8,
        0xF6, 0xC0, 0x01,
        0x40, 0xF6, 0xC4, 0x02
    };
    check_text_body("test", "test rax, rbx\ntest al, 1\ntest spl, 2\n",
                    b_test, sizeof(b_test));

    static const unsigned char b_unary[] = {
        0x48, 0xFF, 0xC1,
        0x48, 0xFF, 0xCA,
        0x49, 0xF7, 0xD0,
        0x49, 0xF7, 0xD9
    };
    check_text_body("unary", "inc rcx\ndec rdx\nnot r8\nneg r9\n", b_unary,
                    sizeof(b_unary));

    static const unsigned char b_imul[] = {
        0x48, 0x0F, 0xAF, 0xC1,
        0x4D, 0x0F, 0xAF, 0xC1
    };
    check_text_body("imul", "imul rax, rcx\nimul r8, r9\n", b_imul,
                    sizeof(b_imul));

    static const unsigned char b_shift[] = {
        0x48, 0xC1, 0xE0, 0x02,
        0x48, 0xD3, 0xE8,
        0x49, 0xC1, 0xF8, 0x01
    };
    check_text_body("shift", "shl rax, 2\nshr rax, cl\nsar r8, 1\n",
                    b_shift, sizeof(b_shift));

    static const unsigned char b_movx[] = {
        0x48, 0x0F, 0xB6, 0x06,
        0x44, 0x0F, 0xB6, 0xC6,
        0x48, 0x0F, 0xBF, 0x06,
        0x0F, 0xBE, 0x06
    };
    const char *src_movx =
        "section text\nglobal _start\n_start:\n"
        "unsafe {\n"
        "  movzx rax, byte [rsi]\n"
        "  movzx r8d, sil\n"
        "  movsx rax, word [rsi]\n"
        "  movsx eax, byte [rsi]\n"
        "}\n";
    expect_text("movx", src_movx, b_movx, sizeof(b_movx));

    static const unsigned char b_rawmem[] = {
        0x48, 0x89, 0x43, 0x08,
        0x48, 0x8B, 0x03,
        0x48, 0x8B, 0x44, 0x8B, 0x10,
        0x48, 0x8D, 0x44, 0xCB, 0x04,
        0x48, 0x8B, 0x45, 0x00,
        0x49, 0x8B, 0x45, 0x00,
        0x49, 0x8B, 0x04, 0x24
    };
    const char *src_raw =
        "section text\nglobal _start\n_start:\n"
        "unsafe {\n"
        "  mov qword [rbx + 8], rax\n"
        "  mov rax, [rbx]\n"
        "  mov rax, [rbx + rcx*4 + 16]\n"
        "  lea rax, [rbx + rcx*8 + 4]\n"
        "  mov rax, [rbp]\n"
        "  mov rax, [r13]\n"
        "  mov rax, [r12]\n"
        "}\n";
    expect_text("raw-memory", src_raw, b_rawmem, sizeof(b_rawmem));

    static const unsigned char b_pushpop[] = {
        0x41, 0x54, 0x41, 0x5F, 0x50, 0x5D
    };
    check_text_body("push-pop", "push r12\npop r15\npush rax\npop rbp\n",
                    b_pushpop, sizeof(b_pushpop));

    static const unsigned char b_rip_lea[] = {
        0x48, 0x8D, 0x35, 0x00, 0x00, 0x00, 0x00
    };
    const char *src_lea =
        "section rodata\nregion msg : ro, 4 = \"ABCD\"\n"
        "section text\nglobal _start\n_start:\n"
        "unsafe {\n"
        "  lea rsi, [msg]\n"
        "}\n";
    expect_text("rip-lea", src_lea, b_rip_lea, sizeof(b_rip_lea));

    static const unsigned char b_static_mem[] = {
        0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00
    };
    const char *src_mem =
        "section data\nregion val : rw, 8 = { 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "  mov rax, qword [val + 0]\n";
    expect_text("static-mem", src_mem, b_static_mem, sizeof(b_static_mem));
}

static void test_branches(void)
{
    static const unsigned char b_jmp[] = {
        0xE9, 0x0A, 0x00, 0x00, 0x00,
        0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC3
    };
    const char *src_jmp =
        "section text\nglobal _start\n_start:\n"
        "  jmp done\n"
        "  mov rax, 1\n"
        "done:\n"
        "  unsafe {\n"
        "    ret\n"
        "  }\n";
    expect_text("jmp-forward", src_jmp, b_jmp, sizeof(b_jmp));

    static const unsigned char b_loop[] = {
        0x48, 0xFF, 0xC9,
        0x0F, 0x85, 0xF7, 0xFF, 0xFF, 0xFF,
        0xC3
    };
    const char *src_loop =
        "section text\nglobal _start\n_start:\n"
        "again:\n"
        "  dec rcx\n"
        "  jne again\n"
        "  unsafe {\n"
        "    ret\n"
        "  }\n";
    expect_text("jne-backward", src_loop, b_loop, sizeof(b_loop));

    static const unsigned char b_call[] = {
        0xE8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0xC3
    };
    const char *src_call =
        "section text\nglobal _start\n_start:\n"
        "  unsafe {\n"
        "    call func\n"
        "  }\n"
        "  unsafe {\n"
        "    ret\n"
        "  }\n"
        "func:\n"
        "  unsafe {\n"
        "    ret\n"
        "  }\n";
    expect_text("call-local", src_call, b_call, sizeof(b_call));

    static const struct { const char *name; unsigned char op; } conds[] = {
        {"je", 0x84}, {"jz", 0x84}, {"jne", 0x85}, {"jnz", 0x85},
        {"jl", 0x8C}, {"jle", 0x8E}, {"jg", 0x8F}, {"jge", 0x8D},
        {"jb", 0x82}, {"jbe", 0x86}, {"ja", 0x87}, {"jae", 0x83}
    };
    for (size_t i = 0; i < sizeof(conds) / sizeof(conds[0]); i++) {
        char src[256];
        snprintf(src, sizeof(src),
                 "section text\nglobal _start\n_start:\n"
                 "  %s target\n  nop\ntarget:\n  unsafe {\n    ret\n  }\n", conds[i].name);
        unsigned char want[8] = {0x0F, conds[i].op, 0x01, 0x00,
                                 0x00, 0x00, 0x90, 0xC3};
        char label[64];
        snprintf(label, sizeof(label), "cond-%s", conds[i].name);
        expect_text(label, src, want, sizeof(want));
    }
}


typedef struct {
    uint32_t name;
    unsigned char info;
    unsigned char other;
    uint16_t shndx;
    uint64_t value;
    uint64_t size;
} SymView;

static int elf_sym_at(const ElfFile *e, const Elf64_Shdr *symsh,
                      const Elf64_Shdr *strsh, size_t idx, SymView *out,
                      const char **name)
{
    const unsigned char *sp = elf_data(e, symsh);
    const unsigned char *str = elf_data(e, strsh);
    if (!sp || !str || idx >= symsh->sh_size / 24 ||
        symsh->sh_size % 24 != 0)
        return 0;
    const unsigned char *p = sp + idx * 24;
    out->name = le32(p);
    out->info = p[4];
    out->other = p[5];
    out->shndx = le16(p + 6);
    out->value = le64(p + 8);
    out->size = le64(p + 16);
    if (out->name >= strsh->sh_size)
        return 0;
    if (name)
        *name = (const char *)(str + out->name);
    return 1;
}

static int elf_find_sym(const ElfFile *e, const Elf64_Shdr *symsh,
                        const Elf64_Shdr *strsh, const char *name,
                        SymView *out, int *idx_out)
{
    size_t n = symsh->sh_size / 24;
    for (size_t i = 0; i < n; i++) {
        SymView sv;
        const char *sn = NULL;
        if (!elf_sym_at(e, symsh, strsh, i, &sv, &sn))
            continue;
        if (strcmp(sn, name) == 0) {
            if (out)
                *out = sv;
            if (idx_out)
                *idx_out = (int)i;
            return 1;
        }
    }
    return 0;
}

static void test_elf_object(void)
{
    const char *src =
        "section rodata\n"
        "region msg : ro, 6 = \"Hello\"\n"
        "section data\n"
        "region counter : rw, 8 = { 7, 0, 0, 0, 0, 0, 0, 0 }\n"
        "section bss\n"
        "region scratch : rw, 16\n"
        "section text\n"
        "global _start, exported\n"
        "extern ext_func\n"
        "helper:\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n"
        "_start:\n"
        "    mov rax, qword [counter + 0]\n"
        "    unsafe {\n"
        "        call ext_func\n"
        "        mov rsi, msg\n"
        "        lea rdi, [msg]\n"
        "        mov byte [scratch + 3], 9\n"
        "    }\n"
        "    add qword [counter + 0], 1\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n"
        "exported:\n"
        "    nop\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n";
    write_src(src);
    char *out = join_path(g_work, "obj.o");
    RunResult r = run_rae5("-c", "-o", out, g_src_path, NULL);
    CHECK_MSG(r.exited && r.code == 0, "object assembly failed: %s",
              r.err ? r.err : "");
    if (!(r.exited && r.code == 0)) {
        run_result_free(&r);
        free(out);
        return;
    }
    ElfFile e;
    int opened = elf_open(out, &e);
    CHECK(opened);
    if (!opened) {
        run_result_free(&r);
        free(out);
        return;
    }

    CHECK(le16(e.data + 16) == ET_REL);
    CHECK(le16(e.data + 18) == EM_X86_64);
    CHECK(le32(e.data + 20) == 1);
    CHECK(le64(e.data + 24) == 0);
    CHECK(le64(e.data + 32) == 0);
    CHECK(le32(e.data + 48) == 0);
    CHECK(le16(e.data + 52) == 64);
    CHECK(le16(e.data + 54) == 0);
    CHECK(le16(e.data + 56) == 0);
    CHECK(le16(e.data + 58) == 64);
    CHECK(e.shnum == 10);

    int idx_text = -1, idx_ro = -1, idx_data = -1, idx_bss = -1;
    int idx_note = -1, idx_rela = -1, idx_sym = -1, idx_str = -1;
    int idx_shstr = -1;
    Elf64_Shdr s_text, s_ro, s_data, s_bss, s_note, s_rela, s_sym, s_str;
    Elf64_Shdr s_shstr;
    CHECK(elf_find(&e, ".text", &idx_text, &s_text));
    CHECK(elf_find(&e, ".rodata", &idx_ro, &s_ro));
    CHECK(elf_find(&e, ".data", &idx_data, &s_data));
    CHECK(elf_find(&e, ".bss", &idx_bss, &s_bss));
    CHECK(elf_find(&e, ".note.GNU-stack", &idx_note, &s_note));
    CHECK(elf_find(&e, ".rela.text", &idx_rela, &s_rela));
    CHECK(elf_find(&e, ".symtab", &idx_sym, &s_sym));
    CHECK(elf_find(&e, ".strtab", &idx_str, &s_str));
    CHECK(elf_find(&e, ".shstrtab", &idx_shstr, &s_shstr));
    CHECK(e.shstrndx == idx_shstr);
    CHECK(idx_text == 1 && idx_ro == 2 && idx_data == 3 && idx_bss == 4 &&
          idx_note == 5 && idx_rela == 6 && idx_sym == 7 && idx_str == 8 &&
          idx_shstr == 9);

    CHECK(s_text.sh_type == SHT_PROGBITS);
    CHECK(s_text.sh_flags == (SHF_ALLOC | SHF_EXECINSTR));
    CHECK(s_text.sh_addralign == 16 && s_text.sh_offset % 16 == 0);
    CHECK(s_text.sh_size == 51);
    const unsigned char *text = elf_data(&e, &s_text);
    if (text)
        CHECK(text[0] == 0xC3);
    else
        CHECK(0);

    const unsigned char *ro = elf_data(&e, &s_ro);
    CHECK(s_ro.sh_type == SHT_PROGBITS);
    CHECK(s_ro.sh_flags == SHF_ALLOC);
    CHECK(s_ro.sh_size == 6 && ro && memcmp(ro, "Hello", 6) == 0);
    const unsigned char *data = elf_data(&e, &s_data);
    static const unsigned char want_data[8] = {7, 0, 0, 0, 0, 0, 0, 0};
    CHECK(s_data.sh_type == SHT_PROGBITS);
    CHECK(s_data.sh_flags == (SHF_ALLOC | SHF_WRITE));
    CHECK(s_data.sh_size == 8 && data && memcmp(data, want_data, 8) == 0);
    CHECK(s_bss.sh_type == SHT_NOBITS);
    CHECK(s_bss.sh_flags == (SHF_ALLOC | SHF_WRITE));
    CHECK(s_bss.sh_size == 16 && s_bss.sh_addralign == 16);
    CHECK(s_note.sh_type == SHT_PROGBITS);
    CHECK(s_note.sh_flags == 0 && s_note.sh_size == 0);
    CHECK(s_note.sh_addralign == 1);

    CHECK(s_rela.sh_type == SHT_RELA);
    CHECK(s_rela.sh_flags == 0);
    CHECK(s_rela.sh_link == (uint32_t)idx_sym);
    CHECK(s_rela.sh_info == (uint32_t)idx_text);
    CHECK(s_rela.sh_entsize == 24 && s_rela.sh_size == 6 * 24);
    CHECK(s_rela.sh_addralign == 8);

    CHECK(s_sym.sh_type == SHT_SYMTAB);
    CHECK(s_sym.sh_entsize == 24);
    CHECK(s_sym.sh_link == (uint32_t)idx_str);
    CHECK(s_sym.sh_info == 5);
    CHECK(s_sym.sh_size == 8 * 24);
    CHECK(s_str.sh_type == SHT_STRTAB);
    CHECK(s_shstr.sh_type == SHT_STRTAB);

    const unsigned char *symdata = elf_data(&e, &s_sym);
    size_t nsyms = s_sym.sh_size / 24;
    if (symdata) {
        for (size_t i = 0; i < nsyms; i++) {
            SymView sv;
            CHECK(elf_sym_at(&e, &s_sym, &s_str, i, &sv, NULL));
            if (!elf_sym_at(&e, &s_sym, &s_str, i, &sv, NULL))
                continue;
            unsigned bind = sv.info >> 4;
            if (i == 0) {
                CHECK(sv.name == 0 && sv.info == 0 && sv.shndx == 0 &&
                      sv.value == 0 && sv.size == 0);
            } else if (i < s_sym.sh_info) {
                CHECK_MSG(bind == STB_LOCAL, "symbol %zu not local", i);
            } else {
                CHECK_MSG(bind == STB_GLOBAL, "symbol %zu not global", i);
            }
        }
    } else {
        CHECK(0);
    }

    SymView sv;
    int si = -1;
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "_start", &sv, &si));
    CHECK(si > 0 && (sv.info >> 4) == STB_GLOBAL && (sv.info & 0xf) == STT_NOTYPE &&
          sv.shndx == idx_text && sv.value == 1 && sv.size == 0);
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "helper", &sv, &si));
    CHECK(si > 0 && si < (int)s_sym.sh_info && (sv.info >> 4) == STB_LOCAL &&
          sv.shndx == idx_text && sv.value == 0);
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "exported", &sv, &si));
    CHECK(si >= (int)s_sym.sh_info && (sv.info >> 4) == STB_GLOBAL &&
          sv.shndx == idx_text && sv.value == 49);
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "msg", &sv, &si));
    CHECK((sv.info & 0xf) == STT_OBJECT && sv.shndx == idx_ro &&
          sv.value == 0 && sv.size == 6);
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "counter", &sv, &si));
    CHECK((sv.info & 0xf) == STT_OBJECT && sv.shndx == idx_data &&
          sv.value == 0 && sv.size == 8);
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "scratch", &sv, &si));
    CHECK((sv.info & 0xf) == STT_OBJECT && sv.shndx == idx_bss &&
          sv.value == 0 && sv.size == 16);
    CHECK(elf_find_sym(&e, &s_sym, &s_str, "ext_func", &sv, &si));
    CHECK((sv.info >> 4) == STB_GLOBAL && (sv.info & 0xf) == STT_NOTYPE &&
          sv.shndx == 0 && sv.value == 0);
    CHECK(!elf_find_sym(&e, &s_sym, &s_str, "missing", NULL, NULL));

    const unsigned char *rela = elf_data(&e, &s_rela);
    CHECK(rela != NULL);
    if (rela) {
        static const struct {
            uint32_t type;
            const char *sym;
            int64_t addend;
            uint64_t offset;
        } want[] = {
            {R_X86_64_PC32, "counter", -4, 4},
            {R_X86_64_PC32, "msg", -4, 26},
            {R_X86_64_PC32, "scratch", -2, 32},
            {R_X86_64_PC32, "counter", -8, 40},
            {R_X86_64_PLT32, "ext_func", -4, 9},
            {R_X86_64_64, "msg", 0, 15}
        };
        CHECK(sizeof(want) / sizeof(want[0]) == 6);
        for (size_t i = 0; i < 6; i++) {
            const unsigned char *p = rela + i * 24;
            uint64_t off = le64(p);
            uint64_t info = le64(p + 8);
            int64_t addend = (int64_t)le64(p + 16);
            uint32_t type = (uint32_t)(info & 0xffffffffu);
            uint32_t symidx = (uint32_t)(info >> 32);
            SymView rs;
            const char *rname = NULL;
            CHECK(elf_sym_at(&e, &s_sym, &s_str, symidx, &rs, &rname));
            CHECK_MSG(type == want[i].type && addend == want[i].addend &&
                      off == want[i].offset &&
                      rname && strcmp(rname, want[i].sym) == 0,
                      "reloc %zu: off=%llu type=%u sym=%s addend=%lld (want off=%llu type=%u sym=%s addend=%lld)",
                      i, (unsigned long long)off, type, rname ? rname : "?",
                      (long long)addend, (unsigned long long)want[i].offset,
                      want[i].type, want[i].sym,
                      (long long)want[i].addend);
        }
    }

    elf_close(&e);
    run_result_free(&r);
    free(out);
}

static void test_elf_no_rela(void)
{
    const char *src =
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    nop\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n";
    write_src(src);
    char *out = join_path(g_work, "simple.o");
    RunResult r = run_rae5("-c", "-o", out, g_src_path, NULL);
    CHECK_MSG(r.exited && r.code == 0, "simple object failed: %s",
              r.err ? r.err : "");
    ElfFile e;
    if (r.exited && r.code == 0 && elf_open(out, &e)) {
        CHECK(e.shnum == 9);
        int rela_idx = -1, sym_idx = -1, str_idx = -1, text_idx = -1, shstr = -1;
        Elf64_Shdr s_sym, s_str, s_text;
        CHECK(!elf_find(&e, ".rela.text", &rela_idx, NULL));
        CHECK(elf_find(&e, ".symtab", &sym_idx, &s_sym));
        CHECK(elf_find(&e, ".strtab", &str_idx, &s_str));
        CHECK(elf_find(&e, ".text", &text_idx, &s_text));
        CHECK(elf_find(&e, ".shstrtab", &shstr, NULL));
        CHECK(e.shstrndx == shstr);
        CHECK(sym_idx == 6 && str_idx == 7 && shstr == 8);
        CHECK(s_sym.sh_info == 1);
        CHECK(s_sym.sh_size == 2 * 24);
        CHECK(s_text.sh_size == 2);
        const unsigned char *td = elf_data(&e, &s_text);
        static const unsigned char want[2] = {0x90, 0xC3};
        CHECK(td && memcmp(td, want, 2) == 0);
        SymView sv;
        int si = -1;
        CHECK(elf_find_sym(&e, &s_sym, &s_str, "_start", &sv, &si));
        CHECK(si == 1 && (sv.info >> 4) == STB_GLOBAL &&
              sv.shndx == text_idx && sv.value == 0);
        /* Empty sections are still emitted with zero size. */
        const char *names[] = {".rodata", ".data", ".bss", ".note.GNU-stack"};
        for (size_t i = 0; i < 4; i++) {
            Elf64_Shdr sec;
            CHECK_MSG(elf_find(&e, names[i], NULL, &sec), "%s missing", names[i]);
            CHECK(sec.sh_size == 0);
        }
        elf_close(&e);
    } else {
        CHECK(0);
    }
    run_result_free(&r);
    free(out);
}

static int assemble_to_obj(const char *srcpath, const char *objpath)
{
    RunResult r = run_rae5("-c", "-o", objpath, srcpath, NULL);
    int ok = r.ran && r.exited && r.code == 0;
    if (!ok)
        failf("assembly of %s failed (code=%d): %s", srcpath, r.code,
              r.err ? r.err : "");
    run_result_free(&r);
    return ok;
}

static void link_and_run(const char *exe, const char *obj1, const char *obj2,
                         int want_code)
{
    const char *argv[8];
    int n = 0;
    argv[n++] = "ld";
    argv[n++] = "-o";
    argv[n++] = exe;
    argv[n++] = obj1;
    if (obj2)
        argv[n++] = obj2;
    argv[n] = NULL;
    RunResult l;
    run_cmd(argv, &l, 15000);
    CHECK_MSG(l.ran && l.exited && l.code == 0, "ld failed (code=%d sig=%d): %s",
              l.code, l.sig, l.err ? l.err : "");
    if (l.exited && l.code == 0) {
        const char *eargv[] = {exe, NULL};
        RunResult r;
        run_cmd(eargv, &r, 5000);
        CHECK_MSG(r.ran && r.exited && r.code == want_code,
                  "linked program exit %d, expected %d (sig=%d): %s",
                  r.code, want_code, r.sig, r.err ? r.err : "");
        run_result_free(&r);
    }
    run_result_free(&l);
}

static void test_linking(void)
{
    char *c_src = join_path(g_work, "caller.rae");
    char *h_src = join_path(g_work, "helper.rae");
    char *c_obj = join_path(g_work, "caller.o");
    char *h_obj = join_path(g_work, "helper.o");
    char *exe = join_path(g_work, "linked1");

    write_text(c_src,
        "section text\n"
        "global _start\n"
        "extern helper\n"
        "_start:\n"
        "    mov rdi, 40\n"
        "    extern STACK\n"
        "    unsafe {\n"
        "        mov r11, STACK\n"
        "        lea rsp, [r11 + 4080]\n"
        "        call helper\n"
        "    }\n"
        "    mov rdi, rax\n"
        "    unsafe {\n"
        "        mov rax, 60\n"
        "        syscall\n"
        "    }\n");
    write_text(h_src,
        "section text\n"
        "stack STACK : 4096\n"
        "global STACK\n"
        "global helper\n"
        "helper:\n"
        "    mov rax, rdi\n"
        "    add rax, 2\n"
        "    ret\n");
    if (assemble_to_obj(c_src, c_obj) && assemble_to_obj(h_src, h_obj))
        link_and_run(exe, c_obj, h_obj, 42);
    free(c_src);
    free(h_src);
    free(c_obj);
    free(h_obj);
    free(exe);

    /* External tail jump. */
    c_src = join_path(g_work, "jumper.rae");
    h_src = join_path(g_work, "target.rae");
    c_obj = join_path(g_work, "jumper.o");
    h_obj = join_path(g_work, "target.o");
    exe = join_path(g_work, "linked2");
    write_text(c_src,
        "section text\n"
        "global _start\n"
        "extern target\n"
        "_start:\n"
        "    unsafe {\n"
        "        jmp target\n"
        "    }\n");
    write_text(h_src,
        "section text\n"
        "global target\n"
        "target:\n"
        "    mov rdi, 7\n"
        "    unsafe {\n"
        "        mov rax, 60\n"
        "        syscall\n"
        "    }\n");
    if (assemble_to_obj(c_src, c_obj) && assemble_to_obj(h_src, h_obj))
        link_and_run(exe, c_obj, h_obj, 7);
    free(c_src);
    free(h_src);
    free(c_obj);
    free(h_obj);
    free(exe);

    /* External data symbol through an absolute 64-bit relocation. */
    c_src = join_path(g_work, "dataref.rae");
    h_src = join_path(g_work, "datadef.rae");
    c_obj = join_path(g_work, "dataref.o");
    h_obj = join_path(g_work, "datadef.o");
    exe = join_path(g_work, "linked3");
    write_text(c_src,
        "section text\n"
        "global _start\n"
        "extern extval\n"
        "_start:\n"
        "    unsafe {\n"
        "        mov rax, extval\n"
        "        mov rdi, [rax]\n"
        "        mov rax, 60\n"
        "        syscall\n"
        "    }\n");
    write_text(h_src,
        "section data\n"
        "region extval : rw, 8 = { 66, 0, 0, 0, 0, 0, 0, 0 }\n"
        "global extval\n");
    if (assemble_to_obj(c_src, c_obj) && assemble_to_obj(h_src, h_obj))
        link_and_run(exe, c_obj, h_obj, 66);
    free(c_src);
    free(h_src);
    free(c_obj);
    free(h_obj);
    free(exe);

    /* Linking a single object with an unresolved extern fails via ld. */
    const char *unresolved =
        "section text\n"
        "global _start\n"
        "extern missing\n"
        "_start:\n"
        "    unsafe {\n"
        "        call missing\n"
        "    }\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n";
    write_src(unresolved);
    char *bad_exe = join_path(g_work, "badlink");
    RunResult r = run_rae5("-o", bad_exe, g_src_path, NULL, NULL);
    CHECK_MSG(r.ran && r.exited && r.code == 2,
              "link with unresolved extern should exit 2, got code=%d sig=%d",
              r.code, r.sig);
    CHECK(r.err && r.err[0] != '\0');
    run_result_free(&r);
    free(bad_exe);
}

static void test_flat_binary(void)
{
    const char *src =
        "section rodata\n"
        "region msg : ro, 8 = \"AB\"\n"
        "section data\n"
        "region val : rw, 8 = { 9, 0, 0, 0, 0, 0, 0, 0 }\n"
        "section bss\n"
        "region tmp : rw, 16\n"
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, qword [val + 0]\n"
        "    mov qword [tmp + 0], rax\n"
        "    unsafe {\n"
        "        lea rsi, [msg]\n"
        "        mov rdi, msg\n"
        "    }\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n";
    write_src(src);
    char *out = join_path(g_work, "flat.bin");
    RunResult r = run_rae5("-f", "bin", "-o", out, g_src_path);
    CHECK_MSG(r.ran && r.exited && r.code == 0, "flat binary failed: %s",
              r.err ? r.err : "");
    if (r.exited && r.code == 0) {
        unsigned char *got = NULL;
        size_t got_len = 0;
        CHECK(read_file(out, &got, &got_len));
        unsigned char want[80];
        memset(want, 0, sizeof(want));
        static const unsigned char text[32] = {
            0x48, 0x8B, 0x05, 0x29, 0x00, 0x00, 0x00,
            0x48, 0x89, 0x05, 0x32, 0x00, 0x00, 0x00,
            0x48, 0x8D, 0x35, 0x0B, 0x00, 0x00, 0x00,
            0x48, 0xBF, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xC3
        };
        memcpy(want, text, sizeof(text));
        want[32] = 'A';
        want[33] = 'B';
        want[48] = 9;
        CHECK_MSG(got_len == sizeof(want), "flat size %zu, expected 80",
                  got_len);
        if (got && got_len == sizeof(want) &&
            memcmp(got, want, sizeof(want)) != 0) {
            for (size_t i = 0; i < sizeof(want); i++) {
                if (got[i] != want[i]) {
                    CHECK_MSG(0, "flat byte %zu is 0x%02x, expected 0x%02x",
                              i, got[i], want[i]);
                    break;
                }
            }
        } else if (got && got_len == sizeof(want)) {
            CHECK(1);
        }
        free(got);
    }
    run_result_free(&r);
    free(out);

    /* Simple text-only flat image is zero-padded to a 16-byte boundary. */
    write_src("section text\nglobal _start\n_start:\n    nop\n    unsafe {\n        ret\n    }\n");
    out = join_path(g_work, "small.bin");
    r = run_rae5("-f", "bin", "-o", out, g_src_path);
    CHECK(r.exited && r.code == 0);
    if (r.exited && r.code == 0) {
        unsigned char expected[16] = {0x90, 0xC3};
        unsigned char *got = NULL;
        size_t got_len = 0;
        CHECK(read_file(out, &got, &got_len));
        CHECK_MSG(got && got_len == 16 &&
                  memcmp(got, expected, 16) == 0,
                  "unexpected text-only flat image");
        free(got);
    }
    run_result_free(&r);
    free(out);

    /* External references have no meaning in a flat image. */
    write_src(
        "section text\n"
        "global _start\n"
        "extern ext\n"
        "_start:\n"
        "    unsafe {\n"
        "        call ext\n"
        "    }\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n");
    out = join_path(g_work, "badflat.bin");
    r = run_rae5("-f", "bin", "-o", out, g_src_path);
    CHECK_MSG(r.ran && r.exited && r.code == 1,
              "flat binary with extern should exit 1, got code=%d", r.code);
    CHECK_MSG(r.err && contains(r.err,
              "flat binary cannot reference external symbol 'ext'"),
              "missing flat extern diagnostic:\n%s", r.err ? r.err : "");
    run_result_free(&r);
    free(out);

    /* Internal absolute relocation (symbol address) is patched in flat output. */
    write_src(
        "section rodata\n"
        "region msg : ro, 2 = \"B\"\n"
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    unsafe {\n"
        "        mov rax, msg\n"
        "    }\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n");
    out = join_path(g_work, "abs.bin");
    r = run_rae5("-f", "bin", "-o", out, g_src_path);
    CHECK(r.exited && r.code == 0);
    if (r.exited && r.code == 0) {
        /* text: 48 B8 imm64 C3, length 11, padded to 16; rodata at 16. */
        unsigned char expected[32];
        memset(expected, 0, sizeof(expected));
        expected[0] = 0x48;
        expected[1] = 0xB8;
        expected[2] = 16; /* little-endian absolute address of msg */
        expected[10] = 0xC3;
        expected[16] = 'B';
        unsigned char *got = NULL;
        size_t got_len = 0;
        CHECK(read_file(out, &got, &got_len));
        CHECK_MSG(got && got_len == sizeof(expected) &&
                  memcmp(got, expected, sizeof(expected)) == 0,
                  "unexpected flat absolute relocation image (len %zu)",
                  got_len);
        free(got);
    }
    run_result_free(&r);
    free(out);
}


static void test_parser_ok(void)
{
    const char *src =
        "; full syntax exercise\n"
        "const BASE = 2 + 3 * 4\n"
        "const MASK = (1 << 4) | (0b1010 ^ (3 & 1))\n"
        "const NL = '\\n'\n"
        "section rodata\n"
        "region msg : ro, 16 = \"hi\\n\"\n"
        "region chars : ro, 4 = { 'A', 66 }\n"
        "section data\n"
        "region val : rw, 8 = { NL, MASK }\n"
        "region zero : rw, 4 = {}\n"
        "section bss\n"
        "region buf : rw, 64\n"
        "section text\n"
        "global _start, other\n"
        "extern helper, other_ext\n"
        "_start: mov rax, BASE\n"
        "    mov rbx, qword [buf + rcx*8 + 0]\n"
        "    add qword [val + 0], 1\n"
        "    cmp byte [msg + 1], 'i'\n"
        "    mov al, byte [chars + 1]\n"
        "    mov byte [buf + 0], 5\n"
        "    unsafe {\n"
        "        lea rsi, [msg + 2]\n"
        "        nop\n"
        "        unsafe {\n"
        "            mov rdx, [rsp + 8]\n"
        "        }\n"
        "        call helper\n"
        "        jmp other_ext\n"
        "    }\n"
        "    nop\n"
        "other:\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n";
    expect_check_ok(src);
}

static void test_constants(void)
{
    static const uint64_t vals[] = {
        14,                     /* 2 + 3 * 4 */
        8,                      /* 1 << 2 + 1 */
        19,                     /* (1 << 4) | 3 */
        11,                     /* 7 & 3 | 8 */
        (uint64_t)-2,           /* -8 / 3 */
        4,                      /* 19 % 5 */
        255,                    /* ~0 & 0xff */
        1,                      /* 64-bit wrap: max + 2 */
        66                      /* 'A' + 1 */
    };
    const char *src =
        "const A = 2 + 3 * 4\n"
        "const B = 1 << 2 + 1\n"
        "const C = (1 << 4) | 3\n"
        "const D = 7 & 3 | 8\n"
        "const E = -8 / 3\n"
        "const F = 19 % 5\n"
        "const G = ~0 & 0xff\n"
        "const H = 0xffffffffffffffff + 2\n"
        "const I = '\\x41' + 1\n"
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, A\n"
        "    mov rax, B\n"
        "    mov rax, C\n"
        "    mov rax, D\n"
        "    mov rax, E\n"
        "    mov rax, F\n"
        "    mov rax, G\n"
        "    mov rax, H\n"
        "    mov rax, I\n";
    unsigned char want[9 * 10];
    for (size_t i = 0; i < 9; i++) {
        unsigned char *p = want + i * 10;
        p[0] = 0x48;
        p[1] = 0xB8;
        for (int j = 0; j < 8; j++)
            p[2 + j] = (unsigned char)(vals[i] >> (8 * j));
    }
    expect_text("constants", src, want, sizeof(want));
}

static void test_parser_errors(void)
{
    static const struct {
        const char *src;
        const char *needle;
    } cases[] = {
        {"mov rax, 1\n",
         "instructions are only allowed in section text"},
        {"section data\n_start:\n",
         "labels are only allowed in section text"},
        {"section nope\n", "unknown section 'nope'"},
        {"section text\nregion r : rw, 8\n",
         "must be declared in section rodata, data or bss"},
        {"section rodata\nregion r : rw, 8 = \"a\"\n",
         "must have permission ro"},
        {"section rodata\nregion r : ro, 8\n",
         "requires an initializer"},
        {"section data\nregion r : rw, 8\n",
         "requires an initializer"},
        {"section data\nregion r : ro, 8 = \"a\"\n",
         "must have permission rw"},
        {"section bss\nregion r : rw, 8 = \"a\"\n",
         "cannot have an initializer"},
        {"section bss\nregion r : ro, 8\n",
         "must have permission rw"},
        {"section data\nregion r : rw, 2 = \"abc\"\n",
         "initializer is 3 bytes but region is 2 bytes"},
        {"section data\nregion r : rw, 1 = { 1, 2 }\n",
         "too many initializer elements"},
        {"section data\nregion r : rw, 2 = { 300 }\n",
         "initializer value 300 does not fit in a byte"},
        {"section data\nregion r : rw, 4 = \n",
         "expected string or '{' initializer after '='"},
        {"region r : rw, 0\n", "region size must be between 1 and"},
        {"region r : rw, 1073741825\n",
         "region size must be between 1 and"},
        {"section data\nregion r : rw, 4 = \"a\"\n"
         "region r : rw, 4 = \"b\"\n",
         "duplicate definition of 'r'"},
        {"section text\na:\nnop\na:\nret\n",
         "duplicate definition of 'a'"},
        {"const A = 1\nconst A = 2\n",
         "duplicate definition of 'A'"},
        {"const A = B\n", "unknown constant 'B'"},
        {"const A = 1 / 0\n", "division by zero"},
        {"const A = 1 % 0\n", "division by zero"},
        {"const A = 1 << 64\n", "shift count 64 is out of range"},
        {"const A = 1 >> 64\n", "shift count 64 is out of range"},
        {"section text\nfrobnicate rax\n",
         "unknown instruction 'frobnicate'"},
        {"section text\nmov rax, rbx, rcx\n", "too many operands"},
        {"section text\nmov rax\n",
         "instruction takes 2 operands, found 1"},
        {"section text\nunsafe nop\n", "expected '{' after unsafe"},
        {"section text\nunsafe {\nnop\n",
         "unterminated unsafe block"},
        {"section text\n}\n", "unexpected '}'"},
        {"section text\nrax:\n", "reserved name"},
        {"section data\nregion rax : rw, 4 = {0}\n", "reserved name"},
        {"section text extra\n",
         "unexpected identifier at end of statement"},
        {"section text\nmov rax, [rax\n",
         "expected ']' to close memory operand"},
        {"section text\nmov rax, [eax]\n",
         "memory base register must be 64-bit"},
        {"section text\nmov rax, [rcx + rsp*2]\n",
         "rsp cannot be used as an index register"},
        {"section text\nunsafe {\nmov rax, [rcx + rdx*3]\n}\n",
         "invalid scale 3"},
        {"section text\nunsafe {\nmov rax, [rcx + rdx*0]\n}\n",
         "invalid scale 0"},
        {"section text\nmov rax, [rcx + rdx*2 + 999999999999]\n",
         "register-based memory operand requires unsafe"},
        {"section text\nunsafe {\nmov rax, [rcx + rdx*2 + 999999999999]\n}\n",
         "does not fit in 32 bits"},
        {"section text\nglobal foo\n", "global symbol 'foo' is not defined"},
        {"const A = 1\nglobal A\n",
         "constant 'A' cannot be declared global"},
        {"section text\nextern foo\nfoo:\nret\n",
         "duplicate definition of 'foo'"},
        {"const A\n", "expected '=', found newline"},
        {"section text\nmov rax, 1 mov rbx, 2\n",
         "unexpected identifier after operands"},
        {"section text\nregion\n", "expected region name"},
        {"section text\n@\n", "unexpected character '@'"},
        {"section text\n\"unterminated\n", "unterminated string literal"},
        {"section text\n'\\q'\n", "unknown escape sequence"},
        {"section text\nmov rax, 0x\n", "numeric literal has no digits"},
        {"section text\nmov rax, 18446744073709551616\n",
         "integer literal out of range"}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char label[64];
        snprintf(label, sizeof(label), "parser error case %zu", i);
        g_cur_test = label;
        expect_check_err(cases[i].src, cases[i].needle);
    }
}

static void test_safety_errors(void)
{
    static const struct {
        const char *src;
        const char *needle;
    } cases[] = {
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nmov byte [msg + 0], 'x'\n",
         "write to read-only region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nadd byte [msg + 0], 1\n",
         "write to read-only region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nunsafe {\nmov qword [msg + 0], rax\n}\n",
         "write to read-only region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nmov byte [msg + rcx*1 + 0], 'x'\n",
         "write to read-only region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nmov al, byte [msg + 4]\n",
         "memory access out of bounds for region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nmov al, byte [msg - 1]\n",
         "memory access out of bounds for region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nmov rax, qword [msg + 0]\n",
         "memory access out of bounds for region 'msg'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nunsafe {\nmov al, byte [msg + 4]\n}\n",
         "memory access out of bounds for region 'msg'"},
        {"section bss\nregion b : rw, 8\n"
         "section text\nmov al, byte [b + rcx*8 + 8]\n",
         "memory access can never be in bounds for region 'b'"},
        {"section bss\nregion b : rw, 4\n"
         "section text\nmov rax, qword [b + rcx*1 + 0]\n",
         "access width 8 cannot fit in region 'b' of size 4"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov al, byte [b + rcx*1 - 2147483648]\n",
         "bounds for region 'b' are too large for a runtime check"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov rsp, qword [b + rcx*8 + 0]\n",
         "rsp cannot be referenced by an instruction with a dynamic bounds check"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov rsp, qword [b + rax*8 + 0]\n",
         "rsp cannot be referenced by an instruction with a dynamic bounds check"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov rax, [rbx]\n",
         "register-based memory operand requires unsafe"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nlea rax, [rbx + 4]\n",
         "lea requires unsafe"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nlea rax, [msg]\n",
         "lea requires unsafe"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nunsafe {\nlea rax, [msg + rcx*2 + 0]\n}\n",
         "lea with a region and an index register is not supported"},
        {"section text\nsyscall\n", "syscall requires unsafe"},
        {"section text\nextern helper\n"
         "section text\ncall helper\n",
         "call or jump to external symbol 'helper' requires unsafe"},
        {"section text\nextern helper\n"
         "section text\njmp helper\n",
         "call or jump to external symbol 'helper' requires unsafe"},
        {"section text\nextern helper\n"
         "section text\nunsafe {\nje helper\n}\n",
         "conditional branch to external symbol 'helper' is not supported"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nmov rax, msg\n",
         "loading address of 'msg' requires unsafe"},
        {"section text\n_start:\n    jmp msg\n"
         "section rodata\nregion msg : ro, 4 = \"abcd\"\n",
         "branch target 'msg' is a region, not a label"},
        {"section text\nconst C = 1\n_start:\n    jmp C\n",
         "branch target must be a label or symbol name"},
        {"section text\n_start:\n    jmp nowhere\n",
         "undefined symbol 'nowhere'"},
        {"section text\n_start:\n    nop\n    jmp nowhere\n",
         "undefined symbol 'nowhere'"},
        {"section text\n_start:\n    unsafe {\n        mov rax, nowhere\n    }\n",
         "undefined symbol 'nowhere'"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nunsafe {\nadd rax, msg\n}\n",
         "symbol 'msg' cannot be used as an arithmetic immediate"},
        {"section rodata\nregion msg : ro, 4 = \"abcd\"\n"
         "section text\nunsafe {\ntest rax, msg\n}\n",
         "symbol 'msg' cannot be used with test"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov qword [b + 0], msg\n",
         "cannot store a symbol address into memory"},
        {"section text\nmov rax, ebx\n",
         "mov operand widths differ (8 and 4 bytes)"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov rax, dword [b + 0]\n",
         "memory operand size is 4 bytes but register width is 8"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov [b + 0], 5\n",
         "memory destination for immediate mov requires an explicit size"},
        {"section text\nmov al, 256\n",
         "immediate 256 does not fit in a 1-byte register"},
        {"section text\nmov eax, 0x100000000\n",
         "immediate 4294967296 does not fit in a 4-byte register"},
        {"section text\nadd rax, 0x100000000\n",
         "does not fit in a sign-extended 32-bit field"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmov qword [b + 0], 0x100000000\n",
         "does not fit in a 8-byte memory store"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nadd qword [b + 0], qword [b + 8]\n",
         "instruction cannot have two memory operands"},
        {"section bss\nregion b : rw, 16\n"
         "section text\ntest qword [b + 0], qword [b + 8]\n",
         "instruction cannot have two memory operands"},
        {"section bss\nregion b : rw, 16\n"
         "section text\ntest [b + 0], 1\n",
         "test with immediate and memory requires an explicit memory size"},
        {"section bss\nregion b : rw, 16\n"
         "section text\ntest [b + 0], qword [b + 8]\n",
         "instruction cannot have two memory operands"},
        {"section text\nret rax\n",
         "instruction takes 0 operands, found 1"},
        {"section text\npush eax\n", "push requires a 64-bit register"},
        {"section bss\nregion b : rw, 16\n"
         "section text\npush qword [b + 0]\n",
         "push requires a 64-bit register"},
        {"section text\nimul rax, 3\n", "invalid operands to imul"},
        {"section text\nimul al, bl\n",
         "two-operand imul destination must be a 16, 32 or 64-bit register"},
        {"section text\nimul rax, ebx\n", "imul operand widths differ"},
        {"section text\nshl rax, 256\n",
         "shift count 256 is out of range (0..255)"},
        {"section text\nshl rax, rdx\n",
         "variable shift count must use register cl"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nshl [b + 0], 1\n",
         "memory operand of shift requires an explicit size"},
        {"section text\nmovzx rax, rax\n",
         "source of movzx must be a byte or word register"},
        {"section text\nmovzx eax, qword [b + 0]\n",
         "source of movzx must be a byte or word"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nmovzx eax, [b + 0]\n",
         "memory source of movzx requires a byte or word size prefix"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nlea rax, 5\n", "lea requires a memory operand"},
        {"section bss\nregion b : rw, 16\n"
         "section text\nunsafe {\nlea rax, qword [b + 0]\n}\n",
         "lea memory operand does not take a size prefix"},
        {"section text\n_start:\n    jmp 5\n",
         "branch target must be a label or symbol name"},
        {"section text\n_start:\n    jmp qword [b]\n",
         "branch target must be a label or symbol name"},
        {"section text\nmov rax, [nosuch + 0]\n",
         "unknown symbol 'nosuch' in memory operand"},
        {"section text\n_start:\n    nop\n    mov rax, [foo]\n"
         "section data\n",
         "unknown symbol 'foo' in memory operand"},
        {"section text\nlabel:\n    mov al, [label + 0]\n    ret\n",
         "memory base 'label' is not a region"},
        {"section bss\nregion b : rw, 4\n"
         "section text\nunsafe {\nmov rax, qword [b + 0]\n}\n",
         "memory access out of bounds for region 'b'"}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char label[64];
        snprintf(label, sizeof(label), "safety error case %zu", i);
        g_cur_test = label;
        expect_check_err(cases[i].src, cases[i].needle);
    }
}

static void test_diagnostics_format(void)
{
    g_cur_test = "diagnostics-format";
    write_src("section text\n_start:\n    mov rax, rbx, rcx\n");
    RunResult r = run_rae5("--check", g_src_path, NULL, NULL, NULL);
    CHECK(r.ran && r.exited && r.code == 1);
    char prefix[1024];
    snprintf(prefix, sizeof(prefix),
             "%s:3:19: error: too many operands for instruction\n"
             "    mov rax, rbx, rcx\n"
             "                  ^\n",
             g_src_path);
    CHECK_MSG(r.err && contains(r.err, prefix),
              "unexpected diagnostic format:\n%s", r.err ? r.err : "");
    run_result_free(&r);

    write_src("section text\n@\n");
    r = run_rae5("--check", g_src_path, NULL, NULL, NULL);
    CHECK(r.exited && r.code == 1);
    snprintf(prefix, sizeof(prefix),
             "%s:2:1: error: unexpected character '@'\n@\n^\n",
             g_src_path);
    CHECK_MSG(r.err && contains(r.err, prefix),
              "unexpected lexer diagnostic:\n%s", r.err ? r.err : "");
    run_result_free(&r);

    /* An assembly error must not leave an output file behind. */
    write_src("section text\nmov rax, [rbx]\n");
    char *out = join_path(g_work, "should-not-exist.o");
    r = run_rae5("-c", "-o", out, g_src_path, NULL);
    CHECK(r.ran && r.exited && r.code == 1);
    CHECK_MSG(!file_exists(out), "failed assembly left output %s behind", out);
    run_result_free(&r);
    free(out);
}

static RunResult run_rae_args(const char *const *args, int nargs)
{
    const char *argv[12];
    int n = 0;
    argv[n++] = g_rae;
    for (int i = 0; i < nargs; i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    RunResult r;
    if (!run_cmd(argv, &r, 15000)) {
        memset(&r, 0, sizeof(r));
        r.out = malloc(1);
        r.err = malloc(32);
        if (r.out) r.out[0] = '\0';
        if (r.err) strcpy(r.err, "run_cmd failed");
    }
    return r;
}

static void test_cli(void)
{
    g_cur_test = "cli";
    RunResult r = run_rae_args((const char *const[]){NULL}, 0);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "usage: rae"));
    CHECK(r.err && contains(r.err, "file.rae"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"--help"}, 1);
    CHECK(r.exited && r.code == 0);
    CHECK(contains(r.out, "usage: rae"));
    CHECK(contains(r.out, "  -c "));
    CHECK(contains(r.out, "  -f bin"));
    CHECK(contains(r.out, "--check"));
    CHECK(r.err && r.err[0] == '\0');
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"-h"}, 1);
    CHECK(r.exited && r.code == 0 && contains(r.out, "usage: rae"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"--version"}, 1);
    CHECK(r.exited && r.code == 0);
    CHECK_MSG(r.out && strcmp(r.out, "RAE " RAE_VERSION "\n") == 0,
              "version output: %s", r.out ? r.out : "");
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"--bogus"}, 1);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "unknown option '--bogus'"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"-o"}, 1);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "-o requires a path"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"-f"}, 1);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "-f requires a format"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"-f", "elf", "x.rae"}, 3);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "unknown format 'elf'"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"-c", "-f", "bin", "x.rae"}, 4);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "-c and -f bin cannot be combined"));
    run_result_free(&r);

    r = run_rae_args((const char *const[]){"a.rae", "b.rae"}, 2);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "expected a single input file"));
    run_result_free(&r);

    char *missing = join_path(g_work, "definitely-missing.rae");
    r = run_rae_args((const char *const[]){missing}, 1);
    CHECK(r.exited && r.code == 2);
    CHECK(contains(r.err, "cannot open"));
    run_result_free(&r);
    free(missing);

    /* Default outputs: strip .rae for executables, append .o / .bin. */
    char *src = join_path(g_work, "defaults.rae");
    char *exe = join_path(g_work, "defaults");
    write_text(src,
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    nop\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n");
    r = run_rae_args((const char *const[]){src}, 1);
    CHECK_MSG(r.ran && r.exited && r.code == 0,
              "default link failed: %s", r.err ? r.err : "");
    CHECK(r.out && r.out[0] == '\0');
    CHECK_MSG(file_exists(exe), "default executable %s was not created", exe);
    run_result_free(&r);

    r = run_rae_args((const char *const[]){src, "-c"}, 2);
    CHECK(r.exited && r.code == 0);
    char *obj = join_path(g_work, "defaults.o");
    CHECK_MSG(file_exists(obj), "default object %s was not created", obj);
    run_result_free(&r);

    r = run_rae_args((const char *const[]){src, "-f", "bin"}, 3);
    CHECK(r.exited && r.code == 0);
    char *bin = join_path(g_work, "defaults.bin");
    CHECK_MSG(file_exists(bin), "default flat binary %s was not created", bin);
    run_result_free(&r);

    /* Input without .rae gets suffix appended. */
    char *noext = join_path(g_work, "noext");
    write_text(noext, "section text\n_start:\n    unsafe {\n        ret\n    }\n");
    r = run_rae_args((const char *const[]){noext, "-c"}, 2);
    CHECK(r.exited && r.code == 0);
    char *noext_obj = join_path(g_work, "noext.o");
    CHECK_MSG(file_exists(noext_obj), "noext.o was not created");
    run_result_free(&r);
    r = run_rae_args((const char *const[]){noext, "-f", "bin"}, 3);
    CHECK(r.exited && r.code == 0);
    char *noext_bin = join_path(g_work, "noext.bin");
    CHECK_MSG(file_exists(noext_bin), "noext.bin was not created");
    run_result_free(&r);

    /* --check does not write an output, even when -o is given. */
    char *check_out = join_path(g_work, "check-output");
    r = run_rae_args((const char *const[]){src, "--check", "-o", check_out}, 4);
    CHECK(r.exited && r.code == 0);
    CHECK(r.out && r.out[0] == '\0');
    CHECK(r.err && r.err[0] == '\0');
    CHECK(!file_exists(check_out));
    run_result_free(&r);

    /* Empty source assembles to an empty object. */
    char *empty = join_path(g_work, "empty.rae");
    char *empty_obj = join_path(g_work, "empty.o");
    write_text(empty, "");
    r = run_rae_args((const char *const[]){"-c", "-o", empty_obj, empty}, 4);
    CHECK_MSG(r.ran && r.exited && r.code == 0,
              "empty source failed: %s", r.err ? r.err : "");
    CHECK(file_exists(empty_obj));
    run_result_free(&r);

    /* Explicit output paths are honored for all modes. */
    char *explicit_obj = join_path(g_work, "explicit-obj.bin");
    r = run_rae_args((const char *const[]){"-c", "-o", explicit_obj, src}, 4);
    CHECK(r.exited && r.code == 0 && file_exists(explicit_obj));
    run_result_free(&r);
    char *explicit_bin = join_path(g_work, "explicit-flat.o");
    r = run_rae_args((const char *const[]){"-f", "bin", "-o", explicit_bin,
                                             src}, 5);
    CHECK(r.exited && r.code == 0 && file_exists(explicit_bin));
    run_result_free(&r);

    free(src);
    free(exe);
    free(obj);
    free(bin);
    free(noext);
    free(noext_obj);
    free(noext_bin);
    free(check_out);
    free(empty);
    free(empty_obj);
    free(explicit_obj);
    free(explicit_bin);
}

#define EXIT_RDI_TAIL \
    "    unsafe {\n" \
    "        mov rax, 60\n" \
    "        syscall\n" \
    "    }\n"

static const char DATA16_INIT[] =
    "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25";

static void data16_prog(char *buf, size_t cap, const char *body)
{
    snprintf(buf, cap,
             "section data\n"
             "region b : rw, 16 = { %s }\n"
             "section text\n"
             "global _start\n"
             "_start:\n"
             "%s\n" EXIT_RDI_TAIL,
             DATA16_INIT, body);
}

static void bss16_prog(char *buf, size_t cap, const char *body)
{
    snprintf(buf, cap,
             "section bss\n"
             "region b : rw, 16\n"
             "section text\n"
             "global _start\n"
             "_start:\n"
             "%s\n" EXIT_RDI_TAIL,
             body);
}

static int build_and_run(const char *label, const char *src, RunResult *r)
{
    write_src(src);
    char *exe = join_path(g_work, "prog.exe");
    RunResult a = run_rae5("-o", exe, g_src_path, NULL, NULL);
    if (!(a.ran && a.exited && a.code == 0)) {
        failf("[%s] assemble/link failed (code=%d sig=%d): %s", label,
              a.code, a.sig, a.err ? a.err : "");
        run_result_free(&a);
        free(exe);
        memset(r, 0, sizeof(*r));
        return 0;
    }
    run_result_free(&a);
    const char *argv[] = {exe, NULL};
    int ok = run_cmd(argv, r, 5000);
    free(exe);
    if (!ok) {
        failf("[%s] could not run built program", label);
        return 0;
    }
    return 1;
}

static void expect_trap_src(const char *label, const char *src,
                            int trap_line, const char *region)
{
    RunResult r;
    if (!build_and_run(label, src, &r))
        return;
    CHECK_MSG(r.ran && r.exited && r.code == 71,
              "[%s] trap exit %d, expected 71 (sig=%d timed_out=%d)\nstderr: %s",
              label, r.code, r.sig, r.timed_out, r.err ? r.err : "");
    char want[4096];
    snprintf(want, sizeof(want),
             "rae: bounds trap at %s:%d in region '%s'\n", g_src_path,
             trap_line, region);
    CHECK_MSG(r.err && strcmp(r.err, want) == 0,
              "[%s] trap stderr mismatch:\n  got:  %s  want: %s", label,
              r.err ? r.err : "(null)", want);
    CHECK_MSG(r.out && r.out[0] == '\0', "[%s] trap wrote stdout: %s",
              label, r.out ? r.out : "");
    run_result_free(&r);
}

static void test_runtime_io(void)
{
    g_cur_test = "runtime-io";
    const char *hello =
        "section rodata\n"
        "region msg : ro, 14 = \"Hello, world!\\n\"\n"
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    unsafe {\n"
        "        mov rax, 1\n"
        "        mov rdi, 1\n"
        "        lea rsi, [msg]\n"
        "        mov rdx, 14\n"
        "        syscall\n"
        "        mov rax, 60\n"
        "        mov rdi, 0\n"
        "        syscall\n"
        "    }\n";
    RunResult r;
    if (build_and_run("hello", hello, &r)) {
        CHECK_MSG(r.exited && r.code == 0, "hello exit %d", r.code);
        CHECK_MSG(r.out && strcmp(r.out, "Hello, world!\n") == 0,
                  "hello stdout: %s", r.out ? r.out : "(null)");
        CHECK_MSG(r.err && r.err[0] == '\0', "hello stderr: %s",
                  r.err ? r.err : "(null)");
        run_result_free(&r);
    }

    const char *errout =
        "section rodata\n"
        "region msg : ro, 4 = \"err\\n\"\n"
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    unsafe {\n"
        "        mov rax, 1\n"
        "        mov rdi, 2\n"
        "        lea rsi, [msg]\n"
        "        mov rdx, 4\n"
        "        syscall\n"
        "        mov rax, 60\n"
        "        mov rdi, 3\n"
        "        syscall\n"
        "    }\n";
    if (build_and_run("stderr", errout, &r)) {
        CHECK_MSG(r.exited && r.code == 3, "stderr program exit %d", r.code);
        CHECK_MSG(r.out && r.out[0] == '\0', "stderr program stdout: %s",
                  r.out ? r.out : "(null)");
        CHECK_MSG(r.err && strcmp(r.err, "err\n") == 0,
                  "stderr program stderr: %s", r.err ? r.err : "(null)");
        run_result_free(&r);
    }

    expect_run("rodata-static",
        "section rodata\n"
        "region msg : ro, 6 = \"hello\"\n"
        "section text\nglobal _start\n_start:\n"
        "    movzx edi, byte [msg + 4]\n" EXIT_RDI_TAIL,
        111, NULL);

    expect_run("rodata-dynamic",
        "section rodata\n"
        "region msg : ro, 6 = \"hello\"\n"
        "section text\nglobal _start\n_start:\n"
        "    mov rcx, 1\n"
        "    movzx edi, byte [msg + rcx*1 + 0]\n" EXIT_RDI_TAIL,
        101, NULL);
}

static void test_adc_sbb(void)
{
    static const unsigned char want[] = {
        0x80, 0xD0, 0x02,             /* adc al, 2 */
        0x80, 0xD8, 0x03,             /* sbb al, 3 */
        0x11, 0xD8,                   /* adc eax, ebx */
        0x19, 0xD8,                   /* sbb eax, ebx */
        0x81, 0xD0, 0x78, 0x56, 0x34, 0x12 /* adc eax, 0x12345678 */
    };
    check_text_body("adc-sbb-enc",
                    "adc al, 2\nsbb al, 3\nadc eax, ebx\n"
                    "sbb eax, ebx\nadc eax, 0x12345678\n",
                    want, sizeof(want));
}

static void test_rotates(void)
{
    static const unsigned char want[] = {
        0xC0, 0xC0, 0x01,             /* rol al, 1 */
        0xC0, 0xC8, 0x01,             /* ror al, 1 */
        0xC0, 0xD0, 0x02,             /* rcl al, 2 */
        0xC0, 0xD8, 0x03,             /* rcr al, 3 */
        0xC1, 0xC1, 0x04,             /* rol ecx, 4 */
        0xC1, 0xD9, 0x08,             /* rcr ecx, 8 */
        0x48, 0xC1, 0xC0, 0x03,       /* rol rax, 3 */
        0x48, 0xC1, 0xC8, 0x05        /* ror rax, 5 */
    };
    check_text_body("rotates-enc",
                    "rol al, 1\nror al, 1\nrcl al, 2\nrcr al, 3\n"
                    "rol ecx, 4\nrcr ecx, 8\nrol rax, 3\nror rax, 5\n",
                    want, sizeof(want));
}

static void test_setcc_cmovcc(void)
{
    static const unsigned char want[] = {
        0x0F, 0x94, 0xC0,             /* sete al */
        0x40, 0x0F, 0x95, 0xC7,       /* setne dil (REX for 8-bit high) */
        0x40, 0x0F, 0x9C, 0xC6,       /* setl sil */
        0x0F, 0x4F, 0xC3,             /* cmovg eax, ebx */
        0x0F, 0x4C, 0xCA,             /* cmovl ecx, edx */
        0x48, 0x0F, 0x4F, 0xC3        /* cmovg rax, rbx */
    };
    check_text_body("setcc-cmovcc-enc",
                    "sete al\nsetne dil\nsetl sil\n"
                    "cmovg eax, ebx\ncmovl ecx, edx\ncmovg rax, rbx\n",
                    want, sizeof(want));
}

static void test_bitops(void)
{
    static const unsigned char want[] = {
        0x0F, 0xBC, 0xC3,             /* bsf eax, ebx */
        0x0F, 0xBD, 0xCA,             /* bsr ecx, edx */
        0x41, 0x0F, 0xC8,             /* bswap r8d */
        0x48, 0x0F, 0xC8,             /* bswap rax */
        0x0F, 0xA3, 0xD8,             /* bt eax, ebx */
        0x0F, 0xAB, 0xC8,             /* bts eax, ecx */
        0x0F, 0xB3, 0xC8,             /* btr eax, ecx */
        0x0F, 0xBB, 0xC8              /* btc eax, ecx */
    };
    check_text_body("bitops-enc",
                    "bsf eax, ebx\nbsr ecx, edx\nbswap r8d\nbswap rax\n"
                    "bt eax, ebx\nbts eax, ecx\nbtr eax, ecx\nbtc eax, ecx\n",
                    want, sizeof(want));
}

static void test_muldiv(void)
{
    static const unsigned char want[] = {
        0xF7, 0xE0,             /* mul eax */
        0xF7, 0xE8,             /* imul eax (one-operand) */
        0xF7, 0xF0,             /* div eax */
        0xF7, 0xF8,             /* idiv eax */
        0x48, 0xF7, 0xE0,       /* mul rax */
        0x48, 0xF7, 0xE8        /* imul rax (one-operand) */
    };
    check_text_body("muldiv-enc",
                    "mul eax\nimul eax\ndiv eax\nidiv eax\n"
                    "mul rax\nimul rax\n",
                    want, sizeof(want));
}

static void test_runtime_control(void)
{
    g_cur_test = "runtime-control";
    expect_run("sum-loop",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, 0\n"
        "    mov rcx, 1\n"
        "loop:\n"
        "    add rax, rcx\n"
        "    inc rcx\n"
        "    cmp rcx, 11\n"
        "    jl loop\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        55, NULL);

    expect_run("signed-branch",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 5\n"
        "    cmp rax, -1\n"
        "    jg ok\n"
        "    mov rdi, 1\n"
        "    jmp done\n"
        "ok:\n"
        "    mov rdi, 7\n"
        "done:\n" EXIT_RDI_TAIL,
        7, NULL);

    expect_run("unsigned-branch",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 1\n"
        "    cmp rax, -1\n"
        "    jb ok\n"
        "    mov rdi, 1\n"
        "    jmp done\n"
        "ok:\n"
        "    mov rdi, 9\n"
        "done:\n" EXIT_RDI_TAIL,
        9, NULL);

    expect_run("all-conditions",
        "section text\nglobal _start\n_start:\n"
        "    mov rdi, 0\n"
        "    mov rax, 5\n"
        "    cmp rax, 5\n"
        "    jle l1\n"
        "    jmp fail\n"
        "l1:\n"
        "    inc rdi\n"
        "    cmp rax, 5\n"
        "    jge l2\n"
        "    jmp fail\n"
        "l2:\n"
        "    add rdi, 2\n"
        "    mov rax, -1\n"
        "    cmp rax, 1\n"
        "    ja l3\n"
        "    jmp fail\n"
        "l3:\n"
        "    add rdi, 4\n"
        "    mov rax, 1\n"
        "    cmp rax, 2\n"
        "    jbe l4\n"
        "    jmp fail\n"
        "l4:\n"
        "    add rdi, 8\n"
        "    mov rax, 3\n"
        "    cmp rax, 3\n"
        "    jae l5\n"
        "    jmp fail\n"
        "l5:\n"
        "    add rdi, 16\n"
        "    mov rax, -1\n"
        "    cmp rax, -2\n"
        "    jge l6\n"
        "    jmp fail\n"
        "l6:\n"
        "    add rdi, 32\n"
        "    mov rax, 1\n"
        "    cmp rax, 0\n"
        "    jg l7\n"
        "    jmp fail\n"
        "l7:\n"
        "    add rdi, 64\n"
        "    mov rax, 0\n"
        "    cmp rax, 0\n"
        "    je l8\n"
        "    jmp fail\n"
        "l8:\n"
        "    add rdi, 128\n"
        "    jmp done\n"
        "fail:\n"
        "    mov rdi, 1\n"
        "done:\n" EXIT_RDI_TAIL,
        255, NULL);

    expect_run("call-ret-frame",
        "section text\n"
        "stack STACK : 4096\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [STACK + 4080]\n"
        "    mov rdi, 20\n"
        "    call add22\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL
        "add22:\n"
        "    push rbp\n"
        "    mov rbp, rsp\n"
        "    mov rax, rdi\n"
        "    add rax, 22\n"
        "    pop rbp\n"
        "    ret\n",
        42, NULL);

    /* Register preservation across a bounded push/pop. */
    expect_run("stack-push-pop",
        "section text\n"
        "stack STACK : 4096\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [STACK + 4080]\n"
        "    mov rax, 0x1234\n"
        "    push rax\n"
        "    mov rax, 999\n"
        "    pop rax\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        0x34, NULL);

    /* Two levels of nested calls with frames. */
    expect_run("stack-nested",
        "section text\n"
        "stack STACK : 4096\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [STACK + 4080]\n"
        "    mov rdi, 1\n"
        "    call level1\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL
        "level1:\n"
        "    push rbp\n"
        "    mov rbp, rsp\n"
        "    call level2\n"
        "    pop rbp\n"
        "    ret\n"
        "level2:\n"
        "    mov rax, rdi\n"
        "    add rax, 41\n"
        "    ret\n",
        42, NULL);

    /* Valid dynamic stack-region access and read-back. */
    expect_run("stack-dynamic-ok",
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov qword [STACK + 0], 42\n"
        "    mov rcx, 0\n"
        "    mov rax, qword [STACK + rcx*8 + 0]\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    /* Stack underflow on push traps before the invalid access. */
    expect_trap("stack-underflow",
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [STACK + 0]\n"
        "    push rax\n"
        "    nop\n",
        "stack");

    /* Stack overflow while filling traps before writing below the base. */
    expect_trap("stack-overflow",
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [STACK + 1008]\n"
        "    mov rax, 0\n"
        "    mov rcx, 200\n"
        "loop:\n"
        "    push rax\n"
        "    dec rcx\n"
        "    jnz loop\n"
        "    nop\n",
        "stack");

    /* A call with a misaligned stack pointer traps. */
    expect_trap("stack-misaligned-call",
        "section text\n"
        "stack STACK : 4096\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [STACK + 4088]\n"
        "    call f\n"
        "    nop\n"
        "f:\n"
        "    ret\n",
        "alignment");

    /* Dynamic out-of-bounds stack-region access traps at runtime. */
    expect_trap("stack-dynamic-oob",
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov rcx, 200\n"
        "    mov rax, qword [STACK + rcx*8 + 0]\n"
        "    nop\n",
        "trap");

    /* Static out-of-bounds stack access is rejected at assembly time. */
    expect_check_err(
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, qword [STACK + 2000]\n",
        "out of bounds");

    /* Safe direct RSP modifications are rejected; the stack init lea is not. */
    expect_check_err(
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov rsp, rax\n",
        "requires unsafe");
    expect_check_err(
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    lea rsp, [rbx + 8]\n",
        "requires unsafe");
    expect_check_err(
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov esp, eax\n",
        "requires unsafe");
    expect_check_err(
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov sp, ax\n",
        "requires unsafe");
    expect_check_err(
        "section text\n"
        "stack STACK : 1024\n"
        "global _start\n"
        "_start:\n"
        "    mov spl, al\n",
        "requires unsafe");

    /* adc/sbb: carry and borrow semantics. */
    expect_run("adc-carry",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, -1\n"
        "    add rax, 1\n"
        "    adc rax, 0\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        1, NULL);
    expect_run("sbb-borrow",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, 0\n"
        "    mov rbx, 1\n"
        "    sub rax, rbx\n"
        "    sbb rax, 0\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        0xFE, NULL);

    /* rcl uses the carry flag set by a preceding rol. */
    expect_run("rcl-carry",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 1\n"
        "    rol eax, 1\n"
        "    mov ebx, 0x80000000\n"
        "    rol ebx, 1\n"
        "    rcl eax, 1\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        5, NULL);

    /* rol/sar-family to a read-only region is rejected (read-modify-write). */
    expect_check_err(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    rol qword [msg + 0], 1\n",
        "read-only");

    /* cmovcc: conditional move taken and not taken. */
    expect_run("cmov-taken",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 1\n"
        "    mov ebx, 2\n"
        "    cmp eax, ebx\n"
        "    cmovl eax, ebx\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        2, NULL);
    expect_run("cmov-not-taken",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 5\n"
        "    mov ebx, 2\n"
        "    cmp eax, ebx\n"
        "    cmovl eax, ebx\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        5, NULL);

    /* setcc writes from flags, including a memory destination. */
    expect_run("setcc-mem",
        "section bss\n"
        "region buf : rw, 8\n"
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 1\n"
        "    mov ebx, 2\n"
        "    cmp eax, ebx\n"
        "    setl byte [buf]\n"
        "    movzx rdi, byte [buf]\n" EXIT_RDI_TAIL,
        1, NULL);

    /* setcc/cmovcc to a read-only region are rejected (write). */
    expect_check_err(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    sete byte [msg + 0]\n",
        "read-only");
    expect_check_ok(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    cmovg eax, [msg + 0]\n");

    /* Safe writes to the rsp family via setcc/cmovcc are rejected. */
    expect_check_err(
        "section text\nstack STACK : 1024\nglobal _start\n_start:\n"
        "    sete spl\n",
        "requires unsafe");
    expect_check_err(
        "section text\nstack STACK : 1024\nglobal _start\n_start:\n"
        "    cmovg rsp, rax\n",
        "requires unsafe");

    /* mul/imul/div/idiv runtime behavior (implicit rdx:rax). */
    expect_run("mul-runtime",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, 6\n"
        "    mov rbx, 7\n"
        "    mul rbx\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        42, NULL);
    expect_run("imul1-runtime",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, 6\n"
        "    mov rbx, 7\n"
        "    imul rbx\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        42, NULL);
    expect_run("div-runtime",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, 100\n"
        "    xor rdx, rdx\n"
        "    mov rbx, 7\n"
        "    div rbx\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        14, NULL);
    expect_run("idiv-runtime",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, -100\n"
        "    mov edx, -1\n"
        "    mov ebx, 7\n"
        "    idiv ebx\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        0xF2, NULL);

    /* mul/div with a memory operand are reads, so read-only is allowed. */
    expect_check_ok(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    mul qword [msg + 0]\n");

    /* bsf/bsr/bswap behavior. */
    expect_run("bsf-basic",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov ebx, 8\n"
        "    bsf eax, ebx\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        3, NULL);
    expect_run("bit-set-clear",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 0\n"
        "    bts eax, 5\n"
        "    btc eax, 5\n"
        "    bts eax, 7\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        0x80, NULL);
    expect_run("bt-carry",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 0x80\n"
        "    xor ecx, ecx\n"
        "    mov ecx, 7\n"
        "    bt eax, ecx\n"
        "    setc cl\n"
        "    mov edi, ecx\n" EXIT_RDI_TAIL,
        1, NULL);
    expect_run("bt-no-carry",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov eax, 1\n"
        "    xor ecx, ecx\n"
        "    mov ecx, 7\n"
        "    bt eax, ecx\n"
        "    setc cl\n"
        "    mov edi, ecx\n" EXIT_RDI_TAIL,
        0, NULL);

    /* bts/btr/btc to a read-only region are rejected (RMW); bt is a read. */
    expect_check_err(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    bts qword [msg + 0], 0\n",
        "read-only");
    expect_check_ok(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    bt qword [msg + 0], rax\n");

    /* Safe writes to the rsp family via bts/btr/btc are rejected. */
    expect_check_err(
        "section text\nstack STACK : 1024\nglobal _start\n_start:\n"
        "    bts rsp, 0\n",
        "requires unsafe");

    /* adc/sbb to a read-only region is rejected. */
    expect_check_err(
        "section rodata\nregion msg : ro, 8 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    adc qword [msg + 0], rax\n",
        "read-only");

    /* Safe stack operations require a declared stack. */
    expect_check_err(
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    push rax\n",
        "stack NAME : SIZE");

    /* Invalid stack declarations are rejected. */
    expect_check_err(
        "section text\nstack STACK : 0\nglobal _start\n_start:\n nop\n",
        "stack size");
    expect_check_err(
        "section text\nstack STACK : 100\nglobal _start\n_start:\n nop\n",
        "stack size");
    expect_check_err(
        "section text\nstack STACK : (1 << 30) + 16\n"
        "global _start\n_start:\n nop\n",
        "stack size");
    expect_check_err(
        "section text\nstack A : 256\nstack B : 256\n"
        "global _start\n_start:\n nop\n",
        "multiple stack declarations");

    /* Unsafe stack operations work without a bounded stack (OS stack). */
    expect_run("unsafe-stack-no-decl",
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    mov rax, 0x55\n"
        "    unsafe {\n"
        "        push rax\n"
        "        pop rbx\n"
        "        call leaf\n"
        "    }\n"
        "    mov rdi, rbx\n"
        "    unsafe {\n"
        "        mov rax, 60\n"
        "        syscall\n"
        "    }\n"
        "leaf:\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n",
        0x55, NULL);

    expect_run("test-jz",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 42\n"
        "    test rax, 0\n"
        "    jz zero\n"
        "    mov rdi, 1\n"
        "    jmp done\n"
        "zero:\n"
        "    mov rdi, 42\n"
        "done:\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("cmp-memory-imm",
        "section data\n"
        "region v : rw, 1 = { 5 }\n"
        "section text\nglobal _start\n_start:\n"
        "    cmp byte [v + 0], 5\n"
        "    je ok\n"
        "    mov rdi, 1\n"
        "    jmp done\n"
        "ok:\n"
        "    mov rdi, 42\n"
        "done:\n" EXIT_RDI_TAIL,
        42, NULL);
}

static void test_runtime_alu(void)
{
    g_cur_test = "runtime-alu";
    expect_run("alu-chain",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 0xff\n"
        "    and rax, 0x0f\n"
        "    or rax, 0x20\n"
        "    xor rax, 5\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("imul",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 6\n"
        "    mov rcx, 7\n"
        "    imul rax, rcx\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("shift-imm-and-cl",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 3\n"
        "    shl rax, 4\n"
        "    mov rcx, 1\n"
        "    shr rax, cl\n"
        "    add rax, 18\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("sar-negative",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, -4\n"
        "    sar rax, 1\n"
        "    add rax, 44\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("neg-not",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 5\n"
        "    neg rax\n"
        "    not rax\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        4, NULL);

    expect_run("zero-extend-eax",
        "section text\nglobal _start\n_start:\n"
        "    mov eax, 0xffffffff\n"
        "    shr rax, 32\n"
        "    add rax, 42\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("mov-eax-clears-high",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 10\n"
        "    mov eax, 5\n"
        "    add eax, 3\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        8, NULL);

    expect_run("mov16",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 10\n"
        "    mov ax, 0x1234\n"
        "    movzx edi, ax\n"
        "    sub edi, 10\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("mov8",
        "section text\nglobal _start\n_start:\n"
        "    mov rax, 0x100\n"
        "    mov al, 42\n"
        "    movzx edi, al\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("inc-dec-memory",
        "section data\n"
        "region v : rw, 2 = { 10, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    inc byte [v + 0]\n"
        "    dec byte [v + 0]\n"
        "    neg byte [v + 0]\n"
        "    not byte [v + 0]\n"
        "    movzx edi, byte [v + 0]\n" EXIT_RDI_TAIL,
        9, NULL);
}

static void test_runtime_memory(void)
{
    g_cur_test = "runtime-memory";
    expect_run("data-zero-padding",
        "section data\n"
        "region d : rw, 8 = { 0, 0, 0, 0, 0, 0, 0, 42 }\n"
        "section text\nglobal _start\n_start:\n"
        "    mov rax, qword [d + 0]\n"
        "    shr rax, 56\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("string-padding",
        "section rodata\n"
        "region s : ro, 6 = \"hi\"\n"
        "section text\nglobal _start\n_start:\n"
        "    movzx edi, byte [s + 1]\n"
        "    movzx eax, byte [s + 2]\n"
        "    add rdi, rax\n" EXIT_RDI_TAIL,
        105, NULL);

    expect_run("static-imm-and-alu",
        "section data\n"
        "region v : rw, 8 = { 0, 0, 0, 0, 0, 0, 0, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    mov qword [v + 0], 40\n"
        "    add qword [v + 0], 2\n"
        "    mov rdi, qword [v + 0]\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("bss-zero-store",
        "section bss\n"
        "region b : rw, 8\n"
        "section text\nglobal _start\n_start:\n"
        "    mov rdi, qword [b + 0]\n"
        "    add rdi, 42\n"
        "    mov qword [b + 0], rdi\n"
        "    mov rdi, qword [b + 0]\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movzx-movsx",
        "section data\n"
        "region s : rw, 8 = { 0xff, 0x80, 0, 0, 0, 0, 0, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    movzx eax, byte [s + 0]\n"
        "    sub eax, 213\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movsx-byte",
        "section data\n"
        "region s : rw, 8 = { 0xff, 0x80, 0, 0, 0, 0, 0, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    movsx rax, byte [s + 0]\n"
        "    add rax, 43\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movzx-word",
        "section data\n"
        "region s : rw, 8 = { 0xff, 0x80, 0, 0, 0, 0, 0, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    movzx eax, word [s + 0]\n"
        "    sub eax, 32981\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movsx-word",
        "section data\n"
        "region s : rw, 8 = { 0xff, 0x80, 0, 0, 0, 0, 0, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    movsx rax, word [s + 0]\n"
        "    add rax, 32555\n"
        "    mov rdi, rax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movsx-eax-byte",
        "section data\n"
        "region s : rw, 8 = { 0xff, 0x80, 0, 0, 0, 0, 0, 0 }\n"
        "section text\nglobal _start\n_start:\n"
        "    movsx eax, byte [s + 0]\n"
        "    add eax, 43\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movsx-reg",
        "section text\nglobal _start\n_start:\n"
        "    mov eax, 0xff\n"
        "    movsx rdi, al\n"
        "    add rdi, 43\n" EXIT_RDI_TAIL,
        42, NULL);

    expect_run("movzx-reg",
        "section text\nglobal _start\n_start:\n"
        "    mov eax, 0xff\n"
        "    movzx rdi, al\n"
        "    sub rdi, 213\n" EXIT_RDI_TAIL,
        42, NULL);
}

static void test_runtime_dynamic(void)
{
    g_cur_test = "runtime-dynamic";
    char src[4096];

    data16_prog(src, sizeof(src),
        "    mov rax, 0\n"
        "    mov rcx, 0\n"
        "loop:\n"
        "    movzx rdx, byte [b + rcx*1 + 0]\n"
        "    add rax, rdx\n"
        "    inc rcx\n"
        "    cmp rcx, 16\n"
        "    jb loop\n"
        "    mov rdi, rax");
    expect_run("dyn-sum-all-bytes", src, 24, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 5\n"
        "    movzx edi, byte [b + rcx*2 + 0]");
    expect_run("dyn-scale2", src, 20, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 2\n"
        "    movzx edi, byte [b + rcx*4 + 1]");
    expect_run("dyn-scale4-unaligned", src, 19, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 1\n"
        "    movzx edi, byte [b + rcx*8 + 3]");
    expect_run("dyn-scale8", src, 21, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 1\n"
        "    mov rax, qword [b + rcx*8 + 0]\n"
        "    shr rax, 56\n"
        "    mov rdi, rax");
    expect_run("dyn-qword", src, 25, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 1\n"
        "    mov rax, rcx\n"
        "    mov rax, qword [b + rax*8 + 0]\n"
        "    shr rax, 56\n"
        "    mov rdi, rax");
    expect_run("dyn-index-is-dest", src, 25, NULL);

    data16_prog(src, sizeof(src),
        "    mov r10, 30\n"
        "    mov rcx, 1\n"
        "    mov rax, 5\n"
        "    cmp rax, 5\n"
        "    mov rdx, qword [b + rcx*8 + 0]\n"
        "    je yes\n"
        "    mov rdi, 1\n"
        "    jmp done\n"
        "yes:\n"
        "    mov rdi, r10\n"
        "    add rdi, rcx\n"
        "done:");
    expect_run("dyn-preserves-flags-scratch-index", src, 31, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 1\n"
        "    mov rax, qword [b + rcx*8 - 8]\n"
        "    mov rdi, rax");
    expect_run("dyn-neg-disp-1", src, 10, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 2\n"
        "    mov rax, qword [b + rcx*8 - 8]\n"
        "    mov rdi, rax");
    expect_run("dyn-neg-disp-2", src, 18, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 0\n"
        "    mov rax, qword [b + rcx*8 + 8]\n"
        "    mov rdi, rax");
    expect_run("dyn-pos-disp-0", src, 18, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 8\n"
        "    mov rax, qword [b + rcx*1 + 0]\n"
        "    mov rdi, rax");
    expect_run("dyn-width8-edge", src, 18, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 12\n"
        "    mov eax, dword [b + rcx*1 + 0]\n"
        "    mov edi, eax");
    expect_run("dyn-width4-edge", src, 22, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 14\n"
        "    movzx edi, word [b + rcx*1 + 0]");
    expect_run("dyn-width2-edge", src, 24, NULL);

    data16_prog(src, sizeof(src),
        "    mov rcx, 15\n"
        "    movzx edi, byte [b + rcx*1 + 0]");
    expect_run("dyn-width1-edge", src, 25, NULL);

    bss16_prog(src, sizeof(src),
        "    mov rcx, 7\n"
        "    mov byte [b + rcx*2 + 0], 42\n"
        "    movzx edi, byte [b + 14]");
    expect_run("dyn-store", src, 42, NULL);

    /* Successful boundaries above, traps below. */
    data16_prog(src, sizeof(src),
        "    mov rcx, 0\n"
        "    mov rax, qword [b + rcx*8 - 8]");
    expect_trap_src("trap-neg-disp-0", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 3\n"
        "    mov rax, qword [b + rcx*8 - 8]");
    expect_trap_src("trap-neg-disp-3", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 1\n"
        "    mov rax, qword [b + rcx*8 + 8]");
    expect_trap_src("trap-pos-disp-1", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, -1\n"
        "    mov rax, qword [b + rcx*8 + 8]");
    expect_trap_src("trap-pos-disp-neg-index", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 3\n"
        "    mov eax, dword [b + rcx*4 + 1]");
    expect_trap_src("trap-unaligned-scale4", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 9\n"
        "    mov rax, qword [b + rcx*1 + 0]");
    expect_trap_src("trap-width8", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 13\n"
        "    mov eax, dword [b + rcx*1 + 0]");
    expect_trap_src("trap-width4", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 15\n"
        "    movzx eax, word [b + rcx*1 + 0]");
    expect_trap_src("trap-width2", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 16\n"
        "    movzx eax, byte [b + rcx*1 + 0]");
    expect_trap_src("trap-width1", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, -1\n"
        "    movzx eax, byte [b + rcx*1 + 0]");
    expect_trap_src("trap-negative-index", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 4294967296\n"
        "    movzx eax, byte [b + rcx*1 + 0]");
    expect_trap_src("trap-large-index", src, 7, "b");

    data16_prog(src, sizeof(src),
        "    mov rcx, 0x8000000000000000\n"
        "    movzx eax, byte [b + rcx*1 + 0]");
    expect_trap_src("trap-high-index", src, 7, "b");

    bss16_prog(src, sizeof(src),
        "    mov rcx, 8\n"
        "    mov byte [b + rcx*2 + 0], 42");
    expect_trap_src("trap-store", src, 7, "b");

    bss16_prog(src, sizeof(src),
        "    unsafe {\n"
        "        mov rcx, 2\n"
        "        movzx eax, byte [b + rcx*8 + 0]\n"
        "    }");
    expect_trap_src("trap-unsafe-still-checked", src, 8, "b");

    const char *multi =
        "section bss\n"                              /* 1 */
        "region a : rw, 4\n"                         /* 2 */
        "region b : rw, 4\n"                         /* 3 */
        "section text\n"                             /* 4 */
        "global _start\n"                            /* 5 */
        "_start:\n"                                  /* 6 */
        "    mov rcx, 4\n"                           /* 7 */
        "    movzx eax, byte [a + rcx*1 + 0]\n"      /* 8 */
        "    unsafe {\n"
        "        mov rax, 60\n"
        "        syscall\n"
        "    }\n";
    expect_trap_src("trap-region-a", multi, 8, "a");
}

static void test_runtime_readonly(void)
{
    g_cur_test = "runtime-readonly";
    expect_run("rodata-dword-read",
        "section rodata\n"
        "region msg : ro, 4 = \"abcd\"\n"
        "section text\nglobal _start\n_start:\n"
        "    mov eax, dword [msg + 0]\n"
        "    shr eax, 24\n"
        "    mov edi, eax\n" EXIT_RDI_TAIL,
        100, NULL);
}

static void test_flat_branch(void)
{
    g_cur_test = "flat-branch";
    write_src(
        "section text\n"
        "global _start\n"
        "_start:\n"
        "    jmp target\n"
        "    nop\n"
        "target:\n"
        "    unsafe {\n"
        "        ret\n"
        "    }\n");
    char *out = join_path(g_work, "branch.bin");
    RunResult r = run_rae_args(
        (const char *const[]){"-f", "bin", "-o", out, g_src_path}, 5);
    CHECK_MSG(r.ran && r.exited && r.code == 0, "flat branch failed: %s",
              r.err ? r.err : "");
    if (r.exited && r.code == 0) {
        unsigned char expected[16];
        memset(expected, 0, sizeof(expected));
        expected[0] = 0xE9;
        expected[1] = 0x01; /* target at offset 6, next ip is 5 */
        expected[5] = 0x90;
        expected[6] = 0xC3;
        unsigned char *got = NULL;
        size_t got_len = 0;
        CHECK(read_file(out, &got, &got_len));
        CHECK_MSG(got && got_len == sizeof(expected) &&
                  memcmp(got, expected, sizeof(expected)) == 0,
                  "unexpected flat branch image (len %zu)", got_len);
        free(got);
    }
    run_result_free(&r);
    free(out);
}

#define RUN_TEST(fn) do { \
    g_cur_test = #fn; \
    int before_ = g_failures; \
    fn(); \
    if (g_failures != before_) \
        fprintf(stderr, "  in %s\\n", #fn); \
} while (0)

static void run_all_tests(void)
{
    RUN_TEST(test_lexer);
    RUN_TEST(test_arch_tables);
    RUN_TEST(test_encoding);
    RUN_TEST(test_branches);
    RUN_TEST(test_parser_ok);
    RUN_TEST(test_constants);
    RUN_TEST(test_parser_errors);
    RUN_TEST(test_safety_errors);
    RUN_TEST(test_elf_object);
    RUN_TEST(test_elf_no_rela);
    RUN_TEST(test_linking);
    RUN_TEST(test_flat_binary);
    RUN_TEST(test_flat_branch);
    RUN_TEST(test_diagnostics_format);
    RUN_TEST(test_cli);
    RUN_TEST(test_runtime_io);
    RUN_TEST(test_adc_sbb);
    RUN_TEST(test_rotates);
    RUN_TEST(test_setcc_cmovcc);
    RUN_TEST(test_bitops);
    RUN_TEST(test_muldiv);
    RUN_TEST(test_runtime_control);
    RUN_TEST(test_runtime_alu);
    RUN_TEST(test_runtime_memory);
    RUN_TEST(test_runtime_dynamic);
    RUN_TEST(test_runtime_readonly);
}

int main(int argc, char **argv)
{
    if (argc > 1)
        g_rae = argv[1];
    g_work = make_temp_dir();
    if (!g_work) {
        fprintf(stderr, "run_tests: cannot create temporary directory\n");
        return 2;
    }
    g_src_path = join_path(g_work, "test.rae");

    run_all_tests();

    if (g_failures) {
        fprintf(stderr, "tests: FAILED (%d failures, %d checks)\n", g_failures,
                g_checks);
    } else {
        printf("tests: ok (%d checks)\n", g_checks);
    }
    rm_rf(g_work);
    free(g_src_path);
    free(g_work);
    return g_failures ? 1 : 0;
}
