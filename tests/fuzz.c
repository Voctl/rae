#include "testutil.h"
#include "rae.h"

#include <signal.h>
#include <stdarg.h>
#include <sys/time.h>

/*
 * Deterministic fuzzer: fixed PRNG seed, no clock or environment entropy.
 * Three generators:
 *   - structured programs that reach parser, safety checks and encoders
 *   - token salad and raw bytes that stress the lexer/parser
 *   - byte mutations of valid seed programs
 * Each in-process case has an alarm timeout; CLI cases use run_cmd's timeout.
 */

#define FUZZ_SEED 0x61c8864680b583ebULL

static const char *g_rae = "./rae";
static uint64_t g_rng = FUZZ_SEED;

static uint32_t rnd_u32(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 32);
}

static uint32_t rnd_range(uint32_t n)
{
    return n ? rnd_u32() % n : 0;
}

static int rnd_chance(uint32_t pct)
{
    return rnd_range(100) < pct;
}

/* ---- timeouts for in-process calls ---- */

static void on_alarm(int sig)
{
    (void)sig;
    static const char msg[] = "fuzz: in-process timeout\n";
    ssize_t ignored = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
    (void)ignored;
    _exit(124);
}

static void arm_timeout(int ms)
{
    struct itimerval it;
    memset(&it, 0, sizeof(it));
    it.it_value.tv_sec = ms / 1000;
    it.it_value.tv_usec = (ms % 1000) * 1000;
    setitimer(ITIMER_REAL, &it, NULL);
}

static void disarm_timeout(void)
{
    struct itimerval it;
    memset(&it, 0, sizeof(it));
    setitimer(ITIMER_REAL, &it, NULL);
}

/* ---- output buffer helper ---- */

typedef struct {
    char *buf;
    size_t cap;
    size_t pos;
} Out;

static void out_add(Out *o, const char *fmt, ...)
{
    if (o->pos + 1 >= o->cap)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(o->buf + o->pos, o->cap - o->pos, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= o->cap - o->pos)
        o->pos = o->cap - 1;
    else
        o->pos += (size_t)n;
}

/* ---- architecture vocabulary ---- */

static const char *const R64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};
static const char *const IDX64[15] = {
    "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};
static const char *const R32[16] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
};
static const char *const R16[16] = {
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"
};
static const char *const R8[16] = {
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
};
static const char *const PREFIX[5] = {
    "", "byte ", "word ", "dword ", "qword "
};
static const char *const MN_ALU[6] = {"add", "sub", "and", "or", "xor", "cmp"};
static const char *const MN_UNARY[4] = {"inc", "dec", "neg", "not"};
static const char *const MN_SHIFT[3] = {"shl", "sal", "shr"};
static const char *const MN_JCC[12] = {
    "je", "jz", "jne", "jnz", "jl", "jle", "jg", "jge",
    "jb", "jbe", "ja", "jae"
};

static const uint64_t IMM64[] = {
    0, 1, 2, 5, 7, 42, 63, 64, 127, 128, 255, 256, 65535, 65536,
    0x7fffffffULL, 0x80000000ULL, 0xffffffffULL,
    0x100000000ULL, 0x7fffffffffffffffULL, 0xffffffffffffffffULL,
    0x1122334455667788ULL
};
#define NIMM64 (sizeof(IMM64) / sizeof(IMM64[0]))

/* ---- structured generator ---- */

typedef struct {
    char name[12];
    int sec; /* 1 rodata, 2 data, 3 bss */
} FuzzRegion;

static const char *pick64(void) { return R64[rnd_range(16)]; }

static void gen_expr(Out *o, int depth)
{
    if (depth <= 0 || rnd_chance(45)) {
        switch (rnd_range(6)) {
        case 0: out_add(o, "%u", rnd_range(300)); break;
        case 1: out_add(o, "0x%x", rnd_range(65536)); break;
        case 2: out_add(o, "0b%u", rnd_range(2)); break;
        case 3: out_add(o, "'%c'", (char)('a' + rnd_range(26))); break;
        case 4: out_add(o, "K%u", rnd_range(4)); break;
        default: out_add(o, "(%u + %u)", rnd_range(100), rnd_range(100)); break;
        }
        return;
    }
    static const char *const ops[] = {
        "|", "^", "&", "<<", ">>", "+", "-", "*", "/", "%"
    };
    const char *op = ops[rnd_range(sizeof(ops) / sizeof(ops[0]))];
    if (rnd_chance(25))
        out_add(o, "~");
    else if (rnd_chance(15))
        out_add(o, "-");
    out_add(o, "(");
    gen_expr(o, depth - 1);
    if (strcmp(op, "<<") == 0 || strcmp(op, ">>") == 0)
        out_add(o, " %s %u", op, rnd_range(72));
    else if (strcmp(op, "/") == 0 || strcmp(op, "%") == 0)
        out_add(o, " %s (%u + %u)", op, rnd_range(1), rnd_range(5));
    else
        out_add(o, " %s ", op);
    if (strcmp(op, "<<") == 0 || strcmp(op, ">>") == 0 ||
        strcmp(op, "/") == 0 || strcmp(op, "%") == 0)
        ;
    else
        gen_expr(o, depth - 1);
    out_add(o, ")");
}

static void gen_mem(Out *o, const FuzzRegion *regs, int nr, int in_unsafe)
{
    int use_region = nr > 0 && (in_unsafe ? rnd_chance(45) : rnd_chance(85));
    if (use_region)
        out_add(o, "[%s", regs[rnd_range((uint32_t)nr)].name);
    else
        out_add(o, "[%s", pick64());

    if (rnd_chance(55)) {
        if (rnd_chance(88)) {
            const char *idx = IDX64[rnd_range(15)];
            static const int scales[4] = {1, 2, 4, 8};
            out_add(o, " + %s*%d", idx, scales[rnd_range(4)]);
        } else if (rnd_chance(50)) {
            out_add(o, " + rsp*2");
        } else {
            out_add(o, " + rdx*3");
        }
    }
    if (rnd_chance(80)) {
        int disp = (int)rnd_range(97) - 48;
        if (disp > 0)
            out_add(o, " + %d", disp);
        else if (disp < 0)
            out_add(o, " - %d", -disp);
    }
    if (!rnd_chance(3))
        out_add(o, "]");
}

static void gen_mem_text(char *buf, size_t cap, const FuzzRegion *regs, int nr,
                         int in_unsafe)
{
    Out mo = {buf, cap, 0};
    mo.buf[0] = '\0';
    gen_mem(&mo, regs, nr, in_unsafe);
    if (mo.cap > 0)
        mo.buf[mo.pos < mo.cap ? mo.pos : mo.cap - 1] = '\0';
}

static void gen_region_line(Out *o, FuzzRegion *regs, int *nr, int sec)
{
    if (*nr >= 12)
        return;
    int size = 1 + (int)rnd_range(48);
    if (rnd_chance(4))
        size = 0;
    int bad = rnd_chance(10);
    const char *perm = sec == 1 ? "ro" : "rw";
    if (bad && rnd_chance(40))
        perm = sec == 1 ? "rw" : "ro";

    out_add(o, "region r%d : %s, %d", *nr, perm, size);
    if (sec == 1 || sec == 2) {
        if (bad && rnd_chance(25)) {
            /* missing initializer */
        } else if (rnd_chance(50)) {
            int len = (int)rnd_range((uint32_t)size + 1);
            if (rnd_chance(10))
                len = size + 1 + (int)rnd_range(3);
            out_add(o, " = \"");
            for (int i = 0; i < len; i++)
                out_add(o, "%c", (char)('a' + rnd_range(26)));
            out_add(o, "\"");
        } else {
            int count = (int)rnd_range((uint32_t)size + 1);
            if (rnd_chance(5))
                count = size + 1;
            out_add(o, " = {");
            for (int i = 0; i < count; i++) {
                if (i)
                    out_add(o, ",");
                int v = (int)rnd_range(256);
                if (rnd_chance(3))
                    v = 256 + (int)rnd_range(50);
                out_add(o, " %d", v);
            }
            out_add(o, " }");
        }
    } else if (bad && rnd_chance(30)) {
        out_add(o, " = \"x\"");
    }
    if (bad && rnd_chance(20))
        out_add(o, " extra");
    out_add(o, "\n");
    snprintf(regs[*nr].name, sizeof(regs[*nr].name), "r%d", *nr);
    regs[*nr].sec = sec;
    (*nr)++;
}

static void gen_instr(Out *o, const FuzzRegion *regs, int nr, int in_unsafe)
{
    char mem[160];
    const char *m;
    uint32_t t = rnd_range(100);

    if (t < 8) {
        out_add(o, "    mov %s, %llu\n", pick64(),
                (unsigned long long)IMM64[rnd_range((uint32_t)NIMM64)]);
    } else if (t < 13) {
        out_add(o, "    mov %s, %u\n", R32[rnd_range(16)], rnd_u32());
    } else if (t < 16) {
        if (rnd_chance(50))
            out_add(o, "    mov %s, %u\n", R16[rnd_range(16)], rnd_range(300));
        else
            out_add(o, "    mov %s, %u\n", R8[rnd_range(16)], rnd_range(300));
    } else if (t < 21) {
        out_add(o, "    mov %s, %s\n", pick64(), pick64());
    } else if (t < 24) {
        out_add(o, "    mov %s, %s\n", R32[rnd_range(16)], R32[rnd_range(16)]);
    } else if (t < 27) {
        out_add(o, "    mov %s, %s\n", R8[rnd_range(16)], R8[rnd_range(16)]);
    } else if (t < 35) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        m = "qword ";
        if (rnd_chance(20))
            m = "";
        else if (rnd_chance(8))
            m = "dword ";
        out_add(o, "    mov %s, %s%s\n", rnd_chance(75) ? pick64() : R32[rnd_range(16)],
                m, mem);
    } else if (t < 42) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        out_add(o, "    mov %s%s, %s\n", PREFIX[1 + rnd_range(4)], mem,
                pick64());
    } else if (t < 48) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        const char *pfx = PREFIX[1 + rnd_range(4)];
        out_add(o, "    mov %s%s, %u\n", pfx, mem, rnd_range(300));
    } else if (t < 52) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        out_add(o, "    movzx %s, %s%s\n", pick64(),
                rnd_chance(80) ? "byte " : "word ", mem);
    } else if (t < 56) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        out_add(o, "    movsx %s, %s%s\n", rnd_chance(70) ? pick64() : R32[rnd_range(16)],
                rnd_chance(70) ? "byte " : "word ", mem);
    } else if (t < 60) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        out_add(o, "    lea %s, %s\n", pick64(), mem);
    } else if (t < 68) {
        const char *mn = MN_ALU[rnd_range(6)];
        if (rnd_chance(50)) {
            out_add(o, "    %s %s, %s\n", mn, pick64(), pick64());
        } else if (rnd_chance(50)) {
            out_add(o, "    %s %s, %d\n", mn, pick64(),
                    (int)rnd_range(200) - 100);
        } else {
            gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
            out_add(o, "    %s %s, qword %s\n", mn, pick64(), mem);
        }
    } else if (t < 73) {
        gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
        const char *mn = MN_ALU[rnd_range(6)];
        if (rnd_chance(50))
            out_add(o, "    %s %s%s, %s\n", mn, PREFIX[1 + rnd_range(4)], mem,
                    pick64());
        else
            out_add(o, "    %s %s%s, %d\n", mn, PREFIX[1 + rnd_range(4)], mem,
                    (int)rnd_range(300) - 100);
    } else if (t < 77) {
        if (rnd_chance(60)) {
            out_add(o, "    test %s, %s\n", pick64(), pick64());
        } else if (rnd_chance(50)) {
            out_add(o, "    test %s, %u\n", R32[rnd_range(16)], rnd_u32() % 1000);
        } else {
            gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
            out_add(o, "    test %s%s, %u\n", PREFIX[1 + rnd_range(4)], mem,
                    rnd_range(256));
        }
    } else if (t < 82) {
        const char *mn = MN_UNARY[rnd_range(4)];
        if (rnd_chance(55)) {
            out_add(o, "    %s %s\n", mn, rnd_chance(50) ? pick64() : R32[rnd_range(16)]);
        } else {
            gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
            out_add(o, "    %s %s%s\n", mn, PREFIX[1 + rnd_range(4)], mem);
        }
    } else if (t < 86) {
        if (rnd_chance(60)) {
            out_add(o, "    imul %s, %s\n", pick64(), pick64());
        } else {
            gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
            out_add(o, "    imul %s, %s%s\n", pick64(),
                    rnd_chance(80) ? "qword " : "", mem);
        }
    } else if (t < 91) {
        const char *mn = MN_SHIFT[rnd_range(3)];
        const char *dst = rnd_chance(60) ? pick64() : R32[rnd_range(16)];
        if (rnd_chance(60))
            out_add(o, "    %s %s, %u\n", mn, dst, rnd_range(72));
        else if (rnd_chance(60))
            out_add(o, "    %s %s, cl\n", mn, dst);
        else
            out_add(o, "    %s %s, rdx\n", mn, dst);
    } else if (t < 94) {
        out_add(o, "    %s %s\n", rnd_chance(50) ? "push" : "pop",
                rnd_chance(80) ? pick64() : R32[rnd_range(16)]);
    } else if (t < 98) {
        uint32_t k = rnd_range(10);
        if (k < 3) {
            out_add(o, "    jmp L%u\n", rnd_range(6));
        } else if (k < 5) {
            out_add(o, "    call %s\n", rnd_chance(70) ? "L0" : "ext");
        } else if (k < 9) {
            out_add(o, "    %s L%u\n", MN_JCC[rnd_range(12)], rnd_range(6));
        } else {
            out_add(o, "    %s\n", rnd_chance(60) ? "ret" : "nop");
        }
    } else {
        switch (rnd_range(8)) {
        case 0: out_add(o, "    nop\n"); break;
        case 1: out_add(o, "    ret\n"); break;
        case 2: out_add(o, "    syscall\n"); break;
        case 3: out_add(o, "    frobnicate rax\n"); break;
        case 4: out_add(o, "    mov rax\n"); break;
        case 5: out_add(o, "    mov rax, rbx, rcx\n"); break;
        case 6: out_add(o, "    push eax\n"); break;
        default:
            gen_mem_text(mem, sizeof(mem), regs, nr, in_unsafe);
            out_add(o, "    mov rax, [%s\n", rnd_range(2) ? mem + 1 : "eax]");
            break;
        }
    }
}

static size_t gen_structured(char *buf, size_t cap)
{
    Out o = {buf, cap, 0};
    buf[0] = '\0';
    FuzzRegion regs[12];
    int nr = 0;

    int nconst = (int)rnd_range(4);
    for (int i = 0; i < nconst; i++) {
        out_add(&o, "const K%d = ", i);
        gen_expr(&o, 2);
        out_add(&o, "\n");
    }

    out_add(&o, "section rodata\n");
    int nro = 1 + (int)rnd_range(2);
    for (int i = 0; i < nro; i++)
        gen_region_line(&o, regs, &nr, 1);

    out_add(&o, "section data\n");
    int ndata = 1 + (int)rnd_range(2);
    for (int i = 0; i < ndata; i++)
        gen_region_line(&o, regs, &nr, 2);

    out_add(&o, "section bss\n");
    int nbss = 1 + (int)rnd_range(2);
    for (int i = 0; i < nbss; i++)
        gen_region_line(&o, regs, &nr, 3);

    out_add(&o, "section text\n");
    out_add(&o, "global _start\n");
    if (rnd_chance(70))
        out_add(&o, "extern ext\n");
    if (rnd_chance(40))
        out_add(&o, "global L1\n");
    out_add(&o, "_start:\n");

    int ninstr = 1 + (int)rnd_range(22);
    for (int i = 0; i < ninstr; i++) {
        if (rnd_chance(18))
            out_add(&o, "L%u:\n", rnd_range(6));
        if (rnd_chance(26)) {
            out_add(&o, "unsafe {\n");
            int k = 1 + (int)rnd_range(3);
            for (int j = 0; j < k; j++)
                gen_instr(&o, regs, nr, 1);
            if (rnd_chance(10)) {
                out_add(&o, "unsafe {\n");
                gen_instr(&o, regs, nr, 1);
                out_add(&o, "}\n");
            }
            out_add(&o, "}\n");
        } else {
            gen_instr(&o, regs, nr, 0);
        }
    }
    if (rnd_chance(15))
        out_add(&o, "L0:\n    nop\nL1:\n    ret\n");
    else
        out_add(&o, "L0:\n    nop\n");
    if (rnd_chance(8))
        out_add(&o, "    L2:\n");
    if (rnd_chance(8))
        out_add(&o, "}\n");
    if (rnd_chance(6))
        out_add(&o, "unsafe {\n    nop\n");
    return o.pos;
}

/* ---- token salad, raw bytes, mutations ---- */

static const char *const VOCAB[] = {
    "section", "text", "rodata", "data", "bss", "region", "const",
    "global", "extern", "unsafe", "{", "}", "(", ")", "[", "]", ":",
    ",", "=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "<<", ">>",
    "byte", "word", "dword", "qword", "ro", "rw",
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r12",
    "eax", "ecx", "al", "cl", "spl", "r8b", "r12b", "r16", "ah",
    "mov", "movzx", "movsx", "lea", "push", "pop", "add", "sub", "and",
    "or", "xor", "cmp", "test", "inc", "dec", "neg", "not", "imul",
    "shl", "sal", "shr", "sar", "jmp", "call", "je", "jz", "jne", "jl",
    "jb", "ja", "ret", "syscall", "nop", "bogus",
    "msg", "buf", "_start", "loop", "ext", "K0", "L1",
    "0", "1", "2", "7", "42", "99", "0x1f", "0b101", "0x", "0b2",
    "18446744073709551615", "18446744073709551616",
    "'a'", "'\\n'", "'\\x41'", "'ab'", "''", "'\\q'",
    "\"hi\"", "\"a\\n\\x42\\0\"", "\"unterminated", "\"\\q\"",
    "; comment\n", "\n", "\n", "\n", " ", " ", " ", "\t", "\r",
    "@", "$", "#", "\\", "?", "!"
};
#define NVOCAB (sizeof(VOCAB) / sizeof(VOCAB[0]))

static char random_char(void)
{
    if (rnd_chance(12))
        return (char)rnd_range(256);
    static const char set[] =
        "abcxyzABCXYZ0123456789 \t\n;:@$,_-+*/%&|^~<>()[]{}\"'\\.";
    return set[rnd_range((uint32_t)(sizeof(set) - 1))];
}

static size_t gen_salad(char *buf, size_t cap)
{
    size_t pos = 0;
    int ntok = 1 + (int)rnd_range(100);
    for (int i = 0; i < ntok && pos + 64 < cap; i++) {
        if (rnd_chance(80)) {
            const char *t = VOCAB[rnd_range((uint32_t)NVOCAB)];
            size_t l = strlen(t);
            if (pos + l + 2 >= cap)
                break;
            memcpy(buf + pos, t, l);
            pos += l;
            if (rnd_chance(55) && pos + 1 < cap)
                buf[pos++] = rnd_chance(85) ? ' ' : '\n';
        } else {
            int n = 1 + (int)rnd_range(12);
            for (int j = 0; j < n && pos + 1 < cap; j++)
                buf[pos++] = random_char();
        }
    }
    if (pos == 0 || buf[pos - 1] != '\n') {
        if (pos + 1 < cap)
            buf[pos++] = '\n';
    }
    buf[pos] = '\0';
    return pos;
}

static size_t gen_random_bytes(char *buf, size_t cap)
{
    size_t n = rnd_range(200);
    if (n > cap - 1)
        n = cap - 1;
    for (size_t i = 0; i < n; i++) {
        if (rnd_chance(60))
            buf[i] = random_char();
        else
            buf[i] = (char)rnd_range(256);
    }
    buf[n] = '\0';
    return n;
}

static const char *const SEEDS[] = {
    "section text\nglobal _start\n_start:\n    mov rax, 60\n    mov rdi, 0\n"
    "    syscall\n",
    "section rodata\nregion msg : ro, 8 = \"hi\\n\"\n"
    "section data\nregion v : rw, 8 = { 1, 2, 3, 4, 5, 6, 7, 8 }\n"
    "section bss\nregion b : rw, 16\nsection text\nglobal _start\n"
    "extern helper\n_start:\n    mov rcx, 2\n    mov rax, qword [b + rcx*8 - 8]\n"
    "    mov byte [b + rcx*2 + 0], 42\n    lea rsi, [msg]\n"
    "    unsafe {\n        call helper\n        mov rdx, [rsp + 8]\n"
    "        syscall\n    }\n    cmp rax, 1\n    jl _start\n    ret\n",
    "const A = 2 + 3 * 4\nconst B = (1 << 4) | 5\n"
    "section rodata\nregion r0 : ro, 4 = \"abc\"\n"
    "section text\nglobal _start\n_start:\n    mov rax, A\n"
    "    mov ecx, B\nL0:\n    add rax, rcx\n    shl rax, 1\n"
    "    dec rcx\n    jne L0\n    mov rdi, rax\n    mov rax, 60\n"
    "    syscall\n",
    "section bss\nregion b : rw, 32\nregion c : rw, 8\n"
    "section text\nglobal _start\n_start:\n    mov rcx, 0\n"
    "loop:\n    movzx eax, byte [b + rcx*1 + 0]\n    add byte [c + 0], al\n"
    "    inc rcx\n    cmp rcx, 32\n    jb loop\n    movzx edi, byte [c + 0]\n"
    "    unsafe {\n        mov rax, 60\n        syscall\n    }\n"
};
#define NSEEDS (sizeof(SEEDS) / sizeof(SEEDS[0]))

static size_t gen_mutation(char *buf, size_t cap)
{
    const char *seed = SEEDS[rnd_range((uint32_t)NSEEDS)];
    size_t len = strlen(seed);
    if (len > cap - 128)
        len = cap - 128;
    memcpy(buf, seed, len);
    int nmut = 1 + (int)rnd_range(9);
    for (int m = 0; m < nmut; m++) {
        switch (rnd_range(7)) {
        case 0:
            if (len > 0)
                buf[rnd_range((uint32_t)len)] = random_char();
            break;
        case 1: {
            size_t at = rnd_range((uint32_t)len + 1);
            int n = 1 + (int)rnd_range(4);
            if (len + (size_t)n < cap - 2) {
                memmove(buf + at + (size_t)n, buf + at, len - at);
                for (int j = 0; j < n; j++)
                    buf[at + (size_t)j] = random_char();
                len += (size_t)n;
            }
            break;
        }
        case 2:
            if (len > 0) {
                size_t at = rnd_range((uint32_t)len);
                size_t n = 1 + rnd_range((uint32_t)(len - at));
                if (n > 12)
                    n = 12;
                memmove(buf + at, buf + at + n, len - at - n);
                len -= n;
            }
            break;
        case 3:
            if (len > 0)
                len = rnd_range((uint32_t)len + 1);
            break;
        case 4: {
            const char *t = VOCAB[rnd_range((uint32_t)NVOCAB)];
            size_t l = strlen(t);
            size_t at = rnd_range((uint32_t)len + 1);
            if (len + l < cap - 2) {
                memmove(buf + at + l, buf + at, len - at);
                memcpy(buf + at, t, l);
                len += l;
            }
            break;
        }
        case 5:
            if (len > 2) {
                size_t at = rnd_range((uint32_t)len);
                size_t n = rnd_range((uint32_t)(len - at + 1));
                if (n > 16)
                    n = 16;
                if (len + n < cap - 2) {
                    char tmp[16];
                    if (n > 0)
                        memcpy(tmp, buf + len - n, n);
                    memmove(buf + at + n, buf + at, len - at);
                    if (n > 0)
                        memcpy(buf + at, tmp, n);
                    len += n;
                }
            }
            break;
        default:
            if (len > 0) {
                size_t at = rnd_range((uint32_t)len);
                size_t n = 1 + rnd_range((uint32_t)(len - at));
                if (n > 20)
                    n = 20;
                buf[at] = (char)rnd_range(256);
                if (rnd_chance(50))
                    buf[(at + n - 1) % len ? (at + n - 1) % len : at] =
                        (char)rnd_range(256);
            }
            break;
        }
    }
    buf[len] = '\0';
    return len;
}

/* ---- in-process driver ---- */

static void fuzz_release_program(Program *p)
{
    for (int i = 0; i < p->nregions; i++)
        xfree(p->regions[i].init);
    xfree(p->regions);
    xfree(p->items);
    xfree(p->globals);
    sym_release(&p->syms);
    bytes_free(&p->text);
    bytes_free(&p->rodata);
    bytes_free(&p->data);
    bytes_free(&p->bss);
}

static int g_valid_writes;
#define VALID_WRITE_LIMIT 300

static void run_inproc(const char *src, size_t len, const char *workdir)
{
    Source s = {"fuzz.rae", src, len};
    Program p;
    Assembly as;
    int have_as = 0;

    g_error_count = 0;
    parse_source(&s, &p);
    if (g_error_count == 0) {
        encode_program(&p, &as);
        have_as = 1;
        if (g_error_count == 0)
            resolve_fixups(&p, &as);
    }
    if (g_error_count == 0 && g_valid_writes < VALID_WRITE_LIMIT) {
        char obj[1024], bin[1024];
        snprintf(obj, sizeof(obj), "%s/fuzz%d.o", workdir, g_valid_writes);
        snprintf(bin, sizeof(bin), "%s/fuzz%d.bin", workdir, g_valid_writes);
        (void)write_elf_object(&p, &as, obj);
        g_error_count = 0;
        (void)write_flat_binary(&p, &as, bin);
        g_error_count = 0;
        g_valid_writes++;
    }
    if (have_as)
        assembly_release(&as);
    fuzz_release_program(&p);
    arena_release();
    g_error_count = 0;
}

static FILE *quiet_diagnostics(void)
{
    FILE *dn = fopen("/dev/null", "w");
    if (dn)
        g_diag_out = dn;
    return dn;
}

static void restore_diagnostics(FILE *saved_null, FILE *saved)
{
    if (saved_null)
        fclose(saved_null);
    g_diag_out = saved;
}

/* ---- CLI driver ---- */

static int g_cli_failures;

static void check_cli_case(const char *work, size_t case_no, const char *src,
                           size_t len)
{
    char *path = join_path(work, "cli.rae");
    if (!path || !write_file(path, (const unsigned char *)src, len)) {
        fprintf(stderr, "fuzz: could not write CLI case\n");
        g_cli_failures++;
        free(path);
        return;
    }
    const char *argv[] = {g_rae, "--check", path, NULL};
    RunResult r;
    int ran = run_cmd(argv, &r, 2000);
    if (!ran || r.timed_out || r.signaled || !r.exited ||
        (r.code != 0 && r.code != 1)) {
        g_cli_failures++;
        fprintf(stderr,
                "fuzz: CLI case %zu failed (ran=%d exited=%d code=%d sig=%d "
                "timeout=%d)\n%*s\nstderr: %s\n",
                case_no, ran, r.exited, r.code, r.sig, r.timed_out,
                (int)(len > 4000 ? 4000 : len), src, r.err ? r.err : "");
        char *fail = join_path(work, "failure.rae");
        if (fail)
            write_file(fail, (const unsigned char *)src, len);
        free(fail);
    }
    if (ran)
        run_result_free(&r);
    free(path);
}

static void gen_any(char *buf, size_t cap, size_t *len)
{
    uint32_t k = rnd_range(100);
    if (k < 45) {
        *len = gen_structured(buf, cap);
    } else if (k < 65) {
        *len = gen_salad(buf, cap);
    } else if (k < 80) {
        *len = gen_random_bytes(buf, cap);
    } else {
        *len = gen_mutation(buf, cap);
    }
}

int main(int argc, char **argv)
{
    g_prog_name = "rae";
    if (argc > 1)
        g_rae = argv[1];

    char *work = make_temp_dir();
    if (!work) {
        fprintf(stderr, "fuzz: cannot create temporary directory\n");
        return 2;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);

    char *buf = malloc(32768);
    if (!buf) {
        fprintf(stderr, "fuzz: out of memory\n");
        rm_rf(work);
        free(work);
        return 2;
    }

    const int inproc_cases = 900;
    const int cli_cases = 100;
    FILE *saved_diag = g_diag_out;
    FILE *null_diag = quiet_diagnostics();

    for (int i = 0; i < inproc_cases; i++) {
        size_t len = 0;
        gen_any(buf, 32768, &len);
        arm_timeout(2000);
        run_inproc(buf, len, work);
        disarm_timeout();
    }
    restore_diagnostics(null_diag, saved_diag);

    for (int i = 0; i < cli_cases && g_cli_failures == 0; i++) {
        size_t len = 0;
        uint32_t mode = (uint32_t)(i % 4);
        if (mode == 0)
            len = gen_structured(buf, 32768);
        else if (mode == 1)
            len = gen_salad(buf, 32768);
        else if (mode == 2)
            len = gen_random_bytes(buf, 32768);
        else
            len = gen_mutation(buf, 32768);
        check_cli_case(work, (size_t)i, buf, len);
    }

    if (g_cli_failures == 0) {
        printf("fuzz: ok (%d in-process cases + %d CLI cases, seed 0x%llx)\n",
               inproc_cases, cli_cases, (unsigned long long)FUZZ_SEED);
    }

    int rc = g_cli_failures ? 1 : 0;
    if (rc == 0) {
        rm_rf(work);
    } else {
        fprintf(stderr, "fuzz: failing input left in %s\n", work);
    }
    free(work);
    free(buf);
    return rc;
}
