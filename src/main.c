#define _XOPEN_SOURCE 700

#include "rae.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef enum {
    MODE_LINK,
    MODE_OBJ,
    MODE_BIN
} OutMode;

static void usage(FILE *f)
{
    fputs(
        "usage: rae [options] file.rae\n"
        "\n"
        "options:\n"
        "  -o PATH      output path\n"
        "  -c           write an ELF64 relocatable object\n"
        "  -f bin       write a flat binary image (no external symbols)\n"
        "  --check      assemble and validate without writing output\n"
        "  --version    print version\n"
        "  -h, --help   print this help\n",
        f);
}

static int ends_with(const char *s, const char *suffix)
{
    size_t ns = strlen(s), nx = strlen(suffix);
    return ns >= nx && strcmp(s + ns - nx, suffix) == 0;
}

static char *default_output(const char *input, OutMode mode)
{
    size_t n = strlen(input);
    if (mode == MODE_LINK) {
        if (ends_with(input, ".rae")) {
            char *out = xmalloc(n - 4 + 1);
            memcpy(out, input, n - 4);
            out[n - 4] = '\0';
            return out;
        }
        return xstrdup("a.out");
    }
    const char *suffix = mode == MODE_OBJ ? ".o" : ".bin";
    if (ends_with(input, ".rae")) {
        size_t base = n - 4;
        char *out = xmalloc(base + strlen(suffix) + 1);
        memcpy(out, input, base);
        strcpy(out + base, suffix);
        return out;
    }
    char *out = xmalloc(n + strlen(suffix) + 1);
    strcpy(out, input);
    strcat(out, suffix);
    return out;
}

static void program_release(Program *p)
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

static int run_link(const char *objpath, const char *outpath)
{
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s: fork failed: %s\n", g_prog_name,
                strerror(errno));
        return 0;
    }
    if (pid == 0) {
        char *args[] = {"ld", "-o", (char *)outpath, (char *)objpath, NULL};
        execvp("ld", args);
        fprintf(stderr, "%s: cannot run ld: %s\n", g_prog_name,
                strerror(errno));
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            fprintf(stderr, "%s: waitpid failed: %s\n", g_prog_name,
                    strerror(errno));
            return 0;
        }
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return 1;
    return 0;
}

static int link_output(const Program *prog, const Assembly *as,
                       const char *outpath)
{
    const char *tmpbase = getenv("TMPDIR");
    if (!tmpbase || !*tmpbase)
        tmpbase = "/tmp";
    size_t tn = strlen(tmpbase) + 32;
    char *tmpdir = xmalloc(tn);
    snprintf(tmpdir, tn, "%s/rae-XXXXXX", tmpbase);
    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "%s: cannot create temporary directory: %s\n",
                g_prog_name, strerror(errno));
        xfree(tmpdir);
        return 0;
    }
    size_t on = strlen(tmpdir) + 16;
    char *objpath = xmalloc(on);
    snprintf(objpath, on, "%s/out.o", tmpdir);
    if (!write_elf_object(prog, as, objpath)) {
        unlink(objpath);
        rmdir(tmpdir);
        xfree(objpath);
        xfree(tmpdir);
        return 0;
    }
    int ok = run_link(objpath, outpath);
    unlink(objpath);
    rmdir(tmpdir);
    xfree(objpath);
    xfree(tmpdir);
    return ok;
}

int main(int argc, char **argv)
{
    g_prog_name = argc > 0 ? argv[0] : "rae";

    OutMode mode = MODE_LINK;
    int saw_obj = 0, saw_bin = 0;
    int check_only = 0;
    const char *out_arg = NULL;
    const char *input = NULL;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage(stdout);
            return 0;
        }
        if (strcmp(a, "--version") == 0) {
            printf("RAE %s\n", RAE_VERSION);
            return 0;
        }
        if (strcmp(a, "--check") == 0) {
            check_only = 1;
            continue;
        }
        if (strcmp(a, "-c") == 0) {
            saw_obj = 1;
            continue;
        }
        if (strcmp(a, "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: -o requires a path\n", g_prog_name);
                return 2;
            }
            out_arg = argv[++i];
            continue;
        }
        if (strcmp(a, "-f") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: -f requires a format\n", g_prog_name);
                return 2;
            }
            const char *fmt = argv[++i];
            if (strcmp(fmt, "bin") == 0) {
                saw_bin = 1;
            } else {
                fprintf(stderr, "%s: unknown format '%s' (expected bin)\n",
                        g_prog_name, fmt);
                return 2;
            }
            continue;
        }
        if (a[0] == '-' && a[1] != '\0') {
            fprintf(stderr, "%s: unknown option '%s'\n", g_prog_name, a);
            usage(stderr);
            return 2;
        }
        if (input) {
            fprintf(stderr, "%s: expected a single input file\n", g_prog_name);
            return 2;
        }
        input = a;
    }

    if (!input) {
        usage(stderr);
        return 2;
    }
    if (saw_obj && saw_bin) {
        fprintf(stderr, "%s: -c and -f bin cannot be combined\n", g_prog_name);
        return 2;
    }
    if (saw_obj)
        mode = MODE_OBJ;
    else if (saw_bin)
        mode = MODE_BIN;

    FILE *f = fopen(input, "rb");
    if (!f) {
        fprintf(stderr, "%s: cannot open '%s': %s\n", g_prog_name, input,
                strerror(errno));
        return 2;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        fprintf(stderr, "%s: cannot read '%s'\n", g_prog_name, input);
        return 2;
    }
    long fsize = ftell(f);
    if (fsize < 0) {
        fclose(f);
        fprintf(stderr, "%s: cannot read '%s'\n", g_prog_name, input);
        return 2;
    }
    rewind(f);
    char *buf = xmalloc((size_t)fsize + 1);
    if (fsize > 0 && fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) {
        fclose(f);
        xfree(buf);
        fprintf(stderr, "%s: cannot read '%s'\n", g_prog_name, input);
        return 2;
    }
    buf[fsize] = '\0';
    fclose(f);

    Source src = {input, buf, (size_t)fsize};
    Program prog;
    parse_source(&src, &prog);

    int exit_code = 0;
    if (g_error_count == 0) {
        Assembly as;
        encode_program(&prog, &as);
        if (g_error_count == 0)
            resolve_fixups(&prog, &as);
        if (g_error_count == 0) {
            char *outpath = out_arg ? xstrdup(out_arg) :
                            default_output(input, mode);
            if (check_only) {
                /* validated only */
            } else if (mode == MODE_OBJ) {
                if (!write_elf_object(&prog, &as, outpath))
                    exit_code = 2;
            } else if (mode == MODE_BIN) {
                if (!write_flat_binary(&prog, &as, outpath))
                    exit_code = g_error_count ? 1 : 2;
            } else {
                if (!link_output(&prog, &as, outpath))
                    exit_code = 2;
            }
            xfree(outpath);
        }
        assembly_release(&as);
    }
    if (g_error_count > 0 && exit_code == 0)
        exit_code = 1;

    program_release(&prog);
    xfree(buf);
    arena_release();
    return exit_code;
}
