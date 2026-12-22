#ifndef RAE_TESTUTIL_H
#define RAE_TESTUTIL_H

#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <dirent.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int ran;
    int exited;
    int code;
    int signaled;
    int sig;
    int timed_out;
    char *out;
    char *err;
} RunResult;

static inline int contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

static inline char *join_path(const char *dir, const char *name)
{
    size_t nd = strlen(dir), nn = strlen(name);
    int slash = nd > 0 && dir[nd - 1] != '/';
    char *p = malloc(nd + (size_t)slash + nn + 1);
    if (!p)
        return NULL;
    memcpy(p, dir, nd);
    if (slash)
        p[nd++] = '/';
    memcpy(p + nd, name, nn + 1);
    return p;
}

static inline int write_file(const char *path, const unsigned char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return 0;
    int ok = (len == 0 || fwrite(data, 1, len, f) == len);
    if (fclose(f) != 0)
        ok = 0;
    return ok;
}

static inline int write_text(const char *path, const char *text)
{
    return write_file(path, (const unsigned char *)text, strlen(text));
}

static inline int read_file(const char *path, unsigned char **out, size_t *outlen)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 0;
    }
    long n = ftell(f);
    if (n < 0) {
        fclose(f);
        return 0;
    }
    rewind(f);
    unsigned char *buf = malloc((size_t)n + 1);
    if (!buf) {
        fclose(f);
        return 0;
    }
    size_t got = n > 0 ? fread(buf, 1, (size_t)n, f) : 0;
    int ok = fclose(f) == 0 && got == (size_t)n;
    if (!ok) {
        free(buf);
        return 0;
    }
    buf[got] = 0;
    *out = buf;
    if (outlen)
        *outlen = got;
    return 1;
}

static inline char *read_text(const char *path, size_t *outlen)
{
    unsigned char *buf = NULL;
    size_t n = 0;
    if (!read_file(path, &buf, &n))
        return NULL;
    if (outlen)
        *outlen = n;
    return (char *)buf;
}

static inline int rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode))
        return unlink(path) == 0 ? 0 : -1;
    DIR *d = opendir(path);
    if (!d)
        return -1;
    int rc = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        char *child = join_path(path, ent->d_name);
        if (!child || rm_rf(child) != 0)
            rc = -1;
        free(child);
    }
    closedir(d);
    if (rmdir(path) != 0)
        rc = -1;
    return rc;
}

static inline char *make_temp_dir(void)
{
    const char *base = getenv("TMPDIR");
    if (!base || !*base) {
        if (access("/tmp/opencode", F_OK | W_OK) == 0)
            base = "/tmp/opencode";
        else
            base = "/tmp";
    }
    size_t n = strlen(base) + 32;
    char *tmpl = malloc(n);
    if (!tmpl)
        return NULL;
    snprintf(tmpl, n, "%s/rae-test-XXXXXX", base);
    if (!mkdtemp(tmpl)) {
        free(tmpl);
        return NULL;
    }
    return tmpl;
}

static inline void tu_append(char **buf, size_t *len, size_t *cap,
                      const char *data, size_t n)
{
    if (*len + n + 1 > *cap) {
        size_t ncap = *cap ? *cap * 2 : 256;
        while (ncap < *len + n + 1)
            ncap *= 2;
        char *nb = realloc(*buf, ncap);
        if (!nb)
            return;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
    (*buf)[*len] = '\0';
}

static inline void tu_drain(int *fd, char **buf, size_t *len, size_t *cap)
{
    char tmp[4096];
    for (;;) {
        ssize_t n = read(*fd, tmp, sizeof(tmp));
        if (n > 0) {
            tu_append(buf, len, cap, tmp, (size_t)n);
            continue;
        }
        if (n == 0) {
            close(*fd);
            *fd = -1;
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return;
        close(*fd);
        *fd = -1;
        return;
    }
}

static inline void run_result_free(RunResult *r)
{
    free(r->out);
    free(r->err);
    memset(r, 0, sizeof(*r));
}

/* Runs argv (NUL-terminated) and captures stdout/stderr. */
static inline int run_cmd(const char *const argv[], RunResult *r, int timeout_ms)
{
    memset(r, 0, sizeof(*r));
    int outp[2], errp[2];
    if (pipe(outp) != 0)
        return 0;
    if (pipe(errp) != 0) {
        close(outp[0]);
        close(outp[1]);
        return 0;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(outp[0]);
        close(outp[1]);
        close(errp[0]);
        close(errp[1]);
        return 0;
    }
    if (pid == 0) {
        dup2(outp[1], STDOUT_FILENO);
        dup2(errp[1], STDERR_FILENO);
        close(outp[0]);
        close(outp[1]);
        close(errp[0]);
        close(errp[1]);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(outp[1]);
    close(errp[1]);
    fcntl(outp[0], F_SETFL, O_NONBLOCK);
    fcntl(errp[0], F_SETFL, O_NONBLOCK);

    int ofd = outp[0], efd = errp[0];
    char *obuf = NULL, *ebuf = NULL;
    size_t olen = 0, ocap = 0, elen = 0, ecap = 0;
    int status = 0, reaped = 0;
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);

    while (!reaped || ofd >= 0 || efd >= 0) {
        struct pollfd pfds[2];
        int nfds = 0;
        if (ofd >= 0) {
            pfds[nfds].fd = ofd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (efd >= 0) {
            pfds[nfds].fd = efd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nfds > 0)
            poll(pfds, (nfds_t)nfds, 20);
        else {
            struct timespec ts = {0, 10000000};
            nanosleep(&ts, NULL);
        }
        if (ofd >= 0)
            tu_drain(&ofd, &obuf, &olen, &ocap);
        if (efd >= 0)
            tu_drain(&efd, &ebuf, &elen, &ecap);
        if (!reaped) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = 1;
            } else if (timeout_ms >= 0) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                long ms = (now.tv_sec - start.tv_sec) * 1000L +
                          (now.tv_nsec - start.tv_nsec) / 1000000L;
                if (ms >= timeout_ms) {
                    r->timed_out = 1;
                    kill(pid, SIGKILL);
                    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
                        ;
                    reaped = 1;
                }
            }
        }
    }

    if (!obuf) {
        obuf = malloc(1);
        if (obuf)
            obuf[0] = '\0';
    }
    if (!ebuf) {
        ebuf = malloc(1);
        if (ebuf)
            ebuf[0] = '\0';
    }
    r->out = obuf;
    r->err = ebuf;
    r->ran = 1;
    if (WIFEXITED(status)) {
        r->exited = 1;
        r->code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        r->signaled = 1;
        r->sig = WTERMSIG(status);
    }
    return 1;
}

#endif
