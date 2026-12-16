#define _GNU_SOURCE
/*
 * exec.c — command execution and the process manager for mz_shell.
 *
 * Execution model:
 *   - every child calls setpgid(0, 0) and runs in its own process group, so
 *     a timeout kills the command tree without ever touching the caller;
 *   - a CLOEXEC report pipe carries the child's errno when exec itself
 *     fails, which is how SHELL001 (command not found) is told apart from
 *     a command that ran and exited nonzero (reported, not an error);
 *   - stdout/stderr are captured through separate pipes with an 8 MiB cap
 *     per stream; overflow sets a truncated flag instead of corrupting data;
 *   - timeouts use poll(2) deadlines and SIGKILL the child group, then reap;
 *   - spawned children are tracked in a bounded registry so wait/poll/
 *     process_output work and shutdown can clean them up.
 *
 * The module never runs setuid, never invokes sudo, and never escalates.
 */
#include "mz_shell.h"

#include <dirent.h>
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
#include <time.h>
#include <unistd.h>

/* The child reports exec/chdir failures through a CLOEXEC pipe. write(2)
 * is marked warn_unused_result under fortify, so record and discard the
 * result explicitly; the child exits immediately afterwards either way. */
static void report_failure(int fd, int e) {
    ssize_t ignored = write(fd, &e, sizeof e);
    (void)ignored;
}

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

/* Growable byte buffer with an 8 MiB cap per captured stream. */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int truncated;
} stream_buf;

static void sb_init(stream_buf *sb) {
    sb->buf = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->truncated = 0;
}

/* Returns -1 on OOM, -2 when the cap is hit (data beyond it is dropped). */
static int sb_take(stream_buf *sb, const char *data, size_t n) {
    if (sb->len >= MZS_EXEC_CAP) {
        sb->truncated = 1;
        return -2;
    }
    size_t room = sb->cap - sb->len;
    if (n > room) {
        size_t next = sb->cap ? sb->cap * 2 : 8192;
        while (next - sb->len < n)
            next *= 2;
        if (next > MZS_EXEC_CAP)
            next = MZS_EXEC_CAP;
        char *grown = realloc(sb->buf, next);
        if (!grown)
            return -1;
        sb->buf = grown;
        sb->cap = next;
    }
    size_t take = n < sb->cap - sb->len ? n : sb->cap - sb->len;
    memcpy(sb->buf + sb->len, data, take);
    sb->len += take;
    if (take < n)
        sb->truncated = 1;
    return 0;
}

static int sb_finish(stream_buf *sb) {
    if (!sb->buf) {
        sb->buf = malloc(1);
        if (!sb->buf)
            return -1;
        sb->buf[0] = '\0';
        sb->cap = 1;
    } else if (sb->len >= sb->cap) {
        char *grown = realloc(sb->buf, sb->len + 1);
        if (!grown)
            return -1;
        sb->buf = grown;
        sb->cap = sb->len + 1;
    }
    sb->buf[sb->len] = '\0';
    return 0;
}

void mzs_exec_result_free(mzs_exec_result *res) {
    if (!res)
        return;
    free(res->stdout_buf);
    free(res->stderr_buf);
    memset(res, 0, sizeof *res);
}

/* ------------------------------------------------------------------ */
/* which                                                               */
/* ------------------------------------------------------------------ */

char *mzs_which(const char *name, mzs_err *err) {
    if (!name || !name[0]) {
        mzs_err_set(err, MZS_E_ARGS, "command name is empty");
        mzs_err_hint(err, "pass the program name, e.g. \"git\"");
        return NULL;
    }
    if (strchr(name, '/')) {
        if (access(name, X_OK) == 0)
            return strdup(name);
        mzs_err_set(err, MZS_E_CMD, "'%s' is not executable", name);
        mzs_err_detail(err, "%s", name);
        return NULL;
    }
    const char *path = getenv("PATH");
    const char *p = path && path[0] ? path : "/usr/bin:/bin";
    const char *start = p;
    for (;;) {
        const char *sep = strchr(start, ':');
        size_t n = sep ? (size_t)(sep - start) : strlen(start);
        if (n > 0 && n < MZS_PATH_MAX - strlen(name) - 1) {
            char cand[MZS_PATH_MAX];
            memcpy(cand, start, n);
            cand[n] = '\0';
            snprintf(cand + n, sizeof cand - n, "/%s", name);
            if (access(cand, X_OK) == 0)
                return strdup(cand);
        }
        if (!sep)
            break;
        start = sep + 1;
    }
    mzs_err_set(err, MZS_E_CMD, "command '%s' was not found in PATH", name);
    mzs_err_hint(err,
                 "verify with command_exists() or extend PATH; the command "
                 "may need to be installed");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* exec                                                                */
/* ------------------------------------------------------------------ */

/* Reads everything currently available from fd (non-blocking).
 * Returns 1 when EOF was reached, 0 when more data may arrive later,
 * -1 on error/OOM. */
static int drain_fd(int fd, stream_buf *sb) {
    char chunk[65536];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return 0;
            return -1;
        }
        if (n == 0)
            return 1; /* EOF */
        if (sb_take(sb, chunk, (size_t)n) == -1)
            return -1;
    }
}

int mzs_exec_command(const char *command, const char *cwd,
                     const char *const *argv, long timeout_sec,
                     int use_shell, mzs_exec_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    if (use_shell) {
        if (!command) {
            mzs_err_set(err, MZS_E_ARGS, "command is required");
            return -1;
        }
        if (!mzs_policy_allows(MZS_OP_EXEC, err))
            return -1;
        if (!mzs_allowlist_check(NULL, command, err))
            return -1;
    } else {
        if (!argv || !argv[0]) {
            mzs_err_set(err, MZS_E_ARGS, "a program and its arguments are required");
            return -1;
        }
        if (!mzs_policy_allows(MZS_OP_EXEC, err))
            return -1;
        if (!mzs_allowlist_check(argv[0], NULL, err))
            return -1;
    }
    if (cwd) {
        mzs_stat_info st;
        if (mzs_fs_stat(cwd, &st, err) != 0)
            return -1;
        if (!st.is_dir) {
            mzs_err_set(err, MZS_E_PATH, "'%s' is not a directory", cwd);
            mzs_err_detail(err, "%s", cwd);
            return -1;
        }
    }
    if (timeout_sec < 0 || timeout_sec > MZS_EXEC_TIMEOUT_MAX) {
        mzs_err_set(err, MZS_E_ARGS,
                    "timeout must be between 0 and %ld seconds",
                    MZS_EXEC_TIMEOUT_MAX);
        return -1;
    }

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int report[2] = {-1, -1};
    if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0 || pipe(report) != 0) {
        mzs_err_errno(err, errno);
        goto fail;
    }
    /* report pipe must close on successful exec (CLOEXEC) */
    int flags = fcntl(report[0], F_GETFD);
    fcntl(report[0], F_SETFD, flags | FD_CLOEXEC);
    flags = fcntl(report[1], F_GETFD);
    fcntl(report[1], F_SETFD, flags | FD_CLOEXEC);

    double start = now_ms();
    pid_t pid = fork();
    if (pid < 0) {
        mzs_err_errno(err, errno);
        goto fail;
    }
    if (pid == 0) {
        /* child: own process group, wire pipes, exec */
        setpgid(0, 0);
        close(out_pipe[0]);
        close(err_pipe[0]);
        close(report[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        if (out_pipe[1] > STDERR_FILENO)
            close(out_pipe[1]);
        if (err_pipe[1] > STDERR_FILENO)
            close(err_pipe[1]);
        if (cwd && chdir(cwd) != 0) {
            int e = errno;
            report_failure(report[1], e);
            _exit(127);
        }
        if (use_shell)
            execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        else
            execvp(argv[0], (char *const *)argv);
        /* exec failed: report errno through the CLOEXEC pipe */
        int e = errno;
        report_failure(report[1], e);
        _exit(127);
    }

    /* parent */
    close(out_pipe[1]);
    close(err_pipe[1]);
    close(report[1]);

    setpgid(pid, pid); /* also from the parent to win the race */

    flags = fcntl(out_pipe[0], F_GETFL);
    fcntl(out_pipe[0], F_SETFL, flags | O_NONBLOCK);
    flags = fcntl(err_pipe[0], F_GETFL);
    fcntl(err_pipe[0], F_SETFL, flags | O_NONBLOCK);

    stream_buf sout, serr;
    sb_init(&sout);
    sb_init(&serr);
    double deadline = timeout_sec > 0 ? start + (double)timeout_sec * 1000.0
                                      : 0.0;
    int timed_out = 0;
    int oef = 0, eef = 0;
    int failure = 0;
    while (!oef && !eef) {
        int timeout_ms = -1;
        if (deadline > 0) {
            double left = deadline - now_ms();
            if (left <= 0) {
                timed_out = 1;
                break;
            }
            timeout_ms = (int)(left > 2147483.0 ? 2147483.0 : left);
        }
        struct pollfd fds[2];
        fds[0] = (struct pollfd){out_pipe[0], POLLIN, 0};
        fds[1] = (struct pollfd){err_pipe[0], POLLIN, 0};
        int rc = poll(fds, 2, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            failure = 1;
            break;
        }
        if (rc == 0)
            continue; /* re-check the deadline at the top */
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            int r = drain_fd(out_pipe[0], &sout);
            if (r < 0)
                failure = 1;
            else if (r == 1)
                oef = 1;
        }
        if (!failure && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            int r = drain_fd(err_pipe[0], &serr);
            if (r < 0)
                failure = 1;
            else if (r == 1)
                eef = 1;
        }
        if (failure)
            break;
    }

    int status = 0;
    if (timed_out) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            status = -1;
            break;
        }
    }
    /* the report pipe: any byte means exec (or chdir) failed */
    int exec_errno = 0;
    ssize_t got;
    while ((got = read(report[0], &exec_errno, sizeof exec_errno)) < 0) {
        if (errno != EINTR)
            break;
    }
    close(out_pipe[0]);
    close(err_pipe[0]);
    close(report[0]);
    if (sb_finish(&sout) != 0 || sb_finish(&serr) != 0) {
        free(sout.buf);
        free(serr.buf);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }

    if (exec_errno != 0) {
        free(sout.buf);
        free(serr.buf);
        mzs_err_errno(err, exec_errno);
        if (exec_errno == ENOENT) {
            mzs_err_set(err, MZS_E_CMD, "command not found: %s",
                        use_shell ? command : argv[0]);
            mzs_err_hint(err,
                         "verify with command_exists() or adjust PATH; the "
                         "command may need to be installed");
        }
        mzs_err_detail(err, "%s", use_shell ? command : argv[0]);
        return -1;
    }

    out->stdout_buf = sout.buf;
    out->stdout_len = sout.len;
    out->stdout_truncated = sout.truncated;
    out->stderr_buf = serr.buf;
    out->stderr_len = serr.len;
    out->stderr_truncated = serr.truncated;
    out->timed_out = timed_out;
    out->duration_ms = now_ms() - start;
    out->ran = 1;
    if (status >= 0 && WIFEXITED(status)) {
        out->exit_code = WEXITSTATUS(status);
    } else if (status >= 0 && WIFSIGNALED(status)) {
        out->signaled = 1;
        out->signal = WTERMSIG(status);
        out->exit_code = -1;
    } else {
        out->exit_code = -1;
    }
    return 0;

fail:
    if (out_pipe[0] >= 0)
        close(out_pipe[0]);
    if (out_pipe[1] >= 0)
        close(out_pipe[1]);
    if (err_pipe[0] >= 0)
        close(err_pipe[0]);
    if (err_pipe[1] >= 0)
        close(err_pipe[1]);
    if (report[0] >= 0)
        close(report[0]);
    if (report[1] >= 0)
        close(report[1]);
    return -1;
}

int mzs_exec_sh(const char *command, long timeout_sec, mzs_exec_result *out,
                mzs_err *err) {
    return mzs_exec_command(command, NULL, NULL, timeout_sec, 1, out, err);
}

int mzs_exec_argv(const char *const *argv, mzs_exec_result *out, mzs_err *err) {
    return mzs_exec_command(NULL, NULL, argv, 0, 0, out, err);
}

/* ------------------------------------------------------------------ */
/* child registry                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    pid_t pid;
    int fd;        /* combined stdout+stderr pipe                          */
    int alive;     /* 1 until reaped                                       */
    int exited;
    int exit_code;
    int signaled;
    int signal;
    int eof;
    char name[128];
} mzs_child;

static mzs_child g_children[MZS_CHILDREN_MAX];
static size_t g_child_count;

static mzs_child *child_find(long pid) {
    for (size_t i = 0; i < g_child_count; i++) {
        if (g_children[i].pid == pid)
            return &g_children[i];
    }
    return NULL;
}

void mzs_proc_cleanup(void) {
    for (size_t i = 0; i < g_child_count; i++) {
        mzs_child *c = &g_children[i];
        if (c->alive) {
            /* best-effort cleanup at process exit */
            kill(c->pid, SIGTERM);
            int status;
            for (int spin = 0; spin < 20; spin++) {
                if (waitpid(c->pid, &status, WNOHANG) == c->pid) {
                    c->alive = 0;
                    break;
                }
                struct timespec ts = {0, 20 * 1000 * 1000};
                nanosleep(&ts, NULL);
            }
            if (c->alive) {
                kill(c->pid, SIGKILL);
                waitpid(c->pid, &status, 0);
                c->alive = 0;
            }
        }
        if (c->fd >= 0)
            close(c->fd);
        c->fd = -1;
    }
    g_child_count = 0;
}

long mzs_proc_spawn(const char *program, const char *const *argv,
                    mzs_err *err) {
    if (!program) {
        mzs_err_set(err, MZS_E_ARGS, "program is required");
        return -1;
    }
    if (!mzs_policy_allows(MZS_OP_PROCESS, err))
        return -1;
    if (!mzs_allowlist_check(program, NULL, err))
        return -1;
    size_t argc = 0;
    while (argv && argv[argc]) {
        if (!argv[argc]) {
            mzs_err_set(err, MZS_E_ARGS, "argv contains a NULL entry");
            return -1;
        }
        argc++;
    }
    if (argc > 4096) {
        mzs_err_set(err, MZS_E_ARGS, "too many arguments (max 4096)");
        return -1;
    }

    /* find a free slot: dead entries are reused, then the table grows up
     * to MZS_CHILDREN_MAX, after which the oldest exited entry is recycled */
    mzs_child *slot = NULL;
    for (size_t i = 0; i < g_child_count; i++) {
        if (!g_children[i].alive && g_children[i].fd < 0) {
            slot = &g_children[i];
            break;
        }
    }
    if (!slot) {
        if (g_child_count < MZS_CHILDREN_MAX) {
            slot = &g_children[g_child_count++];
        } else {
            for (size_t i = 0; i < g_child_count; i++) {
                if (!g_children[i].alive) {
                    slot = &g_children[i];
                    break;
                }
            }
            if (!slot) {
                mzs_err_set(err, MZS_E_RESOURCE,
                            "the child registry is full (%d live children)",
                            MZS_CHILDREN_MAX);
                mzs_err_hint(err, "wait() on spawned children before spawning more");
                return -1;
            }
        }
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    int report[2];
    if (pipe(report) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        mzs_err_errno(err, errno);
        return -1;
    }
    int flags = fcntl(report[0], F_GETFD);
    fcntl(report[0], F_SETFD, flags | FD_CLOEXEC);
    flags = fcntl(report[1], F_GETFD);
    fcntl(report[1], F_SETFD, flags | FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        close(report[0]);
        close(report[1]);
        mzs_err_errno(err, errno);
        return -1;
    }
    if (pid == 0) {
        setpgid(0, 0);
        close(pipefd[0]);
        close(report[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        if (pipefd[1] > STDERR_FILENO)
            close(pipefd[1]);
        execvp(program, (char *const *)argv);
        int e = errno;
        report_failure(report[1], e);
        _exit(127);
    }
    close(pipefd[1]);
    close(report[1]);
    setpgid(pid, pid);

    int exec_errno = 0;
    ssize_t got;
    while ((got = read(report[0], &exec_errno, sizeof exec_errno)) < 0) {
        if (errno != EINTR)
            break;
    }
    close(report[0]);
    if (exec_errno != 0) {
        close(pipefd[0]);
        int status;
        waitpid(pid, &status, 0);
        mzs_err_set(err, MZS_E_CMD, "command not found: %s", program);
        mzs_err_hint(err, "verify with command_exists() or adjust PATH");
        mzs_err_detail(err, "%s", program);
        return -1;
    }

    /* non-blocking so process_output never stalls the interpreter */
    flags = fcntl(pipefd[0], F_GETFL);
    fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

    memset(slot, 0, sizeof *slot);
    slot->pid = (long)pid;
    slot->fd = pipefd[0];
    slot->alive = 1;
    {
        const char *slash = strrchr(program, '/');
        snprintf(slot->name, sizeof slot->name, "%s", slash ? slash + 1 : program);
    }
    return (long)pid;
}

/* Fills the state for a registered child; exit info is refreshed when it
 * has exited. Errors when pid is not a child we spawned. */
static int child_state(mzs_child *c, mzs_proc_state *out) {
    memset(out, 0, sizeof *out);
    out->pid = c->pid;
    out->eof = c->eof;
    if (c->exited) {
        out->exited = 1;
        out->exit_code = c->exit_code;
        out->signaled = c->signaled;
        out->signal = c->signal;
        return 0;
    }
    return 0;
}

static int child_reap(mzs_child *c, int blocking, mzs_err *err) {
    if (c->exited)
        return 0;
    int status = 0;
    pid_t rc;
    do {
        rc = waitpid((pid_t)c->pid, &status,
                     blocking ? 0 : WNOHANG);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        if (errno == ECHILD) {
            /* already reaped elsewhere: treat as exited, unknown status */
            c->exited = 1;
            c->exit_code = -1;
            return 0;
        }
        mzs_err_errno(err, errno);
        return -1;
    }
    if (rc == 0)
        return 0; /* still running (WNOHANG) */
    c->exited = 1;
    c->alive = 0;
    if (WIFEXITED(status)) {
        c->exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        c->signaled = 1;
        c->signal = WTERMSIG(status);
        c->exit_code = -1;
    } else {
        c->exit_code = -1;
    }
    return 0;
}

static mzs_child *child_lookup(long pid, mzs_err *err) {
    mzs_child *c = child_find(pid);
    if (!c) {
        mzs_err_set(err, MZS_E_PROC,
                    "pid %ld is not a child spawned by this module", pid);
        mzs_err_hint(err,
                     "wait()/poll()/process_output() only track children "
                     "created with spawn(); use process_exists() otherwise");
        return NULL;
    }
    return c;
}

int mzs_proc_wait(long pid, mzs_proc_state *out, mzs_err *err) {
    mzs_child *c = child_lookup(pid, err);
    if (!c)
        return -1;
    if (child_reap(c, 1, err) != 0)
        return -1;
    return child_state(c, out);
}

int mzs_proc_poll(long pid, mzs_proc_state *out, mzs_err *err) {
    mzs_child *c = child_lookup(pid, err);
    if (!c)
        return -1;
    if (child_reap(c, 0, err) != 0)
        return -1;
    return child_state(c, out);
}

int mzs_proc_output(long pid, char **out, size_t *len, mzs_err *err) {
    *out = NULL;
    *len = 0;
    mzs_child *c = child_lookup(pid, err);
    if (!c)
        return -1;
    if (c->fd < 0) {
        /* already fully drained */
        char *empty = malloc(1);
        if (!empty) {
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        empty[0] = '\0';
        *out = empty;
        return 0;
    }
    /* read everything available right now */
    size_t cap = 65536, have = 0;
    char *buf = malloc(cap);
    if (!buf) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    for (;;) {
        if (have + 1 >= cap) {
            size_t next = cap * 2;
            char *grown = realloc(buf, next);
            if (!grown) {
                free(buf);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            buf = grown;
            cap = next;
        }
        ssize_t n = read(c->fd, buf + have, cap - have - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            free(buf);
            mzs_err_errno(err, errno);
            return -1;
        }
        if (n == 0) {
            c->eof = 1;
            close(c->fd);
            c->fd = -1;
            break;
        }
        have += (size_t)n;
        if (have >= MZS_EXEC_CAP) {
            /* keep the cap and stop reading; remaining bytes stay buffered */
            break;
        }
    }
    buf[have] = '\0';
    *out = buf;
    *len = have;
    return 0;
}

int mzs_proc_terminate(long pid, mzs_err *err) {
    if (!mzs_policy_allows(MZS_OP_KILL, err))
        return -1;
    if (kill((pid_t)pid, SIGTERM) != 0) {
        if (errno == ESRCH) {
            mzs_err_set(err, MZS_E_PROC, "no process with pid %ld", pid);
            mzs_err_hint(err, "check with process_exists() first");
        } else if (errno == EPERM) {
            mzs_err_set(err, MZS_E_PERM,
                        "permission denied terminating pid %ld", pid);
            mzs_err_hint(err, "mz_shell never escalates privileges");
        } else {
            mzs_err_errno(err, errno);
        }
        return -1;
    }
    return 0;
}

int mzs_proc_kill(long pid, mzs_err *err) {
    if (!mzs_policy_allows(MZS_OP_KILL, err))
        return -1;
    if (kill((pid_t)pid, SIGKILL) != 0) {
        if (errno == ESRCH) {
            mzs_err_set(err, MZS_E_PROC, "no process with pid %ld", pid);
            mzs_err_hint(err, "check with process_exists() first");
        } else if (errno == EPERM) {
            mzs_err_set(err, MZS_E_PERM, "permission denied killing pid %ld",
                        pid);
            mzs_err_hint(err, "mz_shell never escalates privileges");
        } else {
            mzs_err_errno(err, errno);
        }
        return -1;
    }
    return 0;
}

int mzs_proc_exists(long pid) {
    if (pid <= 0)
        return 0;
    if (kill((pid_t)pid, 0) == 0)
        return 1;
    return errno == EPERM ? 1 : 0; /* EPERM means it exists, unkillable */
}

/* ------------------------------------------------------------------ */
/* /proc inspection (Linux)                                            */
/* ------------------------------------------------------------------ */

/* Parses /proc/<pid>/stat: "pid (comm) state ppid ..." — comm may contain
 * spaces and parentheses, so the scan starts after the last ')'. */
static int parse_stat_line(const char *line, char *comm, size_t comm_cap,
                           char *state, size_t state_cap, long *ppid,
                           long *threads) {
    const char *open = strchr(line, '(');
    const char *close = open ? strrchr(line, ')') : NULL;
    if (!open || !close || close < open)
        return -1;
    size_t n = (size_t)(close - open - 1);
    if (n >= comm_cap)
        n = comm_cap - 1;
    memcpy(comm, open + 1, n);
    comm[n] = '\0';
    const char *p = close + 1;
    while (*p == ' ')
        p++;
    *state = *p;
    if (state_cap > 1)
        state[1] = '\0';
    p++; /* skip past the state letter before the numeric fields */
    /* fields after state: field 4 is ppid; threads is field 20 */
    long field = 3; /* we have consumed pid(1), comm(2), state(3) */
    char *end;
    const char *q = p;
    while (*q && field < 20) {
        long val = strtol(q, &end, 10);
        if (end == q)
            break;
        field++;
        if (field == 4 && ppid)
            *ppid = val;
        if (field == 20 && threads)
            *threads = val;
        q = end;
        while (*q == ' ')
            q++;
    }
    return 0;
}

int mzs_proc_get(long pid, mzs_proc_info *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    if (pid <= 0) {
        mzs_err_set(err, MZS_E_ARGS, "pid must be a positive int");
        return -1;
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) {
        mzs_err_set(err, errno == ENOENT ? MZS_E_PROC : MZS_E_FILE,
                    "no readable process record for pid %ld", pid);
        mzs_err_detail(err, "%s", path);
        mzs_err_hint(err, "check with process_exists() first");
        return -1;
    }
    char line[4096];
    if (!fgets(line, sizeof line, f)) {
        fclose(f);
        mzs_err_set(err, MZS_E_FILE, "could not read %s", path);
        return -1;
    }
    fclose(f);
    char state[2] = {0};
    long ppid = 0, threads = 0;
    if (parse_stat_line(line, out->name, sizeof out->name, state,
                        sizeof state, &ppid, &threads) != 0) {
        mzs_err_set(err, MZS_E_FILE, "could not parse %s", path);
        return -1;
    }
    snprintf(out->state, sizeof out->state, "%s", state);
    out->pid = pid;
    out->ppid = ppid;
    out->threads = threads;
    /* cmdline: NUL-separated argv joined with spaces */
    snprintf(path, sizeof path, "/proc/%ld/cmdline", pid);
    FILE *cf = fopen(path, "r");
    if (cf) {
        char cmd[4096];
        size_t w = 0;
        int ch;
        while ((ch = fgetc(cf)) != EOF && w + 2 < sizeof cmd) {
            if (ch == 0) {
                if (w > 0 && cmd[w - 1] == ' ')
                    continue;
                cmd[w++] = ' ';
            } else {
                cmd[w++] = (char)ch;
            }
        }
        fclose(cf);
        while (w > 0 && cmd[w - 1] == ' ')
            w--;
        cmd[w] = '\0';
        if (w > 0)
            out->cmdline = strdup(cmd);
    }
    return 0;
}

void mzs_proc_info_free(mzs_proc_info *info) {
    if (!info)
        return;
    free(info->cmdline);
    info->cmdline = NULL;
}

int mzs_proc_count(long *count, mzs_err *err) {
    *count = 0;
    DIR *dir = opendir("/proc");
    if (!dir) {
        mzs_err_set(err, MZS_E_PLATFORM, "the /proc filesystem is not available");
        mzs_err_hint(err, "process inspection needs Linux; other platforms report SHELL009");
        return -1;
    }
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *p = de->d_name;
        int numeric = *p >= '0' && *p <= '9';
        for (const char *q = p; *q; q++) {
            if (*q < '0' || *q > '9') {
                numeric = 0;
                break;
            }
        }
        if (numeric)
            (*count)++;
    }
    closedir(dir);
    return 0;
}

int mzs_proc_list_all(mzs_proc_list *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    DIR *dir = opendir("/proc");
    if (!dir) {
        mzs_err_set(err, MZS_E_PLATFORM, "the /proc filesystem is not available");
        return -1;
    }
    struct dirent *de;
    size_t cap = 0;
    while ((de = readdir(dir)) != NULL) {
        long pid;
        char *end;
        if ((pid = strtol(de->d_name, &end, 10)) <= 0 || *end != '\0')
            continue;
        if (out->count >= MZS_PROC_LIST_MAX) {
            out->truncated = 1;
            break;
        }
        if (out->count == cap) {
            size_t next = cap ? cap * 2 : 64;
            mzs_proc_info *grown = realloc(out->items, next * sizeof(mzs_proc_info));
            if (!grown) {
                mzs_proc_list_free(out);
                closedir(dir);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            out->items = grown;
            cap = next;
        }
        mzs_proc_info *info = &out->items[out->count];
        memset(info, 0, sizeof *info);
        if (mzs_proc_get(pid, info, NULL) != 0)
            continue; /* raced with process exit: skip */
        out->count++;
    }
    closedir(dir);
    return 0;
}

void mzs_proc_list_free(mzs_proc_list *list) {
    if (!list)
        return;
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i].cmdline);
    free(list->items);
    memset(list, 0, sizeof *list);
}
