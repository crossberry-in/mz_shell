#define _GNU_SOURCE
/*
 * fs.c — filesystem, path, editor and disk-usage core for mz_shell.
 *
 * Design rules:
 *   - writes are atomic: temp file in the target directory, fsync, rename;
 *   - editor operations validate fully before touching the file, so a
 *     rejected patch leaves the file byte-identical (rollback by design);
 *   - remove() deletes files and symlinks only, rmdir() empty directories
 *     only: the module offers no recursive deletion at all, which is the
 *     strongest protection against accidental rm -rf equivalents;
 *   - destructive operations refuse the filesystem root and empty paths.
 */
#include "mz_shell.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* error helpers                                                       */
/* ------------------------------------------------------------------ */

void mzs_err_set(mzs_err *err, const char *code, const char *fmt, ...) {
    va_list ap;
    if (!err)
        return;
    memset(err, 0, sizeof *err);
    snprintf(err->code, sizeof err->code, "%s", code ? code : "");
    va_start(ap, fmt);
    vsnprintf(err->msg, sizeof err->msg, fmt ? fmt : "", ap);
    va_end(ap);
}

void mzs_err_hint(mzs_err *err, const char *fmt, ...) {
    va_list ap;
    if (!err)
        return;
    va_start(ap, fmt);
    vsnprintf(err->hint, sizeof err->hint, fmt, ap);
    va_end(ap);
}

void mzs_err_detail(mzs_err *err, const char *fmt, ...) {
    va_list ap;
    if (!err)
        return;
    va_start(ap, fmt);
    vsnprintf(err->detail, sizeof err->detail, fmt, ap);
    va_end(ap);
}

void mzs_err_errno(mzs_err *err, int e) {
    if (!err)
        return;
    /* errno-based mapping is authoritative: it always overwrites the
     * struct so a stale error can never mask a fresh failure */
    memset(err, 0, sizeof *err);
    const char *code = MZS_E_FILE;
    const char *hint = "check disk space and permissions; writes are atomic";
    switch (e) {
    case ENOENT:
        code = MZS_E_NOENT;
        hint = "confirm the path exists with exists() before operating on it";
        break;
    case EACCES:
    case EPERM:
    case EROFS:
        code = MZS_E_PERM;
        hint = "check permissions(path) and run without privilege escalation";
        break;
    case ENOTDIR:
        code = MZS_E_PATH;
        hint = "a path component is not a directory; verify with is_dir()";
        break;
    case EISDIR:
        code = MZS_E_PATH;
        hint = "the target is a directory; this operation needs a file";
        break;
    case ENOSPC:
    case EDQUOT:
        code = MZS_E_RESOURCE;
        hint = "the disk is full; free space with disk_usage() checks";
        break;
    case ENAMETOOLONG:
        code = MZS_E_PATH;
        hint = "shorten the path";
        break;
    case EMFILE:
    case ENFILE:
        code = MZS_E_RESOURCE;
        hint = "too many open files; close unneeded watchers or processes";
        break;
    case EINVAL:
        code = MZS_E_ARGS;
        hint = "check argument types: strings for paths, ints for sizes";
        break;
    default:
        break;
    }
    {
        char msg[MZS_ERR_MSG_MAX];
        snprintf(msg, sizeof msg, "%s (errno %d)", strerror(e), e);
        mzs_err_set(err, code, "%s", msg);
        mzs_err_hint(err, "%s", hint);
    }
}

/* ------------------------------------------------------------------ */
/* policy + allowlist                                                  */
/* ------------------------------------------------------------------ */

static volatile int g_policy = MZS_POLICY_STANDARD;

int mzs_policy_get(void) {
    return g_policy;
}

const char *mzs_policy_name(int policy) {
    switch (policy) {
    case MZS_POLICY_SAFE:
        return "safe";
    case MZS_POLICY_STANDARD:
        return "standard";
    case MZS_POLICY_UNRESTRICTED:
        return "unrestricted";
    default:
        return "unknown";
    }
}

int mzs_policy_set(const char *name, mzs_err *err) {
    if (!name) {
        mzs_err_set(err, MZS_E_ARGS, "policy name is required");
        mzs_err_hint(err, "use \"safe\", \"standard\" or \"unrestricted\"");
        return -1;
    }
    int value;
    if (strcmp(name, "safe") == 0)
        value = MZS_POLICY_SAFE;
    else if (strcmp(name, "standard") == 0)
        value = MZS_POLICY_STANDARD;
    else if (strcmp(name, "unrestricted") == 0)
        value = MZS_POLICY_UNRESTRICTED;
    else {
        mzs_err_set(err, MZS_E_ARGS, "unknown policy '%s'", name);
        mzs_err_hint(err, "use \"safe\", \"standard\" or \"unrestricted\"");
        return -1;
    }
    g_policy = value;
    return 0;
}

int mzs_policy_allows(mzs_op_class op, mzs_err *err) {
    static const char *op_names[] = {"read", "modify", "exec", "process",
                                     "kill"};
    int policy = g_policy;
    int allowed;
    switch (op) {
    case MZS_OP_READ:
        return 1; /* metadata access and reading are always permitted */
    case MZS_OP_MODIFY:
    case MZS_OP_EXEC:
    case MZS_OP_PROCESS:
        allowed = policy >= MZS_POLICY_STANDARD;
        break;
    case MZS_OP_KILL:
        allowed = policy >= MZS_POLICY_UNRESTRICTED;
        break;
    default:
        allowed = 0;
        break;
    }
    if (!allowed && err) {
        mzs_err_set(err, MZS_E_POLICY,
                    "the %s policy does not allow %s operations",
                    mzs_policy_name(policy), op_names[op]);
        mzs_err_hint(err,
                     "the host application sets the policy at startup; see "
                     "docs/security.md (SAFE: read-only, STANDARD: normal "
                     "automation, UNRESTRICTED: user-authorized system access)");
    }
    return allowed;
}

/* ---- allowlist ---- */

#define MZS_ALLOWLIST_MAX 256
static char *g_allowlist[MZS_ALLOWLIST_MAX];
static size_t g_allowlist_count;

void mzs_allowlist_clear(void) {
    for (size_t i = 0; i < g_allowlist_count; i++)
        free(g_allowlist[i]);
    g_allowlist_count = 0;
}

int mzs_allowlist_set(const char *const *items, size_t count, mzs_err *err) {
    mzs_allowlist_clear();
    if (count > MZS_ALLOWLIST_MAX) {
        mzs_err_set(err, MZS_E_ARGS, "allowlist exceeds %d entries",
                    MZS_ALLOWLIST_MAX);
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        if (!items[i] || !items[i][0]) {
            mzs_err_set(err, MZS_E_ARGS,
                        "allowlist entry %zu is empty", i + 1);
            mzs_allowlist_clear();
            return -1;
        }
        g_allowlist[i] = strdup(items[i]);
        if (!g_allowlist[i]) {
            mzs_allowlist_clear();
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        g_allowlist_count++;
    }
    return 0;
}

int mzs_allowlist_active(void) {
    return g_allowlist_count > 0;
}

/* First word of a shell command line, skipping leading blanks. */
static void first_word(const char *line, char *out, size_t cap) {
    size_t j = 0;
    while (*line == ' ' || *line == '\t')
        line++;
    while (*line && *line != ' ' && *line != '\t' && *line != '\n' &&
           j + 1 < cap)
        out[j++] = *line++;
    out[j] = '\0';
}

int mzs_allowlist_check(const char *program, const char *command,
                        mzs_err *err) {
    char token[MZS_PATH_MAX];
    if (g_allowlist_count == 0)
        return 1;
    if (command)
        first_word(command, token, sizeof token);
    else
        snprintf(token, sizeof token, "%s", program ? program : "");
    const char *slash = strrchr(token, '/');
    if (slash)
        memmove(token, slash + 1, strlen(slash + 1) + 1);
    for (size_t i = 0; i < g_allowlist_count; i++) {
        if (strcmp(g_allowlist[i], token) == 0)
            return 1;
    }
    mzs_err_set(err, MZS_E_POLICY,
                "'%s' is not on the command allowlist", token);
    mzs_err_hint(err,
                 "the host application restricts execution with "
                 "set_allowlist([...]); ask it to add this command");
    return 0;
}

/* ------------------------------------------------------------------ */
/* path helpers                                                        */
/* ------------------------------------------------------------------ */

static int has_control_char(const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f)
            return 1;
    }
    return 0;
}

int mzs_path_check(const char *path, int destructive, mzs_err *err) {
    if (!path || !path[0]) {
        mzs_err_set(err, MZS_E_PATH, "path is empty");
        mzs_err_hint(err, "pass a non-empty path");
        return -1;
    }
    if (strlen(path) >= MZS_PATH_MAX) {
        mzs_err_set(err, MZS_E_PATH, "path exceeds %d bytes", MZS_PATH_MAX - 1);
        return -1;
    }
    if (has_control_char(path)) {
        mzs_err_set(err, MZS_E_PATH, "path contains control characters");
        return -1;
    }
    if (destructive && strcmp(path, "/") == 0) {
        mzs_err_set(err, MZS_E_PATH,
                    "refusing to operate destructively on the filesystem root");
        mzs_err_hint(err,
                     "the module never deletes recursively and never touches "
                     "'/' as a delete target");
        return -1;
    }
    return 0;
}

int mzs_path_basename(const char *path, char *out, size_t cap) {
    if (!path || !out || cap == 0)
        return -1;
    if (mzs_path_check(path, 0, NULL) != 0)
        return -1;
    /* trailing slashes are ignored, like basename(3) without mutating input */
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/')
        len--;
    size_t start = len;
    while (start > 0 && path[start - 1] != '/')
        start--;
    size_t n = len - start;
    if (n == 0) {
        /* "/", ".." style handled: dirname("/") has basename "/" */
        if (n >= cap)
            return -1;
        snprintf(out, cap, "%s", (path[0] == '/') ? "/" : path);
        return 0;
    }
    if (n >= cap)
        return -1;
    memcpy(out, path + start, n);
    out[n] = '\0';
    return 0;
}

int mzs_path_dirname(const char *path, char *out, size_t cap) {
    if (!path || !out || cap == 0)
        return -1;
    if (mzs_path_check(path, 0, NULL) != 0)
        return -1;
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/')
        len--;
    size_t end = len;
    while (end > 0 && path[end - 1] != '/')
        end--;
    while (end > 1 && path[end - 1] == '/')
        end--;
    if (end == 0) {
        snprintf(out, cap, ".");
        return 0;
    }
    if (end == 1 && path[0] == '/') {
        snprintf(out, cap, "/");
        return 0;
    }
    if (end >= cap)
        return -1;
    memcpy(out, path, end);
    out[end] = '\0';
    return 0;
}

int mzs_path_extension(const char *path, char *out, size_t cap) {
    char base[MZS_PATH_MAX];
    out[0] = '\0';
    if (mzs_path_basename(path, base, sizeof base) != 0)
        return -1;
    const char *dot = strrchr(base, '.');
    if (!dot || dot == base || dot[1] == '\0')
        return 0; /* ".hidden" and "name." have no extension */
    if (strlen(dot + 1) >= cap)
        return -1;
    snprintf(out, cap, "%s", dot + 1);
    return 0;
}

/* ------------------------------------------------------------------ */
/* stat + existence                                                    */
/* ------------------------------------------------------------------ */

int mzs_fs_exists(const char *path) {
    struct stat st;
    return path && stat(path, &st) == 0;
}

int mzs_fs_stat(const char *path, mzs_stat_info *out, mzs_err *err) {
    struct stat st, lst;
    memset(out, 0, sizeof *out);
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    if (stat(path, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    out->size = (long long)st.st_size;
    out->mtime_ns = (long long)st.st_mtim.tv_sec * 1000000000LL +
                    (long long)st.st_mtim.tv_nsec;
    out->mode = (long)st.st_mode;
    out->perms = (long)(st.st_mode & 07777);
    out->is_dir = S_ISDIR(st.st_mode);
    out->is_file = S_ISREG(st.st_mode);
    out->nlink = (long long)st.st_nlink;
    out->uid = (long long)st.st_uid;
    out->gid = (long long)st.st_gid;
    out->is_symlink = (lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode));
    return 0;
}

/* ------------------------------------------------------------------ */
/* read / write / append                                               */
/* ------------------------------------------------------------------ */

int mzs_fs_read(const char *path, char **data, size_t *len, mzs_err *err) {
    *data = NULL;
    *len = 0;
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        mzs_err_errno(err, errno);
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH, "not a regular file");
        mzs_err_detail(err, "%s", path);
        mzs_err_hint(err, "read() works on regular files; use list() for "
                          "directories");
        close(fd);
        return -1;
    }
    if ((unsigned long long)st.st_size > (unsigned long long)MZS_READ_MAX) {
        mzs_err_set(err, MZS_E_RESOURCE,
                    "file is %lld bytes, above the %d MiB read cap",
                    (long long)st.st_size, MZS_READ_MAX >> 20);
        mzs_err_detail(err, "%s", path);
        close(fd);
        return -1;
    }
    size_t cap = (st.st_size > 0 ? (size_t)st.st_size : 8192) + 1;
    char *buf = malloc(cap);
    if (!buf) {
        close(fd);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    size_t got = 0;
    for (;;) {
        if (got + 65536 + 1 > cap) {
            if (cap >= MZS_READ_MAX + 1) {
                mzs_err_set(err, MZS_E_RESOURCE, "read exceeded the cap");
                free(buf);
                close(fd);
                return -1;
            }
            size_t next = cap * 2;
            if (next > MZS_READ_MAX + 1)
                next = MZS_READ_MAX + 1;
            char *grown = realloc(buf, next);
            if (!grown) {
                free(buf);
                close(fd);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            buf = grown;
            cap = next;
        }
        ssize_t n = read(fd, buf + got, cap - got - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            mzs_err_errno(err, errno);
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    *data = buf;
    *len = got;
    return 0;
}

/* Writes data to "<dir>/.mztmp-<pid>-<rand>" then fsync + rename. */
static int write_temp_and_rename(const char *dir, const char *target,
                                 const char *data, size_t len, mzs_err *err) {
    char tmp[MZS_PATH_MAX * 2 + 192];
    char base[128];
    for (int attempt = 0; attempt < 5; attempt++) {
        snprintf(base, sizeof base, ".mztmp-%ld-%d", (long)getpid(),
                 (int)(time(NULL) ^ (attempt * 7919)));
        snprintf(tmp, sizeof tmp, "%s/%s", dir, base);
        int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd >= 0) {
            size_t off = 0;
            while (off < len) {
                ssize_t n = write(fd, data + off, len - off);
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    mzs_err_errno(err, errno);
                    close(fd);
                    unlink(tmp);
                    return -1;
                }
                off += (size_t)n;
            }
            if (fsync(fd) != 0 && errno != EINVAL) {
                mzs_err_errno(err, errno);
                close(fd);
                unlink(tmp);
                return -1;
            }
            if (close(fd) != 0) {
                mzs_err_errno(err, errno);
                unlink(tmp);
                return -1;
            }
            if (rename(tmp, target) != 0) {
                mzs_err_errno(err, errno);
                mzs_err_detail(err, "%s", target);
                unlink(tmp);
                return -1;
            }
            return 0;
        }
        if (errno != EEXIST) {
            mzs_err_errno(err, errno);
            mzs_err_detail(err, "%s", target);
            return -1;
        }
    }
    mzs_err_set(err, MZS_E_FILE, "could not create a temporary file in '%s'",
                dir);
    return -1;
}

int mzs_fs_write(const char *path, const char *data, size_t len, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    if (len > MZS_WRITE_MAX) {
        mzs_err_set(err, MZS_E_ARGS, "content exceeds the %d MiB write cap",
                    MZS_WRITE_MAX >> 20);
        return -1;
    }
    char dir[MZS_PATH_MAX];
    if (mzs_path_dirname(path, dir, sizeof dir) != 0) {
        mzs_err_set(err, MZS_E_PATH, "cannot derive the parent directory");
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return write_temp_and_rename(dir, path, data ? data : "", len, err);
}

int mzs_fs_append(const char *path, const char *data, size_t len, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    size_t off = 0;
    while (data && off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            mzs_err_errno(err, errno);
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    if (close(fd) != 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* remove / copy / move / mkdir                                        */
/* ------------------------------------------------------------------ */

int mzs_fs_remove(const char *path, mzs_err *err) {
    if (mzs_path_check(path, 1, err) != 0)
        return -1;
    struct stat lst;
    if (lstat(path, &lst) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    if (S_ISDIR(lst.st_mode) && !S_ISLNK(lst.st_mode)) {
        mzs_err_set(err, MZS_E_PATH,
                    "'%s' is a directory; use rmdir() for empty directories",
                    path);
        mzs_err_hint(err,
                     "mz_shell never deletes recursively; clear the "
                     "directory with explicit per-file remove() calls first");
        return -1;
    }
    if (unlink(path) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return 0;
}

int mzs_fs_rmdir(const char *path, mzs_err *err) {
    if (mzs_path_check(path, 1, err) != 0)
        return -1;
    struct stat st;
    if (stat(path, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH, "'%s' is not a directory", path);
        return -1;
    }
    if (rmdir(path) != 0) {
        if (errno == ENOTEMPTY) {
            mzs_err_set(err, MZS_E_PATH,
                        "directory '%s' is not empty", path);
            mzs_err_hint(err,
                         "rmdir() only removes empty directories; remove "
                         "the entries explicitly first");
        } else {
            mzs_err_errno(err, errno);
        }
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return 0;
}

int mzs_fs_copy(const char *src, const char *dst, mzs_err *err) {
    if (mzs_path_check(src, 0, err) != 0 || mzs_path_check(dst, 0, err) != 0)
        return -1;
    struct stat st;
    if (stat(src, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", src);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH, "copy() works on regular files only");
        mzs_err_detail(err, "%s", src);
        mzs_err_hint(err, "copy directories entry by entry with list() and copy()");
        return -1;
    }
    if ((unsigned long long)st.st_size > (unsigned long long)MZS_READ_MAX) {
        mzs_err_set(err, MZS_E_RESOURCE, "file exceeds the %d MiB copy cap",
                    MZS_READ_MAX >> 20);
        mzs_err_detail(err, "%s", src);
        return -1;
    }
    /* stream through a fixed buffer instead of loading the whole file */
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", src);
        return -1;
    }
    char dir[MZS_PATH_MAX];
    mzs_path_dirname(dst, dir, sizeof dir);
    char tmp[MZS_PATH_MAX * 2 + 64];
    snprintf(tmp, sizeof tmp, "%s/.mztmp-copy-%ld", dir, (long)getpid());
    int out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", dst);
        close(in);
        return -1;
    }
    char buf[65536];
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            mzs_err_errno(err, errno);
            close(in);
            close(out);
            unlink(tmp);
            return -1;
        }
        if (n == 0)
            break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                mzs_err_errno(err, errno);
                close(in);
                close(out);
                unlink(tmp);
                return -1;
            }
            off += w;
        }
    }
    close(in);
    if (fsync(out) != 0 && errno != EINVAL) {
        mzs_err_errno(err, errno);
        close(out);
        unlink(tmp);
        return -1;
    }
    close(out);
    /* preserve the source mode, then publish atomically */
    chmod(tmp, st.st_mode & 07777);
    if (rename(tmp, dst) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", dst);
        unlink(tmp);
        return -1;
    }
    return 0;
}

int mzs_fs_move(const char *src, const char *dst, mzs_err *err) {
    if (mzs_path_check(src, 1, err) != 0 || mzs_path_check(dst, 0, err) != 0)
        return -1;
    if (rename(src, dst) == 0)
        return 0;
    if (errno == EXDEV) {
        /* cross-device: copy then remove the source */
        if (mzs_fs_copy(src, dst, err) != 0)
            return -1;
        struct stat st;
        if (lstat(src, &st) == 0 && S_ISDIR(st.st_mode) &&
            !S_ISLNK(st.st_mode)) {
            /* directories: only empty ones can be moved cross-device here */
            if (rmdir(src) != 0) {
                unlink(dst);
                mzs_err_set(err, MZS_E_FILE,
                            "cross-device move of a non-empty directory is "
                            "not supported");
                mzs_err_hint(err, "move entries individually with move()");
                return -1;
            }
            return 0;
        }
        if (unlink(src) != 0) {
            mzs_err_errno(err, errno);
            return -1;
        }
        return 0;
    }
    mzs_err_errno(err, errno);
    mzs_err_detail(err, "%s", src);
    return -1;
}

int mzs_fs_mkdir(const char *path, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    if (mkdir(path, 0755) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return 0;
}

int mzs_fs_mkdir_all(const char *path, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    char copy[MZS_PATH_MAX];
    snprintf(copy, sizeof copy, "%s", path);
    size_t len = strlen(copy);
    while (len > 1 && copy[len - 1] == '/')
        copy[--len] = '\0';
    for (char *p = copy + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(copy, 0755) != 0 && errno != EEXIST) {
                mzs_err_errno(err, errno);
                mzs_err_detail(err, "%s", copy);
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(copy, 0755) != 0 && errno != EEXIST) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return 0;
}

int mzs_fs_realpath(const char *path, char *out, size_t cap, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    char resolved[MZS_PATH_MAX];
    if (!realpath(path, resolved)) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    if (strlen(resolved) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "resolved path exceeds the buffer");
        return -1;
    }
    memcpy(out, resolved, strlen(resolved) + 1);
    return 0;
}

int mzs_fs_chmod(const char *path, long mode, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    if (mode < 0 || mode > 07777) {
        mzs_err_set(err, MZS_E_ARGS, "mode %ld is outside 0..07777", mode);
        mzs_err_hint(err, "chmod accepts octal digits, e.g. 755 for rwxr-xr-x");
        return -1;
    }
    if (chmod(path, (mode_t)mode) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return 0;
}

int mzs_fs_truncate(const char *path, long long size, mzs_err *err) {
    if (mzs_path_check(path, 1, err) != 0)
        return -1;
    if (size < 0) {
        mzs_err_set(err, MZS_E_ARGS, "size must be >= 0");
        return -1;
    }
    if (truncate(path, (off_t)size) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    return 0;
}

int mzs_fs_touch_new(const char *path, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    close(fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* directory listing and walking                                       */
/* ------------------------------------------------------------------ */

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int mzs_fs_list(const char *path, mzs_namelist *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    DIR *dir = opendir(path);
    if (!dir) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    struct dirent *de;
    size_t cap = 0;
    errno = 0;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (out->count == cap) {
            size_t next = cap ? cap * 2 : 64;
            char **grown = realloc(out->items, next * sizeof(char *));
            if (!grown) {
                mzs_namelist_free(out);
                closedir(dir);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            out->items = grown;
            cap = next;
        }
        out->items[out->count] = strdup(de->d_name);
        if (!out->items[out->count]) {
            mzs_namelist_free(out);
            closedir(dir);
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        out->count++;
    }
    int saved = errno;
    closedir(dir);
    if (saved != 0) {
        mzs_err_errno(err, saved);
        mzs_err_detail(err, "%s", path);
        mzs_namelist_free(out);
        return -1;
    }
    if (out->count > 1)
        qsort(out->items, out->count, sizeof(char *), cmp_str);
    return 0;
}

void mzs_namelist_free(mzs_namelist *list) {
    if (!list)
        return;
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i]);
    free(list->items);
    memset(list, 0, sizeof *list);
}

int mzs_fs_list_dirs(const char *path, mzs_namelist *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    mzs_namelist all;
    if (mzs_fs_list(path, &all, err) != 0)
        return -1;
    size_t cap = 0;
    for (size_t i = 0; i < all.count; i++) {
        char joined[MZS_PATH_MAX];
        snprintf(joined, sizeof joined, "%s/%s", path, all.items[i]);
        struct stat st;
        if (stat(joined, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        if (out->count == cap) {
            size_t next = cap ? cap * 2 : 16;
            char **grown = realloc(out->items, next * sizeof(char *));
            if (!grown) {
                mzs_namelist_free(out);
                mzs_namelist_free(&all);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            out->items = grown;
            cap = next;
        }
        out->items[out->count] = strdup(all.items[i]);
        if (!out->items[out->count]) {
            mzs_namelist_free(out);
            mzs_namelist_free(&all);
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        out->count++;
    }
    mzs_namelist_free(&all);
    return 0;
}

static int walk_visit(const char *root, mzs_walk_result *out, char *rel,
                      size_t rel_len, long depth, mzs_err *err) {
    if (out->count >= MZS_WALK_MAX_ENTRIES) {
        out->truncated = 1;
        return 0;
    }
    if (rel_len > 0) {
        mzs_walk_entry *grown =
            realloc(out->items, (out->count + 1) * sizeof(mzs_walk_entry));
        if (!grown) {
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        out->items = grown;
        mzs_walk_entry *e = &out->items[out->count++];
        e->path = strdup(rel);
        e->depth = depth;
        struct stat st;
        char full[MZS_PATH_MAX];
        snprintf(full, sizeof full, "%s/%s", root, rel);
        e->is_dir = (stat(full, &st) == 0 && S_ISDIR(st.st_mode));
        if (!e->path) {
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        if (!e->is_dir || depth >= MZS_WALK_MAX_DEPTH)
            return 0;
        if (strcmp(e->path, ".git") == 0)
            return 0;
    } else if (depth >= MZS_WALK_MAX_DEPTH) {
        out->truncated = 1;
        return 0;
    }
    char full[MZS_PATH_MAX];
    snprintf(full, sizeof full, "%s%s%s", root, rel_len ? "/" : "",
             rel_len ? rel : "");
    DIR *dir = opendir(full);
    if (!dir) {
        /* unreadable directory: skip silently, the walk stays best-effort */
        return 0;
    }
    mzs_namelist names = {0};
    struct dirent *de;
    size_t cap = 0;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (names.count == cap) {
            size_t next = cap ? cap * 2 : 32;
            char **grown = realloc(names.items, next * sizeof(char *));
            if (!grown)
                break;
            names.items = grown;
            cap = next;
        }
        names.items[names.count] = strdup(de->d_name);
        if (names.items[names.count])
            names.count++;
    }
    closedir(dir);
    if (names.count > 1)
        qsort(names.items, names.count, sizeof(char *), cmp_str);
    for (size_t i = 0; i < names.count; i++) {
        size_t add = strlen(names.items[i]);
        if (rel_len + add + 2 > MZS_PATH_MAX)
            continue;
        char child[MZS_PATH_MAX];
        snprintf(child, sizeof child, "%s%s%s", rel_len ? rel : "",
                 rel_len ? "/" : "", names.items[i]);
        if (walk_visit(root, out, child, strlen(child), depth + 1, err) != 0) {
            mzs_namelist_free(&names);
            return -1;
        }
        if (out->count >= MZS_WALK_MAX_ENTRIES) {
            out->truncated = 1;
            break;
        }
    }
    mzs_namelist_free(&names);
    return 0;
}

int mzs_fs_walk(const char *root, mzs_walk_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    if (mzs_path_check(root, 0, err) != 0)
        return -1;
    struct stat st;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH, "'%s' is not a readable directory", root);
        mzs_err_detail(err, "%s", root);
        return -1;
    }
    return walk_visit(root, out, (char *)"", 0, 0, err);
}

void mzs_walk_result_free(mzs_walk_result *res) {
    if (!res)
        return;
    for (size_t i = 0; i < res->count; i++)
        free(res->items[i].path);
    free(res->items);
    memset(res, 0, sizeof *res);
}

/* ------------------------------------------------------------------ */
/* disk usage + temp paths                                             */
/* ------------------------------------------------------------------ */

int mzs_fs_disk_usage(const char *path, long long *total, long long *used,
                      long long *available, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    struct statvfs vfs;
    if (statvfs(path, &vfs) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    unsigned long long fr = vfs.f_frsize ? vfs.f_frsize : vfs.f_bsize;
    *total = (long long)(vfs.f_blocks * fr);
    *available = (long long)(vfs.f_bavail * fr);
    *used = (long long)((vfs.f_blocks - vfs.f_bfree) * fr);
    return 0;
}

int mzs_fs_temp_dir(char *out, size_t cap, mzs_err *err) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0])
        tmp = "/tmp";
    if (strlen(tmp) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "TMPDIR exceeds the buffer size");
        return -1;
    }
    snprintf(out, cap, "%s", tmp);
    return 0;
}

int mzs_fs_create_temp_file(char *out, size_t cap, mzs_err *err) {
    char root[MZS_PATH_MAX];
    char tmpl[MZS_PATH_MAX * 2 + 32];
    if (mzs_fs_temp_dir(root, sizeof root, err) != 0)
        return -1;
    snprintf(tmpl, sizeof tmpl, "%s/mz_shell-XXXXXX", root);
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        mzs_err_errno(err, errno);
        return -1;
    }
    close(fd);
    chmod(tmpl, 0600);
    if (strlen(tmpl) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "temp path exceeds the buffer");
        return -1;
    }
    memcpy(out, tmpl, strlen(tmpl) + 1);
    return 0;
}

int mzs_fs_create_temp_dir(char *out, size_t cap, mzs_err *err) {
    char root[MZS_PATH_MAX];
    char tmpl[MZS_PATH_MAX * 2 + 32];
    if (mzs_fs_temp_dir(root, sizeof root, err) != 0)
        return -1;
    snprintf(tmpl, sizeof tmpl, "%s/mz_shell-XXXXXX", root);
    if (!mkdtemp(tmpl)) {
        mzs_err_errno(err, errno);
        return -1;
    }
    if (strlen(tmpl) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "temp path exceeds the buffer");
        return -1;
    }
    memcpy(out, tmpl, strlen(tmpl) + 1);
    return 0;
}

/* ------------------------------------------------------------------ */
/* lines                                                               */
/* ------------------------------------------------------------------ */

void mzs_lines_free(mzs_lines *lines) {
    if (!lines)
        return;
    for (size_t i = 0; i < lines->count; i++)
        free(lines->items[i]);
    free(lines->items);
    memset(lines, 0, sizeof *lines);
}

int mzs_lines_split(const char *data, size_t len, mzs_lines *out) {
    memset(out, 0, sizeof *out);
    size_t cap = 0, i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && data[i] != '\n')
            i++;
        size_t end = i;
        if (end > start && data[end - 1] == '\r')
            end--; /* strip a trailing CR (CRLF input) */
        if (out->count == cap) {
            size_t next = cap ? cap * 2 : 32;
            char **grown = realloc(out->items, next * sizeof(char *));
            if (!grown)
                goto oom;
            out->items = grown;
            cap = next;
        }
        out->items[out->count] = malloc(end - start + 1);
        if (!out->items[out->count])
            goto oom;
        memcpy(out->items[out->count], data + start, end - start);
        out->items[out->count][end - start] = '\0';
        out->count++;
        i++; /* skip the LF */
    }
    return 0;
oom:
    mzs_lines_free(out);
    return -1;
}

int mzs_lines_join(const mzs_lines *lines, char **data, size_t *len) {
    size_t total = 0;
    for (size_t i = 0; i < lines->count; i++)
        total += strlen(lines->items[i]) + 1;
    char *buf = malloc(total + 1);
    if (!buf)
        return -1;
    size_t off = 0;
    for (size_t i = 0; i < lines->count; i++) {
        size_t n = strlen(lines->items[i]);
        memcpy(buf + off, lines->items[i], n);
        off += n;
        buf[off++] = '\n';
    }
    buf[off] = '\0';
    *data = buf;
    *len = off;
    return 0;
}

int mzs_file_read_lines(const char *path, mzs_lines *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    char *data;
    size_t len;
    if (mzs_fs_read(path, &data, &len, err) != 0)
        return -1;
    int rc = mzs_lines_split(data, len, out);
    free(data);
    if (rc != 0)
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
    return rc;
}

int mzs_file_write_lines(const char *path, const mzs_lines *lines,
                         mzs_err *err) {
    char *data;
    size_t len;
    if (mzs_lines_join(lines, &data, &len) != 0) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    int rc = mzs_fs_write(path, data, len, err);
    free(data);
    return rc;
}

/* ------------------------------------------------------------------ */
/* editor                                                              */
/* ------------------------------------------------------------------ */

/* Shared edit helper: read lines, run transform, write atomically. */
typedef int (*mzs_line_transform)(mzs_lines *lines, void *ctx, mzs_err *err);

struct line_arg {
    long line;
    const char *content;
};

static int tx_replace_line(mzs_lines *l, void *v, mzs_err *e) {
    struct line_arg *x = v;
    if ((size_t)x->line > l->count) {
        mzs_err_set(e, MZS_E_ARGS,
                    "line %ld is beyond the file (%zu lines)", x->line,
                    l->count);
        mzs_err_hint(e, "use insert() to add new lines");
        return -1;
    }
    char *dup = strdup(x->content);
    if (!dup) {
        mzs_err_set(e, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    free(l->items[x->line - 1]);
    l->items[x->line - 1] = dup;
    return 0;
}

struct range_arg {
    long start;
    long end;
};

static int tx_delete_lines(mzs_lines *l, void *v, mzs_err *e) {
    struct range_arg *x = v;
    if ((size_t)x->end > l->count) {
        mzs_err_set(e, MZS_E_ARGS, "range %ld..%ld exceeds the file (%zu lines)",
                    x->start, x->end, l->count);
        return -1;
    }
    for (long i = x->start; i <= x->end; i++)
        free(l->items[i - 1]);
    size_t removed = (size_t)(x->end - x->start + 1);
    memmove(l->items + x->start - 1, l->items + x->start - 1 + removed,
            (l->count - (size_t)x->end) * sizeof(char *));
    l->count -= removed;
    return 0;
}

static int tx_insert_line(mzs_lines *l, void *v, mzs_err *e) {
    struct line_arg *x = v;
    if ((size_t)x->line > l->count + 1) {
        mzs_err_set(e, MZS_E_ARGS,
                    "insert position %ld is beyond the file (%zu lines)",
                    x->line, l->count);
        return -1;
    }
    char **grown = realloc(l->items, (l->count + 1) * sizeof(char *));
    if (!grown) {
        mzs_err_set(e, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    l->items = grown;
    char *dup = strdup(x->content);
    if (!dup) {
        mzs_err_set(e, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    memmove(l->items + x->line, l->items + x->line - 1,
            (l->count - (size_t)(x->line - 1)) * sizeof(char *));
    l->items[x->line - 1] = dup;
    l->count++;
    return 0;
}

static int edit_file(const char *path, mzs_line_transform fn, void *ctx,
                     mzs_err *err) {
    mzs_lines lines;
    if (mzs_file_read_lines(path, &lines, err) != 0)
        return -1;
    if (fn(&lines, ctx, err) != 0) {
        mzs_lines_free(&lines);
        return -1;
    }
    int rc = mzs_file_write_lines(path, &lines, err);
    mzs_lines_free(&lines);
    return rc;
}

int mzs_file_replace_line(const char *path, long line, const char *content,
                          mzs_err *err) {
    struct line_arg c = {line, content};
    if (line < 1) {
        mzs_err_set(err, MZS_E_ARGS, "line numbers start at 1, got %ld", line);
        return -1;
    }
    if (!content) {
        mzs_err_set(err, MZS_E_ARGS, "content is required");
        return -1;
    }
    return edit_file(path, tx_replace_line, &c, err);
}

int mzs_file_delete_lines(const char *path, long start, long end,
                          mzs_err *err) {
    struct range_arg c = {start, end};
    if (start < 1 || end < start) {
        mzs_err_set(err, MZS_E_ARGS,
                    "invalid line range %ld..%ld (start >= 1, end >= start)",
                    start, end);
        return -1;
    }
    return edit_file(path, tx_delete_lines, &c, err);
}

int mzs_file_insert_line(const char *path, long line, const char *content,
                         mzs_err *err) {
    struct line_arg c = {line, content};
    if (line < 1) {
        mzs_err_set(err, MZS_E_ARGS, "line numbers start at 1, got %ld", line);
        return -1;
    }
    if (!content) {
        mzs_err_set(err, MZS_E_ARGS, "content is required");
        return -1;
    }
    return edit_file(path, tx_insert_line, &c, err);
}

int mzs_file_append_line(const char *path, const char *content, mzs_err *err) {
    if (!content) {
        mzs_err_set(err, MZS_E_ARGS, "content is required");
        return -1;
    }
    /* appends go through the atomic line path so a full file is rebuilt */
    mzs_lines lines;
    if (mzs_file_read_lines(path, &lines, err) != 0)
        return -1;
    char **grown = realloc(lines.items, (lines.count + 1) * sizeof(char *));
    if (!grown) {
        mzs_lines_free(&lines);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    lines.items = grown;
    lines.items[lines.count] = strdup(content);
    if (!lines.items[lines.count]) {
        mzs_lines_free(&lines);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    lines.count++;
    int rc = mzs_file_write_lines(path, &lines, err);
    mzs_lines_free(&lines);
    return rc;
}

int mzs_file_prepend(const char *path, const char *content, mzs_err *err) {
    if (!content) {
        mzs_err_set(err, MZS_E_ARGS, "content is required");
        return -1;
    }
    /* raw content may itself be multi-line: write <content + file> */
    char *old;
    size_t old_len;
    if (mzs_fs_read(path, &old, &old_len, err) != 0)
        return -1;
    size_t clen = strlen(content);
    char *joined = malloc(clen + old_len + 1);
    if (!joined) {
        free(old);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    memcpy(joined, content, clen);
    memcpy(joined + clen, old, old_len);
    joined[clen + old_len] = '\0';
    free(old);
    int rc = mzs_fs_write(path, joined, clen + old_len, err);
    free(joined);
    return rc;
}

int mzs_file_replace(const char *path, const char *old_text,
                     const char *new_text, long long *count, mzs_err *err) {
    *count = 0;
    if (!old_text || !old_text[0]) {
        mzs_err_set(err, MZS_E_ARGS, "the search text must not be empty");
        return -1;
    }
    if (!new_text) {
        mzs_err_set(err, MZS_E_ARGS, "replacement text is required");
        return -1;
    }
    char *data;
    size_t len;
    if (mzs_fs_read(path, &data, &len, err) != 0)
        return -1;
    /* count and size the result first, then build it */
    size_t olen = strlen(old_text), nlen = strlen(new_text);
    long long hits = 0;
    for (const char *p = data; (p = strstr(p, old_text)) != NULL; p += olen)
        hits++;
    if (hits == 0) {
        free(data);
        return 0; /* nothing to do: file untouched, count 0 */
    }
    if (nlen > olen &&
        len - (size_t)hits * olen + (size_t)hits * nlen > MZS_WRITE_MAX) {
        free(data);
        mzs_err_set(err, MZS_E_ARGS, "replacement exceeds the write cap");
        return -1;
    }
    char *out = malloc(len - (size_t)hits * olen + (size_t)hits * nlen + 1);
    if (!out) {
        free(data);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    /* read index (r) and write index (w) are independent: they diverge
     * whenever old and new lengths differ */
    size_t r = 0, w = 0;
    while (r < len) {
        if (len - r >= olen && memcmp(data + r, old_text, olen) == 0) {
            memcpy(out + w, new_text, nlen);
            r += olen;
            w += nlen;
        } else {
            out[w++] = data[r++];
        }
    }
    out[w] = '\0';
    int rc = mzs_fs_write(path, out, w, err);
    free(out);
    free(data);
    if (rc == 0)
        *count = hits;
    return rc;
}

int mzs_file_patch(const char *path, const mzs_patch_op *ops, size_t op_count,
                   mzs_err *err) {
    mzs_lines lines;
    if (mzs_file_read_lines(path, &lines, err) != 0)
        return -1;
    /* validate every op first; any rejection aborts the whole patch */
    int *used = calloc(lines.count + 2, sizeof(int));
    if (!used) {
        mzs_lines_free(&lines);
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    int failed = 0;
    for (size_t i = 0; i < op_count && !failed; i++) {
        const mzs_patch_op *op = &ops[i];
        if (op->line < 1 ||
            (op->action == MZS_PATCH_INSERT
                 ? (size_t)op->line > lines.count + 1
                 : (size_t)op->line > lines.count)) {
            mzs_err_set(err, MZS_E_ARGS,
                        "change %zu targets line %ld which is outside the "
                        "file (%zu lines)",
                        i + 1, op->line, lines.count);
            failed = 1;
            break;
        }
        if (op->action != MZS_PATCH_DELETE && !op->content) {
            mzs_err_set(err, MZS_E_ARGS, "change %zu has no content", i + 1);
            failed = 1;
            break;
        }
        if (used[op->line] && op->action != MZS_PATCH_INSERT) {
            mzs_err_set(err, MZS_E_ARGS,
                        "change %zu conflicts with an earlier change on line "
                        "%ld",
                        i + 1, op->line);
            failed = 1;
            break;
        }
        used[op->line] = 1;
    }
    free(used);
    if (failed) {
        mzs_lines_free(&lines);
        return -1;
    }
    /* apply inserts last-to-first among themselves is unnecessary: inserts
     * shift lines, so apply in the given order but re-derive positions.
     * Simpler contract: process inserts in descending line order first,
     * then replaces/deletes in any order (lines are stable for those). */
    for (long ln = (long)lines.count + 1; ln >= 1; ln--) {
        for (size_t i = 0; i < op_count; i++) {
            const mzs_patch_op *op = &ops[i];
            if (op->action != MZS_PATCH_INSERT || op->line != ln)
                continue;
            char **grown =
                realloc(lines.items, (lines.count + 1) * sizeof(char *));
            if (!grown) {
                mzs_lines_free(&lines);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            lines.items = grown;
            char *dup = strdup(op->content);
            if (!dup) {
                mzs_lines_free(&lines);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            memmove(lines.items + ln, lines.items + ln - 1,
                    (lines.count - (size_t)(ln - 1)) * sizeof(char *));
            lines.items[ln - 1] = dup;
            lines.count++;
        }
    }
    for (size_t i = 0; i < op_count; i++) {
        const mzs_patch_op *op = &ops[i];
        if (op->action == MZS_PATCH_REPLACE) {
            char *dup = strdup(op->content);
            if (!dup) {
                mzs_lines_free(&lines);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            free(lines.items[op->line - 1]);
            lines.items[op->line - 1] = dup;
        } else if (op->action == MZS_PATCH_DELETE) {
            free(lines.items[op->line - 1]);
            memmove(lines.items + op->line - 1, lines.items + op->line,
                    (lines.count - (size_t)op->line) * sizeof(char *));
            lines.count--;
        }
    }
    int rc = mzs_file_write_lines(path, &lines, err);
    mzs_lines_free(&lines);
    return rc;
}

/* ------------------------------------------------------------------ */
/* diff                                                                */
/* ------------------------------------------------------------------ */

void mzs_diff_result_free(mzs_diff_result *res) {
    if (!res)
        return;
    free(res->hunks);
    memset(res, 0, sizeof *res);
}

/* classic LCS table over the trimmed middle; budget-capped */
static int diff_middle(char **a, size_t a_off, size_t a_len, char **b,
                       size_t b_off, size_t b_len, mzs_diff_result *out,
                       long a_base, long b_base, mzs_err *err) {
    unsigned int *table = NULL;
    size_t n = a_len, m = b_len;
    if ((unsigned long long)n * (unsigned long long)m >
        (unsigned long long)MZS_DIFF_CELLS_MAX) {
        /* coarse fallback: one hunk covering the whole trimmed middle */
        mzs_diff_hunk *grown =
            realloc(out->hunks, (out->hunk_count + 1) * sizeof(mzs_diff_hunk));
        if (!grown) {
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        out->hunks = grown;
        mzs_diff_hunk *h = &out->hunks[out->hunk_count++];
        h->a_start = a_base + (long)a_off + (n ? 1 : 0);
        h->a_end = a_base + (long)a_off + (long)n;
        h->b_start = b_base + (long)b_off + (m ? 1 : 0);
        h->b_end = b_base + (long)b_off + (long)m;
        out->added += (long long)m;
        out->removed += (long long)n;
        out->approx = 1;
        return 0;
    }
    table = calloc((n + 1) * (m + 1), sizeof(unsigned int));
    if (!table) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    for (size_t i = n; i-- > 0;) {
        for (size_t j = m; j-- > 0;) {
            if (strcmp(a[a_off + i], b[b_off + j]) == 0)
                table[i * (m + 1) + j] =
                    table[(i + 1) * (m + 1) + (j + 1)] + 1;
            else {
                unsigned int down = table[(i + 1) * (m + 1) + j];
                unsigned int right = table[i * (m + 1) + (j + 1)];
                table[i * (m + 1) + j] = down > right ? down : right;
            }
        }
    }
    /* walk the table, merging adjacent removals/additions into hunks */
    size_t i = 0, j = 0;
    while (i < n || j < m) {
        if (i < n && j < m &&
            strcmp(a[a_off + i], b[b_off + j]) == 0) {
            i++;
            j++;
            continue;
        }
        size_t di = i, dj = j;
        while (i < n && j < m &&
               strcmp(a[a_off + i], b[b_off + j]) != 0) {
            if (table[(i + 1) * (m + 1) + j] >= table[i * (m + 1) + (j + 1)])
                i++;
            else
                j++;
        }
        /* Boundary case: one side ran out. Every remaining line of the
         * other side is then a pure deletion/insertion, so consume it
         * here — otherwise the outer loop would spin forever. */
        if (i == n && j < m)
            j = m;
        else if (j == m && i < n)
            i = n;
        /* one hunk holds the deletions [di, i) and the insertions [dj, j) */
        if (i > di || j > dj) {
            mzs_diff_hunk *grown = realloc(
                out->hunks, (out->hunk_count + 1) * sizeof(mzs_diff_hunk));
            if (!grown) {
                free(table);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
            out->hunks = grown;
            mzs_diff_hunk *h = &out->hunks[out->hunk_count++];
            h->a_start = i > di ? a_base + (long)di + 1 : 0;
            h->a_end = i > di ? a_base + (long)i : 0;
            h->b_start = j > dj ? b_base + (long)dj + 1 : 0;
            h->b_end = j > dj ? b_base + (long)j : 0;
            out->removed += (long long)(i - di);
            out->added += (long long)(j - dj);
        }
    }
    free(table);
    return 0;
}

int mzs_diff_lines(const mzs_lines *a, const mzs_lines *b,
                   mzs_diff_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    size_t pa = 0, pb = 0;
    while (pa < a->count && pb < b->count &&
           strcmp(a->items[pa], b->items[pb]) == 0) {
        pa++;
        pb++;
    }
    size_t sa = a->count, sb = b->count;
    while (sa > pa && sb > pb && strcmp(a->items[sa - 1], b->items[sb - 1]) == 0) {
        sa--;
        sb--;
    }
    if (pa == sa && pb == sb)
        return 0; /* identical */
    return diff_middle(a->items, pa, sa - pa, b->items, pb, sb - pb, out,
                       (long)pa, (long)pb, err);
}

int mzs_diff_files(const char *path_a, const char *path_b,
                   mzs_diff_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    mzs_lines la, lb;
    if (mzs_file_read_lines(path_a, &la, err) != 0)
        return -1;
    if (mzs_file_read_lines(path_b, &lb, err) != 0) {
        mzs_lines_free(&la);
        return -1;
    }
    int rc = mzs_diff_lines(&la, &lb, out, err);
    mzs_lines_free(&la);
    mzs_lines_free(&lb);
    return rc;
}

/* ------------------------------------------------------------------ */
/* backup / restore                                                    */
/* ------------------------------------------------------------------ */

int mzs_file_backup(const char *path, char *out, size_t cap, mzs_err *err) {
    if (mzs_path_check(path, 0, err) != 0)
        return -1;
    struct stat st;
    if (stat(path, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    char base[MZS_PATH_MAX];
    char dir[MZS_PATH_MAX];
    mzs_path_basename(path, base, sizeof base);
    mzs_path_dirname(path, dir, sizeof dir);
    long long ts = (long long)time(NULL);
    char target[MZS_PATH_MAX * 2 + 96];
    snprintf(target, sizeof target, "%s/%s.mzbak-%lld", dir, base, ts);
    if (mzs_fs_copy(path, target, err) != 0)
        return -1;
    if (strlen(target) >= cap) {
        mzs_err_set(err, MZS_E_ARGS, "backup path exceeds the buffer");
        return -1;
    }
    memcpy(out, target, strlen(target) + 1);
    return 0;
}

int mzs_file_restore(const char *path, const char *backup, mzs_err *err) {
    if (mzs_path_check(backup, 0, err) != 0)
        return -1;
    struct stat st;
    if (stat(backup, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", backup);
        return -1;
    }
    return mzs_fs_copy(backup, path, err);
}
