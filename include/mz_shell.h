/*
 * mz_shell.h — internal core API for the mz_shell binary module.
 *
 * The module is split into a plain-C core (this header's contract) and the
 * MZX ABI adapter (src/mz_shell_module.c). Every fallible core function
 * returns 0 on success and -1 on failure, filling the caller's mzs_err with
 * a stable SHELLnnnn code, a human message and a recovery hint. The adapter
 * converts mzs_err into the documented result map:
 *
 *   {ok:false, error:"<fn>: <message>", code:"SHELLnnn",
 *    operation:"<fn>", path|command:<safe detail>, hint:"..."}
 *
 * Nothing in the core aborts the process, writes to stdout, escalates
 * privileges, or shells out implicitly. The caller (the adapter) owns every
 * pointer handed in and out unless a free function is documented.
 */
#ifndef MZ_SHELL_H
#define MZ_SHELL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* limits                                                              */
/* ------------------------------------------------------------------ */

#define MZS_PATH_MAX      4096          /* longest supported path          */
#define MZS_READ_MAX      (64 << 20)    /* 64 MiB per file read            */
#define MZS_WRITE_MAX     (64 << 20)    /* 64 MiB per file write           */
#define MZS_EXEC_CAP      (8 << 20)     /* 8 MiB per captured stream       */
#define MZS_EXEC_TIMEOUT_MAX 86400L     /* one day, in seconds             */
#define MZS_SEARCH_MAX_FILES   200000   /* files visited per search        */
#define MZS_SEARCH_MAX_MATCHES 10000    /* matches kept per search         */
#define MZS_SEARCH_FILE_MAX    (8 << 20)/* 8 MiB per file scanned          */
#define MZS_MATCH_TEXT_MAX  400         /* chars kept per matched line     */
#define MZS_WALK_MAX_DEPTH  32
#define MZS_WALK_MAX_ENTRIES 100000
#define MZS_WATCH_MAX       64
#define MZS_WATCH_QUEUE_MAX 10000
#define MZS_WATCH_DEPTH_MAX 8
#define MZS_CHILDREN_MAX    256
#define MZS_PROC_LIST_MAX   8192
#define MZS_DIFF_CELLS_MAX  4000000     /* LCS budget (lines_a * lines_b)  */
#define MZS_ERR_MSG_MAX     512
#define MZS_ERR_HINT_MAX    256

/* ------------------------------------------------------------------ */
/* structured errors                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    char code[12];                /* "SHELL001" .. "SHELL012", or ""       */
    char msg[MZS_ERR_MSG_MAX];    /* human message, no export prefix       */
    char detail[MZS_PATH_MAX + 64]; /* safe path/command detail, or ""     */
    char hint[MZS_ERR_HINT_MAX];  /* recovery suggestion                   */
} mzs_err;

/* Fills err with a code, message and (optionally) safe detail + hint. */
void mzs_err_set(mzs_err *err, const char *code, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
void mzs_err_hint(mzs_err *err, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void mzs_err_detail(mzs_err *err, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void mzs_err_errno(mzs_err *err, int e); /* maps errno onto SHELL codes */

/* Stable error codes (docs/api.md documents each one). */
#define MZS_E_CMD     "SHELL001"  /* command not found                  */
#define MZS_E_PERM    "SHELL002"  /* permission denied                  */
#define MZS_E_NOENT   "SHELL003"  /* file not found                     */
#define MZS_E_PATH    "SHELL004"  /* invalid path                       */
#define MZS_E_TIMEOUT "SHELL005"  /* execution timeout                  */
#define MZS_E_PROC    "SHELL006"  /* process failure                    */
#define MZS_E_FILE    "SHELL007"  /* file operation failure             */
#define MZS_E_ARGS    "SHELL008"  /* invalid arguments                  */
#define MZS_E_PLATFORM "SHELL009" /* unsupported platform feature       */
#define MZS_E_WATCH   "SHELL010"  /* watcher failure                    */
#define MZS_E_RESOURCE "SHELL011" /* resource unavailable               */
#define MZS_E_POLICY  "SHELL012"  /* security policy violation          */

/* ------------------------------------------------------------------ */
/* security policy                                                     */
/* ------------------------------------------------------------------ */

typedef enum {
    MZS_POLICY_SAFE = 0,
    MZS_POLICY_STANDARD = 1,
    MZS_POLICY_UNRESTRICTED = 2
} mzs_policy;

/* Operation classes checked against the active policy. */
typedef enum {
    MZS_OP_READ = 0,        /* read/list/stat: every policy                */
    MZS_OP_MODIFY = 1,      /* file writes, mkdir, chmod, env writes       */
    MZS_OP_EXEC = 2,        /* shell/program execution                     */
    MZS_OP_PROCESS = 3,     /* spawn (STANDARD+), kill/terminate (UNRESTRICTED) */
    MZS_OP_KILL = 4         /* kill/terminate: UNRESTRICTED only           */
} mzs_op_class;

int mzs_policy_get(void);                       /* mzs_policy value        */
const char *mzs_policy_name(int policy);        /* "safe"|"standard"|...   */
int mzs_policy_set(const char *name, mzs_err *err);   /* 0 on success      */
/* 1 = allowed; 0 = denied (err filled with SHELL012). */
int mzs_policy_allows(mzs_op_class op, mzs_err *err);

/* Command allowlist: when non-empty, exec-like operations must match one
 * entry (exact token match on the program name / first command word).
 * An empty allowlist disables the check. Not thread-safe during set. */
void mzs_allowlist_clear(void);
int mzs_allowlist_set(const char *const *items, size_t count, mzs_err *err);
int mzs_allowlist_active(void);
/* 1 = allowed; 0 = denied (err filled with SHELL012). */
int mzs_allowlist_check(const char *program, const char *command,
                        mzs_err *err);

/* Path safety: rejects empty paths, control characters, oversized paths
 * and the filesystem root for destructive operations. */
int mzs_path_check(const char *path, int destructive, mzs_err *err);

/* ------------------------------------------------------------------ */
/* process execution                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    char *stdout_buf;      /* malloc'd NUL-terminated, may be NULL        */
    size_t stdout_len;
    int stdout_truncated;
    char *stderr_buf;      /* malloc'd NUL-terminated, may be NULL        */
    size_t stderr_len;
    int stderr_truncated;
    int exit_code;         /* -1 when signaled, timed out or unknown      */
    int signaled;          /* 1 when the child died to a signal           */
    int signal;            /* signal number when signaled                 */
    int timed_out;
    double duration_ms;
    int ran;               /* 1 when the process actually started         */
} mzs_exec_result;

void mzs_exec_result_free(mzs_exec_result *res);

/* Runs a command.
 *   use_shell = 1: `command` is run as /bin/sh -c <command> (argv ignored).
 *   use_shell = 0: argv is run directly via execvp (no shell involved).
 * cwd (optional) is applied in the child only.
 * timeout_sec: 0 = no timeout; otherwise the child group is killed with
 * SIGKILL after the deadline and timed_out is reported.
 * The child runs in its own process group (setpgid), so a timeout kills
 * the whole tree, never the caller. */
int mzs_exec_command(const char *command, const char *cwd,
                     const char *const *argv, long timeout_sec,
                     int use_shell, mzs_exec_result *out, mzs_err *err);

/* Convenience wrappers used by the tests. */
int mzs_exec_sh(const char *command, long timeout_sec, mzs_exec_result *out,
                mzs_err *err);
int mzs_exec_argv(const char *const *argv, mzs_exec_result *out, mzs_err *err);

/* Resolves `name` through PATH (or directly when it contains '/').
 * Returns a malloc'd absolute path, or NULL with err set (SHELL001). */
char *mzs_which(const char *name, mzs_err *err);

/* ------------------------------------------------------------------ */
/* filesystem                                                          */
/* ------------------------------------------------------------------ */

typedef struct {
    long long size;
    long long mtime_ns;
    long mode;             /* st_mode, full                              */
    long perms;            /* 07777 bits                                 */
    int is_dir;
    int is_file;
    int is_symlink;        /* lstat(2) says the path itself is a link    */
    long long nlink;
    long long uid;
    long long gid;
} mzs_stat_info;

int mzs_fs_read(const char *path, char **data, size_t *len, mzs_err *err);
/* Atomic: writes to a temp file in the same directory, fsyncs, renames. */
int mzs_fs_write(const char *path, const char *data, size_t len, mzs_err *err);
int mzs_fs_append(const char *path, const char *data, size_t len, mzs_err *err);
int mzs_fs_stat(const char *path, mzs_stat_info *out, mzs_err *err);
int mzs_fs_exists(const char *path);            /* 1/0, no err            */
int mzs_fs_remove(const char *path, mzs_err *err);    /* file/symlink only */
int mzs_fs_copy(const char *src, const char *dst, mzs_err *err);
int mzs_fs_move(const char *src, const char *dst, mzs_err *err);
int mzs_fs_mkdir(const char *path, mzs_err *err);
int mzs_fs_mkdir_all(const char *path, mzs_err *err);
int mzs_fs_rmdir(const char *path, mzs_err *err);     /* empty dirs only   */
int mzs_fs_realpath(const char *path, char *out, size_t cap, mzs_err *err);
int mzs_fs_chmod(const char *path, long mode, mzs_err *err);
int mzs_fs_truncate(const char *path, long long size, mzs_err *err);
int mzs_fs_touch_new(const char *path, mzs_err *err); /* fail if exists    */

/* Directory listing (sorted, no hidden-entry filtering, never follows
 * symlinked directory entries during traversal). */
typedef struct {
    char **items;          /* malloc'd array of malloc'd names            */
    size_t count;
} mzs_namelist;
void mzs_namelist_free(mzs_namelist *list);

typedef struct {
    char *path;            /* malloc'd, relative to the walk root        */
    long depth;
    int is_dir;
} mzs_walk_entry;
typedef struct {
    mzs_walk_entry *items;
    size_t count;
    int truncated;         /* depth or entry cap reached                 */
} mzs_walk_result;
void mzs_walk_result_free(mzs_walk_result *res);
int mzs_fs_list(const char *path, mzs_namelist *out, mzs_err *err);
int mzs_fs_list_dirs(const char *path, mzs_namelist *out, mzs_err *err);
/* Recursive walk; skips ".git" directories; depth/entry caps above. */
int mzs_fs_walk(const char *root, mzs_walk_result *out, mzs_err *err);

/* Disk usage via statvfs(3). */
int mzs_fs_disk_usage(const char *path, long long *total, long long *used,
                      long long *available, mzs_err *err);

/* Temp files/dirs under the system temp directory (mode 0600/0700). */
int mzs_fs_temp_dir(char *out, size_t cap, mzs_err *err);   /* TMPDIR root */
int mzs_fs_create_temp_file(char *out, size_t cap, mzs_err *err);
int mzs_fs_create_temp_dir(char *out, size_t cap, mzs_err *err);

/* ------------------------------------------------------------------ */
/* path helpers (pure, no I/O)                                         */
/* ------------------------------------------------------------------ */

int mzs_path_basename(const char *path, char *out, size_t cap);
int mzs_path_dirname(const char *path, char *out, size_t cap);
/* Extension without the leading dot; "" when the name has none. */
int mzs_path_extension(const char *path, char *out, size_t cap);

/* ------------------------------------------------------------------ */
/* line editor                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    char **items;          /* malloc'd strings, no trailing newline      */
    size_t count;
} mzs_lines;
void mzs_lines_free(mzs_lines *lines);

int mzs_lines_split(const char *data, size_t len, mzs_lines *out);
int mzs_lines_join(const mzs_lines *lines, char **data, size_t *len);
/* Reads a file and splits it into lines (LF and CRLF aware). */
int mzs_file_read_lines(const char *path, mzs_lines *out, mzs_err *err);
/* Joins lines with LF and writes atomically. */
int mzs_file_write_lines(const char *path, const mzs_lines *lines,
                         mzs_err *err);

/* Every editor operation below reads, validates fully, then writes
 * atomically; a failure leaves the file untouched (rollback by design). */

typedef enum {
    MZS_PATCH_REPLACE = 0, /* {line, action:"replace", content}          */
    MZS_PATCH_INSERT = 1,  /* {line, action:"insert", content}           */
    MZS_PATCH_DELETE = 2   /* {line, action:"delete"}                    */
} mzs_patch_action;

typedef struct {
    mzs_patch_action action;
    long line;             /* 1-based; insert may use count+1            */
    const char *content;   /* replace/insert only (may be "")            */
} mzs_patch_op;

/* Applies ops atomically; ops may arrive unsorted but must not conflict
 * (two writes to the same line are rejected). Lines are 1-based. */
int mzs_file_patch(const char *path, const mzs_patch_op *ops, size_t op_count,
                   mzs_err *err);

int mzs_file_replace_line(const char *path, long line, const char *content,
                          mzs_err *err);
int mzs_file_delete_lines(const char *path, long start, long end,
                          mzs_err *err);
int mzs_file_insert_line(const char *path, long line, const char *content,
                         mzs_err *err);
int mzs_file_append_line(const char *path, const char *content, mzs_err *err);
int mzs_file_prepend(const char *path, const char *content, mzs_err *err);
/* First-occurrence literal replace across the whole file.
 * Reports the number of replacements through `count`. */
int mzs_file_replace(const char *path, const char *old_text,
                     const char *new_text, long long *count, mzs_err *err);

typedef struct {
    long a_start, a_end;   /* 1-based inclusive, 0 when empty            */
    long b_start, b_end;
} mzs_diff_hunk;

typedef struct {
    mzs_diff_hunk *hunks;
    size_t hunk_count;
    long long added;
    long long removed;
    int approx;            /* 1 when the coarse fallback was used        */
} mzs_diff_result;
void mzs_diff_result_free(mzs_diff_result *res);
/* LCS-based diff with common prefix/suffix trimming; files whose trimmed
 * middle exceeds the DP budget fall back to one coarse hunk (approx=1). */
int mzs_diff_files(const char *path_a, const char *path_b,
                   mzs_diff_result *out, mzs_err *err);
int mzs_diff_lines(const mzs_lines *a, const mzs_lines *b,
                   mzs_diff_result *out, mzs_err *err);

/* backup(path) copies path to "<name>.mzbak-<epoch>" in the same dir. */
int mzs_file_backup(const char *path, char *out, size_t cap, mzs_err *err);
/* restore(path, backup) copies backup onto path atomically. */
int mzs_file_restore(const char *path, const char *backup, mzs_err *err);

/* ------------------------------------------------------------------ */
/* search engine (C++; Rust backend when built with MZS_HAVE_RUST)      */
/* ------------------------------------------------------------------ */

typedef struct {
    char *file;            /* malloc'd path relative to the search root  */
    long line;             /* 1-based; 0 for filename matches            */
    char *text;            /* malloc'd matched line, NULL for filenames  */
} mzs_match;

typedef struct {
    mzs_match *items;
    size_t count;          /* items kept                                 */
    size_t total;          /* all matches found (may exceed count)       */
    size_t files_visited;
    size_t skipped_binaries;
    int truncated;
} mzs_search_result;

void mzs_search_result_free(mzs_search_result *res);

/* Fixed-string content search. count_only fills total and keeps no items. */
int mzs_search_text(const char *root, const char *needle, int count_only,
                    mzs_search_result *out, mzs_err *err);
/* POSIX extended regex content search. */
int mzs_search_regex(const char *root, const char *pattern, int count_only,
                     mzs_search_result *out, mzs_err *err);
/* Filename search: glob pattern on basenames (fnmatch), or a
 * case-insensitive substring when substring_mode is 1. */
int mzs_search_names(const char *root, const char *pattern, int substring_mode,
                     mzs_search_result *out, mzs_err *err);

/* ------------------------------------------------------------------ */
/* file watcher (inotify, C++; polling API, no callbacks required)      */
/* ------------------------------------------------------------------ */

typedef struct {
    long id;               /* watch id                                   */
    char *event;           /* created|modified|deleted|renamed|moved     */
    char *path;            /* path of the changed entry (malloc'd)       */
    long long ts_ms;
} mzs_watch_event;
typedef struct {
    mzs_watch_event *items;
    size_t count;
    int overflow;          /* events were dropped (queue cap)            */
} mzs_watch_events;
void mzs_watch_events_free(mzs_watch_events *events);

/* Starts watching: watch(path) is recursive for directories;
 * watch_dir(path) watches one level; watch_file(path) one file. */
long mzs_watch_add(const char *path, int recursive, int file_only,
                   mzs_err *err);
/* Drains collected events (max 1000 per call). */
int mzs_watch_poll(mzs_watch_events *out, mzs_err *err);
int mzs_watch_remove(long id, mzs_err *err);
void mzs_watch_shutdown(void);   /* stops the reader thread; idempotent   */

/* ------------------------------------------------------------------ */
/* process manager                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
    long pid;
    int exited;
    int exit_code;         /* valid when exited && !signaled             */
    int signaled;
    int signal;
    int eof;               /* output pipe reached EOF                    */
} mzs_proc_state;

/* Spawns program with argv (no shell) and registers it for
 * wait/poll/process_output. Returns the pid. */
long mzs_proc_spawn(const char *program, const char *const *argv,
                    mzs_err *err);
int mzs_proc_wait(long pid, mzs_proc_state *out, mzs_err *err); /* blocking */
int mzs_proc_poll(long pid, mzs_proc_state *out, mzs_err *err);
int mzs_proc_output(long pid, char **out, size_t *len, mzs_err *err);
int mzs_proc_terminate(long pid, mzs_err *err);   /* SIGTERM              */
int mzs_proc_kill(long pid, mzs_err *err);        /* SIGKILL              */
void mzs_proc_cleanup(void);   /* SIGTERM + reap registered live children */

/* /proc(5)-based inspection (Linux; SHELL009 elsewhere). */
typedef struct {
    long pid;
    char name[256];        /* comm                                       */
    char state[2];
    long ppid;
    long threads;
    char *cmdline;         /* malloc'd, NUL-joined with spaces, or NULL  */
} mzs_proc_info;
void mzs_proc_info_free(mzs_proc_info *info);
typedef struct {
    mzs_proc_info *items;
    size_t count;
    int truncated;
} mzs_proc_list;
void mzs_proc_list_free(mzs_proc_list *list);

int mzs_proc_exists(long pid);                    /* 1/0                 */
int mzs_proc_count(long *count, mzs_err *err);
int mzs_proc_get(long pid, mzs_proc_info *out, mzs_err *err);
int mzs_proc_list_all(mzs_proc_list *out, mzs_err *err);

/* ------------------------------------------------------------------ */
/* environment                                                         */
/* ------------------------------------------------------------------ */

/* Returns a malloc'd copy of the variable's value, or NULL (not set). */
char *mzs_env_get(const char *name, mzs_err *err);
int mzs_env_set(const char *name, const char *value, mzs_err *err);
int mzs_env_remove(const char *name, mzs_err *err);
/* Iterates environ; returns NULL when exhausted. */
char *mzs_env_next(size_t index);

/* ------------------------------------------------------------------ */
/* system information                                                  */
/* ------------------------------------------------------------------ */

int mzs_sys_hostname(char *out, size_t cap, mzs_err *err);
int mzs_sys_username(char *out, size_t cap, mzs_err *err);
int mzs_sys_kernel(char *out, size_t cap, mzs_err *err);       /* release */
int mzs_sys_arch(char *out, size_t cap, mzs_err *err);         /* machine */
int mzs_sys_platform(char *out, size_t cap, mzs_err *err);     /* sysname */
int mzs_os_release(char *out, size_t cap, mzs_err *err);       /* PRETTY  */
int mzs_sys_uptime(double *seconds, mzs_err *err);
int mzs_sys_loads(double loads[3], mzs_err *err);
int mzs_sys_memory(long long *total, long long *available, mzs_err *err);
int mzs_sys_cpu(char *model, size_t cap, long *cores, mzs_err *err);
int mzs_sys_battery(int *capacity, char *status, size_t cap, int *found,
                    mzs_err *err);

/* ------------------------------------------------------------------ */
/* terminal (string builders — the module never writes to stdout)      */
/* ------------------------------------------------------------------ */

int mzs_term_color(const char *text, const char *color, char **out,
                   mzs_err *err);
int mzs_term_clear(char **out);
int mzs_term_cursor(const char *action, char **out, mzs_err *err);
/* value: 0..100 percent; width 1..80 (0 = default 20). */
int mzs_term_progress(long value, long width, char **out, mzs_err *err);
int mzs_term_box(const char *content, char **out, mzs_err *err);
/* Renders a normalized cell matrix (cells[row][col], NUL-terminated). */
int mzs_term_table(char *const *const *cells, const size_t *col_widths,
                   size_t rows, size_t ncols, char **out, mzs_err *err);
int mzs_term_size(long *cols, long *rows, int *tty, mzs_err *err);
int mzs_term_is_tty(int fd);

#ifdef __cplusplus
}
#endif

#endif /* MZ_SHELL_H */
