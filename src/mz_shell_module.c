#define _GNU_SOURCE
/*
 * mz_shell_module.c — MZX ABI v1 adapter for the mz_shell binary module.
 *
 * Public API (binary install):   import shell
 *
 * Every fallible export returns result maps and never aborts:
 *
 *   {ok:true, ...}                  on success
 *   {ok:false, error:"<fn>: <msg>", code:"SHELLnnn", operation:"<fn>",
 *    detail:"<safe path/command>", hint:"<recovery suggestion>"}
 *                                   on failure
 *
 * Nonzero exit codes are NOT failures: exec() reports them as
 * {ok:true, exit_code:n, success:false} — a failed command is never
 * silently treated as successful (SHELL001 is reserved for commands that
 * could not be started at all).
 *
 * The module prints nothing, never escalates privileges, and cleans up
 * spawned children and watcher threads in mz_module_shutdown.
 * Policy defaults to STANDARD: exec and filesystem writes allowed,
 * kill/terminate require UNRESTRICTED.
 */
#include "mz_shell.h"
#include "mzx_abi.h"

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MZM_VERSION "0.1.0"
#define MZM_IDENTITY \
    "mz-shell " MZM_VERSION " (MZX binary module, ABI 1; native core)"

/* forward: defined with the search exports below */
static mz_value *search_result_map(const char *who,
                                   const mzs_search_result *res);

/* ------------------------------------------------------------------ */
/* value-tree helpers (mirrors the mz-http adapter conventions)         */
/* ------------------------------------------------------------------ */

static const mz_value *arg_at(const mz_value *args, size_t i) {
    if (!args || args->type != MZ_VALUE_ARRAY || i >= args->as.a.count)
        return NULL;
    return args->as.a.items[i];
}

static const mz_value *map_get(const mz_value *map, const char *key) {
    if (!map || map->type != MZ_VALUE_MAP)
        return NULL;
    for (size_t i = 0; i < map->as.m.count; i++) {
        if (map->as.m.keys[i] && strcmp(map->as.m.keys[i], key) == 0)
            return map->as.m.values[i];
    }
    return NULL;
}

#define PUT(map, key, value)                                                  \
    do {                                                                      \
        mz_value *_v = (value);                                               \
        if (!_v || !mz_value_map_set((map), (key), _v)) {                     \
            mz_value_free(_v);                                                \
            mz_value_free(result);                                            \
            return mz_value_error_new("mz_shell: out of memory");             \
        }                                                                     \
    } while (0)

static mz_value *ok_map(size_t reserved) {
    mz_value *result = mz_value_map_new(reserved ? reserved : 4);
    if (!result)
        return mz_value_error_new("mz_shell: out of memory");
    mz_value *flag = mz_value_bool_new(1);
    if (!flag || !mz_value_map_set(result, "ok", flag)) {
        mz_value_free(flag);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    return result;
}

/* Default recovery hints per stable code, used when the core did not
 * supply one: the spec requires a suggestion on every structured error. */
static const char *default_hint(const char *code) {
    if (!code || !code[0])
        return "see docs/api.md for this error code and its recovery steps";
    if (strcmp(code, MZS_E_CMD) == 0)
        return "verify with command_exists() or adjust PATH; the command may need to be installed";
    if (strcmp(code, MZS_E_PERM) == 0)
        return "check permissions(path) and run without privilege escalation";
    if (strcmp(code, MZS_E_NOENT) == 0)
        return "confirm the path exists with exists() before operating on it";
    if (strcmp(code, MZS_E_PATH) == 0)
        return "paths must be non-empty, free of control characters, and valid for the operation";
    if (strcmp(code, MZS_E_TIMEOUT) == 0)
        return "increase the timeout or optimize the command";
    if (strcmp(code, MZS_E_PROC) == 0)
        return "inspect the process state with poll() or process_info()";
    if (strcmp(code, MZS_E_FILE) == 0)
        return "check disk space and permissions; writes are atomic and rolled back";
    if (strcmp(code, MZS_E_ARGS) == 0)
        return "check argument types: strings for paths, ints for sizes, arrays for lists (docs/api.md)";
    if (strcmp(code, MZS_E_PLATFORM) == 0)
        return "this platform does not provide the feature; guard with platform()";
    if (strcmp(code, MZS_E_WATCH) == 0)
        return "drain events with poll_watches() and unwatch() unused ids";
    if (strcmp(code, MZS_E_RESOURCE) == 0)
        return "the resource is unavailable or missing; check the operation prerequisites";
    if (strcmp(code, MZS_E_POLICY) == 0)
        return "the current policy forbids this operation; see docs/security.md";
    return "see docs/api.md for this error code and its recovery steps";
}

/* Builds the structured failure map from a core mzs_err:
 *   {ok:false, error:"<who>: <msg>", code, operation, detail?, hint} */
static mz_value *fail_from_err(const char *who, const mzs_err *err) {
    char msg[MZS_ERR_MSG_MAX + 128];
    const char *text = err && err->msg[0] ? err->msg : "unexpected failure";
    if (strncmp(text, who, strlen(who)) == 0 && text[strlen(who)] == ':')
        snprintf(msg, sizeof msg, "%s", text);
    else
        snprintf(msg, sizeof msg, "%s: %s", who, text);
    const char *code = err && err->code[0] ? err->code : "SHELL007";
    mz_value *result = mz_value_map_new(6);
    if (!result)
        return mz_value_error_new("mz_shell: out of memory");
    PUT(result, "ok", mz_value_bool_new(0));
    PUT(result, "error", mz_value_string_new(msg));
    PUT(result, "code", mz_value_string_new(code));
    PUT(result, "operation", mz_value_string_new(who));
    if (err && err->detail[0])
        PUT(result, "detail", mz_value_string_new(err->detail));
    if (err && err->hint[0])
        PUT(result, "hint", mz_value_string_new(err->hint));
    else
        PUT(result, "hint", mz_value_string_new(default_hint(code)));
    return result;
}

/* Quick argument-type failure (SHELL008). */
static mz_value *fail_args(const char *who, const char *message) {
    mzs_err err;
    mzs_err_set(&err, MZS_E_ARGS, "%s", message);
    mzs_err_hint(&err, "check argument types: strings for paths, ints for "
                       "sizes, arrays for lists (docs/api.md)");
    return fail_from_err(who, &err);
}

/* String argument helper: returns the value, or NULL with *out set to a
 * failure map. */
static const char *str_arg(const mz_value *args, size_t i, const char *who,
                           mz_value **out) {
    const mz_value *v = arg_at(args, i);
    if (!v) {
        *out = fail_args(who, "a string argument is missing");
        return NULL;
    }
    if (v->type != MZ_VALUE_STRING) {
        char msg[128];
        snprintf(msg, sizeof msg,
                 "argument %zu must be a string, got %s", i + 1,
                 v->type == MZ_VALUE_INT ? "an int"
                 : v->type == MZ_VALUE_BOOL ? "a bool"
                 : v->type == MZ_VALUE_MAP ? "a map"
                 : v->type == MZ_VALUE_ARRAY ? "an array"
                                            : "a non-string value");
        *out = fail_args(who, msg);
        return NULL;
    }
    return v->as.s.ptr;
}

/* Int argument helper. */
static int int_arg(const mz_value *args, size_t i, const char *who,
                   long long *value, mz_value **out) {
    const mz_value *v = arg_at(args, i);
    if (!v) {
        *out = fail_args(who, "an int argument is missing");
        return -1;
    }
    if (v->type != MZ_VALUE_INT) {
        char msg[128];
        snprintf(msg, sizeof msg, "argument %zu must be an int, got %s",
                 i + 1, v->type == MZ_VALUE_STRING ? "a string"
                                                   : "a non-int value");
        *out = fail_args(who, msg);
        return -1;
    }
    *value = v->as.i;
    return 0;
}

static mz_value *str_result(const char *s) {
    mz_value *v = mz_value_string_new(s);
    return v ? v : mz_value_error_new("mz_shell: out of memory");
}

/* permission bits -> "755" and "rwxr-xr-x" */
static void perms_render(long perms, char *octal, size_t ocap,
                         char *symbolic, size_t scap) {
    snprintf(octal, ocap, "%lo", (unsigned long)perms);
    static const char *rwx[] = {"---", "--x", "-w-", "-wx",
                                "r--", "r-x", "rw-", "rwx"};
    snprintf(symbolic, scap, "%s%s%s", rwx[(perms >> 6) & 7],
             rwx[(perms >> 3) & 7], rwx[perms & 7]);
}

/* ------------------------------------------------------------------ */
/* exec exports                                                        */
/* ------------------------------------------------------------------ */

static mz_value *exec_result_map(mzs_exec_result *res) {
    mz_value *result = ok_map(9);
    if (!result || result->type == MZ_VALUE_ERROR)
        return result;
    PUT(result, "stdout", mz_value_string_new(res->stdout_buf ? res->stdout_buf : ""));
    PUT(result, "stderr", mz_value_string_new(res->stderr_buf ? res->stderr_buf : ""));
    if (res->exit_code >= 0)
        PUT(result, "exit_code", mz_value_int_new(res->exit_code));
    else
        PUT(result, "exit_code", mz_value_null_new());
    PUT(result, "success", mz_value_bool_new(res->exit_code == 0 &&
                                             !res->timed_out && !res->signaled));
    PUT(result, "duration", mz_value_float_new(res->duration_ms));
    PUT(result, "timed_out", mz_value_bool_new(res->timed_out));
    if (res->signaled) {
        PUT(result, "signaled", mz_value_bool_new(1));
        PUT(result, "signal", mz_value_int_new(res->signal));
    }
    if (res->stdout_truncated)
        PUT(result, "stdout_truncated", mz_value_bool_new(1));
    if (res->stderr_truncated)
        PUT(result, "stderr_truncated", mz_value_bool_new(1));
    return result;
}

static mz_value *exec_common(const char *who, const char *command,
                             const char *cwd, const char *const *argv,
                             long timeout, int use_shell) {
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_exec_result res;
    if (mzs_exec_command(command, cwd, argv, timeout, use_shell, &res,
                         &err) != 0) {
        mzs_exec_result_free(&res);
        return fail_from_err(who, &err);
    }
    mz_value *result = exec_result_map(&res);
    mzs_exec_result_free(&res);
    return result;
}

static mz_value *ex_exec(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *command = str_arg(args, 0, "exec", &failure);
    if (!command)
        return failure;
    return exec_common("exec", command, NULL, NULL, 0, 1);
}

static mz_value *ex_exec_timeout(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *command = str_arg(args, 0, "exec_timeout", &failure);
    if (!command)
        return failure;
    long long seconds;
    if (int_arg(args, 1, "exec_timeout", &seconds, &failure) != 0)
        return failure;
    if (seconds < 1) {
        return fail_args("exec_timeout", "timeout must be at least 1 second");
    }
    return exec_common("exec_timeout", command, NULL, NULL, (long)seconds, 1);
}

static mz_value *ex_exec_in(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *directory = str_arg(args, 0, "exec_in", &failure);
    if (!directory)
        return failure;
    const char *command = str_arg(args, 1, "exec_in", &failure);
    if (!command)
        return failure;
    return exec_common("exec_in", command, directory, NULL, 0, 1);
}

static mz_value *ex_exec_args(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *program = str_arg(args, 0, "exec_args", &failure);
    if (!program)
        return failure;
    const mz_value *list = arg_at(args, 1);
    if (!list || (list->type != MZ_VALUE_ARRAY && list->type != MZ_VALUE_NULL))
        return fail_args("exec_args", "arguments must be an array of strings");
    size_t count = list->type == MZ_VALUE_ARRAY ? list->as.a.count : 0;
    /* argv[0] is the program itself, then the caller's arguments */
    const char **argv = calloc(count + 2, sizeof(char *));
    if (!argv)
        return mz_value_error_new("mz_shell: out of memory");
    argv[0] = program;
    for (size_t i = 0; i < count; i++) {
        const mz_value *item = list->as.a.items[i];
        if (!item || item->type != MZ_VALUE_STRING) {
            free(argv);
            return fail_args("exec_args",
                             "every argument must be a string");
        }
        argv[i + 1] = item->as.s.ptr;
    }
    argv[count + 1] = NULL;
    mz_value *result = exec_common("exec_args", NULL, NULL, argv, 0, 0);
    free(argv);
    return result;
}

static mz_value *ex_shell_available(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return mz_value_bool_new(access("/bin/sh", X_OK) == 0);
}

static mz_value *ex_shell_type(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    char resolved[MZS_PATH_MAX];
    if (!realpath("/bin/sh", resolved))
        return str_result("unknown");
    const char *slash = strrchr(resolved, '/');
    return str_result(slash ? slash + 1 : resolved);
}

static mz_value *ex_shell_version(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return str_result(MZM_IDENTITY);
}

static mz_value *ex_login_shell(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    const char *shell = getenv("SHELL");
    if (shell)
        return str_result(shell);
    struct passwd pw, *result = NULL;
    char buf[2048];
    if (getpwuid_r(geteuid(), &pw, buf, sizeof buf, &result) == 0 && result &&
        result->pw_shell && result->pw_shell[0])
        return str_result(result->pw_shell);
    return str_result("");
}

static mz_value *ex_command_exists(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *name = str_arg(args, 0, "command_exists", &failure);
    if (!name)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *found = mzs_which(name, &err);
    if (found) {
        free(found);
        return mz_value_bool_new(1);
    }
    return mz_value_bool_new(0);
}

static mz_value *ex_which(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *name = str_arg(args, 0, "which", &failure);
    if (!name)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *found = mzs_which(name, &err);
    if (!found)
        return fail_from_err("which", &err);
    mz_value *result = ok_map(2);
    PUT(result, "path", mz_value_string_new(found));
    free(found);
    return result;
}

static mz_value *ex_set_policy(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *name = str_arg(args, 0, "set_policy", &failure);
    if (!name)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_policy_set(name, &err) != 0)
        return fail_from_err("set_policy", &err);
    mz_value *result = ok_map(2);
    PUT(result, "policy", mz_value_string_new(mzs_policy_name(mzs_policy_get())));
    return result;
}

static mz_value *ex_get_policy(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return str_result(mzs_policy_name(mzs_policy_get()));
}

static mz_value *ex_set_allowlist(const mz_value *args, size_t argc) {
    (void)argc;
    const mz_value *list = arg_at(args, 0);
    if (!list || list->type != MZ_VALUE_ARRAY)
        return fail_args("set_allowlist", "allowlist must be an array of strings");
    const char **items = calloc(list->as.a.count + 1, sizeof(char *));
    if (!items)
        return mz_value_error_new("mz_shell: out of memory");
    for (size_t i = 0; i < list->as.a.count; i++) {
        const mz_value *item = list->as.a.items[i];
        if (!item || item->type != MZ_VALUE_STRING) {
            free(items);
            return fail_args("set_allowlist",
                             "every allowlist entry must be a string");
        }
        items[i] = item->as.s.ptr;
    }
    mzs_err err;
    memset(&err, 0, sizeof err);
    int rc = mzs_allowlist_set(items, list->as.a.count, &err);
    free(items);
    if (rc != 0)
        return fail_from_err("set_allowlist", &err);
    mz_value *result = ok_map(2);
    PUT(result, "count", mz_value_int_new((long long)list->as.a.count));
    return result;
}

/* ------------------------------------------------------------------ */
/* filesystem exports                                                  */
/* ------------------------------------------------------------------ */

static mz_value *ex_read(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "read", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *data;
    size_t len;
    if (mzs_fs_read(path, &data, &len, &err) != 0)
        return fail_from_err("read", &err);
    mz_value *result = ok_map(2);
    mz_value *content = mz_value_string_len_new(data, len);
    if (!content) {
        mz_value_free(result);
        free(data);
        return mz_value_error_new("mz_shell: out of memory");
    }
    PUT(result, "content", content);
    PUT(result, "size", mz_value_int_new((long long)len));
    free(data);
    return result;
}

static mz_value *ex_write(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "write", &failure);
    if (!path)
        return failure;
    const mz_value *content = arg_at(args, 1);
    const char *data = "";
    size_t len = 0;
    if (content && content->type != MZ_VALUE_NULL) {
        if (content->type != MZ_VALUE_STRING)
            return fail_args("write", "content must be a string");
        data = content->as.s.ptr;
        len = content->as.s.len;
    }
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_write(path, data, len, &err) != 0)
        return fail_from_err("write", &err);
    mz_value *result = ok_map(2);
    PUT(result, "bytes", mz_value_int_new((long long)len));
    return result;
}

static mz_value *ex_append(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "append", &failure);
    if (!path)
        return failure;
    const mz_value *content = arg_at(args, 1);
    const char *data = "";
    size_t len = 0;
    if (content && content->type != MZ_VALUE_NULL) {
        if (content->type != MZ_VALUE_STRING)
            return fail_args("append", "content must be a string");
        data = content->as.s.ptr;
        len = content->as.s.len;
    }
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_append(path, data, len, &err) != 0)
        return fail_from_err("append", &err);
    return ok_map(0);
}

static mz_value *ex_remove(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "remove", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_remove(path, &err) != 0)
        return fail_from_err("remove", &err);
    return ok_map(0);
}

static mz_value *copy_move(const char *who, const mz_value *args) {
    mz_value *failure;
    const char *src = str_arg(args, 0, who, &failure);
    if (!src)
        return failure;
    const char *dst = str_arg(args, 1, who, &failure);
    if (!dst)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    int rc = strcmp(who, "copy") == 0 ? mzs_fs_copy(src, dst, &err)
                                      : mzs_fs_move(src, dst, &err);
    if (rc != 0)
        return fail_from_err(who, &err);
    return ok_map(0);
}

static mz_value *ex_copy(const mz_value *args, size_t argc) {
    (void)argc;
    return copy_move("copy", args);
}

static mz_value *ex_move(const mz_value *args, size_t argc) {
    (void)argc;
    return copy_move("move", args);
}

static mz_value *ex_rename(const mz_value *args, size_t argc) {
    (void)argc;
    return copy_move("rename", args);
}

static mz_value *ex_exists(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "exists", &failure);
    if (!path)
        return failure;
    return mz_value_bool_new(mzs_fs_exists(path));
}

static mz_value *stat_bool(const char *who, const mz_value *args, int want_dir) {
    mz_value *failure;
    const char *path = str_arg(args, 0, who, &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_stat_info st;
    if (mzs_fs_stat(path, &st, &err) != 0)
        return mz_value_bool_new(0);
    (void)want_dir;
    return mz_value_bool_new(want_dir ? st.is_dir : st.is_file);
}

static mz_value *ex_is_file(const mz_value *args, size_t argc) {
    (void)argc;
    return stat_bool("is_file", args, 0);
}

static mz_value *ex_is_dir(const mz_value *args, size_t argc) {
    (void)argc;
    return stat_bool("is_dir", args, 1);
}

static mz_value *ex_mkdir(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "mkdir", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_mkdir(path, &err) != 0)
        return fail_from_err("mkdir", &err);
    return ok_map(0);
}

static mz_value *ex_mkdir_all(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "mkdir_all", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_mkdir_all(path, &err) != 0)
        return fail_from_err("mkdir_all", &err);
    return ok_map(0);
}

static mz_value *ex_rmdir(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "rmdir", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_rmdir(path, &err) != 0)
        return fail_from_err("rmdir", &err);
    return ok_map(0);
}

static mz_value *ex_list(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "list", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_namelist names;
    if (mzs_fs_list(path, &names, &err) != 0)
        return fail_from_err("list", &err);
    mz_value *result = ok_map(3);
    mz_value *arr = mz_value_array_new(names.count);
    if (!arr) {
        mzs_namelist_free(&names);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < names.count; i++) {
        mz_value *item = mz_value_string_new(names.items[i]);
        if (!item || !mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mzs_namelist_free(&names);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "entries", arr);
    PUT(result, "count", mz_value_int_new((long long)names.count));
    mzs_namelist_free(&names);
    return result;
}

static mz_value *ex_find(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *root = str_arg(args, 0, "find", &failure);
    if (!root)
        return failure;
    const char *pattern = str_arg(args, 1, "find", &failure);
    if (!pattern)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_search_result res;
    if (mzs_search_names(root, pattern, 0, &res, &err) != 0)
        return fail_from_err("find", &err);
    mz_value *result = search_result_map("find", &res);
    mzs_search_result_free(&res);
    return result;
}

static mz_value *ex_walk(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *root = str_arg(args, 0, "walk", &failure);
    if (!root)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_walk_result walk;
    if (mzs_fs_walk(root, &walk, &err) != 0)
        return fail_from_err("walk", &err);
    mz_value *result = ok_map(3);
    mz_value *arr = mz_value_array_new(walk.count);
    if (!arr) {
        mzs_walk_result_free(&walk);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < walk.count; i++) {
        mz_value *item = mz_value_map_new(3);
        if (!item) {
            mz_value_free(arr);
            mzs_walk_result_free(&walk);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
        mz_value *path_v = mz_value_string_new(walk.items[i].path);
        mz_value *depth_v = mz_value_int_new(walk.items[i].depth);
        mz_value *dir_v = mz_value_bool_new(walk.items[i].is_dir);
        int ok = path_v && depth_v && dir_v &&
                 mz_value_map_set(item, "path", path_v) &&
                 mz_value_map_set(item, "depth", depth_v) &&
                 mz_value_map_set(item, "is_dir", dir_v);
        if (!ok) {
            mz_value_free(path_v);
            mz_value_free(depth_v);
            mz_value_free(dir_v);
            mz_value_free(item);
            mz_value_free(arr);
            mzs_walk_result_free(&walk);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
        if (!mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mzs_walk_result_free(&walk);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "entries", arr);
    PUT(result, "count", mz_value_int_new((long long)walk.count));
    PUT(result, "truncated", mz_value_bool_new(walk.truncated));
    mzs_walk_result_free(&walk);
    return result;
}

static mz_value *ex_stat(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "stat", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_stat_info st;
    if (mzs_fs_stat(path, &st, &err) != 0)
        return fail_from_err("stat", &err);
    char octal[16], symbolic[16];
    perms_render(st.perms, octal, sizeof octal, symbolic, sizeof symbolic);
    mz_value *result = ok_map(12);
    PUT(result, "size", mz_value_int_new(st.size));
    PUT(result, "mtime", mz_value_int_new(st.mtime_ns));
    PUT(result, "mode", mz_value_int_new(st.mode));
    PUT(result, "octal", mz_value_string_new(octal));
    PUT(result, "symbolic", mz_value_string_new(symbolic));
    PUT(result, "is_dir", mz_value_bool_new(st.is_dir));
    PUT(result, "is_file", mz_value_bool_new(st.is_file));
    PUT(result, "is_symlink", mz_value_bool_new(st.is_symlink));
    PUT(result, "nlink", mz_value_int_new(st.nlink));
    PUT(result, "uid", mz_value_int_new(st.uid));
    PUT(result, "gid", mz_value_int_new(st.gid));
    return result;
}

static mz_value *ex_realpath(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "realpath", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char resolved[MZS_PATH_MAX];
    if (mzs_fs_realpath(path, resolved, sizeof resolved, &err) != 0)
        return fail_from_err("realpath", &err);
    mz_value *result = ok_map(2);
    PUT(result, "path", mz_value_string_new(resolved));
    return result;
}

static mz_value *ex_file_size(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "file_size", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_stat_info st;
    if (mzs_fs_stat(path, &st, &err) != 0)
        return fail_from_err("file_size", &err);
    mz_value *result = ok_map(2);
    PUT(result, "size", mz_value_int_new(st.size));
    return result;
}

static mz_value *path_text(const char *who, const mz_value *args,
                           int (*fn)(const char *, char *, size_t)) {
    mz_value *failure;
    const char *path = str_arg(args, 0, who, &failure);
    if (!path)
        return failure;
    char out[MZS_PATH_MAX];
    if (fn(path, out, sizeof out) != 0)
        return fail_args(who, "cannot derive the requested text from the path");
    return str_result(out);
}

static mz_value *ex_extension(const mz_value *args, size_t argc) {
    (void)argc;
    return path_text("extension", args, mzs_path_extension);
}

static mz_value *ex_basename(const mz_value *args, size_t argc) {
    (void)argc;
    return path_text("basename", args, mzs_path_basename);
}

static mz_value *ex_dirname(const mz_value *args, size_t argc) {
    (void)argc;
    return path_text("dirname", args, mzs_path_dirname);
}

/* ------------------------------------------------------------------ */
/* editor exports                                                      */
/* ------------------------------------------------------------------ */

static mz_value *ex_replace(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "replace", &failure);
    if (!path)
        return failure;
    const char *old_text = str_arg(args, 1, "replace", &failure);
    if (!old_text)
        return failure;
    const char *new_text = str_arg(args, 2, "replace", &failure);
    if (!new_text)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    long long count = 0;
    if (mzs_file_replace(path, old_text, new_text, &count, &err) != 0)
        return fail_from_err("replace", &err);
    mz_value *result = ok_map(2);
    PUT(result, "replacements", mz_value_int_new(count));
    return result;
}

static mz_value *ex_insert(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "insert", &failure);
    if (!path)
        return failure;
    long long line;
    if (int_arg(args, 1, "insert", &line, &failure) != 0)
        return failure;
    const char *content = str_arg(args, 2, "insert", &failure);
    if (!content)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_file_insert_line(path, (long)line, content, &err) != 0)
        return fail_from_err("insert", &err);
    return ok_map(0);
}

static mz_value *ex_delete_lines(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "delete_lines", &failure);
    if (!path)
        return failure;
    long long start, end;
    if (int_arg(args, 1, "delete_lines", &start, &failure) != 0)
        return failure;
    if (int_arg(args, 2, "delete_lines", &end, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_file_delete_lines(path, (long)start, (long)end, &err) != 0)
        return fail_from_err("delete_lines", &err);
    return ok_map(0);
}

static mz_value *ex_read_lines(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "read_lines", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_lines lines;
    if (mzs_file_read_lines(path, &lines, &err) != 0)
        return fail_from_err("read_lines", &err);
    mz_value *result = ok_map(3);
    mz_value *arr = mz_value_array_new(lines.count);
    if (!arr) {
        mzs_lines_free(&lines);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < lines.count; i++) {
        mz_value *item = mz_value_string_new(lines.items[i]);
        if (!item || !mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mzs_lines_free(&lines);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "lines", arr);
    PUT(result, "count", mz_value_int_new((long long)lines.count));
    mzs_lines_free(&lines);
    return result;
}

static mz_value *ex_write_lines(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "write_lines", &failure);
    if (!path)
        return failure;
    const mz_value *list = arg_at(args, 1);
    if (!list || list->type != MZ_VALUE_ARRAY)
        return fail_args("write_lines", "lines must be an array of strings");
    mzs_lines lines;
    memset(&lines, 0, sizeof lines);
    for (size_t i = 0; i < list->as.a.count; i++) {
        const mz_value *item = list->as.a.items[i];
        if (!item || item->type != MZ_VALUE_STRING) {
            mzs_lines_free(&lines);
            return fail_args("write_lines", "every line must be a string");
        }
        char **grown =
            realloc(lines.items, (lines.count + 1) * sizeof(char *));
        if (!grown) {
            mzs_lines_free(&lines);
            return mz_value_error_new("mz_shell: out of memory");
        }
        lines.items = grown;
        lines.items[lines.count] = strdup(item->as.s.ptr);
        if (!lines.items[lines.count]) {
            mzs_lines_free(&lines);
            return mz_value_error_new("mz_shell: out of memory");
        }
        lines.count++;
    }
    mzs_err err;
    memset(&err, 0, sizeof err);
    int rc = mzs_file_write_lines(path, &lines, &err);
    mzs_lines_free(&lines);
    if (rc != 0)
        return fail_from_err("write_lines", &err);
    mz_value *result = ok_map(2);
    PUT(result, "count", mz_value_int_new((long long)list->as.a.count));
    return result;
}

static mz_value *ex_replace_line(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "replace_line", &failure);
    if (!path)
        return failure;
    long long line;
    if (int_arg(args, 1, "replace_line", &line, &failure) != 0)
        return failure;
    const char *content = str_arg(args, 2, "replace_line", &failure);
    if (!content)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_file_replace_line(path, (long)line, content, &err) != 0)
        return fail_from_err("replace_line", &err);
    return ok_map(0);
}

static mz_value *ex_append_line(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "append_line", &failure);
    if (!path)
        return failure;
    const char *content = str_arg(args, 1, "append_line", &failure);
    if (!content)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_file_append_line(path, content, &err) != 0)
        return fail_from_err("append_line", &err);
    return ok_map(0);
}

static mz_value *ex_prepend(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "prepend", &failure);
    if (!path)
        return failure;
    const char *content = str_arg(args, 1, "prepend", &failure);
    if (!content)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_file_prepend(path, content, &err) != 0)
        return fail_from_err("prepend", &err);
    return ok_map(0);
}

static mz_value *ex_truncate(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "truncate", &failure);
    if (!path)
        return failure;
    long long size;
    if (int_arg(args, 1, "truncate", &size, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_truncate(path, size, &err) != 0)
        return fail_from_err("truncate", &err);
    return ok_map(0);
}

static mz_value *ex_patch(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "patch", &failure);
    if (!path)
        return failure;
    const mz_value *list = arg_at(args, 1);
    if (!list || list->type != MZ_VALUE_ARRAY)
        return fail_args("patch", "changes must be an array of change maps");
    mzs_patch_op *ops = calloc(list->as.a.count + 1, sizeof(mzs_patch_op));
    if (!ops)
        return mz_value_error_new("mz_shell: out of memory");
    for (size_t i = 0; i < list->as.a.count; i++) {
        const mz_value *item = list->as.a.items[i];
        if (!item || item->type != MZ_VALUE_MAP) {
            free(ops);
            return fail_args("patch", "every change must be a map");
        }
        const mz_value *line = map_get(item, "line");
        const mz_value *action = map_get(item, "action");
        const mz_value *content = map_get(item, "content");
        if (!line || line->type != MZ_VALUE_INT || !action ||
            action->type != MZ_VALUE_STRING) {
            free(ops);
            return fail_args("patch",
                             "change maps need 'line' (int) and 'action' "
                             "(\"replace\"|\"insert\"|\"delete\")");
        }
        mzs_patch_op *op = &ops[i];
        op->line = (long)line->as.i;
        const char *act = action->as.s.ptr;
        if (strcmp(act, "replace") == 0)
            op->action = MZS_PATCH_REPLACE;
        else if (strcmp(act, "insert") == 0)
            op->action = MZS_PATCH_INSERT;
        else if (strcmp(act, "delete") == 0)
            op->action = MZS_PATCH_DELETE;
        else {
            free(ops);
            return fail_args("patch",
                             "action must be \"replace\", \"insert\" or "
                             "\"delete\"");
        }
        if (op->action != MZS_PATCH_DELETE) {
            if (!content || content->type != MZ_VALUE_STRING) {
                free(ops);
                return fail_args("patch",
                                 "replace/insert changes need string "
                                 "'content'");
            }
            op->content = content->as.s.ptr;
        }
    }
    mzs_err err;
    memset(&err, 0, sizeof err);
    int rc = mzs_file_patch(path, ops, list->as.a.count, &err);
    free(ops);
    if (rc != 0)
        return fail_from_err("patch", &err);
    mz_value *result = ok_map(2);
    PUT(result, "applied", mz_value_int_new((long long)list->as.a.count));
    return result;
}

static mz_value *ex_diff(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path_a = str_arg(args, 0, "diff", &failure);
    if (!path_a)
        return failure;
    const char *path_b = str_arg(args, 1, "diff", &failure);
    if (!path_b)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_diff_result diff;
    if (mzs_diff_files(path_a, path_b, &diff, &err) != 0)
        return fail_from_err("diff", &err);
    mz_value *result = ok_map(6);
    mz_value *hunks = mz_value_array_new(diff.hunk_count);
    if (!hunks) {
        mzs_diff_result_free(&diff);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < diff.hunk_count; i++) {
        mz_value *item = mz_value_map_new(4);
        mz_value *as_ = mz_value_int_new(diff.hunks[i].a_start);
        mz_value *ae = mz_value_int_new(diff.hunks[i].a_end);
        mz_value *bs = mz_value_int_new(diff.hunks[i].b_start);
        mz_value *be = mz_value_int_new(diff.hunks[i].b_end);
        int ok = item && as_ && ae && bs && be &&
                 mz_value_map_set(item, "a_start", as_) &&
                 mz_value_map_set(item, "a_end", ae) &&
                 mz_value_map_set(item, "b_start", bs) &&
                 mz_value_map_set(item, "b_end", be);
        if (!ok) {
            mz_value_free(item);
            mz_value_free(as_);
            mz_value_free(ae);
            mz_value_free(bs);
            mz_value_free(be);
            mz_value_free(hunks);
            mzs_diff_result_free(&diff);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
        if (!mz_value_array_push(hunks, item)) {
            mz_value_free(item);
            mz_value_free(hunks);
            mzs_diff_result_free(&diff);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "added", mz_value_int_new(diff.added));
    PUT(result, "removed", mz_value_int_new(diff.removed));
    PUT(result, "same", mz_value_bool_new(diff.added == 0 && diff.removed == 0));
    PUT(result, "hunks", hunks);
    PUT(result, "approx", mz_value_bool_new(diff.approx));
    mzs_diff_result_free(&diff);
    return result;
}

static mz_value *ex_backup(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "backup", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char target[MZS_PATH_MAX];
    if (mzs_file_backup(path, target, sizeof target, &err) != 0)
        return fail_from_err("backup", &err);
    mz_value *result = ok_map(2);
    PUT(result, "backup", mz_value_string_new(target));
    return result;
}

static mz_value *ex_restore(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "restore", &failure);
    if (!path)
        return failure;
    const char *backup = str_arg(args, 1, "restore", &failure);
    if (!backup)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_file_restore(path, backup, &err) != 0)
        return fail_from_err("restore", &err);
    return ok_map(0);
}

/* ------------------------------------------------------------------ */
/* directory exports                                                   */
/* ------------------------------------------------------------------ */

static mz_value *ex_pwd(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    char buf[MZS_PATH_MAX];
    if (!getcwd(buf, sizeof buf))
        return str_result("");
    return str_result(buf);
}

static mz_value *ex_chdir(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "chdir", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (!mzs_policy_allows(MZS_OP_MODIFY, &err))
        return fail_from_err("chdir", &err);
    if (chdir(path) != 0) {
        mzs_err_errno(&err, errno);
        mzs_err_detail(&err, "%s", path);
        return fail_from_err("chdir", &err);
    }
    return ok_map(0);
}

static mz_value *ex_home(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    const char *home = getenv("HOME");
    if (home)
        return str_result(home);
    struct passwd pw, *result = NULL;
    char buf[2048];
    if (getpwuid_r(geteuid(), &pw, buf, sizeof buf, &result) == 0 && result)
        return str_result(result->pw_dir);
    return str_result("");
}

static mz_value *ex_temp_dir(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char buf[MZS_PATH_MAX];
    if (mzs_fs_temp_dir(buf, sizeof buf, &err) != 0)
        return fail_from_err("temp_dir", &err);
    return str_result(buf);
}

static mz_value *ex_list_dirs(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "list_dirs", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_namelist names;
    if (mzs_fs_list_dirs(path, &names, &err) != 0)
        return fail_from_err("list_dirs", &err);
    mz_value *result = ok_map(3);
    mz_value *arr = mz_value_array_new(names.count);
    if (!arr) {
        mzs_namelist_free(&names);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < names.count; i++) {
        mz_value *item = mz_value_string_new(names.items[i]);
        if (!item || !mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mzs_namelist_free(&names);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "dirs", arr);
    PUT(result, "count", mz_value_int_new((long long)names.count));
    mzs_namelist_free(&names);
    return result;
}

static mz_value *ex_tree(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *root = str_arg(args, 0, "tree", &failure);
    if (!root)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_walk_result walk;
    if (mzs_fs_walk(root, &walk, &err) != 0)
        return fail_from_err("tree", &err);
    /* render an ASCII tree with box-drawing connectors */
    size_t cap = 64;
    for (size_t i = 0; i < walk.count; i++)
        cap += strlen(walk.items[i].path) * 2 + walk.items[i].depth * 8 + 32;
    char *buf = malloc(cap);
    if (!buf) {
        mzs_walk_result_free(&walk);
        return mz_value_error_new("mz_shell: out of memory");
    }
    size_t w = 0;
    w += (size_t)snprintf(buf + w, cap - w, "%s\n", root);
    size_t *last_at_depth = calloc(MZS_WALK_MAX_DEPTH + 2, sizeof(size_t));
    for (size_t i = 0; i < walk.count; i++) {
        long depth = walk.items[i].depth;
        int is_last = (i + 1 >= walk.count) ||
                      walk.items[i + 1].depth < depth;
        for (long d = 1; d < depth; d++)
            w += (size_t)snprintf(buf + w, cap - w,
                                  last_at_depth[d] ? "    " : "│   ");
        w += (size_t)snprintf(buf + w, cap - w, "%s%s\n",
                              is_last ? "└── " : "├── ",
                              walk.items[i].path);
        last_at_depth[depth] = (size_t)is_last;
    }
    free(last_at_depth);
    mz_value *result = ok_map(4);
    mz_value *tree_v = mz_value_string_new(buf);
    free(buf);
    if (!tree_v) {
        mzs_walk_result_free(&walk);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    PUT(result, "tree", tree_v);
    PUT(result, "count", mz_value_int_new((long long)walk.count));
    PUT(result, "truncated", mz_value_bool_new(walk.truncated));
    mzs_walk_result_free(&walk);
    return result;
}

static mz_value *disk_usage_map(const char *who, const char *path) {
    mzs_err err;
    memset(&err, 0, sizeof err);
    long long total, used, available;
    if (mzs_fs_disk_usage(path, &total, &used, &available, &err) != 0)
        return fail_from_err(who, &err);
    mz_value *result = ok_map(5);
    PUT(result, "path", mz_value_string_new(path));
    PUT(result, "total", mz_value_int_new(total));
    PUT(result, "used", mz_value_int_new(used));
    PUT(result, "available", mz_value_int_new(available));
    return result;
}

static mz_value *ex_disk_usage(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "disk_usage", &failure);
    if (!path)
        return failure;
    return disk_usage_map("disk_usage", path);
}

static mz_value *ex_create_temp_file(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char buf[MZS_PATH_MAX];
    if (mzs_fs_create_temp_file(buf, sizeof buf, &err) != 0)
        return fail_from_err("create_temp_file", &err);
    mz_value *result = ok_map(2);
    PUT(result, "path", mz_value_string_new(buf));
    return result;
}

static mz_value *ex_create_temp_dir(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char buf[MZS_PATH_MAX];
    if (mzs_fs_create_temp_dir(buf, sizeof buf, &err) != 0)
        return fail_from_err("create_temp_dir", &err);
    mz_value *result = ok_map(2);
    PUT(result, "path", mz_value_string_new(buf));
    return result;
}

/* ------------------------------------------------------------------ */
/* environment exports                                                 */
/* ------------------------------------------------------------------ */

static mz_value *ex_env(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *name = str_arg(args, 0, "env", &failure);
    if (!name)
        return failure;
    char *value = mzs_env_get(name, NULL);
    if (!value) {
        mzs_err err;
        mzs_err_set(&err, MZS_E_RESOURCE, "'%s' is not set", name);
        mzs_err_hint(&err,
                     "missing environment variables are reported, not "
                     "invented; set a default in Mozhi with value checks");
        return fail_from_err("env", &err);
    }
    mz_value *result = ok_map(2);
    PUT(result, "value", mz_value_string_new(value));
    free(value);
    return result;
}

static mz_value *ex_env_all(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mz_value *vars = mz_value_map_new(32);
    if (!vars)
        return mz_value_error_new("mz_shell: out of memory");
    size_t count = 0;
    for (size_t i = 0;; i++) {
        char *entry = mzs_env_next(i);
        if (!entry)
            break;
        const char *eq = strchr(entry, '=');
        if (!eq)
            continue;
        char name[512];
        size_t n = (size_t)(eq - entry);
        if (n >= sizeof name)
            continue;
        memcpy(name, entry, n);
        name[n] = '\0';
        mz_value *value = mz_value_string_new(eq + 1);
        if (!value || !mz_value_map_set(vars, name, value)) {
            mz_value_free(value);
            mz_value_free(vars);
            return mz_value_error_new("mz_shell: out of memory");
        }
        count++;
    }
    mz_value *result = ok_map(3);
    PUT(result, "vars", vars);
    PUT(result, "count", mz_value_int_new((long long)count));
    return result;
}

static mz_value *ex_env_set(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *name = str_arg(args, 0, "env_set", &failure);
    if (!name)
        return failure;
    const char *value = "";
    const mz_value *v = arg_at(args, 1);
    if (v && v->type != MZ_VALUE_NULL) {
        if (v->type != MZ_VALUE_STRING)
            return fail_args("env_set", "value must be a string");
        value = v->as.s.ptr;
    }
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_env_set(name, value, &err) != 0)
        return fail_from_err("env_set", &err);
    return ok_map(0);
}

static mz_value *ex_env_remove(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *name = str_arg(args, 0, "env_remove", &failure);
    if (!name)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_env_remove(name, &err) != 0)
        return fail_from_err("env_remove", &err);
    return ok_map(0);
}

static mz_value *ex_path(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    const char *path = getenv("PATH");
    return str_result(path ? path : "");
}

/* simple string system info helpers --------------------------------- */

static mz_value *sys_string(const char *who,
                            int (*fn)(char *, size_t, mzs_err *)) {
    mzs_err err;
    memset(&err, 0, sizeof err);
    char buf[256];
    if (fn(buf, sizeof buf, &err) != 0)
        return fail_from_err(who, &err);
    return str_result(buf);
}

static mz_value *ex_hostname(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("hostname", mzs_sys_hostname);
}

static mz_value *ex_username(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("username", mzs_sys_username);
}

static mz_value *ex_platform(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("platform", mzs_sys_platform);
}

static mz_value *ex_arch(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("arch", mzs_sys_arch);
}

static mz_value *ex_architecture(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("architecture", mzs_sys_arch);
}

static mz_value *ex_kernel(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("kernel", mzs_sys_kernel);
}

static mz_value *ex_os_release(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return sys_string("os_release", mzs_os_release);
}

static mz_value *ex_os_info(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char pretty[256], kernel[128], arch[64];
    if (mzs_os_release(pretty, sizeof pretty, &err) != 0)
        return fail_from_err("os_info", &err);
    mzs_sys_kernel(kernel, sizeof kernel, NULL);
    mzs_sys_arch(arch, sizeof arch, NULL);
    mz_value *result = ok_map(4);
    PUT(result, "pretty", mz_value_string_new(pretty));
    PUT(result, "kernel", mz_value_string_new(kernel));
    PUT(result, "arch", mz_value_string_new(arch));
    return result;
}

/* ------------------------------------------------------------------ */
/* process exports                                                     */
/* ------------------------------------------------------------------ */

static mz_value *ex_spawn(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *program = str_arg(args, 0, "spawn", &failure);
    if (!program)
        return failure;
    const mz_value *list = arg_at(args, 1);
    if (!list || (list->type != MZ_VALUE_ARRAY && list->type != MZ_VALUE_NULL))
        return fail_args("spawn", "arguments must be an array of strings");
    size_t count = list->type == MZ_VALUE_ARRAY ? list->as.a.count : 0;
    /* argv[0] is the program itself, then the caller's arguments */
    const char **argv = calloc(count + 2, sizeof(char *));
    if (!argv)
        return mz_value_error_new("mz_shell: out of memory");
    argv[0] = program;
    for (size_t i = 0; i < count; i++) {
        const mz_value *item = list->as.a.items[i];
        if (!item || item->type != MZ_VALUE_STRING) {
            free(argv);
            return fail_args("spawn", "every argument must be a string");
        }
        argv[i + 1] = item->as.s.ptr;
    }
    argv[count + 1] = NULL;
    mzs_err err;
    memset(&err, 0, sizeof err);
    long pid = mzs_proc_spawn(program, argv, &err);
    free(argv);
    if (pid < 0)
        return fail_from_err("spawn", &err);
    mz_value *result = ok_map(2);
    PUT(result, "pid", mz_value_int_new(pid));
    return result;
}

static mz_value *ex_process_exists(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "process_exists", &pid, &failure) != 0)
        return failure;
    return mz_value_bool_new(mzs_proc_exists((long)pid));
}

static mz_value *ex_terminate(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "terminate", &pid, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_proc_terminate((long)pid, &err) != 0)
        return fail_from_err("terminate", &err);
    return ok_map(0);
}

static mz_value *ex_kill(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "kill", &pid, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_proc_kill((long)pid, &err) != 0)
        return fail_from_err("kill", &err);
    return ok_map(0);
}

static mz_value *proc_state_map(const mzs_proc_state *st, int blocking) {
    mz_value *result = ok_map(7);
    if (!result || result->type == MZ_VALUE_ERROR)
        return result;
    PUT(result, "pid", mz_value_int_new(st->pid));
    if (blocking)
        PUT(result, "exited", mz_value_bool_new(st->exited));
    else
        PUT(result, "running", mz_value_bool_new(!st->exited));
    if (st->exited) {
        if (st->signaled) {
            PUT(result, "signaled", mz_value_bool_new(1));
            PUT(result, "signal", mz_value_int_new(st->signal));
            PUT(result, "exit_code", mz_value_null_new());
        } else {
            PUT(result, "exit_code", mz_value_int_new(st->exit_code));
            PUT(result, "success",
                mz_value_bool_new(st->exit_code == 0));
        }
    } else {
        PUT(result, "exit_code", mz_value_null_new());
    }
    return result;
}

static mz_value *ex_wait(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "wait", &pid, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_proc_state st;
    if (mzs_proc_wait((long)pid, &st, &err) != 0)
        return fail_from_err("wait", &err);
    return proc_state_map(&st, 1);
}

static mz_value *ex_poll(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "poll", &pid, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_proc_state st;
    if (mzs_proc_poll((long)pid, &st, &err) != 0)
        return fail_from_err("poll", &err);
    return proc_state_map(&st, 0);
}

static mz_value *ex_process_output(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "process_output", &pid, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *output;
    size_t len;
    if (mzs_proc_output((long)pid, &output, &len, &err) != 0)
        return fail_from_err("process_output", &err);
    mz_value *result = ok_map(3);
    mz_value *text = mz_value_string_len_new(output, len);
    free(output);
    if (!text) {
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    PUT(result, "output", text);
    PUT(result, "bytes", mz_value_int_new((long long)len));
    return result;
}

static mz_value *ex_process_count(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    long count;
    if (mzs_proc_count(&count, &err) != 0)
        return fail_from_err("process_count", &err);
    mz_value *result = ok_map(2);
    PUT(result, "count", mz_value_int_new(count));
    return result;
}

static mz_value *ex_process_info(const mz_value *args, size_t argc) {
    (void)argc;
    long long pid;
    mz_value *failure;
    if (int_arg(args, 0, "process_info", &pid, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_proc_info info;
    if (mzs_proc_get((long)pid, &info, &err) != 0)
        return fail_from_err("process_info", &err);
    mz_value *result = ok_map(7);
    PUT(result, "pid", mz_value_int_new(info.pid));
    PUT(result, "name", mz_value_string_new(info.name));
    PUT(result, "state", mz_value_string_new(info.state));
    PUT(result, "ppid", mz_value_int_new(info.ppid));
    PUT(result, "threads", mz_value_int_new(info.threads));
    PUT(result, "cmdline",
        mz_value_string_new(info.cmdline ? info.cmdline : info.name));
    mzs_proc_info_free(&info);
    return result;
}

static mz_value *ex_process_list(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_proc_list list;
    if (mzs_proc_list_all(&list, &err) != 0)
        return fail_from_err("process_list", &err);
    mz_value *result = ok_map(4);
    mz_value *arr = mz_value_array_new(list.count);
    if (!arr) {
        mzs_proc_list_free(&list);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < list.count; i++) {
        mz_value *item = mz_value_map_new(2);
        mz_value *pid_v = mz_value_int_new(list.items[i].pid);
        mz_value *name_v = mz_value_string_new(list.items[i].name);
        int ok = item && pid_v && name_v &&
                 mz_value_map_set(item, "pid", pid_v) &&
                 mz_value_map_set(item, "name", name_v);
        if (!ok) {
            mz_value_free(item);
            mz_value_free(pid_v);
            mz_value_free(name_v);
            mz_value_free(arr);
            mzs_proc_list_free(&list);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
        if (!mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mzs_proc_list_free(&list);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "processes", arr);
    PUT(result, "count", mz_value_int_new((long long)list.count));
    PUT(result, "truncated", mz_value_bool_new(list.truncated));
    mzs_proc_list_free(&list);
    return result;
}

/* ------------------------------------------------------------------ */
/* watcher exports                                                     */
/* ------------------------------------------------------------------ */

static mz_value *watch_common(const char *who, const mz_value *args,
                              int recursive, int file_only) {
    mz_value *failure;
    const char *path = str_arg(args, 0, who, &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    long id = mzs_watch_add(path, recursive, file_only, &err);
    if (id < 0)
        return fail_from_err(who, &err);
    mz_value *result = ok_map(2);
    PUT(result, "id", mz_value_int_new(id));
    return result;
}

static mz_value *ex_watch(const mz_value *args, size_t argc) {
    (void)argc;
    return watch_common("watch", args, 1, 0);
}

static mz_value *ex_watch_dir(const mz_value *args, size_t argc) {
    (void)argc;
    return watch_common("watch_dir", args, 0, 0);
}

static mz_value *ex_watch_file(const mz_value *args, size_t argc) {
    (void)argc;
    return watch_common("watch_file", args, 0, 1);
}

static mz_value *ex_poll_watches(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_watch_events events;
    if (mzs_watch_poll(&events, &err) != 0)
        return fail_from_err("poll_watches", &err);
    mz_value *result = ok_map(3);
    mz_value *arr = mz_value_array_new(events.count);
    if (!arr) {
        mzs_watch_events_free(&events);
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < events.count; i++) {
        mz_value *item = mz_value_map_new(4);
        mz_value *id_v = mz_value_int_new(events.items[i].id);
        mz_value *ev_v = mz_value_string_new(events.items[i].event);
        mz_value *path_v = mz_value_string_new(events.items[i].path);
        mz_value *ts_v = mz_value_int_new(events.items[i].ts_ms);
        int ok = item && id_v && ev_v && path_v && ts_v &&
                 mz_value_map_set(item, "id", id_v) &&
                 mz_value_map_set(item, "event", ev_v) &&
                 mz_value_map_set(item, "path", path_v) &&
                 mz_value_map_set(item, "timestamp", ts_v);
        if (!ok) {
            mz_value_free(item);
            mz_value_free(id_v);
            mz_value_free(ev_v);
            mz_value_free(path_v);
            mz_value_free(ts_v);
            mz_value_free(arr);
            mzs_watch_events_free(&events);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
        if (!mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mzs_watch_events_free(&events);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "events", arr);
    PUT(result, "count", mz_value_int_new((long long)events.count));
    PUT(result, "overflow", mz_value_bool_new(events.overflow));
    mzs_watch_events_free(&events);
    return result;
}

static mz_value *ex_unwatch(const mz_value *args, size_t argc) {
    (void)argc;
    long long id;
    mz_value *failure;
    if (int_arg(args, 0, "unwatch", &id, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_watch_remove((long)id, &err) != 0)
        return fail_from_err("unwatch", &err);
    return ok_map(0);
}

/* ------------------------------------------------------------------ */
/* search exports                                                      */
/* ------------------------------------------------------------------ */

static mz_value *search_result_map(const char *who,
                                   const mzs_search_result *res) {
    (void)who;
    mz_value *result = ok_map(7);
    if (!result || result->type == MZ_VALUE_ERROR)
        return result;
    mz_value *arr = mz_value_array_new(res->count);
    if (!arr) {
        mz_value_free(result);
        return mz_value_error_new("mz_shell: out of memory");
    }
    for (size_t i = 0; i < res->count; i++) {
        mz_value *item = mz_value_map_new(3);
        mz_value *file_v = mz_value_string_new(res->items[i].file);
        mz_value *line_v = mz_value_int_new(res->items[i].line);
        mz_value *text_v = res->items[i].text
                               ? mz_value_string_new(res->items[i].text)
                               : mz_value_null_new();
        int ok = item && file_v && line_v && text_v &&
                 mz_value_map_set(item, "file", file_v) &&
                 mz_value_map_set(item, "line", line_v) &&
                 mz_value_map_set(item, "text", text_v);
        if (!ok) {
            mz_value_free(item);
            mz_value_free(file_v);
            mz_value_free(line_v);
            mz_value_free(text_v);
            mz_value_free(arr);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
        if (!mz_value_array_push(arr, item)) {
            mz_value_free(item);
            mz_value_free(arr);
            mz_value_free(result);
            return mz_value_error_new("mz_shell: out of memory");
        }
    }
    PUT(result, "matches", arr);
    PUT(result, "count", mz_value_int_new((long long)res->count));
    PUT(result, "total", mz_value_int_new((long long)res->total));
    PUT(result, "files_visited", mz_value_int_new((long long)res->files_visited));
    PUT(result, "skipped_binaries",
        mz_value_int_new((long long)res->skipped_binaries));
    PUT(result, "truncated", mz_value_bool_new(res->truncated));
    return result;
}

static mz_value *grep_common(const char *who, const mz_value *args,
                             int regex, int count_only) {
    mz_value *failure;
    const char *root = str_arg(args, 0, who, &failure);
    if (!root)
        return failure;
    const char *pattern = str_arg(args, 1, who, &failure);
    if (!pattern)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_search_result res;
    int rc = regex ? mzs_search_regex(root, pattern, count_only, &res, &err)
                   : mzs_search_text(root, pattern, count_only, &res, &err);
    if (rc != 0)
        return fail_from_err(who, &err);
    mz_value *result;
    if (count_only) {
        result = ok_map(2);
        if (result && result->type != MZ_VALUE_ERROR)
            PUT(result, "count", mz_value_int_new((long long)res.total));
    } else {
        result = search_result_map(who, &res);
    }
    mzs_search_result_free(&res);
    return result;
}

static mz_value *ex_grep(const mz_value *args, size_t argc) {
    (void)argc;
    return grep_common("grep", args, 0, 0);
}

static mz_value *ex_search(const mz_value *args, size_t argc) {
    (void)argc;
    return grep_common("search", args, 0, 0);
}

static mz_value *ex_search_regex(const mz_value *args, size_t argc) {
    (void)argc;
    return grep_common("search_regex", args, 1, 0);
}

static mz_value *ex_count_matches(const mz_value *args, size_t argc) {
    (void)argc;
    return grep_common("count_matches", args, 0, 1);
}

static mz_value *ex_search_files(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *root = str_arg(args, 0, "search_files", &failure);
    if (!root)
        return failure;
    const char *query = str_arg(args, 1, "search_files", &failure);
    if (!query)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_search_result res;
    if (mzs_search_names(root, query, 1, &res, &err) != 0)
        return fail_from_err("search_files", &err);
    mz_value *result = search_result_map("search_files", &res);
    mzs_search_result_free(&res);
    return result;
}

/* ------------------------------------------------------------------ */
/* permission exports                                                  */
/* ------------------------------------------------------------------ */

static mz_value *ex_permissions(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "permissions", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_stat_info st;
    if (mzs_fs_stat(path, &st, &err) != 0)
        return fail_from_err("permissions", &err);
    char octal[16], symbolic[16];
    perms_render(st.perms, octal, sizeof octal, symbolic, sizeof symbolic);
    mz_value *result = ok_map(3);
    PUT(result, "octal", mz_value_string_new(octal));
    PUT(result, "symbolic", mz_value_string_new(symbolic));
    PUT(result, "is_dir", mz_value_bool_new(st.is_dir));
    return result;
}

/* mode: decimal digits of an octal permission (755 -> 0755) */
static int mode_from_int(long long value, long *mode, mzs_err *err) {
    if (value < 0 || value > 7777) {
        mzs_err_set(err, MZS_E_ARGS,
                    "mode %lld is not an octal permission like 755 or 644",
                    value);
        mzs_err_hint(err, "chmod(755) sets rwxr-xr-x; digits must be 0-7");
        return -1;
    }
    /* treat the decimal digits as octal digits, left to right */
    char digits[16];
    snprintf(digits, sizeof digits, "%lld", value);
    long parsed = 0;
    for (const char *p = digits; *p; p++) {
        if (*p < '0' || *p > '7') {
            mzs_err_set(err, MZS_E_ARGS,
                        "mode %lld contains a digit above 7", value);
            return -1;
        }
        parsed = parsed * 8 + (*p - '0');
    }
    *mode = parsed;
    return 0;
}

static mz_value *ex_chmod(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "chmod", &failure);
    if (!path)
        return failure;
    long long mode_in;
    if (int_arg(args, 1, "chmod", &mode_in, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    long mode;
    if (mode_from_int(mode_in, &mode, &err) != 0)
        return fail_from_err("chmod", &err);
    if (mzs_fs_chmod(path, mode, &err) != 0)
        return fail_from_err("chmod", &err);
    return ok_map(0);
}

static mz_value *access_bool(const mz_value *args, const char *who, int mode) {
    (void)who;
    const mz_value *v = arg_at(args, 0);
    if (!v || v->type != MZ_VALUE_STRING)
        return fail_args("access", "a string path is required");
    return mz_value_bool_new(access(v->as.s.ptr, mode) == 0);
}

static mz_value *ex_is_readable(const mz_value *args, size_t argc) {
    (void)argc;
    return access_bool(args, "is_readable", R_OK);
}

static mz_value *ex_is_writable(const mz_value *args, size_t argc) {
    (void)argc;
    return access_bool(args, "is_writable", W_OK);
}

static mz_value *ex_is_executable(const mz_value *args, size_t argc) {
    (void)argc;
    return access_bool(args, "is_executable", X_OK);
}

static mz_value *ex_owner(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *path = str_arg(args, 0, "owner", &failure);
    if (!path)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    mzs_stat_info st;
    if (mzs_fs_stat(path, &st, &err) != 0)
        return fail_from_err("owner", &err);
    char user[256] = "", group[256] = "";
    {
        struct passwd pw, *p = NULL;
        char buf[2048];
        if (getpwuid_r((uid_t)st.uid, &pw, buf, sizeof buf, &p) == 0 && p)
            snprintf(user, sizeof user, "%s", p->pw_name);
        else
            snprintf(user, sizeof user, "%lld", st.uid);
    }
    {
        struct group gr, *g = NULL;
        char buf[2048];
        if (getgrgid_r((gid_t)st.gid, &gr, buf, sizeof buf, &g) == 0 && g)
            snprintf(group, sizeof group, "%s", g->gr_name);
        else
            snprintf(group, sizeof group, "%lld", st.gid);
    }
    mz_value *result = ok_map(5);
    PUT(result, "uid", mz_value_int_new(st.uid));
    PUT(result, "gid", mz_value_int_new(st.gid));
    PUT(result, "user", mz_value_string_new(user));
    PUT(result, "group", mz_value_string_new(group));
    return result;
}

/* ------------------------------------------------------------------ */
/* terminal exports                                                    */
/* ------------------------------------------------------------------ */

static mz_value *ex_color(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *text = str_arg(args, 0, "color", &failure);
    if (!text)
        return failure;
    const char *color = str_arg(args, 1, "color", &failure);
    if (!color)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *out;
    if (mzs_term_color(text, color, &out, &err) != 0)
        return fail_from_err("color", &err);
    mz_value *v = str_result(out);
    free(out);
    return v;
}

static mz_value *ex_clear(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    char *out;
    if (mzs_term_clear(&out) != 0)
        return mz_value_error_new("mz_shell: out of memory");
    mz_value *v = str_result(out);
    free(out);
    return v;
}

static mz_value *ex_cursor(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *action = str_arg(args, 0, "cursor", &failure);
    if (!action)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *out;
    if (mzs_term_cursor(action, &out, &err) != 0)
        return fail_from_err("cursor", &err);
    mz_value *v = str_result(out);
    free(out);
    return v;
}

static mz_value *ex_progress(const mz_value *args, size_t argc) {
    mz_value *failure;
    long long value;
    if (int_arg(args, 0, "progress", &value, &failure) != 0)
        return failure;
    long long width = 0;
    if (argc > 1 && int_arg(args, 1, "progress", &width, &failure) != 0)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *out;
    if (mzs_term_progress((long)value, (long)width, &out, &err) != 0)
        return fail_from_err("progress", &err);
    mz_value *v = str_result(out);
    free(out);
    return v;
}

static mz_value *ex_box(const mz_value *args, size_t argc) {
    (void)argc;
    mz_value *failure;
    const char *content = str_arg(args, 0, "box", &failure);
    if (!content)
        return failure;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char *out;
    if (mzs_term_box(content, &out, &err) != 0)
        return fail_from_err("box", &err);
    mz_value *v = str_result(out);
    free(out);
    return v;
}

/* Normalizes table data (array of arrays or array of maps) into cells. */
static mz_value *ex_table(const mz_value *args, size_t argc) {
    (void)argc;
    const mz_value *data = arg_at(args, 0);
    if (!data || data->type != MZ_VALUE_ARRAY || data->as.a.count == 0)
        return fail_args("table", "data must be a non-empty array of rows");
    size_t nrows = data->as.a.count;
    /* decide the shape from the first row */
    const mz_value *first = data->as.a.items[0];
    if (!first)
        return fail_args("table", "row 1 is missing");
    if (first->type == MZ_VALUE_MAP) {
        /* header = first row's keys, cells = every row's values */
        size_t ncols = first->as.m.count;
        char ***cells = calloc(nrows + 1, sizeof(char **));
        size_t *widths = calloc(ncols, sizeof(size_t));
        if (!cells || !widths) {
            free(cells);
            free(widths);
            return mz_value_error_new("mz_shell: out of memory");
        }
        for (size_t c = 0; c < ncols; c++)
            widths[c] = first->as.m.keys[c]
                            ? strlen(first->as.m.keys[c])
                            : 0;
        for (size_t r = 0; r <= nrows; r++) {
            cells[r] = calloc(ncols, sizeof(char *));
            if (!cells[r])
                goto table_oom;
        }
        for (size_t c = 0; c < ncols; c++) {
            cells[0][c] = strdup(first->as.m.keys[c]);
            if (!cells[0][c])
                goto table_oom;
        }
        for (size_t r = 1; r <= nrows; r++) {
            const mz_value *row = data->as.a.items[r - 1];
            if (!row || row->type != MZ_VALUE_MAP) {
                goto table_bad_row;
            }
            for (size_t c = 0; c < ncols; c++) {
                const mz_value *cell = map_get(row, first->as.m.keys[c]);
                char buf[64];
                const char *text;
                if (!cell || cell->type == MZ_VALUE_NULL)
                    text = "";
                else if (cell->type == MZ_VALUE_STRING)
                    text = cell->as.s.ptr;
                else if (cell->type == MZ_VALUE_INT) {
                    snprintf(buf, sizeof buf, "%lld", cell->as.i);
                    text = buf;
                } else if (cell->type == MZ_VALUE_BOOL) {
                    text = cell->as.b ? "true" : "false";
                } else if (cell->type == MZ_VALUE_FLOAT) {
                    snprintf(buf, sizeof buf, "%g", cell->as.f);
                    text = buf;
                } else
                    text = "[object]";
                cells[r][c] = strdup(text);
                if (!cells[r][c])
                    goto table_oom;
                size_t len = strlen(cells[r][c]);
                if (len > widths[c])
                    widths[c] = len;
            }
        }
        {
            mzs_err err;
            memset(&err, 0, sizeof err);
            char *out;
            int rc = mzs_term_table((char *const *const *)cells, widths,
                                    nrows + 1, ncols, &out, &err);
            for (size_t r = 0; r <= nrows; r++) {
                for (size_t c = 0; c < ncols; c++)
                    free(cells[r][c]);
                free(cells[r]);
            }
            free(cells);
            free(widths);
            if (rc != 0)
                return fail_from_err("table", &err);
            mz_value *v = str_result(out);
            free(out);
            return v;
        }
    table_oom:
        for (size_t r = 0; cells && cells[r] && r <= nrows; r++) {
            for (size_t c = 0; c < ncols; c++)
                free(cells[r][c]);
            free(cells[r]);
        }
        free(cells);
        free(widths);
        return mz_value_error_new("mz_shell: out of memory");
    table_bad_row:
        for (size_t r = 0; cells && cells[r] && r <= nrows; r++) {
            for (size_t c = 0; c < ncols; c++)
                free(cells[r][c]);
            free(cells[r]);
        }
        free(cells);
        free(widths);
        return fail_args("table", "every row must be a map");
    }
    if (first->type == MZ_VALUE_ARRAY) {
        /* plain rows, no header */
        size_t ncols = first->as.a.count;
        char ***cells = calloc(nrows, sizeof(char **));
        size_t *widths = calloc(ncols, sizeof(size_t));
        if (!cells || !widths) {
            free(cells);
            free(widths);
            return mz_value_error_new("mz_shell: out of memory");
        }
        for (size_t r = 0; r < nrows; r++) {
            const mz_value *row = data->as.a.items[r];
            if (!row || row->type != MZ_VALUE_ARRAY ||
                row->as.a.count != ncols)
                goto table_bad_shape;
            cells[r] = calloc(ncols, sizeof(char *));
            if (!cells[r])
                goto table_oom2;
            for (size_t c = 0; c < ncols; c++) {
                const mz_value *cell = row->as.a.items[c];
                char buf[64];
                const char *text;
                if (!cell || cell->type == MZ_VALUE_NULL)
                    text = "";
                else if (cell->type == MZ_VALUE_STRING)
                    text = cell->as.s.ptr;
                else if (cell->type == MZ_VALUE_INT) {
                    snprintf(buf, sizeof buf, "%lld", cell->as.i);
                    text = buf;
                } else if (cell->type == MZ_VALUE_BOOL) {
                    text = cell->as.b ? "true" : "false";
                } else
                    text = "[object]";
                cells[r][c] = strdup(text);
                if (!cells[r][c])
                    goto table_oom2;
                size_t len = strlen(cells[r][c]);
                if (len > widths[c])
                    widths[c] = len;
            }
        }
        {
            mzs_err err;
            memset(&err, 0, sizeof err);
            char *out;
            int rc = mzs_term_table((char *const *const *)cells, widths,
                                    nrows, ncols, &out, &err);
            for (size_t r = 0; r < nrows; r++) {
                for (size_t c = 0; c < ncols; c++)
                    free(cells[r][c]);
                free(cells[r]);
            }
            free(cells);
            free(widths);
            if (rc != 0)
                return fail_from_err("table", &err);
            mz_value *v = str_result(out);
            free(out);
            return v;
        }
    table_oom2:
        for (size_t r = 0; cells && cells[r] && r < nrows; r++) {
            for (size_t c = 0; c < ncols; c++)
                free(cells[r][c]);
            free(cells[r]);
        }
        free(cells);
        free(widths);
        return mz_value_error_new("mz_shell: out of memory");
    table_bad_shape:
        for (size_t r = 0; cells && r < nrows; r++) {
            if (!cells[r])
                break;
            for (size_t c = 0; c < ncols; c++)
                free(cells[r][c]);
            free(cells[r]);
        }
        free(cells);
        free(widths);
        return fail_args("table", "every row must have the same column count");
    }
    return fail_args("table",
                     "rows must be arrays (positional) or maps (with a "
                     "header row)");
}

static mz_value *ex_terminal_size(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    long cols, rows;
    int tty;
    mzs_term_size(&cols, &rows, &tty, NULL);
    mz_value *result = ok_map(4);
    PUT(result, "cols", mz_value_int_new(cols));
    PUT(result, "rows", mz_value_int_new(rows));
    PUT(result, "tty", mz_value_bool_new(tty));
    return result;
}

static mz_value *ex_terminal_capabilities(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    long cols, rows;
    int tty;
    mzs_term_size(&cols, &rows, &tty, NULL);
    const char *term = getenv("TERM");
    const char *no_color = getenv("NO_COLOR");
    int ansi = term && strcmp(term, "dumb") != 0;
    int color = ansi && (!no_color || !no_color[0]);
    mz_value *result = ok_map(5);
    PUT(result, "tty", mz_value_bool_new(tty));
    PUT(result, "ansi", mz_value_bool_new(ansi || tty));
    PUT(result, "color", mz_value_bool_new(color || (tty && !no_color)));
    PUT(result, "term", mz_value_string_new(term ? term : ""));
    PUT(result, "cols", mz_value_int_new(cols));
    PUT(result, "rows", mz_value_int_new(rows));
    return result;
}

/* ------------------------------------------------------------------ */
/* system info exports                                                 */
/* ------------------------------------------------------------------ */

static mz_value *ex_cpu_info(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    char model[256];
    long cores;
    if (mzs_sys_cpu(model, sizeof model, &cores, &err) != 0)
        return fail_from_err("cpu_info", &err);
    mz_value *result = ok_map(3);
    PUT(result, "model", mz_value_string_new(model));
    PUT(result, "cores", mz_value_int_new(cores));
    return result;
}

static mz_value *ex_memory_info(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    long long total, available;
    if (mzs_sys_memory(&total, &available, &err) != 0)
        return fail_from_err("memory_info", &err);
    long long used = total - available;
    mz_value *result = ok_map(5);
    PUT(result, "total", mz_value_int_new(total));
    PUT(result, "available", mz_value_int_new(available));
    PUT(result, "used", mz_value_int_new(used));
    PUT(result, "used_percent",
        mz_value_float_new(total > 0 ? (double)used * 100.0 / (double)total
                                     : 0.0));
    return result;
}

static mz_value *ex_disk_info(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    return disk_usage_map("disk_info", "/");
}

static mz_value *ex_uptime(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    double seconds;
    if (mzs_sys_uptime(&seconds, &err) != 0)
        return fail_from_err("uptime", &err);
    long total = (long)seconds;
    long days = total / 86400;
    long hours = (total % 86400) / 3600;
    long mins = (total % 3600) / 60;
    char human[64];
    if (days > 0)
        snprintf(human, sizeof human, "%ldd %ldh %ldm", days, hours, mins);
    else
        snprintf(human, sizeof human, "%ldh %ldm", hours, mins);
    mz_value *result = ok_map(3);
    PUT(result, "seconds", mz_value_int_new(total));
    PUT(result, "human", mz_value_string_new(human));
    return result;
}

static mz_value *ex_load_average(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    double loads[3];
    if (mzs_sys_loads(loads, &err) != 0)
        return fail_from_err("load_average", &err);
    mz_value *result = ok_map(4);
    PUT(result, "one", mz_value_float_new(loads[0]));
    PUT(result, "five", mz_value_float_new(loads[1]));
    PUT(result, "fifteen", mz_value_float_new(loads[2]));
    return result;
}

static mz_value *ex_system_info(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    char platform[64], arch[64], kernel[128], hostname[256], username[256],
        os[256];
    mzs_sys_platform(platform, sizeof platform, NULL);
    mzs_sys_arch(arch, sizeof arch, NULL);
    mzs_sys_kernel(kernel, sizeof kernel, NULL);
    mzs_sys_hostname(hostname, sizeof hostname, NULL);
    mzs_sys_username(username, sizeof username, NULL);
    mzs_os_release(os, sizeof os, NULL);
    long cores = 1;
    char model[256] = "";
    mzs_sys_cpu(model, sizeof model, &cores, NULL);
    long long total = 0, available = 0;
    mzs_sys_memory(&total, &available, NULL);
    double uptime = 0;
    mzs_sys_uptime(&uptime, NULL);
    mz_value *result = ok_map(9);
    PUT(result, "platform", mz_value_string_new(platform));
    PUT(result, "arch", mz_value_string_new(arch));
    PUT(result, "kernel", mz_value_string_new(kernel));
    PUT(result, "hostname", mz_value_string_new(hostname));
    PUT(result, "username", mz_value_string_new(username));
    PUT(result, "os", mz_value_string_new(os));
    PUT(result, "cpu_model", mz_value_string_new(model));
    PUT(result, "cpu_cores", mz_value_int_new(cores));
    PUT(result, "memory_total", mz_value_int_new(total));
    PUT(result, "uptime_seconds", mz_value_int_new((long long)uptime));
    return result;
}

static mz_value *ex_battery_info(const mz_value *args, size_t argc) {
    (void)args;
    (void)argc;
    mzs_err err;
    memset(&err, 0, sizeof err);
    int capacity, found;
    char status[64];
    if (mzs_sys_battery(&capacity, status, sizeof status, &found, &err) != 0)
        return fail_from_err("battery_info", &err);
    mz_value *result = ok_map(3);
    PUT(result, "capacity", mz_value_int_new(capacity));
    PUT(result, "status", mz_value_string_new(status));
    PUT(result, "charging",
        mz_value_bool_new(strstr(status, "Charg") != NULL));
    return result;
}

/* ------------------------------------------------------------------ */
/* module descriptor                                                   */
/* ------------------------------------------------------------------ */

static const mz_export k_exports[] = {
    /* identity */
    {"version", 0, ex_shell_version},
    /* shell execution */
    {"exec", 1, ex_exec},
    {"exec_timeout", 2, ex_exec_timeout},
    {"exec_in", 2, ex_exec_in},
    {"exec_args", 2, ex_exec_args},
    {"shell_available", 0, ex_shell_available},
    {"shell_type", 0, ex_shell_type},
    {"login_shell", 0, ex_login_shell},
    {"command_exists", 1, ex_command_exists},
    {"which", 1, ex_which},
    {"set_policy", 1, ex_set_policy},
    {"get_policy", 0, ex_get_policy},
    {"set_allowlist", 1, ex_set_allowlist},
    /* filesystem */
    {"read", 1, ex_read},
    {"write", 2, ex_write},
    {"append", 2, ex_append},
    {"remove", 1, ex_remove},
    {"copy", 2, ex_copy},
    {"move", 2, ex_move},
    {"rename", 2, ex_rename},
    {"exists", 1, ex_exists},
    {"is_file", 1, ex_is_file},
    {"is_dir", 1, ex_is_dir},
    {"mkdir", 1, ex_mkdir},
    {"mkdir_all", 1, ex_mkdir_all},
    {"rmdir", 1, ex_rmdir},
    {"list", 1, ex_list},
    {"find", 2, ex_find},
    {"walk", 1, ex_walk},
    {"stat", 1, ex_stat},
    {"realpath", 1, ex_realpath},
    {"file_size", 1, ex_file_size},
    {"extension", 1, ex_extension},
    {"basename", 1, ex_basename},
    {"dirname", 1, ex_dirname},
    /* editor */
    {"replace", 3, ex_replace},
    {"insert", 3, ex_insert},
    {"delete_lines", 3, ex_delete_lines},
    {"read_lines", 1, ex_read_lines},
    {"write_lines", 2, ex_write_lines},
    {"replace_line", 3, ex_replace_line},
    {"append_line", 2, ex_append_line},
    {"prepend", 2, ex_prepend},
    {"truncate", 2, ex_truncate},
    {"patch", 2, ex_patch},
    {"diff", 2, ex_diff},
    {"backup", 1, ex_backup},
    {"restore", 2, ex_restore},
    /* directories */
    {"pwd", 0, ex_pwd},
    {"cwd", 0, ex_pwd},
    {"chdir", 1, ex_chdir},
    {"home", 0, ex_home},
    {"temp_dir", 0, ex_temp_dir},
    {"list_dirs", 1, ex_list_dirs},
    {"tree", 1, ex_tree},
    {"disk_usage", 1, ex_disk_usage},
    {"create_temp_file", 0, ex_create_temp_file},
    {"create_temp_dir", 0, ex_create_temp_dir},
    /* environment */
    {"env", 1, ex_env},
    {"env_all", 0, ex_env_all},
    {"env_set", 2, ex_env_set},
    {"env_remove", 1, ex_env_remove},
    {"path", 0, ex_path},
    {"hostname", 0, ex_hostname},
    {"username", 0, ex_username},
    {"platform", 0, ex_platform},
    {"arch", 0, ex_arch},
    {"architecture", 0, ex_architecture},
    {"kernel", 0, ex_kernel},
    {"os_release", 0, ex_os_release},
    {"os_info", 0, ex_os_info},
    /* process manager */
    {"spawn", 2, ex_spawn},
    {"process_exists", 1, ex_process_exists},
    {"terminate", 1, ex_terminate},
    {"kill", 1, ex_kill},
    {"wait", 1, ex_wait},
    {"poll", 1, ex_poll},
    {"process_output", 1, ex_process_output},
    {"process_count", 0, ex_process_count},
    {"process_info", 1, ex_process_info},
    {"process_list", 0, ex_process_list},
    /* watcher */
    {"watch", 1, ex_watch},
    {"watch_dir", 1, ex_watch_dir},
    {"watch_file", 1, ex_watch_file},
    {"poll_watches", 0, ex_poll_watches},
    {"unwatch", 1, ex_unwatch},
    /* search */
    {"grep", 2, ex_grep},
    {"search", 2, ex_search},
    {"search_regex", 2, ex_search_regex},
    {"count_matches", 2, ex_count_matches},
    {"search_files", 2, ex_search_files},
    /* permissions */
    {"permissions", 1, ex_permissions},
    {"chmod", 2, ex_chmod},
    {"is_readable", 1, ex_is_readable},
    {"is_writable", 1, ex_is_writable},
    {"is_executable", 1, ex_is_executable},
    {"owner", 1, ex_owner},
    /* terminal */
    {"color", 2, ex_color},
    {"clear", 0, ex_clear},
    {"cursor", 1, ex_cursor},
    {"progress", 1, ex_progress},
    {"box", 1, ex_box},
    {"table", 1, ex_table},
    {"terminal_size", 0, ex_terminal_size},
    {"terminal_capabilities", 0, ex_terminal_capabilities},
    /* system info */
    {"cpu_info", 0, ex_cpu_info},
    {"memory_info", 0, ex_memory_info},
    {"disk_info", 0, ex_disk_info},
    {"uptime", 0, ex_uptime},
    {"load_average", 0, ex_load_average},
    {"system_info", 0, ex_system_info},
    {"battery_info", 0, ex_battery_info},
};

const mz_module_desc *mz_module_init(void) {
    static const mz_module_desc desc = {
        "mz-shell", MZM_VERSION, MZX_ABI_VERSION,
        sizeof k_exports / sizeof k_exports[0], k_exports,
    };
    return &desc;
}

/* A v2 runtime binds through the documented v1 fallback: mz_shell uses no
 * dynamic Mozhi callbacks (the watcher is a polling API). */
const mz_module_desc *mz_module_init2(const mz_host_api *host) {
    (void)host;
    return mz_module_init();
}

unsigned mz_module_capabilities(void) { return 0; }

/* Process exit: stop the watcher thread and terminate spawned children so
 * nothing outlives the Mozhi process. */
void mz_module_shutdown(void) {
    mzs_watch_shutdown();
    mzs_proc_cleanup();
    mzs_allowlist_clear();
}
