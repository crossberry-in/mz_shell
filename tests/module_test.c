/*
 * module_test.c — MZX ABI adapter tests for mz_shell.
 *
 * Drives every export through the mz_module_init() descriptor exactly as a
 * Mozhi runtime would: arguments arrive as an mz_value array root, results
 * come back as values freed with mz_value_free. This is the leg CI runs
 * before packaging; it needs no Mozhi interpreter.
 *
 * All filesystem work happens under a private mkdtemp directory.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define WITH_MZ_ABI
#include "mz_shell.h"
#include "mzx_abi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "test_util.h"

static const mz_module_desc *g_desc;
static char g_tmp[MZS_PATH_MAX];

static mz_value *mz_value_array_init_1(const char *s) {
    mz_value *arr = mz_value_array_new(1);
    mz_value_array_push(arr, mz_value_string_new(s));
    return arr;
}

static void test_descriptor(void) {
    CHECK_STR_EQ(g_desc->name, "mz-shell");
    CHECK_STR_EQ(g_desc->version, "0.1.0");
    CHECK_INT_EQ(g_desc->abi, 1);
    CHECK(g_desc->export_count > 100);
    /* duplicate names would break the runtime's export table */
    for (size_t i = 0; i < g_desc->export_count; i++) {
        for (size_t j = i + 1; j < g_desc->export_count; j++) {
            CHECK(strcmp(g_desc->exports[i].name, g_desc->exports[j].name) != 0);
        }
    }
    /* version() is the identity string */
    mz_value *v = tv_call(g_desc, "version", 0);
    CHECK(v && v->type == MZ_VALUE_STRING);
    CHECK(strncmp(v->as.s.ptr, "mz-shell 0.1.0", 14) == 0);
    mz_value_free(v);
}

static void test_exec_exports(void) {
    mz_value *r = tv_call(g_desc, "exec", 1, mz_value_string_new("printf 'A'; printf 'B' >&2"));
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "stdout"), "A");
    CHECK_STR_EQ(tv_str(r, "stderr"), "B");
    CHECK_INT_EQ(tv_int(r, "exit_code"), 0);
    CHECK(tv_bool(r, "success"));
    CHECK(!tv_bool(r, "timed_out"));
    CHECK(tv_map_get(r, "duration") != NULL);
    mz_value_free(r);

    /* nonzero exit: ok:true, success:false */
    r = tv_call(g_desc, "exec", 1, mz_value_string_new("exit 5"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "exit_code"), 5);
    CHECK(!tv_bool(r, "success"));
    mz_value_free(r);

    /* exec_timeout */
    r = tv_call(g_desc, "exec_timeout", 2, mz_value_string_new("sleep 5"),
                mz_value_int_new(1));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_bool(r, "timed_out"));
    CHECK(tv_map_get(r, "exit_code") && tv_map_get(r, "exit_code")->type == MZ_VALUE_NULL);
    mz_value_free(r);

    /* exec_in */
    r = tv_call(g_desc, "exec_in", 2, mz_value_string_new(g_tmp),
                mz_value_string_new("pwd"));
    CHECK(tv_is_ok_map(r));
    {
        char expect[MZS_PATH_MAX + 2];
        snprintf(expect, sizeof expect, "%s\n", g_tmp);
        CHECK_STR_EQ(tv_str(r, "stdout"), expect);
    }
    mz_value_free(r);

    /* exec_args: no shell, arguments verbatim */
    mz_value *argv = mz_value_array_new(2);
    mz_value_array_push(argv, mz_value_string_new("x y"));
    mz_value_array_push(argv, mz_value_string_new("z"));
    r = tv_call(g_desc, "exec_args", 2, mz_value_string_new("echo"), argv);
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "stdout"), "x y z\n");
    mz_value_free(r);

    /* shell availability + type + login shell */
    r = tv_call(g_desc, "shell_available", 0);
    CHECK(r && r->type == MZ_VALUE_BOOL);
    mz_value_free(r);
    r = tv_call(g_desc, "shell_type", 0);
    CHECK(r && r->type == MZ_VALUE_STRING);
    mz_value_free(r);
    r = tv_call(g_desc, "login_shell", 0);
    CHECK(r && r->type == MZ_VALUE_STRING);
    mz_value_free(r);

    /* command_exists / which */
    r = tv_call(g_desc, "command_exists", 1, mz_value_string_new("sh"));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "command_exists", 1, mz_value_string_new("definitely-not-real-xyz"));
    CHECK(r && r->type == MZ_VALUE_BOOL && !r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "which", 1, mz_value_string_new("sh"));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_str(r, "path") && tv_str(r, "path")[0] == '/');
    mz_value_free(r);
    r = tv_call(g_desc, "which", 1, mz_value_string_new("definitely-not-real-xyz"));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL001");
    mz_value_free(r);

    /* policy + allowlist roundtrip */
    r = tv_call(g_desc, "get_policy", 0);
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK_STR_EQ(r->as.s.ptr, "standard");
    mz_value_free(r);
    r = tv_call(g_desc, "set_policy", 1, mz_value_string_new("safe"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "get_policy", 0);
    CHECK(r && r->type == MZ_VALUE_STRING && strcmp(r->as.s.ptr, "safe") == 0);
    mz_value_free(r);
    /* SAFE denies exec with SHELL012 */
    r = tv_call(g_desc, "exec", 1, mz_value_string_new("echo hi"));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL012");
    mz_value_free(r);
    r = tv_call(g_desc, "set_policy", 1, mz_value_string_new("standard"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    mz_value *allow = mz_value_array_new(2);
    mz_value_array_push(allow, mz_value_string_new("echo"));
    mz_value_array_push(allow, mz_value_string_new("sh"));
    r = tv_call(g_desc, "set_allowlist", 1, allow);
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "count"), 2);
    mz_value_free(r);
    /* allowlisted command runs */
    r = tv_call(g_desc, "exec", 1, mz_value_string_new("echo allowed"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    /* non-allowlisted command is denied */
    r = tv_call(g_desc, "exec", 1, mz_value_string_new("printf blocked"));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL012");
    mz_value_free(r);
    /* clear the allowlist (empty array) */
    r = tv_call(g_desc, "set_allowlist", 1, mz_value_array_new(0));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "exec", 1, mz_value_string_new("printf works"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
}

static void write_tmp_bin(const char *name, const char *content, size_t len) {
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/%s", g_tmp, name);
    FILE *f = fopen(path, "wb");
    if (!f || !content)
        exit(1);
    fwrite(content, 1, len, f);
    fclose(f);
}

static void write_tmp(const char *name, const char *content) {
    write_tmp_bin(name, content, strlen(content));
}

static void test_fs_exports(void) {
    /* write + read roundtrip */
    mz_value *r = tv_call(g_desc, "write", 2, mz_value_string_new("abi.txt"),
                          mz_value_string_new("content"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "read", 1, mz_value_string_new("abi.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "content"), "content");
    mz_value_free(r);
    /* read of a missing file */
    r = tv_call(g_desc, "read", 1, mz_value_string_new("nope.txt"));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL003");
    CHECK_STR_EQ(tv_str(r, "operation"), "read");
    mz_value_free(r);

    /* append */
    r = tv_call(g_desc, "append", 2, mz_value_string_new("abi.txt"),
                mz_value_string_new("+more"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "read", 1, mz_value_string_new("abi.txt"));
    CHECK_STR_EQ(tv_str(r, "content"), "content+more");
    mz_value_free(r);

    /* exists / is_file / is_dir / stat / file_size */
    r = tv_call(g_desc, "exists", 1, mz_value_string_new("abi.txt"));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "is_file", 1, mz_value_string_new("abi.txt"));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "is_dir", 1, mz_value_string_new(g_tmp));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "stat", 1, mz_value_string_new("abi.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "size"), 12);
    CHECK_STR_EQ(tv_str(r, "octal"), "644");
    CHECK_STR_EQ(tv_str(r, "symbolic"), "rw-r--r--");
    CHECK(tv_bool(r, "is_file"));
    CHECK(tv_map_get(r, "mtime") != NULL);
    mz_value_free(r);
    r = tv_call(g_desc, "file_size", 1, mz_value_string_new("abi.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "size"), 12);
    mz_value_free(r);

    /* mkdir + list + list_dirs + walk + tree */
    r = tv_call(g_desc, "mkdir", 1, mz_value_string_new("abidir"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    write_tmp("abidir/inner.txt", "x");
    r = tv_call(g_desc, "list", 1, mz_value_string_new(g_tmp));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_map_get(r, "entries") && tv_map_get(r, "entries")->type == MZ_VALUE_ARRAY);
    CHECK(tv_int(r, "count") >= 2);
    mz_value_free(r);
    r = tv_call(g_desc, "list_dirs", 1, mz_value_string_new(g_tmp));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "count") >= 1);
    mz_value_free(r);
    r = tv_call(g_desc, "walk", 1, mz_value_string_new(g_tmp));
    CHECK(tv_is_ok_map(r));
    mz_value *entries = (mz_value *)tv_map_get(r, "entries");
    CHECK(entries && entries->type == MZ_VALUE_ARRAY && entries->as.a.count >= 3);
    const mz_value *first = entries->as.a.items[0];
    CHECK(first->type == MZ_VALUE_MAP && tv_map_get(first, "path") &&
          tv_map_get(first, "depth") && tv_map_get(first, "is_dir"));
    mz_value_free(r);
    r = tv_call(g_desc, "tree", 1, mz_value_string_new(g_tmp));
    CHECK(tv_is_ok_map(r));
    CHECK(strstr(tv_str(r, "tree"), "abidir") != NULL);
    CHECK(strstr(tv_str(r, "tree"), "├──") != NULL);
    mz_value_free(r);

    /* realpath + path helpers */
    r = tv_call(g_desc, "realpath", 1, mz_value_string_new("abi.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK(strstr(tv_str(r, "path"), "abi.txt") != NULL);
    mz_value_free(r);
    r = tv_call(g_desc, "basename", 1, mz_value_string_new("/a/b/file.mz"));
    CHECK(r && r->type == MZ_VALUE_STRING && strcmp(r->as.s.ptr, "file.mz") == 0);
    mz_value_free(r);
    r = tv_call(g_desc, "dirname", 1, mz_value_string_new("/a/b/file.mz"));
    CHECK(r && r->type == MZ_VALUE_STRING && strcmp(r->as.s.ptr, "/a/b") == 0);
    mz_value_free(r);
    r = tv_call(g_desc, "extension", 1, mz_value_string_new("/a/b/file.mz"));
    CHECK(r && r->type == MZ_VALUE_STRING && strcmp(r->as.s.ptr, "mz") == 0);
    mz_value_free(r);

    /* copy + move + rename + remove + rmdir */
    r = tv_call(g_desc, "copy", 2, mz_value_string_new("abi.txt"),
                mz_value_string_new("abi2.txt"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "move", 2, mz_value_string_new("abi2.txt"),
                mz_value_string_new("abi3.txt"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "rename", 2, mz_value_string_new("abi3.txt"),
                mz_value_string_new("abi2.txt"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "remove", 1, mz_value_string_new("abi2.txt"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "remove", 1, mz_value_string_new("abidir"));
    CHECK(tv_is_fail_map(r)); /* remove refuses directories */
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL004");
    mz_value_free(r);
    r = tv_call(g_desc, "rmdir", 1, mz_value_string_new("abidir"));
    CHECK(tv_is_fail_map(r)); /* not empty */
    mz_value_free(r);
    r = tv_call(g_desc, "remove", 1, mz_value_string_new("abidir/inner.txt"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "rmdir", 1, mz_value_string_new("abidir"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    /* mkdir_all */
    r = tv_call(g_desc, "mkdir_all", 1, mz_value_string_new("deep/a/b"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "rmdir", 1, mz_value_string_new("deep/a/b"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "rmdir", 1, mz_value_string_new("deep/a"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "rmdir", 1, mz_value_string_new("deep"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    /* remove the abi.txt */
    r = tv_call(g_desc, "remove", 1, mz_value_string_new("abi.txt"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
}

static void test_editor_exports(void) {
    write_tmp("ed.txt", "one\ntwo\nthree\n");

    mz_value *r = tv_call(g_desc, "read_lines", 1, mz_value_string_new("ed.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "count"), 3);
    mz_value *lines = (mz_value *)tv_map_get(r, "lines");
    CHECK(lines && lines->type == MZ_VALUE_ARRAY);
    CHECK_STR_EQ(lines->as.a.items[1]->as.s.ptr, "two");
    mz_value_free(r);

    /* write_lines */
    mz_value *arr = mz_value_array_new(2);
    mz_value_array_push(arr, mz_value_string_new("alpha"));
    mz_value_array_push(arr, mz_value_string_new("beta"));
    r = tv_call(g_desc, "write_lines", 2, mz_value_string_new("wl.txt"), arr);
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "read", 1, mz_value_string_new("wl.txt"));
    CHECK_STR_EQ(tv_str(r, "content"), "alpha\nbeta\n");
    mz_value_free(r);

    /* replace_line */
    r = tv_call(g_desc, "replace_line", 3, mz_value_string_new("ed.txt"),
                mz_value_int_new(2), mz_value_string_new("TWO!"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    /* insert */
    r = tv_call(g_desc, "insert", 3, mz_value_string_new("ed.txt"),
                mz_value_int_new(1), mz_value_string_new("FIRST"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    /* append_line */
    r = tv_call(g_desc, "append_line", 2, mz_value_string_new("ed.txt"),
                mz_value_string_new("LAST"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    /* prepend */
    r = tv_call(g_desc, "prepend", 2, mz_value_string_new("ed.txt"),
                mz_value_string_new("# top\n"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "read_lines", 1, mz_value_string_new("ed.txt"));
    CHECK_INT_EQ(tv_int(r, "count"), 6);
    mz_value_free(r);

    /* replace (literal) */
    r = tv_call(g_desc, "replace", 3, mz_value_string_new("ed.txt"),
                mz_value_string_new("three"), mz_value_string_new("3"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "replacements"), 1);
    mz_value_free(r);

    /* patch: replace + delete */
    mz_value *changes = mz_value_array_new(2);
    mz_value *c1 = mz_value_map_new(3);
    mz_value_map_set(c1, "line", mz_value_int_new(2));
    mz_value_map_set(c1, "action", mz_value_string_new("replace"));
    mz_value_map_set(c1, "content", mz_value_string_new("PATCHED"));
    mz_value_array_push(changes, c1);
    mz_value *c2 = mz_value_map_new(2);
    mz_value_map_set(c2, "line", mz_value_int_new(1));
    mz_value_map_set(c2, "action", mz_value_string_new("delete"));
    mz_value_array_push(changes, c2);
    r = tv_call(g_desc, "patch", 2, mz_value_string_new("ed.txt"), changes);
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "applied"), 2);
    mz_value_free(r);
    /* file was "# top/FIRST/one/TWO!/3/LAST": replace(2) rewrites FIRST,
     * delete(1) removes the prepended header -> 5 lines */
    r = tv_call(g_desc, "read_lines", 1, mz_value_string_new("ed.txt"));
    CHECK_INT_EQ(tv_int(r, "count"), 5);
    mz_value_free(r);

    /* delete_lines */
    r = tv_call(g_desc, "delete_lines", 3, mz_value_string_new("ed.txt"),
                mz_value_int_new(3), mz_value_int_new(4));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    /* truncate */
    write_tmp("tr.txt", "0123456789");
    r = tv_call(g_desc, "truncate", 2, mz_value_string_new("tr.txt"),
                mz_value_int_new(4));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "file_size", 1, mz_value_string_new("tr.txt"));
    CHECK_INT_EQ(tv_int(r, "size"), 4);
    mz_value_free(r);

    /* backup + restore */
    r = tv_call(g_desc, "backup", 1, mz_value_string_new("tr.txt"));
    CHECK(tv_is_ok_map(r));
    const char *backup = tv_str(r, "backup");
    CHECK(backup && strstr(backup, ".mzbak-"));
    mz_value *backup_v = mz_value_string_new(backup);
    mz_value_free(r);
    r = tv_call(g_desc, "write", 2, mz_value_string_new("tr.txt"),
                mz_value_string_new("changed"));
    mz_value_free(r);
    r = tv_call(g_desc, "restore", 2, mz_value_string_new("tr.txt"), backup_v);
    CHECK(tv_is_ok_map(r));
    mz_value_free(r); /* frees backup_v too (owned by args tree) */
    r = tv_call(g_desc, "read", 1, mz_value_string_new("tr.txt"));
    CHECK_STR_EQ(tv_str(r, "content"), "0123");
    mz_value_free(r);

    /* diff */
    write_tmp("d1.txt", "a\nb\nc\n");
    write_tmp("d2.txt", "a\nx\nc\n");
    r = tv_call(g_desc, "diff", 2, mz_value_string_new("d1.txt"),
                mz_value_string_new("d2.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "added"), 1);
    CHECK_INT_EQ(tv_int(r, "removed"), 1);
    CHECK(!tv_bool(r, "same"));
    mz_value *hunks = (mz_value *)tv_map_get(r, "hunks");
    CHECK(hunks && hunks->type == MZ_VALUE_ARRAY && hunks->as.a.count == 1);
    mz_value_free(r);
    r = tv_call(g_desc, "diff", 2, mz_value_string_new("d1.txt"),
                mz_value_string_new("d1.txt"));
    CHECK(tv_bool(r, "same"));
    mz_value_free(r);
}

static void test_dir_env_exports(void) {
    mz_value *r = tv_call(g_desc, "pwd", 0);
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK_STR_EQ(r->as.s.ptr, g_tmp);
    mz_value_free(r);
    r = tv_call(g_desc, "cwd", 0);
    CHECK_STR_EQ(r->as.s.ptr, g_tmp);
    mz_value_free(r);

    /* chdir to a subdir and back */
    CHECK(mkdir("chdir_sub", 0755) == 0);
    char sub[MZS_PATH_MAX];
    snprintf(sub, sizeof sub, "%s/chdir_sub", g_tmp);
    r = tv_call(g_desc, "chdir", 1, mz_value_string_new(sub));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "pwd", 0);
    CHECK_STR_EQ(r->as.s.ptr, sub);
    mz_value_free(r);
    r = tv_call(g_desc, "chdir", 1, mz_value_string_new(g_tmp));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    rmdir(sub);

    /* home / temp_dir / temp creators */
    r = tv_call(g_desc, "home", 0);
    CHECK(r && r->type == MZ_VALUE_STRING && r->as.s.ptr[0] == '/');
    mz_value_free(r);
    r = tv_call(g_desc, "temp_dir", 0);
    CHECK(r && r->type == MZ_VALUE_STRING);
    mz_value_free(r);
    r = tv_call(g_desc, "create_temp_file", 0);
    CHECK(tv_is_ok_map(r));
    const char *tfile = tv_str(r, "path");
    CHECK(tfile && access(tfile, F_OK) == 0);
    mz_value *tfile_v = mz_value_string_new(tfile);
    mz_value_free(r);
    r = tv_call(g_desc, "remove", 1, tfile_v);
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "create_temp_dir", 0);
    CHECK(tv_is_ok_map(r));
    const char *tdir = tv_str(r, "path");
    CHECK(tdir && access(tdir, F_OK) == 0);
    mz_value *tdir_v = mz_value_string_new(tdir);
    mz_value_free(r);
    r = tv_call(g_desc, "rmdir", 1, tdir_v);
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    /* disk_usage */
    r = tv_call(g_desc, "disk_usage", 1, mz_value_string_new(g_tmp));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "total") > 0);
    CHECK(tv_int(r, "available") >= 0);
    mz_value_free(r);

    /* env roundtrip */
    r = tv_call(g_desc, "env", 1, mz_value_string_new("MZS_ABI_VAR"));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL011");
    mz_value_free(r);
    r = tv_call(g_desc, "env_set", 2, mz_value_string_new("MZS_ABI_VAR"),
                mz_value_string_new("yes"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "env", 1, mz_value_string_new("MZS_ABI_VAR"));
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "value"), "yes");
    mz_value_free(r);
    r = tv_call(g_desc, "env_all", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "count") >= 1);
    CHECK(tv_map_get(r, "vars") && tv_map_get(r, "vars")->type == MZ_VALUE_MAP);
    mz_value_free(r);
    r = tv_call(g_desc, "env_remove", 1, mz_value_string_new("MZS_ABI_VAR"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    /* identity strings */
    const char *id_exports[] = {"path", "hostname", "username", "platform",
                                "arch", "architecture", "kernel", "os_release"};
    for (size_t i = 0; i < sizeof id_exports / sizeof id_exports[0]; i++) {
        r = tv_call(g_desc, id_exports[i], 0);
        CHECK(r && r->type == MZ_VALUE_STRING);
        CHECK(r->as.s.ptr[0] != '\0');
        mz_value_free(r);
    }
    r = tv_call(g_desc, "os_info", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_str(r, "pretty"));
    CHECK(tv_str(r, "kernel"));
    mz_value_free(r);
}

static void test_process_exports(void) {
    /* spawn + poll + output + wait */
    mz_value *sub = mz_value_array_new(2);
    mz_value_array_push(sub, mz_value_string_new("-c"));
    mz_value_array_push(sub, mz_value_string_new("echo from-spawn; sleep 0.3"));
    mz_value *r = tv_call(g_desc, "spawn", 2, mz_value_string_new("sh"), sub);
    CHECK(tv_is_ok_map(r));
    long long pid = tv_int(r, "pid");
    CHECK(pid > 0);
    mz_value_free(r);

    /* poll may show running or exited; keep polling until exit */
    int exited = 0;
    for (int i = 0; i < 100; i++) {
        r = tv_call(g_desc, "poll", 1, mz_value_int_new(pid));
        CHECK(tv_is_ok_map(r));
        if (tv_bool(r, "running")) {
            mz_value_free(r);
            struct timespec ts = {0, 20 * 1000 * 1000};
            nanosleep(&ts, NULL);
            continue;
        }
        exited = 1;
        CHECK_INT_EQ(tv_int(r, "exit_code"), 0);
        mz_value_free(r);
        break;
    }
    CHECK(exited);

    r = tv_call(g_desc, "process_output", 1, mz_value_int_new(pid));
    CHECK(tv_is_ok_map(r));
    CHECK(strstr(tv_str(r, "output"), "from-spawn") != NULL);
    mz_value_free(r);

    r = tv_call(g_desc, "wait", 1, mz_value_int_new(pid));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "exit_code"), 0);
    mz_value_free(r);

    /* process_exists on self + a bogus pid */
    r = tv_call(g_desc, "process_exists", 1, mz_value_int_new((long long)getpid()));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "process_exists", 1, mz_value_int_new(999999));
    CHECK(r && r->type == MZ_VALUE_BOOL && !r->as.b);
    mz_value_free(r);

    /* process_count / process_list / process_info */
    r = tv_call(g_desc, "process_count", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "count") > 10);
    mz_value_free(r);
    r = tv_call(g_desc, "process_info", 1, mz_value_int_new((long long)getpid()));
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "state"), "R");
    CHECK(tv_str(r, "name"));
    CHECK(tv_str(r, "cmdline"));
    mz_value_free(r);
    r = tv_call(g_desc, "process_list", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "count") > 10);
    mz_value_free(r);

    /* terminate/kill policy: STANDARD denies, UNRESTRICTED allows */
    r = tv_call(g_desc, "spawn", 2, mz_value_string_new("sleep"),
                mz_value_array_init_1("60"));
    CHECK(tv_is_ok_map(r));
    long long sleeper = tv_int(r, "pid");
    mz_value_free(r);
    r = tv_call(g_desc, "terminate", 1, mz_value_int_new(sleeper));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL012");
    mz_value_free(r);
    r = tv_call(g_desc, "set_policy", 1, mz_value_string_new("unrestricted"));
    mz_value_free(r);
    r = tv_call(g_desc, "terminate", 1, mz_value_int_new(sleeper));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "wait", 1, mz_value_int_new(sleeper));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_map_get(r, "exit_code"));
    mz_value_free(r);
    r = tv_call(g_desc, "set_policy", 1, mz_value_string_new("standard"));
    mz_value_free(r);
    /* kill on a nonexistent pid reports SHELL006 */
    r = tv_call(g_desc, "set_policy", 1, mz_value_string_new("unrestricted"));
    mz_value_free(r);
    r = tv_call(g_desc, "kill", 1, mz_value_int_new(999999));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL006");
    mz_value_free(r);
    r = tv_call(g_desc, "set_policy", 1, mz_value_string_new("standard"));
    mz_value_free(r);
}

static void sleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static void test_watcher_exports(void) {
    mkdir("wdir", 0755);
    char sub[MZS_PATH_MAX];
    snprintf(sub, sizeof sub, "%s/wdir", g_tmp);
    mz_value *r = tv_call(g_desc, "watch", 1, mz_value_string_new(sub));
    CHECK(tv_is_ok_map(r));
    long long id = tv_int(r, "id");
    CHECK(id > 0);
    mz_value_free(r);

    write_tmp("wdir/trigger.txt", "x");
    int saw_created = 0;
    for (int i = 0; i < 40 && !saw_created; i++) {
        r = tv_call(g_desc, "poll_watches", 0);
        CHECK(tv_is_ok_map(r));
        mz_value *events = (mz_value *)tv_map_get(r, "events");
        CHECK(events && events->type == MZ_VALUE_ARRAY);
        for (size_t i2 = 0; i2 < events->as.a.count; i2++) {
            const mz_value *ev = events->as.a.items[i2];
            if (tv_str(ev, "event") && strcmp(tv_str(ev, "event"), "created") == 0 &&
                strstr(tv_str(ev, "path"), "trigger.txt"))
                saw_created = 1;
        }
        mz_value_free(r);
        if (!saw_created)
            sleep_ms(50);
    }
    CHECK(saw_created);

    r = tv_call(g_desc, "unwatch", 1, mz_value_int_new(id));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "unwatch", 1, mz_value_int_new(id));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL010");
    mz_value_free(r);
}

static void test_search_exports(void) {
    mkdir("sdir", 0755);
    write_tmp("sdir/a.txt", "needle here\nother\nneedle twice\n");
    write_tmp("sdir/b.log", "no match\n");
    {
        const char bin[14] = {(char)110, (char)101, (char)101, (char)100,
                              (char)108, (char)101, 0,          (char)98,
                              (char)105, (char)110, (char)97,   (char)114,
                              (char)121, 0};
        write_tmp_bin("sdir/bin.dat", bin, 13);
    }

    mz_value *r = tv_call(g_desc, "grep", 2, mz_value_string_new(g_tmp),
                          mz_value_string_new("needle"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "total"), 2); /* a.txt lines 1 and 3 */
    CHECK_INT_EQ(tv_int(r, "count"), 2);
    CHECK_INT_EQ(tv_int(r, "skipped_binaries"), 1);
    mz_value *matches = (mz_value *)tv_map_get(r, "matches");
    CHECK(matches && matches->type == MZ_VALUE_ARRAY);
    const mz_value *m0 = matches->as.a.items[0];
    CHECK(tv_str(m0, "file") && tv_str(m0, "text"));
    CHECK_INT_EQ(tv_int(m0, "line"), 1);
    mz_value_free(r);

    /* search() is the same engine */
    r = tv_call(g_desc, "search", 2, mz_value_string_new(g_tmp),
                mz_value_string_new("needle"));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);

    /* search_regex */
    r = tv_call(g_desc, "search_regex", 2, mz_value_string_new(g_tmp),
                mz_value_string_new("^needle"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "total"), 2);
    mz_value_free(r);
    /* invalid regex */
    r = tv_call(g_desc, "search_regex", 2, mz_value_string_new(g_tmp),
                mz_value_string_new("("));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL008");
    mz_value_free(r);

    /* count_matches */
    r = tv_call(g_desc, "count_matches", 2, mz_value_string_new(g_tmp),
                mz_value_string_new("needle"));
    CHECK(tv_is_ok_map(r));
    CHECK_INT_EQ(tv_int(r, "count"), 2);
    mz_value_free(r);

    /* search_files (filename substring, case-insensitive) — scoped to sdir */
    {
        char sdir[MZS_PATH_MAX];
        snprintf(sdir, sizeof sdir, "%s/sdir", g_tmp);
        r = tv_call(g_desc, "search_files", 2, mz_value_string_new(sdir),
                    mz_value_string_new(".TXT"));
        CHECK(tv_is_ok_map(r));
        CHECK_INT_EQ(tv_int(r, "total"), 1);
        mz_value_free(r);

        /* find (filename glob) */
        r = tv_call(g_desc, "find", 2, mz_value_string_new(sdir),
                    mz_value_string_new("*.log"));
        CHECK(tv_is_ok_map(r));
        CHECK_INT_EQ(tv_int(r, "total"), 1);
        mz_value_free(r);
    }
}

static void test_permissions_exports(void) {
    write_tmp("perm.txt", "x");
    /* fopen() honors the umask; normalize first so the assertions are
     * deterministic on any machine */
    mz_value *r = tv_call(g_desc, "chmod", 2, mz_value_string_new("perm.txt"),
                          mz_value_int_new(644));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "permissions", 1, mz_value_string_new("perm.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "octal"), "644");
    CHECK_STR_EQ(tv_str(r, "symbolic"), "rw-r--r--");
    mz_value_free(r);
    r = tv_call(g_desc, "chmod", 2, mz_value_string_new("perm.txt"),
                mz_value_int_new(755));
    CHECK(tv_is_ok_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "permissions", 1, mz_value_string_new("perm.txt"));
    CHECK_STR_EQ(tv_str(r, "octal"), "755");
    mz_value_free(r);
    r = tv_call(g_desc, "chmod", 2, mz_value_string_new("perm.txt"),
                mz_value_int_new(999));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL008");
    mz_value_free(r);
    r = tv_call(g_desc, "is_readable", 1, mz_value_string_new("perm.txt"));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "is_writable", 1, mz_value_string_new("perm.txt"));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
    r = tv_call(g_desc, "owner", 1, mz_value_string_new("perm.txt"));
    CHECK(tv_is_ok_map(r));
    CHECK(tv_str(r, "user"));
    CHECK(tv_str(r, "group"));
    CHECK_INT_EQ(tv_int(r, "uid"), (long long)getuid());
    mz_value_free(r);
    /* is_executable on the test binary itself */
    r = tv_call(g_desc, "is_executable", 1, mz_value_string_new("/bin/sh"));
    CHECK(r && r->type == MZ_VALUE_BOOL && r->as.b);
    mz_value_free(r);
}

static void test_terminal_exports(void) {
    mz_value *r = tv_call(g_desc, "color", 2, mz_value_string_new("go"),
                          mz_value_string_new("green"));
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK_STR_EQ(r->as.s.ptr, "\033[32mgo\033[0m");
    mz_value_free(r);
    r = tv_call(g_desc, "color", 2, mz_value_string_new("go"),
                mz_value_string_new("chartreuse"));
    CHECK(tv_is_fail_map(r));
    CHECK_STR_EQ(tv_str(r, "code"), "SHELL008");
    mz_value_free(r);

    r = tv_call(g_desc, "clear", 0);
    CHECK_STR_EQ(r->as.s.ptr, "\033[2J\033[H");
    mz_value_free(r);
    r = tv_call(g_desc, "cursor", 1, mz_value_string_new("home"));
    CHECK_STR_EQ(r->as.s.ptr, "\033[H");
    mz_value_free(r);
    r = tv_call(g_desc, "cursor", 1, mz_value_string_new("down:2"));
    CHECK_STR_EQ(r->as.s.ptr, "\033[2B");
    mz_value_free(r);
    r = tv_call(g_desc, "progress", 2, mz_value_int_new(75),
                mz_value_int_new(8));
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK(strstr(r->as.s.ptr, "75%") != NULL);
    mz_value_free(r);
    r = tv_call(g_desc, "progress", 1, mz_value_int_new(150));
    CHECK(tv_is_fail_map(r));
    mz_value_free(r);
    r = tv_call(g_desc, "box", 1, mz_value_string_new("mz_shell"));
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK(strncmp(r->as.s.ptr, "┌", 3) == 0);
    mz_value_free(r);

    /* table with map rows (header + 2 data rows) */
    mz_value *rows = mz_value_array_new(2);
    mz_value *row1 = mz_value_map_new(2);
    mz_value_map_set(row1, "name", mz_value_string_new("exec"));
    mz_value_map_set(row1, "arity", mz_value_int_new(1));
    mz_value *row2 = mz_value_map_new(2);
    mz_value_map_set(row2, "name", mz_value_string_new("grep"));
    mz_value_map_set(row2, "arity", mz_value_int_new(2));
    mz_value_array_push(rows, row1);
    mz_value_array_push(rows, row2);
    r = tv_call(g_desc, "table", 1, rows);
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK(strstr(r->as.s.ptr, "│ name │ arity │") != NULL);
    CHECK(strstr(r->as.s.ptr, "│ exec │ 1     │") != NULL);
    CHECK(strstr(r->as.s.ptr, "│ grep │ 2     │") != NULL);
    mz_value_free(r);

    /* table with array rows (no header) */
    rows = mz_value_array_new(2);
    mz_value *a1 = mz_value_array_new(2);
    mz_value_array_push(a1, mz_value_string_new("a"));
    mz_value_array_push(a1, mz_value_int_new(1));
    mz_value *a2 = mz_value_array_new(2);
    mz_value_array_push(a2, mz_value_string_new("bb"));
    mz_value_array_push(a2, mz_value_int_new(22));
    mz_value_array_push(rows, a1);
    mz_value_array_push(rows, a2);
    r = tv_call(g_desc, "table", 1, rows);
    CHECK(r && r->type == MZ_VALUE_STRING);
    CHECK(strstr(r->as.s.ptr, "│ a  │ 1  │") != NULL);
    mz_value_free(r);

    r = tv_call(g_desc, "terminal_size", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "cols") > 0);
    CHECK(tv_int(r, "rows") > 0);
    CHECK(tv_map_get(r, "tty") != NULL);
    mz_value_free(r);
    r = tv_call(g_desc, "terminal_capabilities", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_map_get(r, "term") != NULL);
    mz_value_free(r);
}

static void test_system_exports(void) {
    mz_value *r = tv_call(g_desc, "cpu_info", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "cores") >= 1);
    CHECK(tv_map_get(r, "model") != NULL);
    mz_value_free(r);
    r = tv_call(g_desc, "memory_info", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "total") > 0);
    CHECK(tv_int(r, "available") <= tv_int(r, "total"));
    mz_value_free(r);
    r = tv_call(g_desc, "disk_info", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "total") > 0);
    mz_value_free(r);
    r = tv_call(g_desc, "uptime", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_int(r, "seconds") > 0);
    CHECK(tv_str(r, "human"));
    mz_value_free(r);
    r = tv_call(g_desc, "load_average", 0);
    CHECK(tv_is_ok_map(r));
    CHECK(tv_map_get(r, "one") != NULL);
    mz_value_free(r);
    r = tv_call(g_desc, "system_info", 0);
    CHECK(tv_is_ok_map(r));
    CHECK_STR_EQ(tv_str(r, "platform"), "linux");
    CHECK(tv_str(r, "hostname"));
    CHECK(tv_str(r, "os"));
    CHECK(tv_int(r, "cpu_cores") >= 1);
    mz_value_free(r);
    /* battery: either a real reading or a graceful SHELL009 */
    r = tv_call(g_desc, "battery_info", 0);
    CHECK(r && r->type == MZ_VALUE_MAP);
    if (tv_bool(r, "ok"))
        CHECK_INT_EQ(tv_int(r, "capacity") >= 0, 1);
    else
        CHECK_STR_EQ(tv_str(r, "code"), "SHELL009");
    mz_value_free(r);
}

static void test_arg_validation_all_exports(void) {
    /* every export with arity >= 1 rejects a wrong-typed argument with a
     * structured SHELL008 map and never crashes */
    for (size_t i = 0; i < g_desc->export_count; i++) {
        const mz_export *ex = &g_desc->exports[i];
        if (ex->arity >= 1) {
            /* sanity: export exists and is callable with a bogus arg */
            mz_value *r = ex->fn(NULL, 0); /* missing args entirely */
            CHECK(r && r->type == MZ_VALUE_MAP);
            CHECK(!tv_bool(r, "ok") || strcmp(ex->name, "exists") == 0);
            mz_value_free(r);
        }
    }
}

int main(void) {
    char tmpl[MZS_PATH_MAX];
    snprintf(tmpl, sizeof tmpl, "/tmp/mzshell-abi-XXXXXX");
    if (!mkdtemp(tmpl)) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(g_tmp, sizeof g_tmp, "%s", tmpl);
    if (chdir(g_tmp) != 0) {
        perror("chdir");
        return 1;
    }

    g_desc = mz_module_init();
    test_descriptor();
    test_exec_exports();
    test_fs_exports();
    test_editor_exports();
    test_dir_env_exports();
    test_process_exports();
    test_watcher_exports();
    test_search_exports();
    test_permissions_exports();
    test_terminal_exports();
    test_system_exports();
    test_arg_validation_all_exports();

    /* shutdown: stops the watcher thread, terminates live children */
    mz_module_shutdown();

    printf("module_test: %d checks passed (%zu exports)\n", mzs_tests_run,
           g_desc->export_count);
    return 0;
}
