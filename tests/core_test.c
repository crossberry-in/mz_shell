/*
 * core_test.c — native unit tests for the mz_shell core (no Mozhi ABI).
 *
 * Drives include/mz_shell.h directly, so the pure core is testable without
 * any Mozhi runtime. All filesystem work happens under a private mkdtemp
 * directory: no test ever touches a real user directory (spec rule 9).
 *
 * Usage: core_test [unused-arg]   (kept for CI symmetry with module_test)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mz_shell.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "test_util.h"

static char g_tmp[MZS_PATH_MAX];

static void chdir_tmp(void) {
    if (chdir(g_tmp) != 0) {
        perror("chdir tmp");
        exit(1);
    }
}

static void write_fixture(const char *name, const char *content) {
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/%s", g_tmp, name);
    mzs_err err;
    memset(&err, 0, sizeof err);
    if (mzs_fs_write(path, content, strlen(content), &err) != 0) {
        fprintf(stderr, "fixture %s failed: %s\n", name, err.msg);
        exit(1);
    }
}

static void test_paths(void) {
    char out[MZS_PATH_MAX];
    CHECK(mzs_path_basename("/a/b/c.txt", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "c.txt");
    CHECK(mzs_path_basename("/a/b/", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "b");
    CHECK(mzs_path_basename("/", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "/");
    CHECK(mzs_path_basename("file", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "file");

    CHECK(mzs_path_dirname("/a/b/c.txt", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "/a/b");
    CHECK(mzs_path_dirname("/a/b/", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "/a");
    CHECK(mzs_path_dirname("file", out, sizeof out) == 0);
    CHECK_STR_EQ(out, ".");
    CHECK(mzs_path_dirname("/x", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "/");

    CHECK(mzs_path_extension("/a/b/archive.tar.gz", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "gz");
    CHECK(mzs_path_extension("/a/.hidden", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "");
    CHECK(mzs_path_extension("/a/name.", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "");
    CHECK(mzs_path_extension("/a/noext", out, sizeof out) == 0);
    CHECK_STR_EQ(out, "");
}

static void test_path_check(void) {
    mzs_err err;
    CHECK(mzs_path_check("/tmp/x", 0, &err) == 0);
    CHECK(mzs_path_check("", 0, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_PATH), 0);
    CHECK(mzs_path_check("/", 1, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_PATH), 0);
    CHECK(mzs_path_check("/", 0, &err) == 0); /* non-destructive is fine */
    CHECK(mzs_path_check("bad\npath", 0, &err) != 0);
    CHECK(mzs_path_check("bad\tpath", 0, &err) != 0);
}

static void test_policy(void) {
    mzs_err err;
    CHECK_INT_EQ(mzs_policy_get(), MZS_POLICY_STANDARD);
    CHECK(mzs_policy_allows(MZS_OP_READ, &err));
    CHECK(mzs_policy_allows(MZS_OP_MODIFY, &err));
    CHECK(mzs_policy_allows(MZS_OP_EXEC, &err));
    CHECK(!mzs_policy_allows(MZS_OP_KILL, &err));
    CHECK_INT_EQ(err.code[0], 'S'); /* denial filled the err */

    CHECK(mzs_policy_set("safe", &err) == 0);
    CHECK_INT_EQ(mzs_policy_get(), MZS_POLICY_SAFE);
    CHECK(mzs_policy_allows(MZS_OP_READ, &err));
    CHECK(!mzs_policy_allows(MZS_OP_MODIFY, &err));
    CHECK_INT_EQ(strcmp(err.code, MZS_E_POLICY), 0);
    CHECK(!mzs_policy_allows(MZS_OP_EXEC, &err));
    CHECK(mzs_policy_set("unrestricted", &err) == 0);
    CHECK(mzs_policy_allows(MZS_OP_KILL, &err));
    CHECK(mzs_policy_set("bogus", &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_ARGS), 0);
    CHECK(mzs_policy_set("standard", &err) == 0);
}

static void test_allowlist(void) {
    mzs_err err;
    const char *list1[] = {"git", "mz", "ls"};
    CHECK(mzs_allowlist_set(list1, 3, &err) == 0);
    CHECK(mzs_allowlist_active());
    CHECK(mzs_allowlist_check("git", NULL, &err));
    CHECK(mzs_allowlist_check(NULL, "git status --porcelain", &err));
    CHECK(mzs_allowlist_check(NULL, "  git   status", &err));
    CHECK(!mzs_allowlist_check("curl", NULL, &err));
    CHECK_INT_EQ(strcmp(err.code, MZS_E_POLICY), 0);
    /* a path's basename is what gets checked */
    CHECK(mzs_allowlist_check("/usr/bin/git", NULL, &err));
    /* empty allowlist disables the check */
    CHECK(mzs_allowlist_set(NULL, 0, &err) == 0);
    CHECK(!mzs_allowlist_active());
    CHECK(mzs_allowlist_check("curl", NULL, &err));
    /* bad entries rejected */
    const char *list2[] = {"git", ""};
    CHECK(mzs_allowlist_set(list2, 2, &err) != 0);
    CHECK(!mzs_allowlist_active());
}

static void test_fs_roundtrip(void) {
    mzs_err err;
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/rt.txt", g_tmp);

    CHECK(mzs_fs_write(path, "hello\nworld", 11, &err) == 0);
    char *data;
    size_t len;
    CHECK(mzs_fs_read(path, &data, &len, &err) == 0);
    CHECK_INT_EQ(len, 11);
    CHECK(memcmp(data, "hello\nworld", 11) == 0);
    free(data);

    /* append */
    CHECK(mzs_fs_append(path, "!", 1, &err) == 0);
    CHECK(mzs_fs_read(path, &data, &len, &err) == 0);
    CHECK_INT_EQ(len, 12);
    CHECK(memcmp(data, "hello\nworld!", 12) == 0);
    free(data);

    /* stat */
    mzs_stat_info st;
    CHECK(mzs_fs_stat(path, &st, &err) == 0);
    CHECK_INT_EQ(st.size, 12);
    CHECK(st.is_file && !st.is_dir);
    CHECK_INT_EQ(st.perms & 0777, 0644);

    /* exists/is_file/is_dir */
    CHECK(mzs_fs_exists(path));
    CHECK(!mzs_fs_exists("/nonexistent/mz_shell_probe"));
    char dirpath[MZS_PATH_MAX];
    snprintf(dirpath, sizeof dirpath, "%s/rt_dir", g_tmp);
    CHECK(mzs_fs_mkdir(dirpath, &err) == 0);
    CHECK(mzs_fs_exists(dirpath));

    /* remove refuses directories, rmdir refuses non-empty dirs */
    CHECK(mzs_fs_remove(dirpath, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_PATH), 0);
    CHECK(mzs_fs_rmdir(path, &err) != 0);
    CHECK(mzs_fs_exists(dirpath)); /* still there */
    CHECK(mzs_fs_rmdir(dirpath, &err) == 0);
    CHECK(!mzs_fs_exists(dirpath));
    CHECK(mzs_fs_remove(path, &err) == 0);
    CHECK(!mzs_fs_exists(path));

    /* the root is refused for destructive ops */
    CHECK(mzs_fs_remove("/", &err) != 0);
    CHECK(mzs_fs_rmdir("/", &err) != 0);

    /* empty paths are refused */
    CHECK(mzs_fs_write("", "x", 1, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_PATH), 0);
}

static void test_copy_move(void) {
    mzs_err err;
    char a[MZS_PATH_MAX], b[MZS_PATH_MAX], c[MZS_PATH_MAX];
    snprintf(a, sizeof a, "%s/cm_a.txt", g_tmp);
    snprintf(b, sizeof b, "%s/cm_b.txt", g_tmp);
    snprintf(c, sizeof c, "%s/cm_c.txt", g_tmp);
    write_fixture("cm_a.txt", "copy me");

    CHECK(mzs_fs_copy(a, b, &err) == 0);
    char *data;
    size_t len;
    CHECK(mzs_fs_read(b, &data, &len, &err) == 0);
    CHECK_STR_EQ(data, "copy me");
    free(data);

    CHECK(mzs_fs_move(b, c, &err) == 0);
    CHECK(!mzs_fs_exists(b));
    CHECK(mzs_fs_exists(c));

    /* rename() is the same core operation */
    CHECK(mzs_fs_move(c, b, &err) == 0);
    CHECK(mzs_fs_exists(b));

    /* copying a missing source reports SHELL003 */
    CHECK(mzs_fs_copy("/nonexistent/mz_shell_src", a, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_NOENT), 0);
    /* copying a directory is refused (no recursive ops) */
    char sub[MZS_PATH_MAX];
    snprintf(sub, sizeof sub, "%s/cm_dir", g_tmp);
    CHECK(mzs_fs_mkdir(sub, &err) == 0);
    CHECK(mzs_fs_copy(sub, a, &err) != 0);
    CHECK(mzs_fs_remove(a, &err) == 0);
    CHECK(mzs_fs_remove(b, &err) == 0);
    CHECK(mzs_fs_rmdir(sub, &err) == 0);
}

static void test_mkdir_all(void) {
    mzs_err err;
    char deep[MZS_PATH_MAX];
    snprintf(deep, sizeof deep, "%s/mk/a/b/c", g_tmp);
    CHECK(mzs_fs_mkdir_all(deep, &err) == 0);
    CHECK(mzs_fs_exists(deep));
    /* idempotent */
    CHECK(mzs_fs_mkdir_all(deep, &err) == 0);
    char sub[MZS_PATH_MAX];
    snprintf(sub, sizeof sub, "%s/mk", g_tmp);
    mzs_namelist dirs;
    CHECK(mzs_fs_list_dirs(sub, &dirs, &err) == 0);
    CHECK_INT_EQ(dirs.count, 1);
    CHECK_STR_EQ(dirs.items[0], "a");
    mzs_namelist_free(&dirs);
    /* cleanup: files first, then dirs (no recursive delete in mz_shell) */
    CHECK(mzs_fs_rmdir(deep, &err) == 0);
    snprintf(deep, sizeof deep, "%s/mk/a/b", g_tmp);
    CHECK(mzs_fs_rmdir(deep, &err) == 0);
    snprintf(deep, sizeof deep, "%s/mk/a", g_tmp);
    CHECK(mzs_fs_rmdir(deep, &err) == 0);
    snprintf(deep, sizeof deep, "%s/mk", g_tmp);
    CHECK(mzs_fs_rmdir(deep, &err) == 0);
}

static void test_list_walk(void) {
    mzs_err err;
    write_fixture("w1.txt", "one");
    write_fixture("w2.txt", "two");
    char sub[MZS_PATH_MAX];
    snprintf(sub, sizeof sub, "%s/wsub", g_tmp);
    CHECK(mzs_fs_mkdir(sub, &err) == 0);
    char subfile[MZS_PATH_MAX];
    snprintf(subfile, sizeof subfile, "%s/wsub/inner.txt", g_tmp);
    mzs_err tmp_err;
    mzs_fs_write(subfile, "inner", 5, &tmp_err);

    mzs_namelist names;
    CHECK(mzs_fs_list(g_tmp, &names, &err) == 0);
    CHECK(names.count >= 3);
    /* sorted order */
    int saw_w1 = 0, saw_w2 = 0, saw_wsub = 0;
    for (size_t i = 0; i < names.count; i++) {
        if (strcmp(names.items[i], "w1.txt") == 0)
            saw_w1 = 1;
        if (strcmp(names.items[i], "w2.txt") == 0)
            saw_w2 = 1;
        if (strcmp(names.items[i], "wsub") == 0)
            saw_wsub = 1;
    }
    CHECK(saw_w1 && saw_w2 && saw_wsub);
    mzs_namelist_free(&names);

    /* walk visits nested entries with depth */
    char walk_root[MZS_PATH_MAX];
    snprintf(walk_root, sizeof walk_root, "%s/wtree", g_tmp);
    char wsub[MZS_PATH_MAX];
    snprintf(wsub, sizeof wsub, "%s/wtree/sub", g_tmp);
    CHECK(mzs_fs_mkdir(walk_root, &err) == 0);
    CHECK(mzs_fs_mkdir(wsub, &err) == 0);
    char f1[MZS_PATH_MAX];
    snprintf(f1, sizeof f1, "%s/wtree/a.txt", g_tmp);
    mzs_fs_write(f1, "A", 1, &tmp_err);
    char f2[MZS_PATH_MAX];
    snprintf(f2, sizeof f2, "%s/wtree/sub/b.txt", g_tmp);
    mzs_fs_write(f2, "B", 1, &tmp_err);

    mzs_walk_result walk;
    CHECK(mzs_fs_walk(walk_root, &walk, &err) == 0);
    CHECK_INT_EQ(walk.count, 3); /* a.txt, sub, sub/b.txt */
    CHECK(!walk.truncated);
    int saw_sub = 0, saw_b = 0;
    for (size_t i = 0; i < walk.count; i++) {
        if (strcmp(walk.items[i].path, "sub") == 0) {
            CHECK(walk.items[i].is_dir);
            CHECK_INT_EQ(walk.items[i].depth, 1);
            saw_sub = 1;
        }
        if (strcmp(walk.items[i].path, "sub/b.txt") == 0) {
            CHECK(!walk.items[i].is_dir);
            saw_b = 1;
        }
    }
    CHECK(saw_sub && saw_b);
    mzs_walk_result_free(&walk);

    /* cleanup */
    mzs_fs_remove(f2, &tmp_err);
    mzs_fs_rmdir(wsub, &tmp_err);
    mzs_fs_rmdir(walk_root, &tmp_err);
    mzs_fs_remove(subfile, &tmp_err);
    mzs_fs_rmdir(sub, &tmp_err);
    CHECK(!mzs_fs_exists(sub));
}

static void test_lines(void) {
    mzs_err err;
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/lines.txt", g_tmp);
    write_fixture("lines.txt", "alpha\nbeta\ngamma\n");

    mzs_lines lines;
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 3);
    CHECK_STR_EQ(lines.items[0], "alpha");
    CHECK_STR_EQ(lines.items[2], "gamma");
    mzs_lines_free(&lines);

    /* CRLF input normalizes */
    write_fixture("crlf.txt", "one\r\ntwo\r\n");
    snprintf(path, sizeof path, "%s/crlf.txt", g_tmp);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 2);
    CHECK_STR_EQ(lines.items[0], "one");
    mzs_lines_free(&lines);

    /* file without trailing newline */
    write_fixture("notrail.txt", "x\ny");
    snprintf(path, sizeof path, "%s/notrail.txt", g_tmp);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 2);
    mzs_lines_free(&lines);

    /* empty file */
    write_fixture("empty.txt", "");
    snprintf(path, sizeof path, "%s/empty.txt", g_tmp);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 0);
    mzs_lines_free(&lines);
}

static void test_editor(void) {
    mzs_err err;
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/edit.txt", g_tmp);
    write_fixture("edit.txt", "l1\nl2\nl3\nl4\n");

    /* replace_line */
    CHECK(mzs_file_replace_line(path, 2, "CHANGED", &err) == 0);
    mzs_lines lines;
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_STR_EQ(lines.items[1], "CHANGED");
    mzs_lines_free(&lines);
    /* out-of-range line rejected and file untouched */
    CHECK(mzs_file_replace_line(path, 9, "X", &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_ARGS), 0);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 4);
    mzs_lines_free(&lines);

    /* insert_line (position shifts the rest down) */
    CHECK(mzs_file_insert_line(path, 1, "TOP", &err) == 0);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 5);
    CHECK_STR_EQ(lines.items[0], "TOP");
    mzs_lines_free(&lines);

    /* append_line */
    CHECK(mzs_file_append_line(path, "BOTTOM", &err) == 0);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 6);
    CHECK_STR_EQ(lines.items[5], "BOTTOM");
    mzs_lines_free(&lines);

    /* delete_lines: removes lines 2..3 (l1, CHANGED) */
    CHECK(mzs_file_delete_lines(path, 2, 3, &err) == 0);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 4);
    CHECK_STR_EQ(lines.items[0], "TOP");
    CHECK_STR_EQ(lines.items[1], "l3");
    CHECK_STR_EQ(lines.items[3], "BOTTOM");
    mzs_lines_free(&lines);

    /* prepend (raw content, multi-line) */
    CHECK(mzs_file_prepend(path, "# header\n", &err) == 0);
    char *data;
    size_t len;
    CHECK(mzs_fs_read(path, &data, &len, &err) == 0);
    CHECK(strncmp(data, "# header\nTOP", 12) == 0);
    free(data);

    /* replace (first-occurrence literal, counts hits) */
    long long count = 0;
    CHECK(mzs_file_replace(path, "l3", "L3", &count, &err) == 0);
    CHECK_INT_EQ(count, 1);
    CHECK(mzs_file_replace(path, "nothing-here", "x", &count, &err) == 0);
    CHECK_INT_EQ(count, 0);
    CHECK(mzs_file_replace(path, "", "x", &count, &err) != 0); /* empty needle */

    /* replace with different lengths must keep the byte stream intact
     * (read and write offsets diverge; regression-guarded) */
    snprintf(path, sizeof path, "%s/repl.txt", g_tmp);
    write_fixture("repl.txt", "aaa X bbb X ccc\n");
    CHECK(mzs_file_replace(path, "X", "LONGTOKEN", &count, &err) == 0);
    CHECK_INT_EQ(count, 2);
    CHECK(mzs_fs_read(path, &data, &len, &err) == 0);
    CHECK_STR_EQ(data, "aaa LONGTOKEN bbb LONGTOKEN ccc\n");
    free(data);
    CHECK(mzs_file_replace(path, "LONGTOKEN", "Z", &count, &err) == 0);
    CHECK_INT_EQ(count, 2);
    CHECK(mzs_fs_read(path, &data, &len, &err) == 0);
    CHECK_STR_EQ(data, "aaa Z bbb Z ccc\n");
    free(data);

    /* patch: mixed replace/insert/delete, applied atomically */
    snprintf(path, sizeof path, "%s/patch.txt", g_tmp);
    write_fixture("patch.txt", "a\nb\nc\nd\n");
    mzs_patch_op real_ops[3];
    memset(real_ops, 0, sizeof real_ops);
    real_ops[0].action = MZS_PATCH_REPLACE;
    real_ops[0].line = 2;
    real_ops[0].content = "B2";
    real_ops[1].action = MZS_PATCH_INSERT;
    real_ops[1].line = 1;
    real_ops[1].content = "A0";
    real_ops[2].action = MZS_PATCH_DELETE;
    real_ops[2].line = 4;
    CHECK(mzs_file_patch(path, real_ops, 3, &err) == 0);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    /* Documented contract: inserts are applied first in a single
     * descending-line pass, then replaces/deletes run against the shifted
     * layout. Original file: a b c d.
     *   insert(1, "A0")  -> A0 a b c d
     *   replace(2, "B2") -> A0 B2 b c d
     *   delete(4)        -> A0 B2 b d
     */
    CHECK_INT_EQ(lines.count, 4);
    CHECK_STR_EQ(lines.items[0], "A0");
    CHECK_STR_EQ(lines.items[1], "B2");
    CHECK_STR_EQ(lines.items[2], "b");
    CHECK_STR_EQ(lines.items[3], "d");
    mzs_lines_free(&lines);

    /* conflicting patch rejected and file untouched (rollback) */
    mzs_patch_op bad[2];
    memset(bad, 0, sizeof bad);
    bad[0].action = MZS_PATCH_REPLACE;
    bad[0].line = 1;
    bad[0].content = "x";
    bad[1].action = MZS_PATCH_DELETE;
    bad[1].line = 1;
    CHECK(mzs_file_patch(path, bad, 2, &err) != 0);
    CHECK(mzs_file_read_lines(path, &lines, &err) == 0);
    CHECK_INT_EQ(lines.count, 4); /* unchanged by the failed patch */
    mzs_lines_free(&lines);

    /* out-of-range patch rejected */
    bad[0].action = MZS_PATCH_DELETE;
    bad[0].line = 99;
    bad[1].action = MZS_PATCH_DELETE;
    bad[1].line = 1;
    CHECK(mzs_file_patch(path, bad, 2, &err) != 0);
}

static void test_backup_restore(void) {
    mzs_err err;
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/bak.txt", g_tmp);
    write_fixture("bak.txt", "original");
    char backup[MZS_PATH_MAX];
    CHECK(mzs_file_backup(path, backup, sizeof backup, &err) == 0);
    CHECK(strstr(backup, ".mzbak-") != NULL);
    CHECK(mzs_fs_write(path, "modified", 8, &err) == 0);
    CHECK(mzs_file_restore(path, backup, &err) == 0);
    char *data;
    size_t len;
    CHECK(mzs_fs_read(path, &data, &len, &err) == 0);
    CHECK_STR_EQ(data, "original");
    free(data);
    CHECK(mzs_fs_remove(path, &err) == 0);
    CHECK(mzs_fs_remove(backup, &err) == 0);
    /* restoring from a missing backup reports SHELL003 */
    CHECK(mzs_file_restore(path, "/nonexistent/mz_shell_bak", &err) != 0);
}

static void test_diff(void) {
    mzs_err err;
    char a[MZS_PATH_MAX], b[MZS_PATH_MAX];
    snprintf(a, sizeof a, "%s/diff_a.txt", g_tmp);
    snprintf(b, sizeof b, "%s/diff_b.txt", g_tmp);
    write_fixture("diff_a.txt", "same\nkeep\nold1\nold2\ntail\n");
    write_fixture("diff_b.txt", "same\nkeep\nnew1\ntail\n");

    mzs_diff_result diff;
    CHECK(mzs_diff_files(a, b, &diff, &err) == 0);
    CHECK_INT_EQ(diff.added, 1);
    CHECK_INT_EQ(diff.removed, 2);
    CHECK_INT_EQ(diff.hunk_count, 1);
    CHECK_INT_EQ(diff.hunks[0].a_start, 3);
    CHECK_INT_EQ(diff.hunks[0].a_end, 4);
    CHECK_INT_EQ(diff.hunks[0].b_start, 3);
    CHECK_INT_EQ(diff.hunks[0].b_end, 3);
    CHECK(!diff.approx);
    mzs_diff_result_free(&diff);

    /* identical files */
    CHECK(mzs_diff_files(a, a, &diff, &err) == 0);
    CHECK_INT_EQ(diff.added, 0);
    CHECK_INT_EQ(diff.removed, 0);
    CHECK_INT_EQ(diff.hunk_count, 0);
    mzs_diff_result_free(&diff);

    /* missing file */
    CHECK(mzs_diff_files(a, "/nonexistent/mz_shell_x", &diff, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_NOENT), 0);
}

static void test_exec(void) {
    mzs_err err;
    mzs_exec_result res;

    /* happy path with both streams */
    CHECK(mzs_exec_sh("printf 'out'; printf 'err' >&2", 0, &res, &err) == 0);
    CHECK(res.ran);
    CHECK_STR_EQ(res.stdout_buf, "out");
    CHECK_STR_EQ(res.stderr_buf, "err");
    CHECK_INT_EQ(res.exit_code, 0);
    CHECK(res.exit_code == 0 && !res.timed_out && !res.signaled);
    CHECK(res.duration_ms >= 0.0);
    mzs_exec_result_free(&res);

    /* nonzero exit is reported, not an error */
    CHECK(mzs_exec_sh("exit 3", 0, &res, &err) == 0);
    CHECK_INT_EQ(res.exit_code, 3);
    mzs_exec_result_free(&res);

    /* a missing command under sh -c still RUNS the shell: it exits 127 and
     * is reported as a failed command (never an error, never a success).
     * SHELL001 is reserved for direct program launches (exec_args/spawn)
     * whose exec itself fails with ENOENT. */
    CHECK(mzs_exec_sh("definitely-not-a-real-command-xyz", 0, &res, &err) == 0);
    CHECK_INT_EQ(res.exit_code, 127);
    CHECK(!res.timed_out && !res.signaled);
    mzs_exec_result_free(&res);

    /* timeout kills the child and reports timed_out */
    CHECK(mzs_exec_sh("sleep 5", 1, &res, &err) == 0);
    CHECK(res.timed_out);
    CHECK_INT_EQ(res.exit_code, -1);
    CHECK(res.duration_ms >= 900.0 && res.duration_ms < 4000.0);
    mzs_exec_result_free(&res);

    /* exec_in runs in the given directory (pwd prints a trailing newline) */
    CHECK(mzs_exec_command("pwd", g_tmp, NULL, 0, 1, &res, &err) == 0);
    char expected_cwd[MZS_PATH_MAX + 2];
    snprintf(expected_cwd, sizeof expected_cwd, "%s\n", g_tmp);
    CHECK_STR_EQ(res.stdout_buf, expected_cwd);
    mzs_exec_result_free(&res);
    /* exec_in with a non-directory is rejected */
    CHECK(mzs_exec_command("pwd", "/etc/hostname", NULL, 0, 1, &res, &err) != 0);
    mzs_exec_result_free(&res);

    /* exec_args: no shell involved, arguments passed verbatim */
    const char *argv[] = {"echo", "a b", "c", NULL};
    CHECK(mzs_exec_argv(argv, &res, &err) == 0);
    CHECK_STR_EQ(res.stdout_buf, "a b c\n");
    mzs_exec_result_free(&res);
    /* missing program reports SHELL001 */
    const char *bad[] = {"definitely-not-real-xyz", NULL};
    CHECK(mzs_exec_argv(bad, &res, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_CMD), 0);
    mzs_exec_result_free(&res);

    /* which + command existence */
    char *sh = mzs_which("sh", &err);
    CHECK(sh && sh[0] == '/');
    free(sh);
    char *none = mzs_which("definitely-not-real-xyz", &err);
    CHECK(!none);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_CMD), 0);

    /* SIGTERM handling is reported as signaled */
    CHECK(mzs_exec_sh("kill -TERM $$", 0, &res, &err) == 0);
    CHECK(res.signaled);
    CHECK_INT_EQ(res.signal, 15);
    CHECK_INT_EQ(res.exit_code, -1);
    mzs_exec_result_free(&res);
}

static void test_process_manager(void) {
    mzs_err err;
    const char *argv1[] = {"echo", "spawned", NULL};
    long pid = mzs_proc_spawn("echo", argv1, &err);
    CHECK(pid > 0);

    mzs_proc_state st;
    CHECK(mzs_proc_poll(pid, &st, &err) == 0);
    CHECK(!st.exited || st.exit_code == 0); /* may have exited already */
    CHECK(mzs_proc_wait(pid, &st, &err) == 0);
    CHECK(st.exited);
    CHECK_INT_EQ(st.exit_code, 0);

    char *output;
    size_t olen;
    CHECK(mzs_proc_output(pid, &output, &olen, &err) == 0);
    CHECK_STR_EQ(output, "spawned\n");
    free(output);

    /* exit status after wait is sticky */
    CHECK(mzs_proc_poll(pid, &st, &err) == 0);
    CHECK(st.exited && st.exit_code == 0);

    /* unknown pid is an error, not a crash */
    CHECK(mzs_proc_wait(999999, &st, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_PROC), 0);

    /* exit code of a failing child */
    const char *argv2[] = {"sh", "-c", "exit 7", NULL};
    long pid2 = mzs_proc_spawn("sh", argv2, &err);
    CHECK(pid2 > 0);
    CHECK(mzs_proc_wait(pid2, &st, &err) == 0);
    CHECK_INT_EQ(st.exit_code, 7);
    mzs_proc_output(pid2, &output, &olen, &err);
    free(output);

    /* spawn of a missing program reports SHELL001 */
    const char *bad[] = {"definitely-not-real-xyz", NULL};
    CHECK(mzs_proc_spawn("definitely-not-real-xyz", bad, &err) < 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_CMD), 0);

    /* /proc inspection */
    long count;
    CHECK(mzs_proc_count(&count, &err) == 0);
    CHECK(count > 10);
    CHECK(mzs_proc_exists((long)getpid()));
    CHECK(!mzs_proc_exists(999999));

    mzs_proc_info info;
    CHECK(mzs_proc_get((long)getpid(), &info, &err) == 0);
    CHECK_INT_EQ(info.pid, (long)getpid());
    CHECK(info.name[0] != '\0');
    CHECK_INT_EQ(info.ppid, (long)getppid());
    CHECK(info.threads >= 1);
    free(info.cmdline);

    mzs_proc_list list;
    CHECK(mzs_proc_list_all(&list, &err) == 0);
    CHECK(list.count > 10);
    CHECK(list.count <= MZS_PROC_LIST_MAX);
    mzs_proc_list_free(&list);

    /* terminate needs UNRESTRICTED */
    const char *argv3[] = {"sleep", "60", NULL};
    long pid3 = mzs_proc_spawn("sleep", argv3, &err);
    CHECK(pid3 > 0);
    CHECK(mzs_proc_terminate(pid3, &err) != 0); /* STANDARD denies kill */
    CHECK_INT_EQ(strcmp(err.code, MZS_E_POLICY), 0);
    CHECK(mzs_policy_set("unrestricted", &err) == 0);
    CHECK(mzs_proc_terminate(pid3, &err) == 0);
    CHECK(mzs_proc_wait(pid3, &st, &err) == 0);
    CHECK(st.signaled || st.exit_code != 0 || !st.exited);
    CHECK(mzs_policy_set("standard", &err) == 0);
}

static void sleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static void test_watcher(void) {
    mzs_err err;
    char root[MZS_PATH_MAX];
    snprintf(root, sizeof root, "%s/watch", g_tmp);
    CHECK(mzs_fs_mkdir(root, &err) == 0);

    long id = mzs_watch_add(root, 1, 0, &err);
    CHECK(id > 0);

    /* a direct fopen/fwrite/fclose produces created + modified on the
     * final path */
    char file[MZS_PATH_MAX];
    snprintf(file, sizeof file, "%s/new.txt", root);
    {
        FILE *f = fopen(file, "wb");
        CHECK(f != NULL);
        fwrite("hi", 1, 2, f);
        fclose(f);
    }

    int saw_created = 0, saw_modified = 0, saw_deleted = 0, saw_moved = 0;
    for (int attempt = 0; attempt < 40; attempt++) {
        mzs_watch_events events;
        CHECK(mzs_watch_poll(&events, &err) == 0);
        for (size_t i = 0; i < events.count; i++) {
            if (strstr(events.items[i].path, "new.txt")) {
                if (strcmp(events.items[i].event, "created") == 0)
                    saw_created = 1;
                if (strcmp(events.items[i].event, "modified") == 0)
                    saw_modified = 1;
            }
        }
        mzs_watch_events_free(&events);
        if (saw_created)
            break;
        sleep_ms(50);
    }
    CHECK(saw_created);
    CHECK(saw_modified);

    /* mz_shell's atomic write (temp + rename) reports the publication as a
     * moved event on the final path — document that behavior */
    mzs_err tmp_err;
    CHECK(mzs_fs_write(file, "hi there", 8, &tmp_err) == 0);
    for (int attempt = 0; attempt < 40 && !saw_moved; attempt++) {
        mzs_watch_events events;
        CHECK(mzs_watch_poll(&events, &err) == 0);
        for (size_t i = 0; i < events.count; i++) {
            if (strstr(events.items[i].path, "new.txt") &&
                strcmp(events.items[i].event, "moved") == 0)
                saw_moved = 1;
        }
        mzs_watch_events_free(&events);
        if (!saw_moved)
            sleep_ms(50);
    }
    CHECK(saw_moved);

    /* delete -> deleted */
    CHECK(mzs_fs_remove(file, &tmp_err) == 0);
    for (int attempt = 0; attempt < 40 && !saw_deleted; attempt++) {
        mzs_watch_events events;
        CHECK(mzs_watch_poll(&events, &err) == 0);
        for (size_t i = 0; i < events.count; i++) {
            if (strstr(events.items[i].path, "new.txt") &&
                strcmp(events.items[i].event, "deleted") == 0)
                saw_deleted = 1;
        }
        mzs_watch_events_free(&events);
        if (!saw_deleted)
            sleep_ms(50);
    }
    CHECK(saw_deleted);

    /* unwatch stops the events */
    CHECK(mzs_watch_remove(id, &err) == 0);
    CHECK(mzs_watch_remove(id, &err) != 0); /* second remove fails */
    CHECK(mzs_fs_rmdir(root, &tmp_err) == 0);
}

static void test_search(void) {
    mzs_err err;
    char root[MZS_PATH_MAX];
    snprintf(root, sizeof root, "%s/search", g_tmp);
    CHECK(mzs_fs_mkdir_all(root, &err) == 0);
    char sub[MZS_PATH_MAX];
    snprintf(sub, sizeof sub, "%s/nested", root);
    CHECK(mzs_fs_mkdir(sub, &err) == 0);
    char gitdir[MZS_PATH_MAX];
    snprintf(gitdir, sizeof gitdir, "%s/.git", root);
    CHECK(mzs_fs_mkdir(gitdir, &err) == 0);

    char f1[MZS_PATH_MAX], f2[MZS_PATH_MAX], f3[MZS_PATH_MAX], fg[MZS_PATH_MAX];
    snprintf(f1, sizeof f1, "%s/code.txt", root);
    snprintf(f2, sizeof f2, "%s/nested/more.txt", root);
    snprintf(f3, sizeof f3, "%s/binary.dat", root);
    snprintf(fg, sizeof fg, "%s/hidden.txt", gitdir);
    mzs_err tmp_err;
    mzs_fs_write(f1, "hello world\nsecond line hello\nbye\n",
                 strlen("hello world\nsecond line hello\nbye\n"), &tmp_err);
    mzs_fs_write(f2, "nothing relevant\nhello again\n",
                 strlen("nothing relevant\nhello again\n"), &tmp_err);
    /* explicit byte array: "hello" + NUL + "binary" (a real binary file) */
    {
        const char bin[12] = {(char)104, (char)101, (char)108, (char)108,
                              (char)111, 0,          (char)98,   (char)105,
                              (char)110, (char)97,   (char)114, (char)121};
        mzs_fs_write(f3, bin, 11, &tmp_err);
    }
    mzs_fs_write(fg, "hello inside git", strlen("hello inside git"), &tmp_err);

    /* fixed-string grep */
    mzs_search_result res;
    CHECK(mzs_search_text(root, "hello", 0, &res, &err) == 0);
    CHECK_INT_EQ(res.total, 3); /* code.txt x2 + more.txt x1; binary skipped */
    CHECK_INT_EQ(res.count, 3);
    CHECK(res.items[0].line > 0);
    CHECK(strstr(res.items[0].text, "hello") != NULL);
    CHECK_INT_EQ(res.skipped_binaries, 1);
    mzs_search_result_free(&res);

    /* .git is excluded */
    CHECK(mzs_search_text(root, "inside git", 0, &res, &err) == 0);
    CHECK_INT_EQ(res.total, 0);
    mzs_search_result_free(&res);

    /* count-only mode */
    CHECK(mzs_search_text(root, "hello", 1, &res, &err) == 0);
    CHECK_INT_EQ(res.total, 3);
    CHECK_INT_EQ(res.count, 0);
    mzs_search_result_free(&res);

    /* regex search */
    CHECK(mzs_search_regex(root, "^second", 0, &res, &err) == 0);
    CHECK_INT_EQ(res.total, 1);
    mzs_search_result_free(&res);
    /* invalid regex is SHELL008 */
    CHECK(mzs_search_regex(root, "([", 0, &res, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_ARGS), 0);

    /* filename glob + substring */
    CHECK(mzs_search_names(root, "*.txt", 0, &res, &err) == 0);
    CHECK_INT_EQ(res.total, 2); /* code.txt + nested/more.txt (not binary.dat) */
    mzs_search_result_free(&res);
    CHECK(mzs_search_names(root, "CODE", 1, &res, &err) == 0);
    CHECK_INT_EQ(res.total, 1);
    CHECK_STR_EQ(res.items[0].file, "code.txt");
    mzs_search_result_free(&res);

    /* empty pattern rejected */
    CHECK(mzs_search_text(root, "", 0, &res, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_ARGS), 0);
    /* missing root rejected */
    CHECK(mzs_search_text("/nonexistent/mz_shell_root", "x", 0, &res, &err) !=
          0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_NOENT), 0);

    /* cleanup */
    mzs_fs_remove(f1, &tmp_err);
    mzs_fs_remove(f2, &tmp_err);
    mzs_fs_remove(f3, &tmp_err);
    mzs_fs_remove(fg, &tmp_err);
    mzs_fs_rmdir(sub, &tmp_err);
    mzs_fs_rmdir(gitdir, &tmp_err);
    mzs_fs_rmdir(root, &tmp_err);
}

static void test_env(void) {
    mzs_err err;
    char *got = mzs_env_get("MZS_TEST_VAR", &err);
    CHECK(!got); /* not set yet */
    CHECK(mzs_env_set("MZS_TEST_VAR", "value42", &err) == 0);
    got = mzs_env_get("MZS_TEST_VAR", &err);
    CHECK(got && strcmp(got, "value42") == 0);
    free(got);
    CHECK(mzs_env_remove("MZS_TEST_VAR", &err) == 0);
    got = mzs_env_get("MZS_TEST_VAR", &err);
    CHECK(!got);
    /* env iteration yields at least PATH */
    int saw_path = 0;
    for (size_t i = 0;; i++) {
        char *entry = mzs_env_next(i);
        if (!entry)
            break;
        if (strncmp(entry, "PATH=", 5) == 0)
            saw_path = 1;
    }
    CHECK(saw_path);
}

static void test_sysinfo(void) {
    mzs_err err;
    char buf[256];
    CHECK(mzs_sys_hostname(buf, sizeof buf, &err) == 0);
    CHECK(buf[0] != '\0');
    CHECK(mzs_sys_username(buf, sizeof buf, &err) == 0);
    CHECK(buf[0] != '\0');
    CHECK(mzs_sys_kernel(buf, sizeof buf, &err) == 0);
    CHECK(buf[0] != '\0');
    CHECK(mzs_sys_arch(buf, sizeof buf, &err) == 0);
    CHECK(buf[0] != '\0');
    CHECK(mzs_sys_platform(buf, sizeof buf, &err) == 0);
    CHECK_STR_EQ(buf, "linux");
    CHECK(mzs_os_release(buf, sizeof buf, &err) == 0);
    CHECK(buf[0] != '\0');

    double uptime;
    CHECK(mzs_sys_uptime(&uptime, &err) == 0);
    CHECK(uptime > 0);
    double loads[3];
    CHECK(mzs_sys_loads(loads, &err) == 0);
    CHECK(loads[0] >= 0);

    long long total, available;
    CHECK(mzs_sys_memory(&total, &available, &err) == 0);
    CHECK(total > 0);
    CHECK(available <= total);

    long cores;
    char model[256];
    CHECK(mzs_sys_cpu(model, sizeof model, &cores, &err) == 0);
    CHECK(cores >= 1);

    /* battery is gracefully reported as absent on CI machines */
    int capacity, found;
    char status[64];
    int rc = mzs_sys_battery(&capacity, status, sizeof status, &found, &err);
    CHECK(rc == 0 || rc == -1);
    if (rc == 0)
        CHECK(found);
    else
        CHECK(!found);
    (void)capacity;
    (void)status;
}

static void test_disk_and_temp(void) {
    mzs_err err;
    long long total, used, available;
    CHECK(mzs_fs_disk_usage(".", &total, &used, &available, &err) == 0);
    CHECK(total > 0);
    CHECK(available <= total);

    char path[MZS_PATH_MAX];
    CHECK(mzs_fs_create_temp_file(path, sizeof path, &err) == 0);
    CHECK(mzs_fs_exists(path));
    mzs_err tmp_err;
    mzs_fs_remove(path, &tmp_err);
    CHECK(mzs_fs_create_temp_dir(path, sizeof path, &err) == 0);
    CHECK(mzs_fs_exists(path));
    mzs_fs_rmdir(path, &tmp_err);
    CHECK(mzs_fs_temp_dir(path, sizeof path, &err) == 0);
    CHECK(path[0] == '/');
}

static void test_terminal(void) {
    mzs_err err;
    char *out;
    CHECK(mzs_term_color("hi", "red", &out, &err) == 0);
    CHECK_STR_EQ(out, "\033[31mhi\033[0m");
    free(out);
    CHECK(mzs_term_color("hi", "bold", &out, &err) == 0);
    CHECK_STR_EQ(out, "\033[1mhi\033[0m");
    free(out);
    CHECK(mzs_term_color("hi", "notacolor", &out, &err) != 0);
    CHECK_INT_EQ(strcmp(err.code, MZS_E_ARGS), 0);

    CHECK(mzs_term_clear(&out) == 0);
    CHECK_STR_EQ(out, "\033[2J\033[H");
    free(out);

    CHECK(mzs_term_cursor("home", &out, &err) == 0);
    CHECK_STR_EQ(out, "\033[H");
    free(out);
    CHECK(mzs_term_cursor("up:3", &out, &err) == 0);
    CHECK_STR_EQ(out, "\033[3A");
    free(out);
    CHECK(mzs_term_cursor("sideways", &out, &err) != 0);
    CHECK(mzs_term_cursor("up:0", &out, &err) != 0);

    CHECK(mzs_term_progress(40, 10, &out, &err) == 0);
    CHECK(strstr(out, "40%") != NULL);
    CHECK(strstr(out, "█") != NULL);
    free(out);
    CHECK(mzs_term_progress(101, 0, &out, &err) != 0);
    CHECK(mzs_term_progress(50, 999, &out, &err) != 0);
    /* default width */
    CHECK(mzs_term_progress(50, 0, &out, &err) == 0);
    free(out);

    CHECK(mzs_term_box("mz_shell", &out, &err) == 0);
    CHECK(strncmp(out, "┌", 3) == 0);
    CHECK(strstr(out, "│ mz_shell │") != NULL);
    free(out);
    CHECK(mzs_term_box("two\nlines", &out, &err) == 0);
    CHECK(strstr(out, "│ two   │") != NULL);
    CHECK(strstr(out, "│ lines │") != NULL);
    free(out);

    /* table: 2 rows x 3 columns */
    char r0a[] = "name", r0b[] = "id", r0c[] = "ok";
    char r1a[] = "shell", r1b[] = "1", r1c[] = "true";
    char *row0[3] = {r0a, r0b, r0c};
    char *row1[3] = {r1a, r1b, r1c};
    char **cells[2] = {row0, row1};
    size_t widths[3] = {4, 2, 2};
    CHECK(mzs_term_table((char *const *const *)cells, widths, 2, 3, &out,
                         &err) == 0);
    /* widths are caller-supplied: "name" fills its 4-wide column exactly,
     * "shell" overflows it (5 chars), "1" is padded to 2 */
    CHECK(strstr(out, "│ name │ id │ ok │") != NULL);
    CHECK(strstr(out, "│ shell │ 1  │ true │") != NULL);
    free(out);

    long cols, rows;
    int tty;
    CHECK(mzs_term_size(&cols, &rows, &tty, &err) == 0);
    CHECK(cols > 0 && rows > 0);
}

static void test_realpath_and_truncate(void) {
    mzs_err err;
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/rp_link", g_tmp);
    char target[MZS_PATH_MAX];
    snprintf(target, sizeof target, "%s/rp_target.txt", g_tmp);
    write_fixture("rp_target.txt", "target");
    CHECK(symlink(target, path) == 0);
    char resolved[MZS_PATH_MAX];
    CHECK(mzs_fs_realpath(path, resolved, sizeof resolved, &err) == 0);
    CHECK_STR_EQ(resolved, target);
    mzs_stat_info st;
    CHECK(mzs_fs_stat(path, &st, &err) == 0);
    CHECK(st.is_symlink);
    CHECK(st.is_file); /* stat() follows the link */
    unlink(path);

    CHECK(mzs_fs_truncate(target, 3, &err) == 0);
    char *data;
    size_t len;
    CHECK(mzs_fs_read(target, &data, &len, &err) == 0);
    CHECK_INT_EQ(len, 3);
    free(data);
    CHECK(mzs_fs_truncate(target, -1, &err) != 0);
    CHECK(mzs_fs_remove(target, &err) == 0);
}

static void test_chmod_permissions(void) {
    mzs_err err;
    char path[MZS_PATH_MAX];
    snprintf(path, sizeof path, "%s/chmod.txt", g_tmp);
    write_fixture("chmod.txt", "x");
    CHECK(mzs_fs_chmod(path, 0755, &err) == 0);
    mzs_stat_info st;
    CHECK(mzs_fs_stat(path, &st, &err) == 0);
    CHECK_INT_EQ(st.perms & 0777, 0755);
    CHECK(mzs_fs_chmod(path, 077777, &err) != 0); /* out of range */
    CHECK(mzs_fs_remove(path, &err) == 0);
}

int main(void) {
    char tmpl[MZS_PATH_MAX];
    snprintf(tmpl, sizeof tmpl, "/tmp/mzshell-core-XXXXXX");
    if (!mkdtemp(tmpl)) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(g_tmp, sizeof g_tmp, "%s", tmpl);
    chdir_tmp();

    fprintf(stderr, "[trace] test_paths\n");
    test_paths();
    fprintf(stderr, "[trace] test_path_check\n");
    test_path_check();
    fprintf(stderr, "[trace] test_policy\n");
    test_policy();
    fprintf(stderr, "[trace] test_allowlist\n");
    test_allowlist();
    fprintf(stderr, "[trace] test_fs_roundtrip\n");
    test_fs_roundtrip();
    fprintf(stderr, "[trace] test_copy_move\n");
    test_copy_move();
    fprintf(stderr, "[trace] test_mkdir_all\n");
    test_mkdir_all();
    fprintf(stderr, "[trace] test_list_walk\n");
    test_list_walk();
    fprintf(stderr, "[trace] test_lines\n");
    test_lines();
    fprintf(stderr, "[trace] test_editor\n");
    test_editor();
    fprintf(stderr, "[trace] test_backup_restore\n");
    test_backup_restore();
    fprintf(stderr, "[trace] test_diff\n");
    test_diff();
    fprintf(stderr, "[trace] test_exec\n");
    test_exec();
    fprintf(stderr, "[trace] test_process_manager\n");
    test_process_manager();
    fprintf(stderr, "[trace] test_watcher\n");
    test_watcher();
    fprintf(stderr, "[trace] test_search\n");
    test_search();
    fprintf(stderr, "[trace] test_env\n");
    test_env();
    fprintf(stderr, "[trace] test_sysinfo\n");
    test_sysinfo();
    fprintf(stderr, "[trace] test_disk_and_temp\n");
    test_disk_and_temp();
    fprintf(stderr, "[trace] test_terminal\n");
    test_terminal();
    fprintf(stderr, "[trace] test_realpath_and_truncate\n");
    test_realpath_and_truncate();
    fprintf(stderr, "[trace] test_chmod_permissions\n");
    test_chmod_permissions();

    mzs_watch_shutdown();
    mzs_proc_cleanup();

    printf("core_test: %d checks passed\n", mzs_tests_run);
    return 0;
}
