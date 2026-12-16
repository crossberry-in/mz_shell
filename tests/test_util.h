/*
 * test_util.h — shared assertion helpers for the mz_shell native tests.
 *
 * Every assertion failure prints the file/line and exits nonzero, so CI
 * can never mistake a skipped check for a passed one.
 */
#ifndef MZS_TEST_UTIL_H
#define MZS_TEST_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int mzs_tests_run = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        mzs_tests_run++;                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

#define CHECK_STR_EQ(got, want)                                              \
    do {                                                                     \
        mzs_tests_run++;                                                     \
        const char *_g = (got);                                              \
        const char *_w = (want);                                             \
        if (!_g || strcmp(_g, _w) != 0) {                                    \
            fprintf(stderr, "FAIL %s:%d: got \"%s\", want \"%s\"\n",         \
                    __FILE__, __LINE__, _g ? _g : "(null)", _w);             \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

#define CHECK_INT_EQ(got, want)                                              \
    do {                                                                     \
        mzs_tests_run++;                                                     \
        long long _g = (long long)(got);                                     \
        long long _w = (long long)(want);                                    \
        if (_g != _w) {                                                      \
            fprintf(stderr, "FAIL %s:%d: got %lld, want %lld\n",             \
                    __FILE__, __LINE__, _g, _w);                             \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

/* mz_value result-map helpers (only for module_test) */
#ifdef WITH_MZ_ABI

#include "mzx_abi.h"

static const mz_value *tv_map_get(const mz_value *map, const char *key) {
    if (!map || map->type != MZ_VALUE_MAP)
        return NULL;
    for (size_t i = 0; i < map->as.m.count; i++) {
        if (map->as.m.keys[i] && strcmp(map->as.m.keys[i], key) == 0)
            return map->as.m.values[i];
    }
    return NULL;
}

static int tv_bool(const mz_value *map, const char *key) {
    const mz_value *v = tv_map_get(map, key);
    return v && v->type == MZ_VALUE_BOOL && v->as.b;
}

static long long tv_int(const mz_value *map, const char *key) {
    const mz_value *v = tv_map_get(map, key);
    return v && v->type == MZ_VALUE_INT ? v->as.i : -999999;
}

static const char *tv_str(const mz_value *map, const char *key) {
    const mz_value *v = tv_map_get(map, key);
    return v && v->type == MZ_VALUE_STRING ? v->as.s.ptr : NULL;
}

static int tv_is_ok_map(const mz_value *v) {
    return v && v->type == MZ_VALUE_MAP && tv_bool(v, "ok");
}

static int tv_is_fail_map(const mz_value *v) {
    return v && v->type == MZ_VALUE_MAP && !tv_bool(v, "ok") &&
           tv_map_get(v, "error") && tv_map_get(v, "code") &&
           tv_map_get(v, "operation") && tv_map_get(v, "hint");
}

/* ---- argument builders for tv_call ---- */

mz_value *mz_value_null_new(void);
mz_value *mz_value_int_new(long long v);
mz_value *mz_value_string_new(const char *s);
mz_value *mz_value_bool_new(int v);
mz_value *mz_value_array_new(size_t reserved);
int mz_value_array_push(mz_value *arr, mz_value *item);
void mz_value_free(mz_value *v);

/* Calls the named export with an argument array built from the varargs:
 * every argument is a single mz_value pointer (use the mz_value_*_new
 * builders). Ownership of args transfers to the call. */
#include <stdarg.h>

static mz_value *tv_call(const mz_module_desc *desc, const char *name,
                         size_t count, ...) {
    va_list ap;
    va_start(ap, count);
    mz_value *args = mz_value_array_new(count);
    for (size_t i = 0; i < count; i++) {
        mz_value *item = va_arg(ap, mz_value *);
        mz_value_array_push(args, item); /* pushes or frees ownership */
    }
    va_end(ap);
    const mz_export *ex = NULL;
    for (size_t i = 0; i < desc->export_count; i++) {
        if (strcmp(desc->exports[i].name, name) == 0) {
            ex = &desc->exports[i];
            break;
        }
    }
    if (!ex) {
        mz_value_free(args);
        fprintf(stderr, "FAIL: export '%s' not found in the descriptor\n",
                name);
        exit(1);
    }
    mz_value *result = ex->fn(args, count);
    /* the runtime owns the argument tree and frees it after converting
     * the result — mirrors the MZX ABI ownership contract exactly */
    mz_value_free(args);
    return result;
}

#endif /* WITH_MZ_ABI */

#endif /* MZS_TEST_UTIL_H */
