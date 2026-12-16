/*
 * mzrsearch.h — C ABI of the optional Rust search backend.
 *
 * Linked in by `make rust` (cargo required); when present the module
 * dispatches fixed-string content searches here and keeps regex and
 * filename searches on the C++ engine. See rust/mzrsearch/src/lib.rs for
 * the ownership contract (mzr_string_free / mzr_result_free).
 */
#ifndef MZRSEARCH_H
#define MZRSEARCH_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *file;
    long line;
    char *text;
} mzr_match;

typedef struct {
    mzr_match *items;
    size_t count;
    size_t total;
    int truncated;
    size_t skipped_binaries;
} mzr_result;

int mzr_search_dir(const char *root, const char *needle, int count_only,
                   size_t max_matches, mzr_result *out);
void mzr_result_free(mzr_result *res);
void mzr_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* MZRSEARCH_H */
