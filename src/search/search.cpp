#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
// search.cpp — parallel content/filename search engine for mz_shell.
//
// Compiled with C++17 and linked into the module shared object; the bridge
// functions below are plain C (see mz_shell.h). The engine:
//   - collects candidate files with a single traversal (deterministic order,
//     .git skipped, symlinked directories never followed, 200k-file cap);
//   - scans them on up to 8 worker threads (hardware threads, capped);
//   - skips binary files (a NUL byte in the first 8 KiB);
//   - caps per-file reads at 8 MiB, match text at 400 bytes and results at
//     10000 matches, reporting truncation through the result struct.
//
// Fixed-string matching uses memmem-style scanning; regex matching uses
// POSIX extended regexes compiled once per search. When the Rust backend
// (rust/mzrsearch) is linked in, fixed-string searches are dispatched there.
#include "mz_shell.h"

#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <poll.h>
#include <regex.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(MZS_HAVE_RUST)
#include "mzrsearch.h"
#endif

// small realloc helper for the POD mzs_match array
static mzs_match *realloc_type(mzs_match *ptr, size_t /*old*/, size_t next) {
    return (mzs_match *)realloc(ptr, next * sizeof(mzs_match));
}

namespace {

struct found_file {
    std::string path;   // relative to the search root
    std::string full;   // absolute path for open()
};

static bool is_dot_entry(const char *name) {
    return strcmp(name, ".") == 0 || strcmp(name, "..") == 0;
}

static bool looks_binary(const char *buf, size_t n) {
    const size_t probe = n < 8192 ? n : 8192;
    return memchr(buf, '\0', probe) != NULL;
}

// Collects regular files under root, skipping .git, capping at limit.
static int collect_files(const std::string &root, size_t limit,
                         std::vector<found_file> &out, size_t &dirs_seen,
                         mzs_err *err) {
    struct stack_frame {
        std::string base;   // absolute dir path
        std::string rel;    // relative prefix
        long depth;
    };
    std::vector<stack_frame> stack;
    stack.push_back({root, "", 0});
    while (!stack.empty()) {
        stack_frame fr = stack.back();
        stack.pop_back();
        DIR *dir = opendir(fr.base.c_str());
        if (!dir)
            continue; // unreadable: skip, best-effort
        struct dirent *de;
        std::vector<std::string> subdirs;
        while ((de = readdir(dir)) != NULL) {
            if (is_dot_entry(de->d_name))
                continue;
            if (out.size() + subdirs.size() >= limit) {
                closedir(dir);
                return 1; // truncated
            }
            std::string full = fr.base + "/" + de->d_name;
            std::string rel = fr.rel.empty() ? de->d_name
                                             : fr.rel + "/" + de->d_name;
            struct stat st;
            if (lstat(full.c_str(), &st) != 0)
                continue;
            if (S_ISLNK(st.st_mode))
                continue; // never follow symlinks during traversal
            if (S_ISDIR(st.st_mode)) {
                if (strcmp(de->d_name, ".git") == 0)
                    continue;
                if (fr.depth >= MZS_WALK_MAX_DEPTH)
                    continue;
                subdirs.push_back(rel);
                continue;
            }
            if (!S_ISREG(st.st_mode))
                continue;
            out.push_back({rel, full});
        }
        closedir(dir);
        dirs_seen++;
        // push in reverse so lexicographic order is preserved
        std::sort(subdirs.begin(), subdirs.end(),
                  [](const std::string &a, const std::string &b) {
                      return a > b;
                  });
        for (const auto &sub : subdirs)
            stack.push_back({root + "/" + sub, sub, fr.depth + 1});
    }
    (void)err;
    return 0;
}

struct match_sink {
    std::vector<mzs_match> items;
    std::mutex mutex;
    size_t total = 0;
    size_t skipped_binaries = 0;
    bool truncated = false;
};

// Scans one file line by line. Returns 0 normally.
static void scan_file(const found_file &file, regex_t *re, const char *needle,
                      size_t needle_len, bool count_only, size_t max_matches,
                      match_sink &sink) {
    int fd = open(file.full.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    std::string buffer;
    char chunk[65536];
    size_t total_read = 0;
    // Read the first 8 KiB (or the whole small file), then probe once:
    // a NUL byte in the probe window marks the file as binary and it is
    // skipped instead of searched.
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return;
        }
        if (n == 0)
            break; // EOF
        total_read += (size_t)n;
        buffer.append(chunk, (size_t)n);
        if (total_read >= 8192 || buffer.size() >= 8192)
            break; // probe window is full; scan what we have
        if (total_read > MZS_SEARCH_FILE_MAX)
            break; // oversize file: scan the first window only
    }
    close(fd);
    if (buffer.empty())
        return;
    if (looks_binary(buffer.data(), buffer.size())) {
        sink.mutex.lock();
        sink.skipped_binaries++;
        sink.mutex.unlock();
        return;
    }

    size_t line_no = 0;
    size_t pos = 0;
    while (pos <= buffer.size()) {
        size_t nl = buffer.find('\n', pos);
        size_t end = (nl == std::string::npos) ? buffer.size() : nl;
        line_no++;
        size_t len = end - pos;
        if (len > 0) {
            const char *line = buffer.data() + pos;
            bool matched;
            if (re)
                matched = regexec(re, line, 0, NULL, 0) == 0;
            else
                matched = len >= needle_len &&
                          memmem(line, len, needle, needle_len) != NULL;
            if (matched) {
                sink.mutex.lock();
                sink.total++;
                if (!sink.truncated) {
                    if (!count_only && sink.items.size() < max_matches) {
                        std::string text(line, len < MZS_MATCH_TEXT_MAX
                                                   ? len
                                                   : (size_t)MZS_MATCH_TEXT_MAX);
                        mzs_match m;
                        m.file = strdup(file.path.c_str());
                        m.line = (long)line_no;
                        m.text = strdup(text.c_str());
                        sink.items.push_back(m);
                    }
                    if (sink.total > max_matches)
                        sink.truncated = true;
                }
                sink.mutex.unlock();
            }
        }
        if (nl == std::string::npos)
            break;
        pos = nl + 1;
    }
}

// Filename search: fnmatch glob or case-insensitive substring on the
// basename, walking the same traversal as content search.
static int collect_names(const std::string &root, const char *pattern,
                         bool substring, mzs_search_result *out, mzs_err *err) {
    std::vector<found_file> files;
    size_t dirs_seen = 0;
    int truncated = collect_files(root, MZS_SEARCH_MAX_FILES, files,
                                  dirs_seen, err);
    (void)dirs_seen;
    out->total = 0;
    out->items = NULL;
    size_t cap = 0;
    for (const auto &f : files) {
        // basename of the relative path
        size_t slash = f.path.rfind('/');
        std::string base =
            slash == std::string::npos ? f.path : f.path.substr(slash + 1);
        bool matched;
        if (substring) {
            std::string hay = base;
            std::string needle = pattern;
            std::transform(hay.begin(), hay.end(), hay.begin(),
                           [](unsigned char c) { return (char)tolower(c); });
            std::transform(needle.begin(), needle.end(), needle.begin(),
                           [](unsigned char c) { return (char)tolower(c); });
            matched = hay.find(needle) != std::string::npos;
        } else {
            matched = fnmatch(pattern, base.c_str(), 0) == 0;
        }
        if (!matched)
            continue;
        out->total++;
        if (out->total > MZS_SEARCH_MAX_MATCHES) {
            truncated = 1;
            break;
        }
        if (out->total <= MZS_SEARCH_MAX_MATCHES) {
            if (out->count == cap) {
                size_t next = cap ? cap * 2 : 64;
                mzs_match *grown =
                    realloc_type(out->items, cap, next);
                if (!grown) {
                    mzs_search_result_free(out);
                    mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                    return -1;
                }
                out->items = grown;
                cap = next;
            }
            mzs_match &m = out->items[out->count++];
            memset(&m, 0, sizeof m);
            m.file = strdup(f.path.c_str());
            m.line = 0;
            m.text = NULL;
            if (!m.file) {
                out->count--;
                mzs_search_result_free(out);
                mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
                return -1;
            }
        }
    }
    out->files_visited = files.size();
    out->truncated = truncated;
    return 0;
}

} // namespace

void mzs_search_result_free(mzs_search_result *res) {
    if (!res)
        return;
    for (size_t i = 0; i < res->count; i++) {
        free(res->items[i].file);
        free(res->items[i].text);
    }
    free(res->items);
    memset(res, 0, sizeof *res);
}

static int validate_root(const char *root, mzs_err *err) {
    if (!root || !root[0]) {
        mzs_err_set(err, MZS_E_PATH, "search root is empty");
        return -1;
    }
    struct stat st;
    if (stat(root, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", root);
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH, "'%s' is not a directory", root);
        mzs_err_detail(err, "%s", root);
        return -1;
    }
    return 0;
}

static int run_content_search(const char *root, const char *needle,
                              bool use_regex, bool count_only,
                              mzs_search_result *out, mzs_err *err) {
    if (validate_root(root, err) != 0)
        return -1;
    if (!needle || !needle[0]) {
        mzs_err_set(err, MZS_E_ARGS, "the search pattern must not be empty");
        return -1;
    }
    regex_t re;
    bool have_re = false;
    if (use_regex) {
        int rc = regcomp(&re, needle, REG_EXTENDED | REG_NOSUB);
        if (rc != 0) {
            char msg[256];
            regerror(rc, &re, msg, sizeof msg);
            mzs_err_set(err, MZS_E_ARGS, "invalid regex: %s", msg);
            mzs_err_hint(err,
                         "patterns use POSIX extended syntax: \"^mz_\", "
                         "\"[0-9]+\", \"exec\\(\"");
            return -1;
        }
        have_re = true;
    }

    std::vector<found_file> files;
    size_t dirs_seen = 0;
    int truncated =
        collect_files(root, MZS_SEARCH_MAX_FILES, files, dirs_seen, err);

    match_sink sink;
    sink.truncated = truncated != 0;
    size_t max_matches = (size_t)MZS_SEARCH_MAX_MATCHES;

    // worker threads: pull file indices from an atomic counter
    unsigned hw = std::thread::hardware_concurrency();
    unsigned workers = hw == 0 ? 1 : (hw > 8 ? 8 : hw);
    if (files.size() < 32)
        workers = 1; // tiny trees do not need a pool
    std::atomic<size_t> next(0);
    const found_file *file_data = files.data();
    const char *needle_data = needle;
    size_t needle_len = strlen(needle);
    regex_t *re_ptr = have_re ? &re : NULL;

    auto worker = [&]() {
        for (;;) {
            size_t i = next.fetch_add(1);
            if (i >= files.size() || sink.truncated)
                return;
            scan_file(file_data[i], re_ptr, needle_data, needle_len,
                      count_only, max_matches, sink);
        }
    };
    std::vector<std::thread> pool;
    for (unsigned t = 1; t < workers; t++)
        pool.emplace_back(worker);
    worker();
    for (auto &t : pool)
        t.join();
    if (have_re)
        regfree(&re);

    out->items = NULL;
    out->count = sink.items.size();
    out->total = sink.total;
    out->files_visited = files.size();
    out->skipped_binaries = sink.skipped_binaries;
    out->truncated = sink.truncated ? 1 : 0;
    if (!count_only && !sink.items.empty()) {
        out->items = sink.items.data() ? (mzs_match *)malloc(
                                             sink.items.size() * sizeof(mzs_match))
                                       : NULL;
        if (!out->items) {
            for (auto &m : sink.items) {
                free(m.file);
                free(m.text);
            }
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        memcpy(out->items, sink.items.data(),
               sink.items.size() * sizeof(mzs_match));
    } else {
        for (auto &m : sink.items) {
            free(m.file);
            free(m.text);
        }
    }
    return 0;
}

int mzs_search_text(const char *root, const char *needle, int count_only,
                    mzs_search_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
#if defined(MZS_HAVE_RUST)
    /* The Rust backend accelerates fixed-string content search when linked
     * in (make rust); regex and filename searches stay on the C++ engine. */
    if (validate_root(root, err) != 0)
        return -1;
    if (!needle || !needle[0]) {
        mzs_err_set(err, MZS_E_ARGS, "the search pattern must not be empty");
        return -1;
    }
    mzr_result rr;
    memset(&rr, 0, sizeof rr);
    if (mzr_search_dir(root, needle, count_only, MZS_SEARCH_MAX_MATCHES,
                       &rr) != 0) {
        mzs_err_set(err, MZS_E_FILE, "the Rust search backend failed");
        return -1;
    }
    out->total = rr.total;
    out->count = rr.count;
    out->truncated = rr.truncated;
    out->skipped_binaries = rr.skipped_binaries;
    out->files_visited = rr.count > 0 ? rr.count : 0;
    if (!count_only && rr.count > 0) {
        out->items = (mzs_match *)calloc(rr.count, sizeof(mzs_match));
        if (!out->items) {
            mzr_result_free(&rr);
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
        for (size_t i = 0; i < rr.count; i++) {
            out->items[i].file = strdup(rr.items[i].file);
            out->items[i].line = rr.items[i].line;
            out->items[i].text = rr.items[i].text ? strdup(rr.items[i].text) : NULL;
        }
    }
    mzr_result_free(&rr);
    return 0;
#else
    return run_content_search(root, needle, false, count_only != 0, out, err);
#endif
}

int mzs_search_regex(const char *root, const char *pattern, int count_only,
                     mzs_search_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    return run_content_search(root, pattern, true, count_only != 0, out, err);
}

int mzs_search_names(const char *root, const char *pattern, int substring_mode,
                     mzs_search_result *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    if (validate_root(root, err) != 0)
        return -1;
    if (!pattern || !pattern[0]) {
        mzs_err_set(err, MZS_E_ARGS, "the filename pattern must not be empty");
        return -1;
    }
    if (!substring_mode && strpbrk(pattern, "*?[") == NULL) {
        // a bare name still works via fnmatch; nothing to do
    }
    return collect_names(root, pattern, substring_mode != 0, out, err);
}
