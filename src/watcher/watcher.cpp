// watcher.cpp — inotify-based file watcher for mz_shell.
//
// Polling API (no callbacks needed on ABI v1):
//   watch(path)      -> recursive watch of a directory tree
//   watch_dir(path)  -> single-level directory watch
//   watch_file(path) -> single file watch
//   poll_watches()   -> drains collected events
//   unwatch(id)      -> stops one watch
//
// A single background reader thread owns the inotify file descriptor and
// translates kernel events into the documented vocabulary:
//   created | modified | deleted | renamed | moved
// The event queue is bounded (10000); overflow is reported by
// poll_watches(). mz_module_shutdown() stops the thread (mzs_watch_shutdown,
// idempotent). Subdirectories of recursive watches are added automatically
// when they are created, up to a depth of 8.
#include "mz_shell.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

struct watch_root {
    long id;
    std::string root;      // absolute path the user asked to watch
    bool recursive;
    bool file_only;
};

struct wd_mapping {
    long id;
    std::string base;      // directory the wd refers to (absolute)
};

struct queued_event {
    long id;
    std::string event;
    std::string path;
    long long ts_ms;
};

struct watch_manager {
    int fd = -1;
    std::thread reader;
    std::mutex mutex;
    std::map<int, wd_mapping> by_wd;
    std::vector<watch_root> roots;
    std::deque<queued_event> queue;
    bool overflow = false;
    long next_id = 1;
    std::atomic<bool> running{false};
};

static watch_manager g_wm;

static long long now_wall_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static const char *event_name(uint32_t mask) {
    if (mask & IN_CREATE)
        return "created";
    if (mask & (IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB))
        return "modified";
    if (mask & IN_DELETE)
        return "deleted";
    if (mask & IN_MOVED_FROM)
        return "renamed";
    if (mask & IN_MOVED_TO)
        return "moved";
    if (mask & (IN_DELETE_SELF | IN_MOVE_SELF))
        return "deleted";
    return NULL;
}

static void push_event(long id, const char *event, const std::string &path) {
    std::lock_guard<std::mutex> lock(g_wm.mutex);
    if (g_wm.queue.size() >= MZS_WATCH_QUEUE_MAX) {
        g_wm.overflow = true;
        return;
    }
    g_wm.queue.push_back({id, event, path, now_wall_ms()});
}

// Adds an inotify watch for one directory/file; returns the wd or -1.
static int add_inotify_watch(const std::string &path, long id, bool file_only) {
    uint32_t mask = IN_DELETE_SELF | IN_MOVE_SELF;
    if (file_only)
        mask |= IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB;
    else
        mask |= IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE |
                IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB;
    int wd = inotify_add_watch(g_wm.fd, path.c_str(), mask);
    if (wd >= 0) {
        std::lock_guard<std::mutex> lock(g_wm.mutex);
        g_wm.by_wd[wd] = {id, path};
    }
    return wd;
}

// Adds inotify watches for a whole tree (depth-capped).
static void add_tree(const std::string &root, long id, long depth) {
    if (depth > MZS_WATCH_DEPTH_MAX)
        return;
    if (add_inotify_watch(root, id, false) < 0)
        return;
    DIR *dir = opendir(root.c_str());
    if (!dir)
        return;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        std::string child = root + "/" + de->d_name;
        struct stat st;
        if (lstat(child.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        if (strcmp(de->d_name, ".git") == 0)
            continue;
        add_tree(child, id, depth + 1);
    }
    closedir(dir);
}

static void handle_event(const struct inotify_event *ev) {
    wd_mapping mapping;
    {
        std::lock_guard<std::mutex> lock(g_wm.mutex);
        auto it = g_wm.by_wd.find(ev->wd);
        if (it == g_wm.by_wd.end())
            return;
        mapping = it->second;
    }
    const char *name = ev->len ? ev->name : "";
    std::string full = mapping.base.empty()
                           ? name
                           : mapping.base + "/" + name;
    if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
        push_event(mapping.id, "deleted", mapping.base);
        std::lock_guard<std::mutex> lock(g_wm.mutex);
        g_wm.by_wd.erase(ev->wd);
        return;
    }
    if (ev->mask & IN_IGNORED) {
        std::lock_guard<std::mutex> lock(g_wm.mutex);
        g_wm.by_wd.erase(ev->wd);
        return;
    }
    const char *kind = event_name(ev->mask);
    if (!kind)
        return;
    push_event(mapping.id, kind, full);
    // new subdirectory under a recursive watch: track it too. The roots
    // list is copied under the lock, then the tree walk runs unlocked
    // (add_inotify_watch takes the mutex itself).
    if ((ev->mask & IN_CREATE) && (ev->mask & IN_ISDIR)) {
        bool track = false;
        {
            std::lock_guard<std::mutex> lock(g_wm.mutex);
            for (const auto &root : g_wm.roots) {
                if (root.id == mapping.id && root.recursive &&
                    full.rfind(root.root, 0) == 0) {
                    track = true;
                    break;
                }
            }
        }
        if (track) {
            long depth = 1;
            for (char c : full)
                if (c == '/')
                    depth++;
            add_tree(full, mapping.id, depth);
        }
    }
}

static void reader_loop() {
    char buffer[65536] __attribute__((aligned(8)));
    while (g_wm.running.load()) {
        struct pollfd pfd = {g_wm.fd, POLLIN, 0};
        int rc = poll(&pfd, 1, 250);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (rc == 0)
            continue;
        ssize_t n = read(g_wm.fd, buffer, sizeof buffer);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            break;
        }
        ssize_t off = 0;
        while (off + (ssize_t)sizeof(struct inotify_event) <= n) {
            const struct inotify_event *ev =
                (const struct inotify_event *)(buffer + off);
            handle_event(ev);
            off += (ssize_t)(sizeof(struct inotify_event) + ev->len);
        }
    }
}

} // namespace

long mzs_watch_add(const char *path, int recursive, int file_only,
                   mzs_err *err) {
    if (!path || !path[0]) {
        mzs_err_set(err, MZS_E_PATH, "watch path is empty");
        return -1;
    }
    if (mzs_policy_get() < MZS_POLICY_STANDARD) {
        mzs_err_set(err, MZS_E_POLICY,
                    "the %s policy does not allow watching the filesystem",
                    mzs_policy_name(mzs_policy_get()));
        mzs_err_hint(err, "watching is a STANDARD capability; see docs/security.md");
        return -1;
    }
    struct stat st;
    if (stat(path, &st) != 0) {
        mzs_err_errno(err, errno);
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    if (file_only && !S_ISREG(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH, "watch_file() needs a regular file");
        mzs_err_detail(err, "%s", path);
        return -1;
    }
    if (!file_only && !S_ISDIR(st.st_mode)) {
        mzs_err_set(err, MZS_E_PATH,
                    "'%s' is not a directory; use watch_file() for files",
                    path);
        mzs_err_detail(err, "%s", path);
        return -1;
    }

    long id = -1;
    {
        std::lock_guard<std::mutex> lock(g_wm.mutex);
        if ((long)g_wm.roots.size() >= MZS_WATCH_MAX) {
            mzs_err_set(err, MZS_E_RESOURCE,
                        "too many active watches (max %d)", MZS_WATCH_MAX);
            mzs_err_hint(err, "unwatch() finished watches before adding more");
            return -1;
        }
        if (g_wm.fd < 0) {
            g_wm.fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
            if (g_wm.fd < 0) {
                int e = errno;
                mzs_err_errno(err, e);
                mzs_err_set(err, MZS_E_WATCH,
                            "inotify is unavailable on this kernel");
                return -1;
            }
        }
        id = g_wm.next_id++;
        watch_root root;
        root.id = id;
        root.root = path;
        root.recursive = recursive != 0;
        root.file_only = file_only != 0;
        /* register the root first so the reader thread can resolve events
         * that arrive while the tree is still being walked */
        g_wm.roots.push_back(root);
    }

    /* add_inotify_watch/add_tree manage their own (brief) locking */
    if (file_only) {
        if (add_inotify_watch(path, id, true) < 0) {
            std::lock_guard<std::mutex> undo(g_wm.mutex);
            g_wm.roots.pop_back();
            mzs_err_errno(err, errno);
            mzs_err_set(err, MZS_E_WATCH, "could not watch '%s'", path);
            return -1;
        }
    } else if (recursive) {
        add_tree(path, id, 0);
    } else {
        if (add_inotify_watch(path, id, false) < 0) {
            std::lock_guard<std::mutex> undo(g_wm.mutex);
            g_wm.roots.pop_back();
            mzs_err_errno(err, errno);
            mzs_err_set(err, MZS_E_WATCH, "could not watch '%s'", path);
            return -1;
        }
    }
    {
        std::lock_guard<std::mutex> relock(g_wm.mutex);
        if (!g_wm.running.load()) {
            g_wm.running.store(true);
            g_wm.reader = std::thread(reader_loop);
        }
    }
    return id;
}

int mzs_watch_poll(mzs_watch_events *out, mzs_err *err) {
    memset(out, 0, sizeof *out);
    std::lock_guard<std::mutex> lock(g_wm.mutex);
    size_t take = g_wm.queue.size() < 1000 ? g_wm.queue.size() : 1000;
    if (take == 0) {
        out->overflow = g_wm.overflow ? 1 : 0;
        g_wm.overflow = false;
        return 0;
    }
    out->items = (mzs_watch_event *)calloc(take, sizeof(mzs_watch_event));
    if (!out->items) {
        mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < take; i++) {
        queued_event &ev = g_wm.queue[i];
        out->items[i].id = ev.id;
        out->items[i].event = strdup(ev.event.c_str());
        out->items[i].path = strdup(ev.path.c_str());
        out->items[i].ts_ms = ev.ts_ms;
        if (!out->items[i].event || !out->items[i].path) {
            out->count = i;
            mzs_watch_events_free(out);
            mzs_err_set(err, MZS_E_RESOURCE, "out of memory");
            return -1;
        }
    }
    out->count = take;
    out->overflow = g_wm.overflow ? 1 : 0;
    g_wm.overflow = false;
    g_wm.queue.erase(g_wm.queue.begin(), g_wm.queue.begin() + (long)take);
    return 0;
}

void mzs_watch_events_free(mzs_watch_events *events) {
    if (!events)
        return;
    for (size_t i = 0; i < events->count; i++) {
        free(events->items[i].event);
        free(events->items[i].path);
    }
    free(events->items);
    memset(events, 0, sizeof *events);
}

int mzs_watch_remove(long id, mzs_err *err) {
    std::lock_guard<std::mutex> lock(g_wm.mutex);
    bool found = false;
    std::vector<int> stale_wds;
    for (auto &pair : g_wm.by_wd) {
        if (pair.second.id == id)
            stale_wds.push_back(pair.first);
    }
    for (int wd : stale_wds) {
        inotify_rm_watch(g_wm.fd, wd);
        g_wm.by_wd.erase(wd);
        found = true;
    }
    size_t before = g_wm.roots.size();
    g_wm.roots.erase(
        std::remove_if(g_wm.roots.begin(), g_wm.roots.end(),
                       [id](const watch_root &r) { return r.id == id; }),
        g_wm.roots.end());
    found = found || g_wm.roots.size() < before;
    if (!found) {
        mzs_err_set(err, MZS_E_WATCH, "no active watch with id %ld", id);
        mzs_err_hint(err, "watch ids are returned by watch(); they start at 1");
        return -1;
    }
    return 0;
}

void mzs_watch_shutdown(void) {
    {
        std::lock_guard<std::mutex> lock(g_wm.mutex);
        if (!g_wm.running.load())
            return;
        g_wm.running.store(false);
    }
    if (g_wm.reader.joinable())
        g_wm.reader.join();
    std::lock_guard<std::mutex> lock(g_wm.mutex);
    if (g_wm.fd >= 0) {
        close(g_wm.fd);
        g_wm.fd = -1;
    }
    g_wm.by_wd.clear();
    g_wm.roots.clear();
    g_wm.queue.clear();
    g_wm.overflow = false;
}
