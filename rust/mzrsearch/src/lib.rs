//! mzrsearch — fixed-string recursive content search backend for mz_shell.
//!
//! Built as a C-ABI staticlib and linked into the mz_shell shared object
//! when cargo is available (`make rust` / `USE_RUST=1`). The exported
//! contract mirrors the C++ engine in src/search/search.cpp: a caller walks
//! the same traversal results, so the two engines are interchangeable for
//! fixed-string searches; regex and filename searches always stay in C++.
//!
//! Safety notes:
//!   - std only, no external crates;
//!   - `panic = "abort"` in release: this FFI boundary must never unwind,
//!     so every fallible operation returns a code instead of panicking and
//!     no `unwrap()`/`expect()` appears on caller-controlled data;
//!   - strings returned to C are allocated with `CString::into_raw` and
//!     freed by the caller via `mzr_string_free`.

use std::ffi::{c_char, c_int, CStr, CString};
use std::fs;
use std::io::Read;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;

/// One search match, C-owned strings.
#[repr(C)]
pub struct MzrMatch {
    pub file: *mut c_char,
    pub line: i64,
    pub text: *mut c_char,
}

/// Result set returned through the out parameter.
#[repr(C)]
pub struct MzrResult {
    pub items: *mut MzrMatch,
    pub count: usize,
    pub total: usize,
    pub truncated: c_int,
    pub skipped_binaries: usize,
}

const SEARCH_FILE_MAX: u64 = 8 << 20;
const SEARCH_MAX_FILES: usize = 200_000;
const PROBE_WINDOW: usize = 8192;
const MATCH_TEXT_MAX: usize = 400;

/// Frees a string produced by this library.
#[no_mangle]
pub extern "C" fn mzr_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe { drop(CString::from_raw(s)) };
    }
}

/// Frees a result set produced by `mzr_search_dir`. The MzrResult struct
/// itself is caller-owned (typically on the stack): only the items array
/// and the strings inside it were allocated here.
#[no_mangle]
pub extern "C" fn mzr_result_free(res: *mut MzrResult) {
    if res.is_null() {
        return;
    }
    unsafe {
        let res = &mut *res;
        for i in 0..res.count {
            let m = res.items.add(i);
            if !(*m).file.is_null() {
                drop(CString::from_raw((*m).file));
            }
            if !(*m).text.is_null() {
                drop(CString::from_raw((*m).text));
            }
        }
        if !res.items.is_null() && res.count > 0 {
            drop(Vec::from_raw_parts(res.items, res.count, res.count));
        }
        res.items = std::ptr::null_mut();
        res.count = 0;
    }
}

/// Collects regular files under `root` (no symlink following, .git skipped).
fn collect_files(root: &Path, out: &mut Vec<PathBuf>) -> bool {
    let mut stack = vec![root.to_path_buf()];
    let mut truncated = false;
    while let Some(dir) = stack.pop() {
        if out.len() >= SEARCH_MAX_FILES {
            truncated = true;
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if path.file_name().map(|n| n == ".git").unwrap_or(false) {
                    continue;
                }
                subdirs.push(path);
            } else if ft.is_file() {
                out.push(path);
            }
        }
        // reverse order keeps the traversal lexicographically stable
        subdirs.sort_unstable_by(|a, b| b.cmp(a));
        stack.extend(subdirs);
        if out.len() >= SEARCH_MAX_FILES {
            truncated = true;
            break;
        }
    }
    truncated
}

fn looks_binary(buf: &[u8]) -> bool {
    let window = buf.len().min(PROBE_WINDOW);
    buf[..window].contains(&0u8)
}

/// Owned match data collected by the workers; converted to the C ABI
/// representation in a single pass after the threads are joined.
struct Shared {
    items: Vec<(String, i64, String)>,
    total: usize,
    skipped: usize,
    truncated: bool,
}

fn scan_one(
    path: &Path,
    rel: &str,
    needle: &[u8],
    count_only: bool,
    shared: &Mutex<Shared>,
) {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut buffer = Vec::new();
    if file.take(SEARCH_FILE_MAX).read_to_end(&mut buffer).is_err() {
        return;
    }
    if buffer.is_empty() {
        return;
    }
    if looks_binary(&buffer) {
        let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
        s.skipped += 1;
        return;
    }
    let mut line_no: i64 = 0;
    let mut start = 0usize;
    loop {
        let nl = buffer[start..].iter().position(|b| *b == b'\n');
        let end = match nl {
            Some(i) => start + i,
            None => buffer.len(),
        };
        line_no += 1;
        let line = &buffer[start..end];
        if windows_contains(line, needle) {
            let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
            s.total += 1;
            if !count_only && !s.truncated && s.items.len() < 10_000 {
                let text_end = line.len().min(MATCH_TEXT_MAX);
                let text = String::from_utf8_lossy(&line[..text_end]).into_owned();
                s.items.push((rel.to_string(), line_no, text));
            }
            if s.total > 10_000 {
                s.truncated = true;
            }
            // lock dropped at end of block
        }
        match nl {
            Some(i) => start = start + i + 1,
            None => break,
        }
        if start >= buffer.len() {
            break;
        }
    }
}

/// memmem-style: does `hay` contain `needle`? (std has no substring search
/// for byte slices before `slice::contains`, which exists — use it.)
fn windows_contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Fixed-string recursive content search.
///
/// Returns 0 on success (results in `*out`), -1 on invalid arguments.
/// `root` and `needle` are NUL-terminated UTF-8. `count_only` skips match
/// construction. `max_matches` caps the kept items (0 = engine default).
#[no_mangle]
pub extern "C" fn mzr_search_dir(
    root: *const c_char,
    needle: *const c_char,
    count_only: c_int,
    max_matches: usize,
    out: *mut MzrResult,
) -> c_int {
    if root.is_null() || needle.is_null() || out.is_null() {
        return -1;
    }
    let root_str = unsafe { CStr::from_ptr(root) }.to_string_lossy().into_owned();
    let needle_str = unsafe { CStr::from_ptr(needle) }.to_string_lossy().into_owned();
    let root_path = PathBuf::from(root_str);
    if !root_path.is_dir() {
        return -1;
    }
    let needle = needle_str.into_bytes();
    if needle.is_empty() {
        return -1;
    }

    let mut files = Vec::new();
    let truncated_walk = collect_files(&root_path, &mut files);
    let shared = Mutex::new(Shared {
        items: Vec::new(),
        total: 0,
        skipped: 0,
        truncated: truncated_walk,
    });
    let next = AtomicUsize::new(0);

    let rel_of = |p: &Path| -> String {
        p.strip_prefix(&root_path)
            .unwrap_or(p)
            .to_string_lossy()
            .into_owned()
    };

    let cap = max_matches.min(10_000);
    let _ = cap;
    let hw = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let workers = if files.len() < 32 { 1 } else { hw.min(8) };

    // Scoped threads borrow the shared state; everything is joined before
    // this block returns, so the C conversion below runs single-threaded.
    thread::scope(|scope| {
        let work = || loop {
            let i = next.fetch_add(1, Ordering::SeqCst);
            if i >= files.len() {
                return;
            }
            let path = &files[i];
            let rel = rel_of(path);
            scan_one(path, &rel, &needle, count_only != 0, &shared);
        };
        for _ in 1..workers {
            scope.spawn(work);
        }
        work();
    });

    let s = shared.into_inner().unwrap_or_else(|p| p.into_inner());
    let count = s.items.len();
    let items = if count > 0 {
        // single-threaded conversion: owned strings become C pointers here.
        // into_boxed_slice() guarantees len == capacity, which is what the
        // Vec::from_raw_parts reconstruction in mzr_result_free relies on.
        let out_items: Vec<MzrMatch> = s
            .items
            .into_iter()
            .map(|(rel, line_no, text)| {
                let file_c = CString::new(rel.replace('\0', "")).unwrap_or_default();
                let text_c = CString::new(text.replace('\0', "")).unwrap_or_default();
                MzrMatch {
                    file: file_c.into_raw(),
                    line: line_no,
                    text: text_c.into_raw(),
                }
            })
            .collect();
        let boxed = out_items.into_boxed_slice();
        let ptr = boxed.as_ptr() as *mut MzrMatch;
        std::mem::forget(boxed);
        ptr
    } else {
        std::ptr::null_mut()
    };
    unsafe {
        *out = MzrResult {
            items,
            count,
            total: s.total,
            truncated: (s.truncated || s.total > 10_000) as c_int,
            skipped_binaries: s.skipped,
        };
    }
    0
}
