# mz_shell API

Conventions (identical in the binary module and `shell.mz`):

- Fallible functions return `{ok: true, ...}` or
  `{ok: false, error, code, operation, detail?, hint}`. Nothing aborts.
- Predicates return plain booleans. Pure text builders return strings.
- `code` is one of the stable codes below; `operation` names the export;
  `detail` carries the safe path/command when available; `hint` is always
  present on failures.
- Line numbers are 1-based. Paths may be absolute or relative to the
  current working directory. Arity below is the minimum; some functions
  accept optional extra arguments.

## Stable error codes

| Code | Meaning | Typical recovery |
| --- | --- | --- |
| SHELL001 | command not found | `command_exists()` first; adjust PATH or install |
| SHELL002 | permission denied | `permissions(path)`; run without escalation |
| SHELL003 | file not found | `exists()` before operating |
| SHELL004 | invalid path | non-empty, no control chars; `/` refused for destructive ops |
| SHELL005 | execution timeout | raise the timeout or optimize the command |
| SHELL006 | process failure | inspect the result; check `process_exists()` |
| SHELL007 | file operation failure | disk space/permissions; writes are atomic |
| SHELL008 | invalid arguments | check types: strings, ints, arrays |
| SHELL009 | unsupported platform / feature absent | guard with `platform()` |
| SHELL010 | watcher failure | drain `poll_watches()`, `unwatch()` unused ids |
| SHELL011 | resource unavailable | env var unset, registry full, missing output |
| SHELL012 | security policy violation | see docs/security.md |

## Shell execution

- `exec(command)` → `{ok, stdout, stderr, exit_code, success, duration,
  timed_out[, signaled, signal, stdout_truncated, stderr_truncated]}`
  Runs `/bin/sh -c command`. A nonzero exit is NOT an error: check
  `success` (`exit_code == 0 && !timed_out`). `duration` is
  milliseconds (float). `exit_code` is `null` when the child was
  signaled or timed out. Streams cap at 8 MiB each (`*_truncated` set).
- `exec_timeout(command, seconds)` — same result shape; on expiry the
  whole child process group is SIGKILLed and `timed_out` is true.
- `exec_in(directory, command)` — validates the directory, runs the
  command with that working directory (child-only chdir).
- `exec_args(program, arguments)` — executes argv directly via
  `execvp`, no shell involved; `arguments` is an array of strings.
  A missing program is SHELL001 (there is no shell to exit 127).
- `shell_available()` → bool; `shell_type()` → `"bash"|"dash"|"sh"|`
  `"unknown"` (basename of resolved /bin/sh); `login_shell()` → `$SHELL`.
- `command_exists(name)` → bool; `which(name)` → `{ok, path}`.
- `set_policy(policy)` / `get_policy()` — see docs/security.md.
- `set_allowlist(commands)` — array of program names; empty array clears.

## Filesystem

- `read(path)` → `{ok, content, size}`; regular files only, 64 MiB cap.
- `write(path, content)` → `{ok, bytes}` — atomic (temp + fsync + rename).
- `append(path, content)`; `remove(path)` — files/symlinks only, SHELL004
  on directories; `rmdir(path)` — empty directories only.
- `copy(source, destination)` — regular files, preserves mode, atomic;
  `move(source, destination)` — rename with cross-device fallback;
  `rename` is the same operation under its POSIX name.
- `exists`, `is_file`, `is_dir` → bool; `stat(path)` → `{ok, size, mtime,
  mode, octal, symbolic, is_dir, is_file, is_symlink, nlink, uid, gid}`.
- `mkdir(path)`, `mkdir_all(path)`, `list(path)` → `{ok, entries, count}`
  (sorted), `list_dirs(path)` → `{ok, dirs, count}`.
- `walk(root)` → `{ok, entries: [{path, depth, is_dir}], count,
  truncated}` — skips `.git`, depth ≤ 32, 100k entries.
- `realpath(path)` → `{ok, path}`; `file_size(path)` → `{ok, size}`;
  `truncate(path, size)`; `touch`-style creation is `write(path, "")`.
- Pure: `basename(path)`, `dirname(path)`, `extension(path)` → strings.

## File editor

All operations read → validate fully → write atomically; a rejected
change leaves the file byte-identical.

- `read_lines(path)` → `{ok, lines, count}` (CRLF normalized).
- `write_lines(path, lines)` → `{ok, count}` (LF line endings).
- `replace_line(path, line, content)`; `insert(path, position, content)`
  (insert at `count+1` appends); `delete_lines(path, start, end)`;
  `append_line(path, content)`; `prepend(path, content)` (raw text).
- `replace(path, old, new)` → `{ok, replacements}` — first-occurrence
  literal replace across the whole file, counts every hit.
- `patch(path, changes)` → `{ok, applied}`; `changes` is an array of
  `{line, action: "replace"|"insert"|"delete", content?}`. Inserts are
  applied first in a single descending-line pass; replaces/deletes then
  run against the shifted layout. Two writes to the same original line
  are rejected (SHELL008).
- `diff(path_a, path_b)` → `{ok, added, removed, same, hunks:
  [{a_start, a_end, b_start, b_end}], approx}` — LCS with common
  prefix/suffix trimming; huge middles fall back to one coarse hunk
  (`approx: true`). Empty ranges use 0.
- `backup(path)` → `{ok, backup}` (`<name>.mzbak-<epoch>` in the same
  directory); `restore(path, backup)`.

## Directories

- `pwd()` / `cwd()` → string; `chdir(path)` (STANDARD policy).
- `home()`, `temp_dir()` → strings; `create_temp_file()` /
  `create_temp_dir()` → `{ok, path}` (mode 0600/0700 under the system
  temp root).
- `tree(root)` → `{ok, tree, count, truncated}` — box-drawing render of
  the walk.
- `disk_usage(path)` → `{ok, path, total, used, available}` (bytes).

## Environment

- `env(name)` → `{ok, value}` or SHELL011 when unset.
- `env_all()` → `{ok, vars, count}` — explicit snapshot of `environ`
  (it may contain secrets; the caller asked for it).
- `env_set(name, value)` / `env_remove(name)` (STANDARD policy).
- `path()` → `$PATH`; `hostname()`, `username()`, `platform()`
  (`"linux"`), `arch()` / `architecture()`, `kernel()` (release),
  `os_release()` (PRETTY_NAME), `os_info()` → `{ok, pretty, kernel, arch}`.

## Process manager

- `spawn(program, arguments)` → `{ok, pid}` — registered child, no shell;
  output (stdout+stderr combined) is captured for `process_output`.
- `wait(pid)` → `{ok, pid, exited, exit_code, success[, signaled,
  signal]}` — blocking, children of this process only (SHELL006
  otherwise). `poll(pid)` → `{ok, pid, running, exit_code}` — non-blocking.
- `process_output(pid)` → `{ok, output, bytes}` — drains what is
  available; `eof` tracking ends the stream.
- `terminate(pid)` (SIGTERM) / `kill(pid)` (SIGKILL) — UNRESTRICTED
  policy; arbitrary pids allowed, escalation never attempted.
- `process_exists(pid)` → bool (ESRCH false, EPERM true).
- `process_count()` → `{ok, count}`; `process_info(pid)` → `{ok, pid,
  name, state, ppid, threads, cmdline}`; `process_list()` → `{ok,
  processes: [{pid, name}], count, truncated}` — /proc based (Linux).

## File watcher (polling)

- `watch(path)` → `{ok, id}` — recursive directory watch (depth ≤ 8);
  `watch_dir(path)` — one level; `watch_file(path)` — one file.
- Events: `created | modified | deleted | renamed | moved`. Atomic
  writes (temp + rename) surface on the final path as `moved`.
- `poll_watches()` → `{ok, events: [{id, event, path, timestamp}],
  count, overflow}` — drains up to 1000 events per call; the queue holds
  10000 and sets `overflow` when it had to drop.
- `unwatch(id)`; `mz_module_shutdown()` stops the reader thread.

## Search

All search functions skip `.git`, never follow symlinks, detect binaries
(a NUL byte in the first 8 KiB), cap per-file reads at 8 MiB and keep at
most 10000 matches (`truncated` reports the cap). Result:
`{ok, matches: [{file, line, text}], count, total, files_visited,
skipped_binaries, truncated}`; `file` is relative to the root. Fixed-
string searches run on the parallel C++ engine or the optional Rust
backend; regex uses POSIX extended syntax.

- `grep(path, pattern)` / `search(path, text)` — fixed-string content
  search; `text` is the matched line capped at 400 bytes.
- `search_regex(path, pattern)` — POSIX ERE; invalid patterns are
  SHELL008.
- `count_matches(path, pattern)` → `{ok, count}` — counting only.
- `search_files(path, query)` — filename substring, case-insensitive;
  `find(path, pattern)` — filename glob (`fnmatch`).

## Permissions

- `permissions(path)` → `{ok, octal, symbolic, is_dir}`.
- `chmod(path, mode)` — `mode` is an int whose decimal digits are octal
  (`755` → `rwxr-xr-x`); digits above 7 are SHELL008.
- `is_readable` / `is_writable` / `is_executable` → bool (access(2)).
- `owner(path)` → `{ok, uid, gid, user, group}`.

## Terminal (string builders)

The module never writes to the terminal; every helper RETURNS the bytes
and the caller decides whether to echo them.

- `color(text, color)` → string; names: `black..white`, `default`,
  `bright_black..bright_white`, `bold`, `dim`, `italic`, `underline`,
  `reverse`, `strikethrough`. Unknown names are SHELL008.
- `clear()`; `cursor(action)` — `home`, `up|down|left|right[:n]`,
  `save`, `restore`, `hide`, `show`, `clear_line`.
- `progress(value[, width])` → `"[████░░] 40%"`; value 0-100, width 1-80
  (default 20).
- `box(content)` — box-drawing frame, multi-line aware (code-point
  widths).
- `table(data)` — rows as maps (first row's keys become the header) or
  as arrays (positional, no header).
- `terminal_size()` → `{ok, cols, rows, tty}` (80x24 + `tty:false` when
  piped); `terminal_capabilities()` → `{ok, tty, ansi, color, term,
  cols, rows}` — honors `TERM=dumb` and `NO_COLOR`.

## System information

- `cpu_info()` → `{ok, model, cores}`; `memory_info()` → `{ok, total,
  available, used, used_percent}`.
- `disk_info()` → `disk_usage("/")`; `uptime()` → `{ok, seconds, human}`;
  `load_average()` → `{ok, one, five, fifteen}`.
- `system_info()` → `{ok, platform, arch, kernel, hostname, username,
  os, cpu_model, cpu_cores, memory_total, uptime_seconds}`.
- `battery_info()` → `{ok, capacity, status, charging}` or a graceful
  SHELL009 on machines without a battery.
