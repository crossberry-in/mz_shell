# mz_shell

System access and shell automation for the Mozhi programming language,
delivered as a prebuilt **MZX binary module**: process execution, an
atomic filesystem layer, a line editor, a process manager, an inotify
file watcher, a parallel search engine, permission helpers, terminal
string builders and system information — one import:

```mozhi
import shell
```

Fail-closed by design, in the same spirit as [mz-http](https://github.com/mozhi-cb/mz-http):
every function validates its arguments first and every fallible call
returns a structured result — `{ok: true, ...}` on success,
`{ok: false, error, code, operation, hint}` on failure — instead of ever
aborting the interpreter. A command that runs and exits nonzero is
**reported, not hidden**: `exec()` gives you `exit_code`, `success`,
`stdout`, `stderr`, `duration` and `timed_out`.

## Install

```
mz i github:crossberry-in/mz_shell@v0.1.0
```

This is a **binary-only** package: `mz` downloads the `.mzx` container
matching your platform, verifies its checksums and installs it. No C
compiler, no Go or Rust toolchain, no source checkout, and nothing is
compiled on your machine.

| Platform | Asset |
| --- | --- |
| `linux-x86_64` | `mz-shell-linux-x86_64.mzx` |
| `linux-aarch64` | `mz-shell-linux-aarch64.mzx` |

## Quick start

```mozhi
import shell

echo(shell.version())

let files = shell.list(".")
echo(files)

let result = shell.exec("git status")
echo(result.stdout)

shell.write("hello.txt", "Hello from Mozhi")
shell.replace("hello.txt", "Mozhi", "mz_shell")
echo(shell.read("hello.txt").content)
```

Every result is a plain map — inspect it, don't guess:

```mozhi
let build = shell.exec_in("./src", "mz build app.mz")
if build.success != true {
    echo(shell.color("build failed:", "red"))
    echo(build.stderr)
    echo(build.hint)        # recovery suggestion, always present on failures
}
```

## What's inside

| Area | Functions |
| --- | --- |
| Shell execution | `exec` `exec_timeout` `exec_in` `exec_args` `shell_available` `shell_type` `command_exists` `which` `login_shell` |
| Filesystem | `read` `write` `append` `remove` `copy` `move` `rename` `exists` `is_file` `is_dir` `mkdir` `mkdir_all` `rmdir` `list` `walk` `stat` `realpath` `file_size` `extension` `basename` `dirname` |
| File editor | `replace` `insert` `delete_lines` `read_lines` `write_lines` `replace_line` `append_line` `prepend` `truncate` `patch` `diff` `backup` `restore` |
| Directories | `pwd` `cwd` `chdir` `home` `temp_dir` `list_dirs` `tree` `disk_usage` `create_temp_file` `create_temp_dir` |
| Environment | `env` `env_all` `env_set` `env_remove` `path` `hostname` `username` `platform` `arch` `kernel` `os_release` `os_info` |
| Processes | `spawn` `process_exists` `terminate` `kill` `wait` `poll` `process_output` `process_count` `process_info` `process_list` |
| File watcher | `watch` `watch_dir` `watch_file` `poll_watches` `unwatch` |
| Search | `grep` `search` `search_regex` `count_matches` `search_files` `find` |
| Permissions | `permissions` `chmod` `is_readable` `is_writable` `is_executable` `owner` |
| Terminal | `color` `clear` `cursor` `progress` `box` `table` `terminal_size` `terminal_capabilities` |
| System info | `cpu_info` `memory_info` `disk_info` `uptime` `load_average` `system_info` `battery_info` |
| Policy | `set_policy` `get_policy` `set_allowlist` `version` |

112 exports total, every one implemented and tested — see
[docs/api.md](docs/api.md) for signatures, result shapes and the
SHELL001-SHELL012 error codes, and [docs/security.md](docs/security.md)
for the SAFE/STANDARD/UNRESTRICTED policy model.

## Security model

- **Policies**: `SAFE` (read-only), `STANDARD` (exec + filesystem writes,
  the default), `UNRESTRICTED` (adds `kill`/`terminate`). The host
  application sets the policy; the module never escalates privileges,
  never uses sudo, and never bypasses OS permissions.
- **No recursive deletion**: `remove()` deletes files and symlinks only,
  `rmdir()` only empty directories. There is no `rm -rf` equivalent.
- **Atomic writes**: temp file in the target directory, fsync, rename —
  a failed write never leaves a half-written file.
- **Command allowlists**: `set_allowlist(["git", "mz"])` restricts every
  exec-like operation to those programs.
- **Process hygiene**: every child gets its own process group, so a
  timeout kills the command tree — never the interpreter. Shutdown
  terminates and reaps spawned children and stops the watcher thread.

## Architecture

```
shell.mz              pure-Mozhi entry (source installs; OS ops fail closed)
src/                  native implementation
  filesystem/fs.c     fs + editor + diff/patch + disk usage   (C)
  process/exec.c      exec engine + process manager + /proc    (C)
  system/sysinfo.c    environment + system information         (C)
  terminal/term*.c    ANSI string builders                     (C)
  search/search.cpp   parallel search engine (up to 8 threads) (C++17)
  watcher/watcher.cpp inotify watcher + reader thread          (C++17)
  mz_shell_module.c   MZX ABI v1 adapter: 112 exports          (C)
rust/mzrsearch/       optional Rust fixed-string search backend (std-only)
sdk/                  vendored MZX ABI header + value helpers
tools/mzxpak.py       MZXL/1 container writer/verifier (Python 3)
tools/mzxpkg/         vendored Go reference packager + layout tests
```

## Building from source

```
make            # build/mz-shell.so (Rust backend linked if built)
make rust       # optional: build the Rust search backend (cargo)
make test       # native suite: core + ABI adapter checks
make sanitize   # the same suite under ASan/UBSan
make package    # wrap into build/mz-shell-<triple>.mzx (tools/mzxpak.py)
make verify     # verify + inspect the container without executing it
```

Packaging needs only Python 3; `tools/mzxpkg` (Go) is the vendored
reference writer and produces byte-identical containers (`make package
PACKER=go`). The container format is MZXL/1 — a 160-byte little-endian
header, the JSON manifest, then the ELF payload, protected by two
SHA-256 digests that the runtime verifies before loading.

## Testing

```
make test
```

- `tests/core_test.c`: the C/C++ core directly (paths, editor, diff,
  exec engine, process manager, watcher, search, terminal, sysinfo).
- `tests/module_test.c`: every export through the MZX ABI descriptor,
  exactly as a Mozhi runtime binds it.
- `tests/package_test.sh`: container integrity, manifest agreement with
  `mozhi.toml`, payload extraction + `dlopen` binding, binary-only
  install simulation.
- `tests/shell.test.mz`: the pure subset of `shell.mz` (runs under the
  Mozhi toolchain's test runner; CI runs the native suites).

All destructive tests run inside `mkdtemp` sandboxes — never against
real user directories. `make sanitize` proves the suite is clean under
ASan/UBSan.

## Roadmap

Phases 5-10 (terminal interaction, Git integration, archives, networking,
automation workflows, live-rebuild loop, Android/Termux + MZX
compatibility passes, v1.0.0) are specified in
[docs/roadmap.md](docs/roadmap.md) and deliberately not part of this
release: this repo ships only what is implemented and tested.

## License

MIT — see [LICENSE](LICENSE).
