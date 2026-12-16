# mz_shell v0.1.0

First release of the mz_shell system library for Mozhi: process
execution, an atomic filesystem layer, a line editor, a process manager,
an inotify file watcher, a parallel search engine, permission helpers,
terminal string builders and system information — one `import shell`,
112 tested exports, delivered as verified MZXL/1 binary containers.

## Highlights

- **Fail-closed everywhere.** Structured results with stable codes
  SHELL001-SHELL012, the operation name, safe details and a recovery
  hint on every failure. Nonzero exits are reported, never hidden.
- **Safety model.** SAFE/STANDARD/UNRESTRICTED policies (default
  STANDARD), command allowlists, no recursive deletion anywhere,
  per-child process groups so timeouts never kill the interpreter, and
  shutdown-time cleanup of children and watcher threads.
- **Atomic by default.** File writes are temp + fsync + rename; the
  editor validates before writing so a rejected patch leaves the file
  untouched.
- **Real engines.** Parallel C++ search (binaries skipped, `.git`
  excluded, bounded results), inotify watcher with a polling API, /proc
  process inspection, LCS diff, and an optional Rust fixed-string
  search backend linked when built with cargo.
- **Binary-only delivery.** `mz i github:crossberry-in/mz_shell@v0.1.0`
  downloads a checksum-verified `.mzx` for linux-x86_64 or
  linux-aarch64. Nothing compiles on the user's machine; the pure-Mozhi
  subset in `shell.mz` covers source installs for the parts that need
  no OS access.

## Quality gates this release passed

- Native suite of ~410 core checks and ~6700 MZX ABI adapter checks
  (all 112 exports), ASan/UBSan clean.
- Container packaging proven byte-identical between the Python packager
  and the vendored Go reference; the payload binds through
  `mz_module_init`/`mz_value_free` in the package test.

## Install

```
mz i github:crossberry-in/mz_shell@v0.1.0
```

See README.md for the function table and docs/api.md for every result
shape. Roadmap phases 5-10 (terminal input, Git, archives, networking,
automation workflows, v1.0.0) are specified in docs/roadmap.md and
deliberately not in this release.
