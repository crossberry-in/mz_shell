# mz_shell roadmap

The full specification (phases 1-10) and what shipped in each release.

## v0.1.0 — phases 1-4 complete, parts of 5

- [x] **Phase 1 — core filesystem and shell execution.** `exec`,
  `exec_timeout`, `exec_in`, `exec_args`, `shell_*`, `command_exists`,
  `which`, and the filesystem surface with atomic writes.
- [x] **Phase 2 — file editor and directory engine.** Line editor
  (replace/insert/delete/patch/diff/backup/restore), `list`, `walk`,
  `tree`, temp files, `disk_usage`.
- [x] **Phase 3 — process manager and environment.** spawn/wait/poll/
  output, `/proc` inspection, terminate/kill under policy, env access.
- [x] **Phase 4 — search and file watcher.** Parallel content search
  (C++ + optional Rust backend), filename search, polling inotify
  watcher with the full event vocabulary.
- [~] **Phase 5 — terminal UI and system information.** Shipped: color,
  clear, cursor, progress, box, table, terminal_size, capabilities and
  the complete system-info group. Pending: `input`, `confirm`, `select`,
  `spinner` (need interpreter-side stdin interaction).

## Phase 6 — Git, archive and networking (pending)

- `git_status`, `git_log`, `git_diff`, `git_branch`, `git_add`,
  `git_commit`, `git_pull`, `git_push`, `git_clone` — explicit git
  execution over `exec`, preserving Git's original stderr.
- `zip`, `unzip`, `tar`, `untar`, `gzip`, `gunzip`, `archive_list` —
  with mandatory extraction-path validation (no traversal, no absolute
  paths, no symlink escapes) before the first release.
- `download`, `upload`, `http_get`, `dns_lookup`, `ping`,
  `port_available`, `network_interfaces`, `ip_addresses` — timeouts and
  TLS verification on by default, integrity checks for downloads.

## Phase 7 — automation workflows (pending)

Sequential and parallel tasks, task dependencies, conditional execution,
retry policies, timeout policies, task cancellation, execution reports
and workflow logs — built on the module's own exec primitives
(`shell.exec` + `spawn`/`wait`), shipped as pure-Mozhi helpers plus
native support where needed. The target shape is the `deploy()` example
in the specification: a function body of `shell.exec` calls that just
works, then gradates into `run_tasks([{name, command, retry: 3,
timeout: 10}, ...])`.

## Phase 8 — performance optimization and security audit (pending)

- `benchmarks/` harnesses: startup latency, filesystem throughput,
  directory traversal, recursive search, process spawning, memory and
  CPU — measured against equivalent Rust and C implementations and
  published with the harness.
- External review of docs/security.md invariants; fuzzing of the
  manifest parser and container verifier.

## Phase 9 — platform compatibility (pending)

Android/Termux support (no `/proc` assumptions where avoidable, PATH
realities of Termux), Ubuntu LTS matrix in CI, proot environments, and
full MZX runtime compatibility passes on every supported interpreter
version. Windows support is a later, separate effort (the watcher and
process code paths need platform layers).

## Phase 10 — stable v1.0.0 (pending)

One minor-version API freeze after phases 6-9 land: documentation
audit, removal of every `{ok:false}` shape that proved awkward,
deprecation policy, and a security review sign-off.

## Agent execution rules (spec section 12)

The repository follows the specification's rules for any coding agent:
inspect existing Mozhi conventions first (this codebase deliberately
mirrors mozhi-cb/mz-http), never invent syntax or native APIs, ship
working features instead of stubs, run tests after every phase, verify
actual MZX execution, benchmark honestly, update docs and changelog,
never break existing Mozhi functionality, commit only after validation,
and report incomplete work as incomplete — the "Not yet implemented"
list in CHANGELOG.md exists for exactly that reason.
