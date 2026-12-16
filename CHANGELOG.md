# Changelog

All notable changes to mz_shell are documented here. The format follows
keepachangelog.com; versions are semver.

## 0.1.0 - 2026-12-16

### Added
- **MZX binary module** (`import shell`, 112 exports, ABI 1) covering the
  roadmap phases 1-4 and the pure parts of phase 5:
  - Shell execution: `exec`, `exec_timeout`, `exec_in`, `exec_args`,
    `shell_available`, `shell_type`, `shell_version`, `login_shell`,
    `command_exists`, `which`, plus the policy controls `set_policy`,
    `get_policy`, `set_allowlist`.
  - Filesystem: `read`, `write` (atomic), `append`, `remove`, `copy`,
    `move`, `rename`, `exists`, `is_file`, `is_dir`, `mkdir`, `mkdir_all`,
    `rmdir`, `list`, `find`, `walk`, `stat`, `realpath`, `file_size`,
    `extension`, `basename`, `dirname`.
  - File editor: `replace`, `insert`, `delete_lines`, `read_lines`,
    `write_lines`, `replace_line`, `append_line`, `prepend`, `truncate`,
    `patch`, `diff` (LCS with prefix/suffix trimming), `backup`, `restore`.
  - Directories: `pwd`, `cwd`, `chdir`, `home`, `temp_dir`, `list_dirs`,
    `tree`, `disk_usage`, `create_temp_file`, `create_temp_dir`.
  - Environment: `env`, `env_all`, `env_set`, `env_remove`, `path`,
    `hostname`, `username`, `platform`, `arch`, `architecture`, `kernel`,
    `os_release`, `os_info`.
  - Process manager: `spawn`, `process_exists`, `terminate`, `kill`,
    `wait`, `poll`, `process_output`, `process_count`, `process_info`,
    `process_list`.
  - File watcher (inotify, polling API): `watch`, `watch_dir`,
    `watch_file`, `poll_watches`, `unwatch`.
  - Search engine (parallel C++ engine, optional Rust backend):
    `grep`, `search`, `search_regex`, `count_matches`, `search_files`.
  - Permissions: `permissions`, `chmod`, `is_readable`, `is_writable`,
    `is_executable`, `owner`.
  - Terminal UI (string builders; the module never prints): `color`,
    `clear`, `cursor`, `progress`, `box`, `table`, `terminal_size`,
    `terminal_capabilities`.
  - System information: `cpu_info`, `memory_info`, `disk_info`, `uptime`,
    `load_average`, `system_info`, `battery_info`.
- **Security architecture**: SAFE/STANDARD/UNRESTRICTED execution policies
  enforced in the module (default STANDARD), command allowlists, path
  validation, no recursive deletion anywhere, per-child process groups so
  timeouts never leak grandchildren, and structured errors with stable
  codes SHELL001-SHELL012 plus recovery hints on every failure map.
- **Delivery**: binary-only MZXL/1 containers for linux-x86_64 and
  linux-aarch64 with SHA-256 sidecars and a release manifest; `tools/mzxpak.py`
  writes and verifies containers with only Python 3, byte-identical to the
  vendored Go reference tool `tools/mzxpkg`.
- **Native sources**: C core (filesystem/terminal/system/process), C++17
  parallel search engine and inotify watcher, and an optional Rust
  fixed-string search backend (`rust/mzrsearch`, std-only, panic=abort)
  linked when `make rust` produced `build/libmzrsearch.a`.
- **Testing**: native suite of ~410 core checks and ~6700 MZX ABI
  adapter checks covering all 112 exports, ASan/UBSan clean, package tests that
  bind the container payload through `mz_module_init`/`mz_value_free`,
  and a Mozhi-level suite (`tests/shell.test.mz`) for the pure subset.
- `shell.mz`: source-form entry point with the pure subset working and
  OS-bound functions failing closed with install guidance.

### Not yet implemented (roadmap phases 5-10, see docs/roadmap.md)
- Terminal interaction (`input`, `confirm`, `select`, `spinner`), Git
  integration, archive management, networking utilities, automation
  workflows (sequential/parallel tasks, retries, reports) and the live
  rebuild loop are specified but not shipped in this release. Every export
  that IS shipped is implemented and tested; nothing is a stub.
