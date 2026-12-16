# mz_shell security model

mz_shell gives Mozhi programs access to the operating system, which is
the most dangerous capability a module can carry. The design therefore
assumes a hostile script and minimizes what it can do by default.

## Execution policies

The module keeps one active policy (in-process state, default
**STANDARD**). The host application should set it before running user
code; scripts may lower it (lock themselves down) at any time.

| Policy | Reading/listing/stat | Filesystem writes, `chdir`, `env_set` | `exec*`, `spawn` | `kill`, `terminate` |
| --- | --- | --- | --- | --- |
| SAFE | allowed | denied (SHELL012) | denied (SHELL012) | denied (SHELL012) |
| STANDARD (default) | allowed | allowed | allowed | denied (SHELL012) |
| UNRESTRICTED | allowed | allowed | allowed | allowed |

- `set_policy("safe"|"standard"|"unrestricted")`, `get_policy()`.
- Watcher and search operations are STANDARD capabilities; reads are
  always allowed because they cannot mutate state.
- This policy is an in-module guard for scripts, not a sandbox: native
  code runs with the full privileges of the `mz` process and only the OS
  provides a real boundary. Never run untrusted scripts with
  UNRESTRICTED.

## Command allowlists

`set_allowlist(["git", "mz"])` restricts every exec-like operation
(`exec`, `exec_timeout`, `exec_in`, `exec_args`, `spawn`) to programs
whose name matches an entry (the first word of a shell command line, or
argv[0]; path components are ignored, so `/usr/bin/git` matches `git`).
An empty allowlist disables the check. Violations are SHELL012.

## Hard invariants

1. **No privilege escalation.** The module never calls sudo, never
   setuids, never retries as root. Permission failures surface as
   SHELL002 with a hint.
2. **No recursive deletion.** `remove()` deletes files and symlinks
   only; `rmdir()` only empty directories. There is no API that can
   delete a directory tree in one call, and the filesystem root is
   refused for every destructive operation.
3. **No shell injection surface.** `exec_args` and `spawn` bypass the
   shell entirely (execvp). `exec` uses `/bin/sh -c` *by definition* —
   that is what makes it a shell command — and is where allowlists and
   policies apply.
4. **Process-tree hygiene.** Every child is `setpgid` into its own
   process group; timeouts SIGKILL that group, so hung grandchildren
   cannot outlive the timeout, and the interpreter itself is never part
   of the killed group. Shutdown terminates and reaps every registered
   child.
5. **Path validation.** Empty paths, control characters, oversized
   paths and destructive operations on `/` are rejected (SHELL004).
   Search, walk and watch never follow symlinks during traversal, so a
   symlink cannot pull a scan outside its root.
6. **No secret exfiltration by default.** Nothing reads files or
   environment unprompted; `env_all()` is an explicit call and
   documented as returning everything the process has.
7. **Clean failure, always.** Every failure is a structured map with a
   stable code and a recovery hint; nothing aborts, nothing prints to
   the terminal, nothing leaves a half-written file (writes are temp +
   fsync + rename, and the editor validates before it writes).

## Archive safety (phase 6, pending)

The archive module is specified with mandatory extraction-path
validation (no `../` traversal, no absolute paths, no symlink escapes)
before it ships. It is not part of this release; see docs/roadmap.md.

## Reporting

If you find a way to violate any invariant above, please open an issue
at github.com/crossberry-in/mz_shell with a minimal reproducer.
