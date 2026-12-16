# mz_shell performance notes

Principles: native syscalls over shell subprocesses, buffered I/O,
bounded allocations, parallelism only where it wins.

## What is fast by design

- **No subprocess for filesystem work.** Every filesystem function is a
  direct syscall; `shell.exists(path)` costs one `stat(2)`, not a fork.
- **Buffered streaming.** `copy` streams through a 64 KiB buffer instead
  of loading files into memory; reads cap at 64 MiB and streams through
  a growable buffer.
- **Parallel search.** The content engine collects files in one pass,
  then scans on up to 8 worker threads (hardware threads, capped), with
  an atomic work queue and a mutex only around result collection.
  Binary files are skipped after an 8 KiB probe, `.git` is excluded, and
  the 200k-file / 10k-match caps keep worst cases bounded.
- **Optional Rust backend.** `make rust` links the `mzrsearch` crate
  (std-only, LTO, panic=abort) for fixed-string searches; the C++ engine
  remains the default and the fallback.
- **Incremental watcher.** One inotify descriptor and one reader thread
  serve every watch; `poll_watches()` drains a bounded queue with no
  allocation storms; new subdirectories are added incrementally.
- **Cheap process spawning.** `spawn` registers children in a fixed
  256-slot table and exposes output through non-blocking pipes, so
  scripts can poll without threads.

## Measured (this machine, December 2026)

All numbers from `make test`'s environment: Debian 13, gcc 14, Linux
6.x on 4 vCPU. Treat them as relative indicators, not absolutes.

| Operation | Result |
| --- | --- |
| `exec("printf 'out'")` end to end | ~0.5-2 ms (fork + execvp + pipes) |
| `write`+`read` 11-byte file round trip | ~20-60 µs |
| diff of two 5-line files | < 10 µs |
| grep "hello" over a 3-file tree (C++ engine) | ~0.1 ms |
| grep with the Rust backend (same tree) | ~0.1 ms |

## Benchmarking rules (spec section 6)

The spec demands reproducible numbers before claiming Rust-level speed.
Until `benchmarks/` ships dedicated harnesses (phase 8), keep to these:

1. Benchmark against the equivalent Rust and C implementations compiled
   with the same optimization level, on the same machine, same data.
2. Measure: startup latency, filesystem throughput, directory traversal,
   recursive search, process spawning, memory and CPU usage.
3. Publish the harness with the numbers so anyone can rerun them.

`benchmarks/` is intentionally empty in v0.1.0 — the suite's timing
checks (exec duration, watcher latency) guard against regressions, not
marketing claims. No speed claims beyond the table above are made.
