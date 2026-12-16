#!/usr/bin/env bash
# ============================================================
# mz_shell native test suite — core + MZX ABI adapter.
#
# Builds the C core, the C++ search/watcher engines, the ABI
# adapter and both test harnesses, then runs every assertion.
# No Mozhi runtime is needed: module_test.c drives the module
# through its ABI exactly as the loader would.
#
# Environment:
#   CFLAGS/LDFLAGS  injected by `make sanitize` for ASan/UBSan
#   BUILD_DIR       alternate object/build directory
#
# Usage: bash tests/run_core_test.sh
# ============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build}"
CC="${CC:-cc}"
CXX="${CXX:-g++}"
CFLAGS="${CFLAGS:--O2}"
LDFLAGS="${LDFLAGS:-}"

# The test harnesses snprintf fixed fixture names into PATH_MAX buffers;
# GCC's format-truncation analysis cannot know the strings are short, so
# the harnesses compile with the check relaxed (the module itself keeps
# full -Werror strictness).
WARN_TESTS="-Wall -Wextra -Wpedantic -Werror -Wno-format-truncation"

C_SOURCES="src/filesystem/fs.c src/process/exec.c src/system/sysinfo.c src/terminal/terminal.c sdk/mzx_value_helpers.c"
CPP_SOURCES="src/search/search.cpp src/watcher/watcher.cpp"
MODULE_SOURCES="src/mz_shell_module.c"

mkdir -p "$BUILD"

# When the optional Rust backend is present (make rust), the search engine
# compiles with MZS_HAVE_RUST and links the staticlib, so the suite tests
# exactly what would be packaged.
RUST_LIB="$BUILD/libmzrsearch.a"
RUST_FLAGS=""
RUST_LINK=""
if [ -f "$RUST_LIB" ]; then
    echo "== Rust search backend detected: build/libmzrsearch.a"
    RUST_FLAGS="-DMZS_HAVE_RUST -I$ROOT/rust/mzrsearch/include"
    RUST_LINK="$RUST_LIB -ldl"
fi

echo "== compiling the core (C) + engines (C++) + adapter with $CC / $CXX"
for src in $C_SOURCES $MODULE_SOURCES; do
    obj="$BUILD/$(basename "$src" .c).test.o"
    "$CC" -std=c11 $CFLAGS -Wall -Wextra -Wpedantic -Werror -fPIC \
        -I"$ROOT/include" -I"$ROOT/sdk/include" -c "$ROOT/$src" -o "$obj"
done
for src in $CPP_SOURCES; do
    obj="$BUILD/$(basename "$src" .cpp).test.o"
    "$CXX" -std=c++17 $CFLAGS -Wall -Wextra -Wpedantic -Werror -fPIC $RUST_FLAGS \
        -I"$ROOT/include" -I"$ROOT/sdk/include" -c "$ROOT/$src" -o "$obj"
done

CORE_OBJS=""
for src in $C_SOURCES; do CORE_OBJS="$CORE_OBJS $BUILD/$(basename "$src" .c).test.o"; done
CPP_OBJS=""
for src in $CPP_SOURCES; do CPP_OBJS="$CPP_OBJS $BUILD/$(basename "$src" .cpp).test.o"; done
MOD_OBJS="$BUILD/mz_shell_module.test.o"

echo "== building + running the core harness"
"$CXX" $CFLAGS $WARN_TESTS \
    -I"$ROOT/include" -I"$ROOT/sdk/include" \
    "$ROOT/tests/core_test.c" \
    $CORE_OBJS $CPP_OBJS \
    $LDFLAGS $RUST_LINK -lpthread -o "$BUILD/core_test"
"$BUILD/core_test"

echo "== building + running the ABI adapter harness"
"$CXX" $CFLAGS $WARN_TESTS \
    -I"$ROOT/include" -I"$ROOT/sdk/include" \
    "$ROOT/tests/module_test.c" \
    $MOD_OBJS $CORE_OBJS $CPP_OBJS \
    $LDFLAGS $RUST_LINK -lpthread -o "$BUILD/module_test"
"$BUILD/module_test"

echo "== compiling the module shared library"
"$CXX" $CFLAGS -Wall -Wextra -Wpedantic -Werror -fPIC \
    -I"$ROOT/include" -I"$ROOT/sdk/include" -shared \
    $MOD_OBJS $CORE_OBJS $CPP_OBJS \
    $LDFLAGS $RUST_LINK -lpthread -o "$BUILD/mz-shell.so"

echo "== module exports"
if command -v nm >/dev/null 2>&1; then
    for sym in mz_module_init mz_module_init2 mz_module_capabilities \
               mz_module_shutdown mz_value_free; do
        nm -D --defined-only "$BUILD/mz-shell.so" | grep -Eq " T $sym\$" \
            || { echo "missing module symbol: $sym" >&2; exit 1; }
    done
fi

echo "== all native tests passed"
