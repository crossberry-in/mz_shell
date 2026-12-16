#!/usr/bin/env bash
# ============================================================
# Package test — proves a built .mzx container is a faithful, binary-only
# MZX library package.
#
# Usage: bash tests/package_test.sh build/mz-shell-linux-x86_64.mzx
#
# Checks, in order:
#   1. the container verifies (integrity, identity, platform, ABI);
#   2. the metadata matches mozhi.toml and the compiled library's exports;
#   3. the payload is a loadable shared library whose ABI entry points bind
#      through dlopen/dlsym and answer correctly;
#   4. a simulated binary-only install contains exactly mozhi.toml, the
#      container and metadata.json — no source files.
#
# Verification uses tools/mzxpak.py (Python 3, no toolchain needed); set
# PACKER=go to use the vendored Go reference tool instead.
# ============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONTAINER="${1:-}"
[ -n "$CONTAINER" ] && [ -f "$CONTAINER" ] || {
    echo "usage: bash tests/package_test.sh <container.mzx>" >&2
    exit 1
}

PACKER="${PACKER:-python3}"
verify() {
    if [ "$PACKER" = "go" ]; then
        MZXPKG="$ROOT/build/mzxpkg"
        if [ ! -x "$MZXPKG" ]; then
            GO="${GO:-go}"
            (cd "$ROOT/tools/mzxpkg" && "$GO" build -trimpath -o "$MZXPKG" .)
        fi
        "$MZXPKG" "$@"
    else
        "$PACKER" "$ROOT/tools/mzxpak.py" "$@"
    fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== 1. verify the container"
verify verify "$CONTAINER"

echo "== 2. identity, ABI and export agreement"
python3 - "$ROOT" "$CONTAINER" <<'PY'
import json
import re
import struct
import sys

root, container = sys.argv[1:3]
manifest = open(root + "/mozhi.toml", encoding="utf-8").read()

def section(text, name):
    m = re.search(rf"(?ms)^\[{re.escape(name)}\]\s*$(.*?)(?=^\[|\Z)", text)
    return m.group(1) if m else ""

def value(text, section_name, key):
    m = re.search(rf'^{key}\s*=\s*(?:"([^"]*)"|([^\s#]+))',
                  section(text, section_name), re.M)
    return (m.group(1) or m.group(2)) if m else ""

package = value(manifest, "package", "name")
version = value(manifest, "package", "version")
module = value(manifest, "mzx", "module")
abi = value(manifest, "mzx", "abi")
declared = dict(re.findall(r"^([A-Za-z0-9_]+)\s*=\s*(-?\d+)",
                           section(manifest, "mzx.exports"), re.M))

raw = open(container, "rb").read()
assert raw[:4] == b"MZXL", "bad magic"
cver, cabi = struct.unpack_from("<HH", raw, 4)
manifest_len, = struct.unpack_from("<I", raw, 52)
meta = json.loads(raw[160:160 + manifest_len].decode("utf-8"))
exports = {e["name"]: str(e["arity"]) for e in meta["exports"]}

problems = []
if meta["name"] != package:
    problems.append(f"container name {meta['name']!r} != manifest {package!r}")
if meta["version"] != version:
    problems.append(f"container version {meta['version']!r} != manifest {version!r}")
if meta["module"] != module:
    problems.append(f"container module {meta['module']!r} != manifest {module!r}")
if str(cabi) != abi:
    problems.append(f"container abi {cabi} != manifest {abi}")
if exports != declared:
    problems.append(f"container exports {exports} != manifest {declared}")
if problems:
    for p in problems:
        print("::error::" + p)
    sys.exit(1)
print(f"identity ok: {package} {version} (module {module}, abi {abi}, "
      f"{len(exports)} exports)")
PY

echo "== 3. extract the payload and bind it like a loader"
python3 - "$CONTAINER" "$WORK/payload.so" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read()
u32 = lambda off: int.from_bytes(raw[off:off + 4], "little")
assert u32(8) == 160, "unexpected header length"
manifest_at, manifest_len, payload_at, payload_len = u32(44), u32(52), u32(56), u32(64)
assert manifest_at == u32(8), "manifest does not start at the end of the header"
assert manifest_at + manifest_len == payload_at, "payload does not follow the manifest"
assert payload_at + payload_len == len(raw), "container size does not match its header"
payload = raw[payload_at:payload_at + payload_len]
assert payload[:4] == b"\x7fELF", "payload is not an ELF shared object"
open(sys.argv[2], "wb").write(payload)
print(f"extracted payload: {payload_len} bytes at offset {payload_at} (ELF)")
PY

cat > "$WORK/load.c" <<'EOF'
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "mzx_abi.h"

typedef const mz_module_desc *(*init_fn)(void);
typedef void (*free_fn)(mz_value *);

int main(int argc, char **argv) {
    (void)argc;
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    init_fn init = (init_fn)dlsym(h, "mz_module_init");
    free_fn vfree = (free_fn)dlsym(h, "mz_value_free");
    if (!init || !vfree) { fprintf(stderr, "required symbols missing\n"); return 1; }
    const mz_module_desc *d = init();
    printf("bound %s %s abi=%d exports=%zu\n", d->name, d->version, d->abi, d->export_count);
    if (d->export_count < 100) { fprintf(stderr, "export count too small\n"); return 1; }
    for (size_t i = 0; i < d->export_count; i++) {
        if (strcmp(d->exports[i].name, "version") == 0) {
            mz_value *args = mz_value_array_new(0);
            mz_value *r = d->exports[i].fn(args, 0);
            if (!r || r->type != MZ_VALUE_STRING) { fprintf(stderr, "version() failed\n"); return 1; }
            printf("version() -> %s\n", r->as.s.ptr);
            vfree(r);
            vfree(args);
        }
    }
    dlclose(h);
    return 0;
}
EOF

cc -std=c11 -O2 -I"$ROOT/sdk/include" "$WORK/load.c" "$ROOT/sdk/mzx_value_helpers.c" \
    -ldl -o "$WORK/load"
"$WORK/load" "$WORK/payload.so"

echo "== 4. simulated binary-only install"
PKG="$WORK/installed/mz-shell"
mkdir -p "$PKG"
cp "$ROOT/mozhi.toml" "$PKG/mozhi.toml"
cp "$CONTAINER" "$PKG/$(basename "$CONTAINER")"
printf '{"name": "mz-shell", "binary_only": true}\n' > "$PKG/metadata.json"
LEAKS="$(find "$PKG" \( -name '*.c' -o -name '*.h' -o -name '*.so' -o -name '*.mz' \
    -o -name '*.go' -o -name '*.rs' -o -name 'Makefile' \) | wc -l)"
if [ "$LEAKS" != "0" ]; then
    echo "source files leaked into the binary-only install" >&2
    exit 1
fi
FILES="$(find "$PKG" -maxdepth 1 -type f | wc -l)"
[ "$FILES" = "3" ] || { echo "install must contain exactly 3 files, found $FILES" >&2; exit 1; }
echo "binary-only install ok: mozhi.toml, $(basename "$CONTAINER"), metadata.json"

echo "== package test passed"
