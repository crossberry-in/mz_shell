#!/usr/bin/env python3
"""Generates module/metadata.json and the mozhi.toml [mzx.exports] block
from the authoritative exports table in src/mz_shell_module.c.

CI cross-checks all three artifacts, so they can never drift apart:
the C table is the source, the manifests are generated from it.

Usage: python3 tools/gen_manifests.py [--check]
  --check  fail (no writes) when the generated files are stale
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "mz_shell_module.c"

# [package] fields that stay hand-maintained in mozhi.toml
NAME = "mz-shell"
MODULE = "shell"
VERSION = "0.1.0"


def parse_exports():
    text = SOURCE.read_text(encoding="utf-8")
    table = re.search(
        r"static const mz_export k_exports\[\] = \{(.*?)\n\};", text, re.S
    )
    if not table:
        sys.exit("could not find the k_exports table")
    entries = re.findall(r'\{\s*"([^"]+)",\s*(-?\d+),\s*(\w+)\s*\}', table.group(1))
    if not entries:
        sys.exit("k_exports table parsed to zero entries")
    seen = set()
    exports = []
    for name, arity, fn in entries:
        if name in seen:
            sys.exit(f"duplicate export {name!r}")
        seen.add(name)
        exports.append({"name": name, "arity": int(arity), "fn": fn})
    return exports


def metadata_json(exports):
    doc = {
        "name": NAME,
        "version": VERSION,
        "module": MODULE,
        "exports": [
            {"name": e["name"], "arity": e["arity"]} for e in exports
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


def toml_exports(exports):
    lines = ["[mzx.exports]"]
    for e in exports:
        lines.append(f"{e['name']} = {e['arity']}")
    return "\n".join(lines) + "\n"


def rewrite_toml(exports):
    toml = ROOT / "mozhi.toml"
    text = toml.read_text(encoding="utf-8")
    block = toml_exports(exports)
    if "[mzx.exports]" in text:
        text = re.sub(
            r"\[mzx\.exports\]\n(?:[A-Za-z0-9_]+ = -?\d+\n?)*", block, text
        )
        if not text.endswith("\n"):
            text += "\n"
    else:
        text = text.rstrip("\n") + "\n\n" + block
    toml.write_text(text, encoding="utf-8")


def main():
    exports = parse_exports()
    meta_path = ROOT / "module" / "metadata.json"
    meta_text = metadata_json(exports)
    check = "--check" in sys.argv
    stale = False
    if check:
        if meta_path.read_text(encoding="utf-8") != meta_text:
            print(f"stale: {meta_path}")
            stale = True
        current = re.search(
            r"\[mzx\.exports\]\n(?:[A-Za-z0-9_]+ = -?\d+\n?)*",
            (ROOT / "mozhi.toml").read_text(encoding="utf-8"),
        )
        if not current or current.group(0).rstrip("\n") != toml_exports(
            exports
        ).rstrip("\n"):
            print("stale: mozhi.toml [mzx.exports]")
            stale = True
        if stale:
            sys.exit("generated manifests do not match the C exports table")
        print(f"manifests ok: {len(exports)} exports")
        return
    meta_path.write_text(meta_text, encoding="utf-8")
    rewrite_toml(exports)
    print(f"generated metadata.json + mozhi.toml exports ({len(exports)} exports)")


if __name__ == "__main__":
    main()
