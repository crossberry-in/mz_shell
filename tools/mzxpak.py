#!/usr/bin/env python3
"""mzxpak — builds, verifies and inspects MZXL/1 library containers, the
.mzx artifacts Mozhi installs as binary-only packages.

This is mz_shell's primary packager so releases need nothing but Python 3.
tools/mzxpkg (Go) is the vendored reference implementation; both writers
produce byte-identical containers for the same inputs (the layout below is
pinned by that tool's TestReferenceContainerLayout).

MZXL/1 layout, little-endian, 160-byte header:

      0   magic "MZXL"           (4 bytes)
      4   container version      (u16, 1)
      6   module ABI             (u16)
      8   header length          (u32, 160)
     12   platform triple        (16 bytes, NUL padded)
     36   container length       (u32, whole file)
     44   manifest offset        (u32, 160)
     52   manifest length        (u32, bytes of JSON)
     56   payload offset         (u32, 160 + manifest length, no padding)
     64   payload length         (u32)
     72   payload SHA-256        (32 bytes)
    104   container SHA-256      (32 bytes; digest of the file with this
                                  field excluded entirely)
    136   reserved               (24 bytes, zero)
    160   manifest JSON, then the payload, no padding

Subcommands:
    mzxpak.py build   --lib PATH --meta PATH --platform TRIPLE --out PATH [--abi N]
    mzxpak.py verify  PATH
    mzxpak.py inspect PATH
"""
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

MAGIC = b"MZXL"
HEADER_LEN = 160
MANIFEST_OFF = 160
PLATFORM_LEN = 16
MAX_CONTAINER = 64 << 20

OFF_VERSION = 4
OFF_ABI = 6
OFF_HEADER_LEN = 8
OFF_PLATFORM = 12
OFF_TOTAL = 36
OFF_MANIFEST_AT = 44
OFF_MANIFEST_LEN = 52
OFF_PAYLOAD_AT = 56
OFF_PAYLOAD_LN = 64
OFF_PAYLOAD_SUM = 72
OFF_CONTAINER_SUM = 104

PLATFORM_ELF_MACHINE = {
    "linux-x86_64": 0x3E,    # EM_X86_64
    "linux-aarch64": 0xB7,   # EM_AARCH64
}


def elf_machine(payload: bytes):
    """(elf_type, machine) from the ELF header, or None when unreadable."""
    if len(payload) < 20 or payload[:4] != b"\x7fELF":
        return None
    etype, machine = struct.unpack_from("<HH", payload, 16)
    return etype, machine


def verify_metadata(meta: dict) -> None:
    name, version, module = meta.get("name", ""), meta.get("version", ""), meta.get("module", "")
    if not name or len(name) > 128:
        raise SystemExit("metadata name must be 1..128 characters")
    if not version or len(version) > 64:
        raise SystemExit("metadata version must be 1..64 characters")
    if not module or len(module) > 128:
        raise SystemExit("metadata module must be 1..128 characters")
    exports = meta.get("exports")
    if not exports:
        raise SystemExit("metadata must declare at least one export")
    seen = set()
    for e in exports:
        if not e.get("name"):
            raise SystemExit("an export has an empty name")
        if e["name"] in seen:
            raise SystemExit(f"duplicate export {e['name']!r}")
        seen.add(e["name"])
        if e.get("arity", 0) < 0:
            raise SystemExit(f"export {e['name']!r} has a negative arity")


def platform_check(triple: str, payload: bytes) -> None:
    want = PLATFORM_ELF_MACHINE.get(triple)
    if want is None:
        raise SystemExit(
            f"unsupported platform triple {triple!r} "
            "(expected linux-x86_64 or linux-aarch64)")
    header = elf_machine(payload)
    if header is None:
        raise SystemExit(f"payload for {triple} is not an ELF shared library")
    etype, machine = header
    if etype != 3:  # ET_DYN
        raise SystemExit(
            "payload must be a shared library (ELF type ET_DYN), got ET_" +
            {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(etype, str(etype)))
    if machine != want:
        raise SystemExit(
            f"payload machine 0x{machine:x} does not match platform "
            f"{triple} (0x{want:x})")


def container_digest(raw: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(raw[:OFF_CONTAINER_SUM])
    h.update(raw[OFF_CONTAINER_SUM + 32:])
    return h.digest()


def build_container(lib: bytes, meta: dict, abi: int, platform: str) -> bytes:
    verify_metadata(meta)
    if not 1 <= abi <= 255:
        raise SystemExit(f"abi must be 1..255, got {abi}")
    if not platform or len(platform) >= PLATFORM_LEN:
        raise SystemExit(f"platform triple must be 1..{PLATFORM_LEN - 1} bytes")
    platform_check(platform, lib)
    manifest = json.dumps(
        {"name": meta["name"], "version": meta["version"],
         "module": meta["module"],
         "exports": sorted(meta["exports"], key=lambda e: e["name"])},
        separators=(",", ":")).encode("utf-8")
    total = HEADER_LEN + len(manifest) + len(lib)
    if total > MAX_CONTAINER:
        raise SystemExit("container would exceed the 64 MiB cap")
    payload_at = HEADER_LEN + len(manifest)
    out = bytearray(total)
    out[0:4] = MAGIC
    struct.pack_into("<H", out, OFF_VERSION, 1)
    struct.pack_into("<H", out, OFF_ABI, abi)
    out[OFF_PLATFORM:OFF_PLATFORM + len(platform)] = platform.encode("ascii")
    struct.pack_into("<I", out, OFF_HEADER_LEN, HEADER_LEN)
    struct.pack_into("<I", out, OFF_TOTAL, total)
    struct.pack_into("<I", out, OFF_MANIFEST_AT, MANIFEST_OFF)
    struct.pack_into("<I", out, OFF_MANIFEST_LEN, len(manifest))
    struct.pack_into("<I", out, OFF_PAYLOAD_AT, payload_at)
    struct.pack_into("<I", out, OFF_PAYLOAD_LN, len(lib))
    out[MANIFEST_OFF:payload_at] = manifest
    out[payload_at:] = lib
    struct.pack_into("<32s", out, OFF_PAYLOAD_SUM, hashlib.sha256(lib).digest())
    struct.pack_into("<32s", out, OFF_CONTAINER_SUM, container_digest(bytes(out)))
    parse_container(bytes(out))  # self-verification
    return bytes(out)


def parse_container(raw: bytes) -> dict:
    if len(raw) < HEADER_LEN:
        raise SystemExit(f"file is shorter than the {HEADER_LEN}-byte MZXL header")
    if raw[0:4] != MAGIC:
        raise SystemExit("not an MZXL container (bad magic)")
    (version,) = struct.unpack_from("<H", raw, OFF_VERSION)
    if version != 1:
        raise SystemExit(f"unsupported MZXL container version {version}")
    (abi,) = struct.unpack_from("<H", raw, OFF_ABI)
    platform = raw[OFF_PLATFORM:OFF_PLATFORM + PLATFORM_LEN].split(b"\0")[0].decode("ascii")
    header_size = struct.unpack_from("<I", raw, OFF_HEADER_LEN)[0]
    total = struct.unpack_from("<I", raw, OFF_TOTAL)[0]
    manifest_at = struct.unpack_from("<I", raw, OFF_MANIFEST_AT)[0]
    manifest_len = struct.unpack_from("<I", raw, OFF_MANIFEST_LEN)[0]
    payload_at = struct.unpack_from("<I", raw, OFF_PAYLOAD_AT)[0]
    payload_len = struct.unpack_from("<I", raw, OFF_PAYLOAD_LN)[0]
    if total != len(raw):
        raise SystemExit(f"container size {len(raw)} does not match the header ({total} bytes declared)")
    if len(raw) > MAX_CONTAINER:
        raise SystemExit("container exceeds the 64 MiB cap")
    if header_size != HEADER_LEN:
        raise SystemExit(f"header length {header_size} must be {HEADER_LEN}")
    if manifest_at != MANIFEST_OFF:
        raise SystemExit(f"manifest offset {manifest_at} must be {MANIFEST_OFF}")
    if manifest_at + manifest_len != payload_at:
        raise SystemExit(f"payload offset {payload_at} does not follow the {manifest_len}-byte manifest")
    if payload_at < MANIFEST_OFF or payload_at > len(raw):
        raise SystemExit(f"payload offset {payload_at} is outside the container")
    if payload_at + payload_len != len(raw):
        raise SystemExit(f"payload length {payload_len} does not match the file size")
    if raw[OFF_CONTAINER_SUM:OFF_CONTAINER_SUM + 32] != container_digest(raw):
        raise SystemExit("container checksum mismatch")
    payload_sum = hashlib.sha256(raw[payload_at:]).digest()
    if raw[OFF_PAYLOAD_SUM:OFF_PAYLOAD_SUM + 32] != payload_sum:
        raise SystemExit("payload checksum mismatch")
    try:
        meta = json.loads(raw[manifest_at:payload_at].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise SystemExit(f"manifest JSON: {e}")
    verify_metadata(meta)
    platform_check(platform, raw[payload_at:])
    return {"abi": abi, "platform": platform, "manifest": meta,
            "payload_len": payload_len}


def cmd_build(args) -> None:
    lib = Path(args.lib).read_bytes()
    meta = json.loads(Path(args.meta).read_text(encoding="utf-8"))
    raw = build_container(lib, meta, args.abi, args.platform)
    Path(args.out).write_bytes(raw)
    print(f"mzxpak: wrote {args.out} ({meta['name']} {meta['version']}, "
          f"{args.platform}, abi {args.abi}, {len(raw)} bytes, "
          f"sha256 {hashlib.sha256(raw).hexdigest()})")


def cmd_verify(path: str) -> None:
    c = parse_container(Path(path).read_bytes())
    m = c["manifest"]
    print(f"verified: {m['name']} {m['version']} (module {m['module']}, "
          f"abi {c['abi']}, platform {c['platform']}, "
          f"{len(m['exports'])} exports, {Path(path).stat().st_size} bytes)")


def cmd_inspect(path: str) -> None:
    raw = Path(path).read_bytes()
    c = parse_container(raw)
    m = c["manifest"]
    print(f"name:      {m['name']}")
    print(f"version:   {m['version']}")
    print(f"module:    {m['module']}")
    print(f"abi:       {c['abi']}")
    print(f"platform:  {c['platform']}")
    print(f"payload:   {c['payload_len']} bytes")
    print(f"sha256:    {hashlib.sha256(raw).hexdigest()}")
    print("exports:")
    for e in m["exports"]:
        print(f"  {e['name']:<18} arity {e['arity']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="MZXL/1 container tool")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build")
    p.add_argument("--lib", required=True)
    p.add_argument("--meta", required=True)
    p.add_argument("--platform", required=True)
    p.add_argument("--abi", type=int, default=1)
    p.add_argument("--out", required=True)
    sub.add_parser("verify").add_argument("path")
    sub.add_parser("inspect").add_argument("path")
    args = parser.parse_args()
    if args.command == "build":
        cmd_build(args)
    elif args.command == "verify":
        cmd_verify(args.path)
    elif args.command == "inspect":
        cmd_inspect(args.path)


if __name__ == "__main__":
    main()
