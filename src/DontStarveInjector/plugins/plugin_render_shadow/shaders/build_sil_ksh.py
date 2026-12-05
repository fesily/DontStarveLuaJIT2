#!/usr/bin/env python3
"""Deterministically pack shaders/sil.vs + sil.ps into shaders/sil.ksh.

The container is the little-endian KSH the engine parses (see RE_NOTES.md):

    u32 name_len + name
    u32 uniform_count
    per uniform:
        u32 name_len + name
        u32 alias_len + alias            (always empty here)
        u32 type                         20 = mat4, 43 = sampler2D
        u32 array_len                    1, or 6 for SAMPLER
        if type not in 0x2A..0x2D:
            u32 default_count + default_count * u32
    u32 vs_name_len + vs_name
    u32 vs_src_len  + vs_src             (length includes the trailing NUL)
    u32 ps_name_len + ps_name
    u32 ps_src_len  + ps_src
    u32 vs_index_count + indices
    u32 ps_index_count + indices

The engine hands vs_src/ps_src to the GLSL compiler as C strings, so the trailing
NUL is part of the stored length; this generator appends it.

Usage:
    python build_sil_ksh.py            # rewrite sil.ksh
    python build_sil_ksh.py --check    # compare, exit 1 when stale
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

UNIFORM_MAT4 = 20
UNIFORM_SAMPLER2D = 43

# (name, type, array length). Order defines the uniform indices the VS/PS lists
# refer to, so it must not change without updating them.
UNIFORMS = (
    ("MatrixP", UNIFORM_MAT4, 1),
    ("MatrixV", UNIFORM_MAT4, 1),
    ("MatrixW", UNIFORM_MAT4, 1),
    ("SAMPLER", UNIFORM_SAMPLER2D, 6),
)
VS_UNIFORMS = (0, 1, 2)
PS_UNIFORMS = (3,)

NAME = b"sil"
VS_NAME = b"sil.vs"
PS_NAME = b"sil.ps"

HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "sil.ksh"


def u32(value: int) -> bytes:
    return struct.pack("<I", value)


def blob(data: bytes) -> bytes:
    return u32(len(data)) + data


def source(path: Path) -> bytes:
    """Shader text plus the trailing NUL the engine's parser expects."""
    data = path.read_bytes()
    if b"\0" in data:
        raise SystemExit(f"{path.name}: NUL byte in shader source")
    if not data.endswith(b"\n"):
        data += b"\n"
    return data + b"\0"


def build() -> bytes:
    vs = source(HERE / "sil.vs")
    ps = source(HERE / "sil.ps")

    out = bytearray()
    out += blob(NAME)
    out += u32(len(UNIFORMS))
    for name, kind, length in UNIFORMS:
        out += blob(name.encode("ascii"))
        out += blob(b"")
        out += u32(kind)
        out += u32(length)
        if kind not in (0x2A, 0x2B, 0x2C, 0x2D):
            out += u32(16 if kind == UNIFORM_MAT4 else 0)
            if kind == UNIFORM_MAT4:
                out += b"\0" * (16 * 4)
    out += blob(VS_NAME)
    out += blob(vs)
    out += blob(PS_NAME)
    out += blob(ps)
    out += u32(len(VS_UNIFORMS))
    for index in VS_UNIFORMS:
        out += u32(index)
    out += u32(len(PS_UNIFORMS))
    for index in PS_UNIFORMS:
        out += u32(index)
    return bytes(out)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare with the tracked sil.ksh instead of writing it")
    args = parser.parse_args(argv)

    data = build()
    if args.check:
        if not OUTPUT.exists():
            print(f"{OUTPUT.name}: missing", file=sys.stderr)
            return 1
        current = OUTPUT.read_bytes()
        if current != data:
            print(f"{OUTPUT.name}: stale ({len(current)} bytes on disk, {len(data)} expected)",
                  file=sys.stderr)
            return 1
        print(f"{OUTPUT.name}: up to date ({len(data)} bytes)")
        return 0

    OUTPUT.write_bytes(data)
    print(f"{OUTPUT.name}: wrote {len(data)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
