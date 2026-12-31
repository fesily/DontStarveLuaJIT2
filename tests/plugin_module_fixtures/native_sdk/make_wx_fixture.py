#!/usr/bin/env python3
"""Mark the first executable PT_LOAD of an ELF64 fixture as writable (W+X).

Used only by native_sdk_uninit_no_fini to force a link-stage protection
failure after a successful map and before initializer execution.
"""
import struct
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: make_wx_fixture.py <elf64>")
path = sys.argv[1]
with open(path, "rb") as handle:
    data = bytearray(handle.read())
if data[:4] != b"\x7fELF" or data[4] != 2:
    raise SystemExit("expected ELF64 fixture")
e_phoff = struct.unpack_from("<Q", data, 32)[0]
e_phentsize = struct.unpack_from("<H", data, 54)[0]
e_phnum = struct.unpack_from("<H", data, 56)[0]
for index in range(e_phnum):
    off = e_phoff + index * e_phentsize
    p_type, p_flags = struct.unpack_from("<II", data, off)
    if p_type == 1 and (p_flags & 1) and (p_flags & 4):
        struct.pack_into("<I", data, off + 4, p_flags | 2)
        with open(path, "wb") as handle:
            handle.write(data)
        raise SystemExit(0)
raise SystemExit("no executable PT_LOAD found")
