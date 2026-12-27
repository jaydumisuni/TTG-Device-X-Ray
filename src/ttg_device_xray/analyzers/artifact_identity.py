"""Bounded, non-executing local executable identification."""
from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
from pathlib import Path
from typing import Any

MAX_BYTES = 64 * 1024 * 1024
MACHINES = {3: 'x86', 40: 'ARM', 62: 'x86_64', 183: 'AArch64', 243: 'RISC-V'}


def elf_metadata(data: bytes) -> dict[str, Any]:
    if data[:4] != b'\x7fELF':
        return {'format': 'UNKNOWN', 'status': 'UNRECOGNIZED'}
    if len(data) < 16 or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
        return {'format': 'ELF', 'status': 'INVALID_HEADER'}
    wide = data[4] == 2
    endian = '<' if data[5] == 1 else '>'
    fmt = endian + ('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH')
    header_size = 16 + struct.calcsize(fmt)
    if len(data) < header_size:
        return {'format': 'ELF', 'status': 'INVALID_HEADER'}
    typ, machine, version, _, phoff, shoff, _, ehsize, phentsize, phnum, shentsize, shnum, shstr = struct.unpack_from(fmt, data, 16)
    invalid = {'format': 'ELF', 'status': 'INVALID_HEADER'}
    if version != 1 or ehsize != header_size:
        return invalid
    if phnum == 65535 or shstr == 65535 or (shoff and shnum == 0):
        return {'format': 'ELF', 'status': 'UNSUPPORTED_EXTENDED_NUMBERING'}
    if phnum and (phnum > 4096 or phentsize != (56 if wide else 32) or phoff < header_size or phoff + phnum * phentsize > len(data)):
        return invalid
    if shnum and (shnum > 4096 or shentsize != (64 if wide else 40) or shoff < header_size or shoff + shnum * shentsize > len(data) or shstr >= shnum):
        return invalid
    interpreters = []
    for i in range(phnum):
        pos = phoff + i * phentsize
        values = struct.unpack_from(endian + ('IIQQQQQQ' if wide else 'IIIIIIII'), data, pos)
        if wide:
            kind, _, offset, _, _, size, _, _ = values
        else:
            kind, offset, _, _, size, _, _, _ = values
        if size and (offset > len(data) or size > len(data) - offset):
            return invalid
        if kind == 3:
            if not 1 <= size <= 256:
                return invalid
            raw = data[offset:offset + size]
            if not raw.endswith(b'\0') or b'\0' in raw[:-1]:
                return invalid
            interpreters.append(raw[:-1])
    if len(interpreters) > 1:
        return invalid
    android = bool(interpreters and interpreters[0] in (b'/system/bin/linker', b'/system/bin/linker64'))
    return {'format': 'ELF', 'status': 'HEADER_VALID', 'bits': 64 if wide else 32,
            'byte_order': 'little' if endian == '<' else 'big', 'machine': MACHINES.get(machine, 'UNKNOWN'),
            'machine_id': machine, 'object_type': {1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE'}.get(typ, 'UNKNOWN'),
            'program_header_count': phnum, 'section_header_count': shnum,
            'android_interpreter_declared': android, 'dynamic_interpreter_present': bool(interpreters),
            'symbol_table_present': (any(struct.unpack_from(endian + 'I', data, shoff + i * shentsize + 4)[0] == 2 for i in range(shnum)) if shnum else None),
            'scope': 'HEADER_TABLE_AND_SEGMENT_BOUNDS_ONLY'}


def read_bounded(path: Path, limit: int) -> bytes:
    initial = path.lstat()
    if not stat.S_ISREG(initial.st_mode) or initial.st_size > limit:
        raise ValueError('Only bounded regular local files are accepted')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        def identity(s):
            return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if not stat.S_ISREG(before.st_mode) or identity(initial) != identity(before):
            raise ValueError('Artifact changed before read')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(data) != before.st_size or len(data) > limit or identity(before) != identity(after):
            raise ValueError('Artifact changed during read or exceeded limit')
    return data


def inspect_artifact(path: Path, known_sha256: str | None = None) -> dict[str, Any]:
    if known_sha256 is not None and not re.fullmatch(r'[0-9a-fA-F]{64}', known_sha256):
        raise ValueError('Expected a SHA-256 hex digest')
    data = read_bounded(path, MAX_BYTES)
    digest = hashlib.sha256(data).hexdigest()
    return {'schema': 'ttg.xray.artifact-identity.v1', 'size_bytes': len(data), 'sha256': digest,
            'known_digest_match': None if known_sha256 is None else digest == known_sha256.lower(),
            'metadata': elf_metadata(data), 'trust': 'NO_AUTHENTICITY_OR_BEHAVIOR_CLAIM',
            'write_allowed': False, 'executed': False}
