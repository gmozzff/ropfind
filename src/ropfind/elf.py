"""Bounds-checked ELF executable segment parser (no third-party modules)."""

from __future__ import annotations

import struct

from .models import ELFError, ELFImage, ExecutableSegment

ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
PF_X = 1
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243


def parse_elf(data: bytes) -> ELFImage:
    """Parse little-endian ELF32/ELF64 headers and executable PT_LOAD segments."""
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise ELFError("Input is not an ELF file (missing ELF magic).")
    elf_class, encoding = data[4], data[5]
    if elf_class not in (1, 2):
        raise ELFError("Unsupported ELF class; expected ELF32 or ELF64.")
    if encoding != 1:
        raise ELFError("Only little-endian ELF files are supported.")
    if data[6] != 1:
        raise ELFError("Unsupported ELF identification version.")

    bits = 32 if elf_class == 1 else 64
    header_format = "<HHIIIIIHHHHHH" if bits == 32 else "<HHIQQQIHHHHHH"
    header_size = 52 if bits == 32 else 64
    if len(data) < header_size:
        raise ELFError("Truncated ELF header.")

    fields = struct.unpack_from(header_format, data, 16)
    machine = fields[1]
    elf_version, declared_header_size = fields[2], fields[7]
    entry_point, ph_offset = fields[3], fields[4]
    ph_entry_size, ph_count = fields[8], fields[9]
    if elf_version != 1:
        raise ELFError("Unsupported ELF header version.")
    if declared_header_size != header_size:
        raise ELFError("ELF header size does not match its class.")
    if ph_offset < header_size:
        raise ELFError("Program-header table overlaps the ELF header.")
    if machine == EM_X86_64 and bits == 64:
        architecture = "x86_64"
        ph_format = "<IIQQQQQQ"
        ph_min_size = 56
    elif machine == EM_AARCH64 and bits == 64:
        architecture = "aarch64"
        ph_format = "<IIQQQQQQ"
        ph_min_size = 56
    elif machine == EM_RISCV:
        architecture = "riscv32" if bits == 32 else "riscv64"
        ph_format = "<IIIIIIII" if bits == 32 else "<IIQQQQQQ"
        ph_min_size = 32 if bits == 32 else 56
    else:
        raise ELFError(f"Unsupported ELF machine {machine} for ELF{bits}.")

    if ph_count == 0xFFFF:
        raise ELFError("Extended program-header counts are not supported.")
    if ph_count == 0:
        raise ELFError("ELF file has no program headers.")
    if ph_entry_size < ph_min_size:
        raise ELFError("Program-header entry size is smaller than the ELF ABI requires.")
    table_size = ph_entry_size * ph_count
    if ph_offset > len(data) or table_size > len(data) - ph_offset:
        raise ELFError("Truncated program-header table.")

    segments: list[ExecutableSegment] = []
    for index in range(ph_count):
        offset = ph_offset + index * ph_entry_size
        values = struct.unpack_from(ph_format, data, offset)
        if bits == 32:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _align = values
        else:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _align = values
        if p_type != PT_LOAD:
            continue
        if p_filesz > p_memsz:
            raise ELFError(f"Invalid PT_LOAD segment {index}: file size exceeds memory size.")
        if p_offset > len(data) or p_filesz > len(data) - p_offset:
            raise ELFError(f"Truncated PT_LOAD segment {index}.")
        if not (p_flags & PF_X) or p_filesz == 0:
            continue
        segments.append(ExecutableSegment(p_offset, p_vaddr, data[p_offset : p_offset + p_filesz]))

    if not segments:
        raise ELFError("ELF file has no non-empty executable PT_LOAD segments.")
    return ELFImage(architecture, bits, entry_point, tuple(segments))
