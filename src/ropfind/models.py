"""Small immutable records used by the ELF parser and gadget scanner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class ELFError(ValueError):
    """Raised when an ELF file is unsupported or malformed."""


@dataclass(frozen=True)
class ExecutableSegment:
    file_offset: int
    virtual_address: int
    data: bytes


@dataclass(frozen=True)
class ELFImage:
    architecture: str
    bits: int
    entry_point: int
    executable_segments: tuple[ExecutableSegment, ...]


@dataclass(frozen=True)
class Gadget:
    address: int
    file_offset: int
    kind: str
    instructions: tuple[str, ...]
    raw_bytes: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": hex(self.address),
            "file_offset": hex(self.file_offset),
            "kind": self.kind,
            "instructions": list(self.instructions),
            "bytes": self.raw_bytes.hex(),
        }


@dataclass(frozen=True)
class ScanReport:
    architecture: str
    bits: int
    entry_point: int
    executable_segments: int
    gadgets: tuple[Gadget, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "architecture": self.architecture,
            "bits": self.bits,
            "entry_point": hex(self.entry_point),
            "executable_segments": self.executable_segments,
            "gadget_count": len(self.gadgets),
            "gadgets": [gadget.to_dict() for gadget in self.gadgets],
        }
