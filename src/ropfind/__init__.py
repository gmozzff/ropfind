"""ropfind: zero-dependency ELF gadget triage for authorized research and CTF labs."""

from .elf import parse_elf
from .models import ELFError, Gadget, ScanReport
from .scanner import scan_elf

__version__ = "0.2.0"

__all__ = ["ELFError", "Gadget", "ScanReport", "__version__", "parse_elf", "scan_elf"]
