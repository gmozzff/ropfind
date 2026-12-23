"""Unit and CLI tests using synthetic ELF fixtures with no external toolchain."""

from __future__ import annotations

import io
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from ropfind.cli import main
from ropfind.elf import parse_elf
from ropfind.models import ELFError
from ropfind.scanner import scan_elf


def _elf64_x86(payload: bytes, flags: int = 5) -> bytes:
    ident = b"\x7fELF" + bytes((2, 1, 1)) + (b"\x00" * 9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    program = struct.pack("<IIQQQQQQ", 1, flags, 120, 0x401000, 0, len(payload), len(payload), 1)
    return header + program + payload


def _elf32_riscv(payload: bytes) -> bytes:
    ident = b"\x7fELF" + bytes((1, 1, 1)) + (b"\x00" * 9)
    header = struct.pack("<16sHHIIIIIHHHHHH", ident, 2, 243, 1, 0x1000, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    program = struct.pack("<IIIIIIII", 1, 84, 0x1000, 0, len(payload), len(payload), 5, 4)
    return header + program + payload


def _elf64_riscv(payload: bytes) -> bytes:
    image = bytearray(_elf64_x86(payload))
    struct.pack_into("<H", image, 18, 243)
    return bytes(image)


class TestELFParser(unittest.TestCase):
    def test_executable_segment_offsets_and_architecture(self) -> None:
        image = parse_elf(_elf64_x86(b"\x90\x58\xc3"))
        self.assertEqual(image.architecture, "x86_64")
        self.assertEqual(image.bits, 64)
        self.assertEqual(image.entry_point, 0x401000)
        self.assertEqual(image.executable_segments[0].file_offset, 120)

    def test_ignores_non_executable_load_segment(self) -> None:
        with self.assertRaises(ELFError):
            parse_elf(_elf64_x86(b"\x58\xc3", flags=4))

    def test_rejects_malformed_and_unsupported_headers(self) -> None:
        for raw in (b"", b"not ELF", b"\x7fELF\x02\x01\x01" + b"\x00" * 30):
            with self.subTest(raw=raw), self.assertRaises(ELFError):
                parse_elf(raw)
        wrong_machine = bytearray(_elf64_x86(b"\xc3"))
        struct.pack_into("<H", wrong_machine, 18, 3)
        with self.assertRaises(ELFError):
            parse_elf(bytes(wrong_machine))

        for offset, value in ((6, 0), (20, 0), (52, 63), (32, 0)):
            malformed = bytearray(_elf64_x86(b"\xc3"))
            struct.pack_into("<B" if offset in (6, 20) else "<H", malformed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ELFError):
                parse_elf(bytes(malformed))

        malformed_segment = bytearray(_elf64_x86(b"\xc3"))
        struct.pack_into("<Q", malformed_segment, 64 + 40, 0)
        with self.assertRaises(ELFError):
            parse_elf(bytes(malformed_segment))

        extended_count = bytearray(_elf64_x86(b"\xc3"))
        struct.pack_into("<H", extended_count, 56, 0xFFFF)
        with self.assertRaises(ELFError):
            parse_elf(bytes(extended_count))

    def test_rejects_truncated_program_table_and_segment(self) -> None:
        with self.assertRaises(ELFError):
            parse_elf(_elf64_x86(b"\xc3")[:80])
        malformed = bytearray(_elf64_x86(b"\xc3"))
        struct.pack_into("<Q", malformed, 64 + 8, len(malformed) + 1)
        with self.assertRaises(ELFError):
            parse_elf(bytes(malformed))

    def test_rejects_all_truncated_fixture_prefixes(self) -> None:
        fixture = _elf64_x86(b"\x58\xc3\x90\xc9\xc3")
        for end in range(len(fixture)):
            with self.subTest(length=end), self.assertRaises(ELFError):
                parse_elf(fixture[:end])

    def test_deterministic_malformed_header_fuzz(self) -> None:
        rng = random.Random(0xBADC0DE)
        for _ in range(256):
            candidate = bytearray(_elf64_x86(b"\xc3"))
            field_offset = rng.choice((4, 5, 18, 32, 54, 56, 64, 72, 96, 104))
            candidate[field_offset] = rng.randrange(256)
            try:
                image = parse_elf(bytes(candidate))
            except ELFError:
                pass
            else:
                # Mutations of non-structural bytes can leave a valid ELF.
                self.assertTrue(image.executable_segments)


class TestGadgetScanner(unittest.TestCase):
    def test_x86_gadgets_and_deduplication(self) -> None:
        payload = b"\x58\xc3\x90\x41\x5f\xc3\xc9\xc3\x0f\x05\xc3\xc2\x08\x00\x58\xc3"
        report = scan_elf(_elf64_x86(payload))
        by_kind = {}
        for gadget in report.gadgets:
            by_kind.setdefault(gadget.kind, []).append(gadget)
        self.assertEqual(report.architecture, "x86_64")
        self.assertEqual(len(by_kind["pop-ret"]), 3)
        self.assertTrue(any(g.instructions == ("pop rdi", "ret") for g in by_kind["pop-ret"]))
        self.assertEqual(sum(g.raw_bytes == b"\x58\xc3" for g in by_kind["pop-ret"]), 1)
        self.assertEqual(len(by_kind["leave-ret"]), 1)
        self.assertTrue(any(g.instructions == ("syscall", "ret") for g in by_kind["syscall"]))
        self.assertTrue(any(g.instructions == ("ret 0x8",) for g in by_kind["ret"]))

    def test_kind_filter_and_bounds(self) -> None:
        payload = _elf64_x86(b"\x58\x5f\xc3\xc9\xc3")
        only_pop = scan_elf(payload, kind="pop-ret", max_pops=1)
        self.assertTrue(only_pop.gadgets)
        self.assertTrue(all(g.kind == "pop-ret" for g in only_pop.gadgets))
        with self.assertRaises(ValueError):
            scan_elf(payload, max_bytes=1)

    def test_riscv_stack_restore_ecall_and_compressed_return(self) -> None:
        payload = struct.pack("<IIII", 0x00012083, 0x01010113, 0x00008067, 0x00000073) + b"\x82\x80"
        report = scan_elf(_elf32_riscv(payload))
        self.assertEqual(report.architecture, "riscv32")
        self.assertTrue(any(g.kind == "pop-ret" and "lw x1" in g.instructions[0] for g in report.gadgets))
        self.assertTrue(any(g.kind == "syscall" for g in report.gadgets))
        self.assertTrue(any(g.kind == "ret" and g.raw_bytes == b"\x82\x80" for g in report.gadgets))

    def test_riscv64_architecture(self) -> None:
        payload = struct.pack("<III", 0x00013083, 0x01010113, 0x00008067)
        report = scan_elf(_elf64_riscv(payload))
        self.assertEqual((report.architecture, report.bits), ("riscv64", 64))
        self.assertTrue(any(g.kind == "pop-ret" and g.instructions[0].startswith("ld x1") for g in report.gadgets))

        compressed = scan_elf(_elf64_riscv(b"\x82\x60\x82\x80"))
        self.assertTrue(any(g.kind == "pop-ret" and g.raw_bytes == b"\x82\x60\x82\x80" for g in compressed.gadgets))


    def test_aarch64_gadgets_and_int80(self) -> None:
        a64_payload = struct.pack("<IIII", 0xA8C17BFD, 0xD65F03C0, 0xD4000001, 0xD65F03C0)
        image = bytearray(_elf64_x86(a64_payload))
        struct.pack_into("<H", image, 18, 183)
        report = scan_elf(bytes(image))
        self.assertEqual((report.architecture, report.bits), ("aarch64", 64))
        self.assertTrue(any(g.kind == "pop-ret" and "ldp x29, x30" in g.instructions[0] for g in report.gadgets))
        self.assertTrue(any(g.kind == "syscall" and g.instructions == ("svc #0", "ret") for g in report.gadgets))

        x86_report = scan_elf(_elf64_x86(b"\xcd\x80\xc3"))
        self.assertTrue(any(g.kind == "syscall" and g.instructions == ("int 0x80", "ret") for g in x86_report.gadgets))

class TestCLI(unittest.TestCase):
    def test_json_and_pwntools_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            elf_path = Path(tmpdir) / "fixture.elf"
            elf_path.write_bytes(_elf64_x86(b"\x5f\xc3"))
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main([str(elf_path), "--format", "json"]), 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["architecture"], "x86_64")
            self.assertEqual(parsed["gadgets"][0]["kind"], "pop-ret")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main([str(elf_path), "--format", "json", "--limit", "0"]), 0)
            limited = json.loads(stdout.getvalue())
            self.assertEqual(limited["gadgets"], [])
            self.assertEqual(limited["returned_gadgets"], 0)
            self.assertTrue(limited["truncated"])

            output_path = Path(tmpdir) / "snippet.py"
            self.assertEqual(main([str(elf_path), "--format", "pwntools", "-o", str(output_path)]), 0)
            snippet = output_path.read_text(encoding="utf-8")
            self.assertIn("from pwn import ELF, ROP", snippet)
            self.assertIn("GADGETS = [", snippet)

    def test_module_command_end_to_end_and_error_code(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmpdir:
            elf_path = Path(tmpdir) / "fixture.elf"
            elf_path.write_bytes(_elf64_x86(b"\xc9\xc3"))
            env = os.environ.copy()
            env["PYTHONPATH"] = str(root / "src")
            result = subprocess.run(
                [sys.executable, "-m", "ropfind", str(elf_path), "--kind", "leave-ret"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("leave-ret", result.stdout)

            bad = subprocess.run(
                [sys.executable, "-m", "ropfind", str(Path(tmpdir) / "missing.elf")],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("error:", bad.stderr)

    def test_output_cannot_overwrite_input_elf(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            elf_path = Path(tmpdir) / "fixture.elf"
            original = _elf64_x86(b"\xc3")
            elf_path.write_bytes(original)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                result = main([str(elf_path), "--format", "json", "-o", str(elf_path)])
            self.assertEqual(result, 1)
            self.assertEqual(elf_path.read_bytes(), original)
            self.assertIn("must not replace the input ELF", stderr.getvalue())


    def test_contains_bad_bytes_and_markdown_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            elf_path = Path(tmpdir) / "fixture.elf"
            elf_path.write_bytes(_elf64_x86(b"\x5f\xc3\x5e\xc3"))
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main([str(elf_path), "--contains", "pop rdi", "--format", "markdown"]), 0)
            rendered = stdout.getvalue()
            self.assertIn("# ropfind", rendered)
            self.assertIn("pop rdi; ret", rendered)
            self.assertNotIn("pop rsi; ret", rendered)

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main([str(elf_path), "--bad-bytes", "0x40", "--format", "json"]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["gadget_count"], 0)

if __name__ == "__main__":
    unittest.main()
