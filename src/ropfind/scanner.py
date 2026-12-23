"""Conservative byte-pattern gadget scanner for x86-64, AArch64, and RISC-V ELF files."""

from __future__ import annotations

from .elf import parse_elf
from .models import Gadget, ScanReport

X86_REGS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")


def _x86_pop(code: bytes, offset: int) -> tuple[str, int] | None:
    if offset >= len(code):
        return None
    if code[offset] == 0x41 and offset + 1 < len(code) and 0x58 <= code[offset + 1] <= 0x5F:
        return f"r{8 + code[offset + 1] - 0x58}", 2
    if 0x58 <= code[offset] <= 0x5F:
        return X86_REGS[code[offset] - 0x58], 1
    return None


def _x86_ret(code: bytes, offset: int) -> tuple[str, int] | None:
    if offset < len(code) and code[offset] == 0xC3:
        return "ret", 1
    if offset + 2 < len(code) and code[offset] == 0xC2:
        return "ret 0x{:x}".format(int.from_bytes(code[offset + 1 : offset + 3], "little")), 3
    return None


def _a64_instruction(code: bytes, offset: int) -> tuple[str, int, str] | None:
    """Decode a conservative AArch64 ROP instruction subset."""
    if offset + 4 > len(code):
        return None
    word = int.from_bytes(code[offset : offset + 4], "little")
    if word == 0xD65F03C0:
        return "ret", 4, "ret"
    if (word & 0xFFFFFC1F) == 0xD65F0000:
        rn = (word >> 5) & 0x1F
        return f"ret x{rn}", 4, "ret"
    if word == 0xD4000001:
        return "svc #0", 4, "syscall"
    if (word & 0xFFC003E0) == 0xA8C003E0:
        rt = word & 0x1F
        rt2 = (word >> 10) & 0x1F
        imm7 = (word >> 15) & 0x7F
        if imm7 & 0x40:
            imm7 -= 0x80
        return f"ldp x{rt}, x{rt2}, [sp], #{imm7 * 8}", 4, f"load-sp:{rt},{rt2}"
    if (word & 0xFFE00FC0) == 0xF84007E0:
        rt = word & 0x1F
        imm9 = (word >> 12) & 0x1FF
        if imm9 & 0x100:
            imm9 -= 0x200
        return f"ldr x{rt}, [sp], #{imm9}", 4, f"load-sp:{rt}"
    if (word & 0xFF0003FF) == 0x910003FF:
        imm12 = (word >> 10) & 0xFFF
        shift = 12 if (word >> 22) & 1 else 0
        return f"add sp, sp, #{imm12 << shift}", 4, "stack-adjust"
    return None


def _rv_instruction(code: bytes, offset: int, bits: int) -> tuple[str, int, str] | None:
    """Return (mnemonic, length, operation), understanding the useful RISC-V subset."""
    if offset + 2 > len(code):
        return None
    half = int.from_bytes(code[offset : offset + 2], "little")
    if half & 0x3 != 0x3:
        if half == 0x8082:
            return "ret", 2, "ret"
        if half & 0xE003 == 0x4002:
            rd = (half >> 7) & 0x1F
            imm = (((half >> 12) & 1) << 5) | (((half >> 4) & 7) << 2) | (((half >> 2) & 3) << 6)
            return f"lw x{rd}, 0x{imm:x}(sp)", 2, f"load-sp:{rd}"
        if bits == 64 and half & 0xE003 == 0x6002:
            rd = (half >> 7) & 0x1F
            imm = (((half >> 12) & 1) << 5) | (((half >> 5) & 3) << 3) | (((half >> 2) & 7) << 6)
            return f"ld x{rd}, 0x{imm:x}(sp)", 2, f"load-sp:{rd}"
        return None
    if offset + 4 > len(code):
        return None
    word = int.from_bytes(code[offset : offset + 4], "little")
    if word == 0x00008067:
        return "ret", 4, "ret"
    if word == 0x00000073:
        return "ecall", 4, "syscall"

    opcode = word & 0x7F
    rd, funct3, rs1 = (word >> 7) & 0x1F, (word >> 12) & 7, (word >> 15) & 0x1F
    if opcode == 0x03 and funct3 in ((2,) if bits == 32 else (2, 3)) and rs1 == 2:
        imm = (word >> 20) & 0xFFF
        if imm & 0x800:
            imm -= 0x1000
        mnemonic = "ld" if funct3 == 3 else "lw"
        return f"{mnemonic} x{rd}, {imm}(sp)", 4, f"load-sp:{rd}"
    if opcode == 0x13 and funct3 == 0 and rd == 2 and rs1 == 2:
        imm = (word >> 20) & 0xFFF
        if imm & 0x800:
            imm -= 0x1000
        return f"addi sp, sp, {imm}", 4, "stack-adjust"
    return None


def _scan_x86(code: bytes, file_base: int, address_base: int, max_pops: int, max_bytes: int) -> list[Gadget]:
    found: list[Gadget] = []

    def emit(start: int, end: int, kind: str, instructions: list[str]) -> None:
        raw = code[start:end]
        if raw and len(raw) <= max_bytes:
            found.append(Gadget(address_base + start, file_base + start, kind, tuple(instructions), raw))

    for start in range(len(code)):
        ret = _x86_ret(code, start)
        if ret:
            mnemonic, ret_size = ret
            emit(start, start + ret_size, "ret", [mnemonic])

        if code[start : start + 2] in (b"\x0f\x05", b"\xcd\x80"):
            sys_op = "syscall" if code[start] == 0x0F else "int 0x80"
            following = _x86_ret(code, start + 2)
            if following:
                emit(start, start + 2 + following[1], "syscall", [sys_op, following[0]])
            else:
                emit(start, start + 2, "syscall", [sys_op])

        if code[start] == 0xC9:
            following = _x86_ret(code, start + 1)
            if following:
                emit(start, start + 1 + following[1], "leave-ret", ["leave", following[0]])

        cursor = start
        pops: list[str] = []
        for _ in range(max_pops):
            parsed = _x86_pop(code, cursor)
            if parsed is None:
                break
            register, size = parsed
            pops.append("pop " + register)
            cursor += size
            ret = _x86_ret(code, cursor)
            if ret:
                emit(start, cursor + ret[1], "pop-ret", pops + [ret[0]])
            if cursor - start >= max_bytes:
                break
    return found


def _scan_aarch64(code: bytes, file_base: int, address_base: int, max_pops: int, max_bytes: int) -> list[Gadget]:
    found: list[Gadget] = []

    def emit(start: int, end: int, kind: str, instructions: list[str]) -> None:
        raw = code[start:end]
        if raw and len(raw) <= max_bytes:
            found.append(Gadget(address_base + start, file_base + start, kind, tuple(instructions), raw))

    for start in range(0, len(code) - 3, 4):
        decoded = _a64_instruction(code, start)
        if decoded is None:
            continue
        mnemonic, length, operation = decoded
        if operation == "ret":
            emit(start, start + length, "ret", [mnemonic])
        elif operation == "syscall":
            following = _a64_instruction(code, start + length)
            if following and following[2] == "ret":
                emit(start, start + length + following[1], "syscall", [mnemonic, following[0]])
            else:
                emit(start, start + length, "syscall", [mnemonic])

        cursor = start
        instructions: list[str] = []
        load_count = 0
        while cursor - start < max_bytes:
            current = _a64_instruction(code, cursor)
            if current is None:
                break
            text, size, op = current
            if op.startswith("load-sp:") and load_count < max_pops:
                load_count += 1
                instructions.append(text)
                cursor += size
                continue
            if op == "stack-adjust" and load_count:
                instructions.append(text)
                cursor += size
                continue
            if op == "ret" and load_count:
                instructions.append(text)
                emit(start, cursor + size, "pop-ret", instructions)
            break
    return found


def _scan_riscv(
    code: bytes, file_base: int, address_base: int, bits: int, max_pops: int, max_bytes: int
) -> list[Gadget]:
    found: list[Gadget] = []

    def emit(start: int, end: int, kind: str, instructions: list[str]) -> None:
        raw = code[start:end]
        if raw and len(raw) <= max_bytes:
            found.append(Gadget(address_base + start, file_base + start, kind, tuple(instructions), raw))

    for start in range(0, len(code) - 1, 2):
        decoded = _rv_instruction(code, start, bits)
        if decoded is None:
            continue
        mnemonic, length, operation = decoded
        if operation == "ret":
            emit(start, start + length, "ret", [mnemonic])
        elif operation == "syscall":
            following = _rv_instruction(code, start + length, bits)
            if following and following[2] == "ret":
                emit(start, start + length + following[1], "syscall", [mnemonic, following[0]])
            else:
                emit(start, start + length, "syscall", [mnemonic])

        cursor = start
        instructions: list[str] = []
        restored_ra = False
        load_count = 0
        while cursor - start < max_bytes:
            current = _rv_instruction(code, cursor, bits)
            if current is None:
                break
            text, size, op = current
            if op.startswith("load-sp:") and load_count < max_pops:
                register = int(op.split(":", 1)[1])
                if register == 0:
                    break
                restored_ra = restored_ra or register == 1
                load_count += 1
                instructions.append(text)
                cursor += size
                continue
            if op == "stack-adjust" and load_count:
                instructions.append(text)
                cursor += size
                continue
            if op == "ret" and restored_ra and load_count:
                instructions.append(text)
                emit(start, cursor + size, "pop-ret", instructions)
            break
    return found


def scan_elf(data: bytes, kind: str = "all", max_pops: int = 3, max_bytes: int = 32) -> ScanReport:
    """Find common return-oriented byte patterns in executable ELF segments."""
    if kind not in {"all", "pop-ret", "syscall", "leave-ret", "ret"}:
        raise ValueError("Unsupported gadget kind.")
    if max_pops < 1 or max_pops > 16:
        raise ValueError("max_pops must be between 1 and 16.")
    if max_bytes < 2 or max_bytes > 256:
        raise ValueError("max_bytes must be between 2 and 256.")

    image = parse_elf(data)
    candidates: list[Gadget] = []
    for segment in image.executable_segments:
        if image.architecture == "x86_64":
            candidates.extend(
                _scan_x86(segment.data, segment.file_offset, segment.virtual_address, max_pops, max_bytes)
            )
        elif image.architecture == "aarch64":
            candidates.extend(
                _scan_aarch64(segment.data, segment.file_offset, segment.virtual_address, max_pops, max_bytes)
            )
        else:
            candidates.extend(
                _scan_riscv(
                    segment.data, segment.file_offset, segment.virtual_address, image.bits, max_pops, max_bytes
                )
            )

    if kind != "all":
        candidates = [gadget for gadget in candidates if gadget.kind == kind]

    unique: dict[bytes, Gadget] = {}
    for gadget in candidates:
        current = unique.get(gadget.raw_bytes)
        if current is None or gadget.address < current.address:
            unique[gadget.raw_bytes] = gadget
    gadgets = tuple(sorted(unique.values(), key=lambda item: (item.address, item.kind, item.raw_bytes)))
    return ScanReport(image.architecture, image.bits, image.entry_point, len(image.executable_segments), gadgets)
