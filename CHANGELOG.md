# Changelog

## [0.2.0]

### Added
- AArch64 (`EM_AARCH64`) ELF parsing and gadget scanner (`ret`, `svc #0`, `ldp`/`ldr`/`add sp`).
- x86 `int 0x80` syscall gadget detection.
- `--contains` substring filter, `--bad-bytes` address filtering, and `--format markdown` output.
