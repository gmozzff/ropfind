# ropfind

Dependency-free heuristic ROP gadget discovery for little-endian x86-64 and RISC-V ELF binaries. It reads executable `PT_LOAD` segments and reports common `ret`, `pop; ret`, `leave; ret`, and `syscall` patterns.

## Features

- Parses ELF32/ELF64 program headers using Python's standard library.
- Scans x86-64 byte sequences and a small RV32/RV64 plus compressed RISC-V instruction subset.
- Filters by gadget class and bounds scan depth and rendered result count.
- Emits human-readable text, machine-readable JSON, or a pwntools-oriented Python snippet.
- Never executes the input binary.

## Intended use and safety

Use this tool for authorized binary analysis, reverse engineering, and CTF/lab work. It is a static triage aid, not an exploit generator. Analyze only files you have permission to inspect.

## Supported inputs

Input must be a little-endian ELF file with at least one non-empty executable `PT_LOAD` segment. Supported machines are x86-64 (`EM_X86_64`) and RISC-V (`EM_RISCV`) in ELF32 or ELF64 form. Big-endian files, extended program-header counts, other machines, and binaries without executable load segments are rejected.

## Architecture

`src/ropfind/elf.py` validates the ELF header and program-header/segment bounds. `scanner.py` recognizes bounded byte patterns. `models.py` holds immutable results and `cli.py` formats them. The scanner intentionally does not decode whole functions or use external disassembly libraries.

## Installation

Requires Python 3.9 or newer. Install from a checkout:

```sh
python -m pip install .
```

Or run directly without installation:

```sh
PYTHONPATH=src python -m ropfind ./challenge
```

On Windows Command Prompt, set the source path first with `set PYTHONPATH=src`.

## CLI reference

```text
ropfind ELF [--kind {all,pop-ret,syscall,leave-ret,ret}]
        [--max-pops N] [--max-bytes N] [--limit N]
        [--format {text,json,pwntools}] [-o PATH] [-V]
```

- `--kind`: select a recognized class (default `all`).
- `--max-pops`: maximum consecutive x86 `pop` or RISC-V stack-load operations (1–16; default 3).
- `--max-bytes`: maximum gadget byte length (2–256; default 32).
- `--limit`: maximum rendered gadgets (default 1000; `0` prints no gadget entries).
- `--format`: choose text, JSON, or a Python snippet (default `text`).
- `-o, --output`: write output to a file; existing files are replaced.
- `-V, --version`: print the installed version.

The process exits with status `0` on success, `1` on file/ELF/output errors, and argparse's status `2` for invalid command-line arguments.

## Examples

List common gadgets:

```sh
ropfind ./challenge --limit 30
```

Export JSON for later analysis:

```sh
ropfind ./challenge --kind pop-ret --format json -o gadgets.json
```

Generate a pwntools-oriented snippet:

```sh
ropfind ./challenge --format pwntools -o gadgets.py
```

Addresses are ELF virtual addresses. PIE/ASLR runtime addresses require the appropriate load bias. Verify every candidate against the exact binary and runtime mapping before using it.

## Output formats

Text includes architecture, entry point, gadget class, instruction labels, and bytes. JSON contains the same metadata and a `gadgets` array with hexadecimal addresses and file offsets. JSON also includes `returned_gadgets` and `truncated` so a `--limit` cap is explicit. The pwntools-oriented output lists candidates in `GADGETS`; it does not certify that pwntools selected or validated each byte sequence.

## Detection limits

- x86 scanning starts at every byte, so data and overlapping instruction decodings can produce false positives.
- RISC-V scanning starts at halfword boundaries and recognizes only `ret`, `ecall`, stack-relative `lw`/RV64 `ld`/`addi sp`, and compressed `c.lwsp`/RV64 `c.ldsp`/`c.jr ra` patterns. It is not a full RISC-V decoder and does not interpret ELF extension flags.
- The reported `syscall` class is an instruction pattern, not proof of a useful system-call sequence or calling convention.
- Gadgets with identical raw bytes are deduplicated to the lowest virtual address. This can omit equivalent addresses that a caller may prefer.
- Dynamic relocations, symbols, runtime mappings, and gadget quality are not evaluated.

## Testing

Install the checkout, then run the standard-library suite:

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

Install the development extra to run Ruff and the suite. Tests build synthetic ELF32/ELF64 fixtures, exercise gadget patterns and malformed headers, and invoke the module CLI in subprocesses. CI runs Ruff, tests, and a wheel build on Python 3.9–3.13.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and review expectations. Security reports belong in a private GitHub Security Advisory; see [SECURITY.md](SECURITY.md).

## Roadmap

- Add property-based malformed-input coverage without adding runtime dependencies.
- Improve architecture-specific instruction decoding behind explicit scanner support.
- Add a benchmark corpus made from redistributable fixtures and publish scan throughput.

## License

Released under the [MIT License](LICENSE).
