# Contributing

Contributions that improve correctness, clear limitations, and keep the core dependency-free are welcome.

## Development setup

```sh
python -m venv .venv
# Activate the environment, then:
python -m pip install -e ".[dev]"
python -m ruff check .
python -m unittest discover -s tests -v
```

Use Python 3.9 or newer. Tests use only the standard library and synthetic ELF files.

## Changes

- Keep parsing bounds-checked and avoid loading arbitrary virtual memory ranges.
- Add tests for supported inputs, malformed inputs, and CLI behavior.
- Describe any newly recognized instruction sequences and scanner limitations in the README.
- Do not include real exploit payloads, credentials, or binaries without redistribution permission.
- Use concise English commit messages and include the reason for behavior changes.

## Pull requests

Explain the use case, supported architecture/encoding, test command and output, and any compatibility impact. Do not claim that heuristic results are complete or validated by a disassembler.
