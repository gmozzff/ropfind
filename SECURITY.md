# Security policy

`ropfind` is an offline static-analysis helper for binaries in authorized research and CTF/lab environments. It does not execute input files or construct exploit payloads.

## Reporting a vulnerability

Please report a suspected security issue through a private GitHub Security Advisory for this repository. Include a minimal reproducer and the expected versus observed behavior. Avoid publishing an unpatched vulnerability in a public issue.

Malformed files are untrusted input: parser fixes should be bounds-checked and must not execute or load the analyzed file.
