# ManifestGuard (`manifest-guard` v1.2.0)

**Part of [`vibeaitools.pro`](https://vibeaitools.pro/shop/free/) — Open Source (`$0` MIT)**

`ManifestGuard` is a zero-dependency, offline Python 3.10+ pre-push auditor for AI coding agents (**Claude Code, OpenAI Codex, Google Antigravity, Cursor, and Ollama**).

## What ManifestGuard Catches (Zero Network, Zero External Deps)

1. **Zero-Echo Leaked Credentials & Private Keys:** Scans `.env`, config, and source files for `sk_live_`, `AKIA...`, `AIza...`, `ghp_`/`github_pat_`, `whsec_`, and PEM `PRIVATE KEY` blocks (**never echoes raw secret values**).
2. **Python Syntax Errors & Empty Files:** Hard-fails on unparseable Python files via `ast.parse`.
3. **AST Placeholder Stubs & Unfinished Markers:** Catches `pass`, `...`, and `raise NotImplementedError` function stubs plus `# TODO:` / `# FIXME:` markers (`--strict`).
4. **Task-Manifest Drift (`tasks.json` / `state.json`):** Reconciles `"done"` claims against actual disk files (`files`, `minlines`, `newfile`, `mtime`).
5. **SHA-256 Checksum Drift (`SHA256SUMS` / `SHA256SUMS.txt`):** Automatically verifies pinned file digests when a checksum manifest is present.

## Quick Start & Self-Verification (`10/10 PASS`)

```bash
git clone https://github.com/Gautham-AI-dev/manifest-guard.git
cd manifest-guard
python -I -m unittest discover -s tests -v
python -I scripts/audit_project.py /path/to/repo --strict --json
```

## Package Structure

- `scripts/audit_project.py` — Standalone Python 3.10+ stdlib auditor (`--strict`, `--json`, `--checksums`, `--no-secrets`)
- `tests/test_manifest_guard.py` — 10-test isolated self-verification suite (`python -I -m unittest discover -s tests -v`)
- `SKILL.md` — Agent skill definition and invocation triggers
- `references/` — Manifest schema, AST exemption semantics, and static-analysis boundaries
- `examples/` — Sample `tasks.json` and JSON audit output
- `SHA256SUMS` — Pinned per-file SHA-256 checksums
- `LICENSE` — MIT License
