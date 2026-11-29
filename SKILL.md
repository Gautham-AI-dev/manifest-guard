---
name: manifest-guard
description: Deterministic offline code & manifest auditor for AI coding agents. Scans repositories for AST stub functions (pass, ellipsis, NotImplementedError), unresolved TODO/FIXME markers, syntax errors, and task-manifest completion drift (tasks.json / state.json vs. actual disk artifacts). Use before marking any milestone complete or opening a pull request.
version: 1.1.0
license: MIT
author: Gautham-AI-dev (vibeaitools.pro)
---

# ManifestGuard (`task-automator` Audit Skill)

**ManifestGuard** (Unit 1 Vanguard of the `vibeaitools.pro` A-Team) enforces **artifact-proven completion** over agent claims. It runs 100% offline using only the Python standard library (`<20 KB`, zero network calls, zero external packages).

## When to Invoke This Skill

1. **Before claiming a task or milestone is complete:** Verify that target files exist, compile cleanly, contain real implementation logic rather than AST stubs, and satisfy every `done` rule in `tasks.json`.
2. **When resuming an interrupted vibe-coding session:** Audit the repository to see which tasks in `tasks.json` or `state.json` have drifted from disk reality (`DRIFT_DETECTED`).
3. **During automated PR / code review:** Catch silent omissions (`pass`, `...`, `raise NotImplementedError`, `TODO`, `FIXME`, empty modules) before merge.

## Quick Command

```bash
python scripts/audit_project.py /path/to/project [--manifest tasks.json] [--state state.json] [--json] [--strict]
```

### Exit Codes
- `0`: **PASS** — Zero syntax errors, zero manifest drift, and (if `--strict`) zero AST stubs or `TODO`/`FIXME` markers.
- `1`: **AUDIT_FAILED** — Structural errors, manifest completion drift, or (under `--strict`) stub/TODO violations detected.
- `2`: **USAGE_ERROR** — Invalid path or malformed JSON manifest.

## Three Verification Passes

1. **Pass 1 — Structural Integrity (`structural`):**
   - Parses every `.py` file with `ast.parse` to catch syntax errors and zero-byte / empty modules.
   - Verifies local relative imports resolve on disk.
2. **Pass 2 — Semantic Stub & Marker Detection (`semantic`):**
   - Walks the Python AST to flag functions or methods whose body is only `pass`, `...` (`Ellipsis`), or `raise NotImplementedError` (excluding `@abstractmethod` and `Protocol` classes).
   - Scans source lines for `TODO`, `FIXME`, `HACK`, and `XXX` markers with exact file and line citations.
3. **Pass 3 — Manifest & Artifact Reconciliation (`manifest`):**
   - Evaluates `tasks.json` `done` checks (`newfile`, `minlines`, `mtime`, `files`) and cross-checks `state.json` tasks marked `"done"` or `"completed"`.
   - Flags `DRIFT_DETECTED` whenever a task claims completion but its target artifacts are missing, undersized, or contain AST stubs.

## Supporting References
- See `references/manifest-format.md` for the `tasks.json` & `state.json` schema.
- See `references/verification-rules.md` for AST stub exemption rules (`Protocol`, `ABC`, `@abstractmethod`).
- See `references/limitations.md` for static-analysis boundaries.
