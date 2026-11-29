# ManifestGuard (`task-automator` Skill Pack)

**Part of the `vibeaitools.pro` A-Team — Unit 1: The Vanguards**

`ManifestGuard` is a zero-dependency, offline Python AST & task-manifest auditor for AI coding agents (Claude Code, OpenAI Codex, Google Antigravity, Cursor, and OpenCode).

## Why ManifestGuard?

AI coding agents frequently report `"All tasks complete!"` while leaving behind:
- Placeholder AST stubs (`def process(): pass`, `...`, `raise NotImplementedError`)
- Unfinished `# TODO:` / `# FIXME:` blocks
- Tasks marked `"done"` in `tasks.json` or `state.json` whose target files were deleted, never created, or fail `minlines` / `newfile` verification.

`ManifestGuard` catches all three categories in under 200ms with zero network requests and zero third-party packages.

## Usage

```bash
python scripts/audit_project.py /path/to/repo --strict --json
```

## Package Structure

- `SKILL.md` — Agent skill definition and invocation triggers
- `scripts/audit_project.py` — Standalone `<12 KB` stdlib-only auditor
- `references/manifest-format.md` — `tasks.json` and `state.json` schema reference
- `references/verification-rules.md` — AST stub and exemption semantics
- `references/limitations.md` — Scope and static-analysis boundaries
- `examples/tasks.json` & `examples/audit-output.json` — Sample input and report
- `LICENSE` — MIT License
