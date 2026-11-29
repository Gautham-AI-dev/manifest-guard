# Limitations

1. **Static vs. Runtime Verification:** `audit_project.py` performs deterministic static AST and filesystem verification. It does not execute your project's unit tests or connect to external databases; pair it with `pytest` / `cargo test` for runtime behavioral proof.
2. **Language Coverage:** Deep AST stub analysis targets Python (`.py`) source files; manifest artifact rules (`newfile`, `minlines`, `mtime`, `files`) work across all languages (Rust, TypeScript, Go, SQL, Markdown).
3. **Offline Guarantee:** `audit_project.py` makes zero network calls and never modifies any file in the target repository.
