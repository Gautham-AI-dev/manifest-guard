# Manifest Format Reference (`tasks.json` & `state.json`)

## `tasks.json` Schema

```json
{
  "default_model": "opencode/mimo-v2.6-flash-free",
  "task_timeout_sec": 1800,
  "stall_after_sec": 600,
  "tasks": [
    {
      "id": "T01",
      "title": "Implement pre-ingest normalization",
      "agent": "build",
      "section": "T01",
      "status": "completed",
      "target_files": ["src/sanitizer.py"],
      "done": [
        {"type": "minlines", "path": "src/sanitizer.py", "min_lines": 25},
        {"type": "newfile", "dir": "tests", "glob": "test_*.py"}
      ]
    }
  ]
}
```

### Supported `done` Rule Types
1. `newfile`: Requires at least one file matching `dir/glob`.
2. `minlines`: Requires `path` to exist and contain at least `min_lines` lines.
3. `mtime`: Requires `path` to exist and have a modification timestamp `>= run_start`.
4. `files`: Requires every path in `paths` (or `path`) to exist on disk.
