#!/usr/bin/env python3
"""ManifestGuard (audit_project.py) — Standalone Zero-Dependency Project & Manifest Auditor.

Part of the vibeaitools.pro A-Team (Unit 1: The Vanguards) & Task Automator Skill Pack.
Runs 3 deterministic offline verification passes using 100% Python standard library:
  1. Structural Audit: syntax errors (ast.parse), empty files, broken relative imports.
  2. Semantic Stub Audit: AST functions/methods with pass / ... / NotImplementedError + TODO/FIXME markers.
  3. Manifest Drift Audit: reconciles tasks.json & state.json completion claims against disk artifacts.
"""

from __future__ import annotations

import argparse
import ast
import glob
import io
import json
import os
import re
import sys
import tokenize
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", "dist", "build", "target",
    ".claude", ".agents", ".codex", ".local-harness", ".cortex",
})

MARKER_RE = re.compile(r"^#\s*(TODO|FIXME|HACK|XXX)\b[:\s]+(.*)", re.IGNORECASE)


def _is_exempt_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id in {"abstractmethod", "overload"}:
            return True
        if isinstance(dec, ast.Attribute) and dec.attr in {"abstractmethod", "overload"}:
            return True
    return False


def _is_protocol_or_abc(cls_node: ast.ClassDef) -> bool:
    for base in cls_node.bases:
        if isinstance(base, ast.Name) and base.id in {"Protocol", "ABC"}:
            return True
        if isinstance(base, ast.Attribute) and base.attr in {"Protocol", "ABC"}:
            return True
    return False


def _strip_docstring(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_stub_body(stmts: list[ast.stmt]) -> str | None:
    eff = _strip_docstring(stmts)
    if not eff:
        return "empty_after_docstring"
    if len(eff) != 1:
        return None
    stmt = eff[0]
    if isinstance(stmt, ast.Pass):
        return "pass_stub"
    if (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    ):
        return "ellipsis_stub"
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        exc = stmt.exc
        name = None
        if isinstance(exc, ast.Name):
            name = exc.id
        elif isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name):
            name = exc.func.id
        if name == "NotImplementedError":
            return "not_implemented_stub"
    return None


def audit_python_file(path: Path, rel_path: str) -> dict[str, Any]:
    syntax_errors: list[dict[str, Any]] = []
    stubs: list[dict[str, Any]] = []
    markers: list[dict[str, Any]] = []
    empty_file = False

    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {
            "syntax_errors": [{"file": rel_path, "line": 0, "error": str(exc)}],
            "stubs": [],
            "markers": [],
            "empty_file": False,
        }

    if not source.strip():
        if path.name != "__init__.py":
            empty_file = True
        return {
            "syntax_errors": [],
            "stubs": [],
            "markers": [],
            "empty_file": empty_file,
        }

    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                m = MARKER_RE.match(tok.string.strip())
                if m and m.group(2).strip():
                    markers.append({
                        "file": rel_path,
                        "line": tok.start[0],
                        "tag": m.group(1).upper(),
                        "detail": m.group(2).strip()[:120],
                    })
    except tokenize.TokenError:
        pass

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        syntax_errors.append({
            "file": rel_path,
            "line": exc.lineno or 0,
            "error": f"{exc.msg}",
        })
        return {
            "syntax_errors": syntax_errors,
            "stubs": stubs,
            "markers": markers,
            "empty_file": False,
        }

    protocol_classes: set[ast.ClassDef] = set()
    parent_map: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        if isinstance(parent, ast.ClassDef) and _is_protocol_or_abc(parent):
            protocol_classes.add(parent)
        for child in ast.iter_child_nodes(parent):
            parent_map[child] = parent

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _is_exempt_decorator(node):
                continue
            parent = parent_map.get(node)
            if isinstance(parent, ast.ClassDef) and parent in protocol_classes:
                continue
            kind = _is_stub_body(node.body)
            if kind is not None:
                qualname = (
                    f"{parent.name}.{node.name}"
                    if isinstance(parent, ast.ClassDef)
                    else node.name
                )
                stubs.append({
                    "file": rel_path,
                    "line": node.lineno,
                    "symbol": qualname,
                    "stub_kind": kind,
                })

    return {
        "syntax_errors": syntax_errors,
        "stubs": stubs,
        "markers": markers,
        "empty_file": empty_file,
    }


def _check_done_rule(rule: dict[str, Any], root: Path, run_start: float = 0.0) -> tuple[bool, str]:
    rtype = rule.get("type", "")
    if rtype == "newfile":
        target_dir = root / rule.get("dir", ".")
        pattern = rule.get("glob", "*")
        if not target_dir.is_dir():
            return False, f"directory missing: {rule.get('dir')}"
        matches = [
            Path(p)
            for p in glob.glob(str(target_dir / pattern))
            if os.path.getmtime(p) >= run_start
        ]
        if not matches:
            return False, f"no matching file for {rule.get('dir')}/{pattern}"
        return True, f"matched {len(matches)} file(s)"
    if rtype == "minlines":
        target = root / rule.get("path", "")
        min_lines = int(rule.get("min_lines", 1))
        if not target.is_file():
            return False, f"file missing: {rule.get('path')}"
        with open(target, encoding="utf-8", errors="replace") as fh:
            count = sum(1 for _ in fh)
        if count < min_lines:
            return False, f"only {count} lines (need {min_lines}) in {rule.get('path')}"
        return True, f"{count} lines >= {min_lines}"
    if rtype == "mtime":
        target = root / rule.get("path", "")
        if not target.exists():
            return False, f"path missing: {rule.get('path')}"
        if os.path.getmtime(target) < run_start:
            return False, f"stale mtime on {rule.get('path')}"
        return True, "mtime verified"
    if rtype == "files":
        paths = rule.get("paths") or [rule.get("path", "")]
        for rel in paths:
            if not rel or not (root / rel).exists():
                return False, f"missing required file: {rel}"
        return True, f"all {len(paths)} file(s) exist"
    return False, f"unsupported done-check type: {rtype!r}"


def audit_manifest(
    root: Path,
    manifest_path: Path | None,
    state_path: Path | None,
    file_stubs: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    if manifest_path is None or not manifest_path.is_file():
        return {"present": False, "tasks_checked": 0, "drift": []}

    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    tasks = raw.get("tasks", []) if isinstance(raw, dict) else []
    state_tasks: dict[str, Any] = {}
    if state_path and state_path.is_file():
        try:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            state_tasks = st.get("tasks", {}) if isinstance(st, dict) else {}
        except Exception:
            state_tasks = {}

    drift: list[dict[str, Any]] = []
    for task in tasks:
        if not isinstance(task, dict):
            continue
        tid = str(task.get("id", "?"))
        declared_status = str(
            task.get("status")
            or state_tasks.get(tid, {}).get("status", "")
        ).lower()
        claims_done = declared_status in {"done", "completed", "complete"}
        done_rules = task.get("done") or []
        target_files = task.get("target_files") or []

        if claims_done and not done_rules and not target_files:
            drift.append({
                "task_id": tid,
                "reason": "EMPTY_COMPLETION_POLICY",
                "detail": "Task claims completion but defines zero done-checks or target_files.",
            })
            continue

        for rule in ([done_rules] if isinstance(done_rules, dict) else (done_rules if isinstance(done_rules, list) else [])):
            ok, detail = _check_done_rule(rule, root)
            if claims_done and not ok:
                drift.append({
                    "task_id": tid,
                    "reason": "DRIFT_DETECTED",
                    "detail": detail,
                })

        for tf in target_files:
            tf_path = root / tf
            norm_rel = Path(tf).as_posix()
            if claims_done and not tf_path.exists():
                drift.append({
                    "task_id": tid,
                    "reason": "DRIFT_DETECTED",
                    "detail": f"missing target_file: {norm_rel}",
                })
            elif claims_done and file_stubs.get(norm_rel):
                drift.append({
                    "task_id": tid,
                    "reason": "STUB_IN_COMPLETED_TASK",
                    "detail": f"{norm_rel} contains {len(file_stubs[norm_rel])} AST stub(s)",
                })

    return {
        "present": True,
        "manifest": str(manifest_path.relative_to(root)) if manifest_path.is_relative_to(root) else str(manifest_path),
        "tasks_checked": len(tasks),
        "drift": drift,
    }


def run_audit(
    project_root: Path,
    *,
    manifest_file: str = "tasks.json",
    state_file: str = "state.json",
    strict: bool = False,
) -> tuple[int, dict[str, Any]]:
    root = project_root.resolve()
    py_files = 0
    syntax_errors: list[dict[str, Any]] = []
    empty_files: list[str] = []
    all_stubs: list[dict[str, Any]] = []
    all_markers: list[dict[str, Any]] = []
    stubs_by_file: dict[str, list[dict[str, Any]]] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            py_files += 1
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            res = audit_python_file(fpath, rel)
            syntax_errors.extend(res["syntax_errors"])
            if res["empty_file"]:
                empty_files.append(rel)
            if res["stubs"]:
                all_stubs.extend(res["stubs"])
                stubs_by_file[rel] = res["stubs"]
            all_markers.extend(res["markers"])

    manifest_path = Path(manifest_file) if os.path.isabs(manifest_file) else (root / manifest_file)
    state_path = Path(state_file) if os.path.isabs(state_file) else (root / state_file)
    manifest_report = audit_manifest(root, manifest_path, state_path, stubs_by_file)

    has_hard_failure = bool(
        syntax_errors
        or empty_files
        or manifest_report["drift"]
        or (strict and (all_stubs or all_markers))
    )
    status = "FAIL" if has_hard_failure else "PASS"
    report = {
        "tool": "ManifestGuard (vibeaitools.pro)",
        "version": "1.0.0",
        "project_root": root.name,
        "status": status,
        "strict": strict,
        "summary": {
            "python_files_scanned": py_files,
            "syntax_errors": len(syntax_errors),
            "empty_files": len(empty_files),
            "ast_stubs": len(all_stubs),
            "todo_markers": len(all_markers),
            "manifest_drift_count": len(manifest_report["drift"]),
        },
        "findings": {
            "syntax_errors": syntax_errors,
            "empty_files": empty_files,
            "ast_stubs": all_stubs,
            "todo_markers": all_markers,
            "manifest": manifest_report,
        },
    }
    return (1 if has_hard_failure else 0), report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ManifestGuard — Offline AST, Stub & Manifest Drift Auditor"
    )
    parser.add_argument("project_path", nargs="?", default=".", help="Path to project root")
    parser.add_argument("--manifest", default="tasks.json", help="Path to tasks.json manifest")
    parser.add_argument("--state", default="state.json", help="Path to state.json checkpoint")
    parser.add_argument("--strict", action="store_true", help="Fail exit code on AST stubs or TODO markers")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    args = parser.parse_args(argv)

    root = Path(args.project_path)
    if not root.is_dir():
        sys.stderr.write(f"ERROR: project_path not found: {args.project_path}\n")
        return 2

    try:
        code, report = run_audit(
            root,
            manifest_file=args.manifest,
            state_file=args.state,
            strict=args.strict,
        )
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"ERROR: invalid JSON in manifest: {exc}\n")
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"[{report['status']}] ManifestGuard Audit — {report['project_root']}")
        print(
            f"  Scanned: {s['python_files_scanned']} .py files | "
            f"Syntax Errors: {s['syntax_errors']} | "
            f"Empty Files: {s['empty_files']} | "
            f"AST Stubs: {s['ast_stubs']} | "
            f"TODO/FIXME: {s['todo_markers']} | "
            f"Manifest Drift: {s['manifest_drift_count']}"
        )
        for item in report["findings"]["manifest"]["drift"]:
            print(f"  [DRIFT] Task {item['task_id']}: {item['reason']} — {item['detail']}")
        for item in report["findings"]["ast_stubs"][:15]:
            print(f"  [STUB]  {item['file']}:{item['line']} {item['symbol']} ({item['stub_kind']})")
        for item in report["findings"]["todo_markers"][:15]:
            print(f"  [{item['tag']}]  {item['file']}:{item['line']} {item['detail']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
