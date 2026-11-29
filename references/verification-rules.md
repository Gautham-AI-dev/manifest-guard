# Verification Rules & AST Stub Semantics

## 1. Structural Pass
- Every `.py` file (outside excluded virtual environments and build directories) is parsed via `ast.parse`.
- Any non-`__init__.py` file containing zero non-whitespace characters is flagged as `empty_files`.

## 2. Semantic Stub Pass
A function or method is flagged as an AST stub if its body (after stripping any leading docstring) consists solely of:
- `pass` (`pass_stub`)
- `...` (`ellipsis_stub`)
- `raise NotImplementedError` or `raise NotImplementedError(...)` (`not_implemented_stub`)
- Empty body after docstring (`empty_after_docstring`)

### Automatic Exemptions
- Functions decorated with `@abstractmethod`, `@abc.abstractmethod`, or `@typing.overload`.
- Methods defined inside classes inheriting from `Protocol` or `ABC`.

## 3. Manifest Reconciliation Pass
- Any task marked `done` or `completed` in `tasks.json` or `state.json` with zero `done` rules and zero `target_files` fails with `EMPTY_COMPLETION_POLICY`.
- Any task marked `done` whose `done` rules fail or whose `target_files` contain AST stubs fails with `DRIFT_DETECTED` or `STUB_IN_COMPLETED_TASK`.
