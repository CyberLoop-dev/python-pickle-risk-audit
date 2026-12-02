from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

TARGETS = {
    "pickle": {"load", "loads"},
    "_pickle": {"load", "loads"},
    "dill": {"load", "loads"},
    "joblib": {"load"},
    "shelve": {"open"},
}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "build", "dist"}


class RiskVisitor(ast.NodeVisitor):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.modules: dict[str, str] = {}
        self.functions: dict[str, tuple[str, str]] = {}
        self.findings: list[dict[str, object]] = []

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            root = item.name.split(".", 1)[0]
            if root in TARGETS:
                self.modules[item.asname or root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = (node.module or "").split(".", 1)[0]
        if module in TARGETS:
            for item in node.names:
                if item.name in TARGETS[module]:
                    self.functions[item.asname or item.name] = (module, item.name)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        target: tuple[str, str] | None = None
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            module = self.modules.get(node.func.value.id)
            if module and node.func.attr in TARGETS[module]:
                target = (module, node.func.attr)
        elif isinstance(node.func, ast.Name):
            target = self.functions.get(node.func.id)

        if target:
            module, function = target
            self.findings.append({
                "file": str(self.path),
                "line": node.lineno,
                "call": f"{module}.{function}",
                "message": "Review this pickle-backed deserialization call; never load untrusted data.",
            })
        self.generic_visit(node)


def python_files(root: Path):
    if root.is_file():
        if root.suffix == ".py":
            yield root
        return
    for path in root.rglob("*.py"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def scan(root: Path) -> tuple[list[dict[str, object]], list[str]]:
    findings: list[dict[str, object]] = []
    errors: list[str] = []
    for path in python_files(root):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as error:
            errors.append(f"{path}: {error}")
            continue
        visitor = RiskVisitor(path)
        visitor.visit(tree)
        findings.extend(visitor.findings)
    return findings, errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Find common pickle-backed loads without executing scanned code.")
    parser.add_argument("path", nargs="?", default=".", help="Python file or source directory")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()
    root = Path(args.path).expanduser()

    if not root.exists():
        parser.error(f"path does not exist: {root}")

    findings, errors = scan(root)
    if args.json:
        print(json.dumps({"findings": findings, "parse_errors": errors}, indent=2))
    else:
        for item in findings:
            print(f"{item['file']}:{item['line']}: {item['call']} — {item['message']}")
        for error in errors:
            print(f"PARSE ERROR: {error}", file=sys.stderr)
        print(f"\n{len(findings)} finding(s), {len(errors)} parse error(s).")

    if errors:
        return 2
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
