#!/usr/bin/env python3
"""Reject unclassified presentation prose and catalogue drift."""

from __future__ import annotations

import argparse
import ast
import json
import re
from pathlib import Path


PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
WORDS = re.compile(r"[A-Za-z][A-Za-z'-]*\s+[A-Za-z][A-Za-z'-]*")
SVELTE_TEXT = re.compile(r"<[A-Za-z][^>]*>\s*([A-Za-z][^<{]*)\s*</")
SVELTE_ATTRIBUTE = re.compile(
    r"\b(?:aria-label|title|placeholder)=\"([A-Za-z][^\"]*)\""
)
SCRIPT_PROSE = re.compile(
    r"(?P<quote>['\"`])(?P<text>[A-Za-z][^'\"`\n]*\s+[^'\"`\n]+)(?P=quote)"
)
PRESENTATION_CALLS = {
    "ArgumentParser",
    "Button",
    "Label",
    "add_argument",
    "add_parser",
    "input",
    "notify",
    "print",
    "setActionButtonTitle_",
    "title",
}
PYTHON_SURFACES = (
    "bootstrap.py",
    "tunnelboard/core.py",
    "tunnelboard/desktop.py",
    "tunnelboard/prerequisites.py",
    "tunnelboard/tray.py",
    "tunnelboard/web.py",
)
SVELTE_ALLOWLIST = {
    "web/src/lib/components/DiagnosticsDialog.svelte": {
        "JetBrains Mono",
        "Cascadia Mono",
        "Liberation Mono",
    },
    "web/src/lib/components/ConnectionSettingsDialog.svelte": {
        "company-vpn",
        "customer-a",
    },
    "web/src/lib/components/ConnectionWizard.svelte": {
        "company-vpn",
        "customer-a",
    },
    "web/src/lib/components/PrerequisitePanel.svelte": {
        "sing-box",
    },
    "web/src/lib/components/RouteDialog.svelte": {
        "servicename.internal",
    },
}
PYTHON_ALLOWLIST = {
    "tunnelboard/desktop.py": {
        "Desktop frontend still reports Internal Error after one reload.",
        "use platform AppData with resources from the source checkout",
    },
}


def _catalogue(path: Path) -> dict[str, str]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or not all(
        isinstance(key, str) and isinstance(message, str)
        for key, message in value.items()
    ):
        raise ValueError(f"invalid catalogue: {path}")
    return value


def _catalogue_failures(root: Path, directory: str) -> list[str]:
    source = _catalogue(root / directory / "en.json")
    translated = _catalogue(root / directory / "pt-BR.json")
    failures: list[str] = []
    if source.keys() != translated.keys():
        failures.append(f"catalogue keys differ: {directory}")
    for key in source.keys() & translated.keys():
        if set(PLACEHOLDER.findall(source[key])) != set(
            PLACEHOLDER.findall(translated[key])
        ):
            failures.append(f"catalogue arguments differ: {directory}:{key}")
    return failures


def _call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _literal_fragments(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (node.value,)
    if isinstance(node, ast.JoinedStr):
        return tuple(
            value.value
            for value in node.values
            if isinstance(value, ast.Constant) and isinstance(value.value, str)
        )
    return ()


def _python_failures(root: Path) -> list[str]:
    failures: list[str] = []
    for relative in PYTHON_SURFACES:
        path = root / relative
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        allowed = PYTHON_ALLOWLIST.get(relative, set())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or _call_name(node) not in PRESENTATION_CALLS:
                continue
            values = [*node.args, *(keyword.value for keyword in node.keywords)]
            for value in values:
                for literal in _literal_fragments(value):
                    normalized = " ".join(literal.split())
                    if normalized and WORDS.search(normalized) and normalized not in allowed:
                        failures.append(
                            f"unclassified Python prose: {relative}:{node.lineno}: {normalized}"
                        )
    return failures


def _svelte_failures(root: Path) -> list[str]:
    failures: list[str] = []
    for path in sorted((root / "web/src").rglob("*.svelte")):
        relative = path.relative_to(root).as_posix()
        allowed = SVELTE_ALLOWLIST.get(relative, set())
        in_script = False
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "<script" in line:
                in_script = True
            if in_script and not line.lstrip().startswith(("//", "*")):
                for match in SCRIPT_PROSE.finditer(line):
                    literal = " ".join(match.group("text").split())
                    if WORDS.search(literal) and literal not in allowed:
                        failures.append(
                            f"unclassified Svelte script prose: "
                            f"{relative}:{line_number}: {literal}"
                        )
            for pattern in (SVELTE_TEXT, SVELTE_ATTRIBUTE):
                for match in pattern.finditer(line):
                    literal = " ".join(match.group(1).split())
                    if literal not in allowed:
                        failures.append(
                            f"unclassified Svelte prose: {relative}:{line_number}: {literal}"
                        )
            if "</script>" in line:
                in_script = False
    return failures


def _typescript_failures(root: Path) -> list[str]:
    failures: list[str] = []
    for path in sorted((root / "web/src").rglob("*.ts")):
        if path.name.endswith(".test.ts") or "paraglide" in path.parts:
            continue
        relative = path.relative_to(root).as_posix()
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith(("//", "*")):
                continue
            for match in SCRIPT_PROSE.finditer(line):
                literal = " ".join(match.group("text").split())
                if WORDS.search(literal):
                    failures.append(
                        f"unclassified TypeScript prose: {relative}:{line_number}: {literal}"
                    )
    return failures


def inspect(root: Path) -> list[str]:
    failures = []
    failures.extend(_catalogue_failures(root, "tunnelboard/localization/catalogues"))
    failures.extend(_catalogue_failures(root, "web/messages"))
    failures.extend(
        _catalogue_failures(
            root,
            "drivers/agent/src/tunnelboard_tunnel_agent/callback_catalogues",
        )
    )
    failures.extend(_python_failures(root))
    failures.extend(_svelte_failures(root))
    failures.extend(_typescript_failures(root))
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    root = parser.parse_args().root.resolve()
    failures = inspect(root)
    for failure in failures:
        print(failure)
    if failures:
        print(f"i18n gate failed with {len(failures)} finding(s)")
        return 1
    print(f"i18n gate passed for {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
