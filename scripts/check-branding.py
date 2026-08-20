#!/usr/bin/env python3
"""Reject stale product identifiers and Portuguese public documentation."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path


STALE_IDENTIFIER = re.compile(
    "VPN" + r"\s+" + "Hub|VPN" + "HUB|Vpn" + "Hub|vpn" + "hub"
)
PORTUGUESE_PROSE = re.compile(
    r"\b(?:não|também|aplicação|aplicativo|configuração|conexão|conexões|"
    r"credenciais|diretório|execução|instalação|objetivo|roteamento|segurança|"
    r"túnel|túneis|usuário|visão)\b",
    re.IGNORECASE,
)
PUBLIC_DOCUMENT_SUFFIXES = {".md", ".markdown", ".txt", ".rst"}


def tracked_files(root: Path) -> tuple[Path, ...]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True,
        stdout=subprocess.PIPE,
    )
    return tuple(
        root / value.decode("utf-8")
        for value in result.stdout.split(b"\0")
        if value
    )


def load_allowlist(
    root: Path, selected: Path | None
) -> tuple[frozenset[str], dict[str, tuple[str, ...]]]:
    path = selected or root / ".branding-stale-name-allowlist"
    if not path.exists():
        return frozenset(), {}
    paths = set()
    literals: defaultdict[str, list[str]] = defaultdict(list)
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            if " :: " in line:
                relative, literal = line.split(" :: ", 1)
                if not relative or not literal:
                    raise ValueError(f"invalid branding allowlist entry: {line}")
                literals[relative].append(literal)
            else:
                paths.add(line)
    return frozenset(paths), {
        relative: tuple(values) for relative, values in literals.items()
    }


def is_public_document(path: Path) -> bool:
    return path.suffix.lower() in PUBLIC_DOCUMENT_SUFFIXES or path.name.startswith(
        "README"
    )


def inspect(root: Path, allowlist_path: Path | None) -> list[str]:
    failures: list[str] = []
    allowed_paths, allowed_literals = load_allowlist(root, allowlist_path)
    for path in tracked_files(root):
        relative = path.relative_to(root).as_posix()
        if relative not in allowed_paths:
            if STALE_IDENTIFIER.search(relative):
                failures.append(f"stale identifier in path: {relative}")
        try:
            data = path.read_bytes()
        except OSError as error:
            failures.append(f"could not read {relative}: {error}")
            continue
        if b"\0" in data:
            continue
        text = data.decode("utf-8", errors="replace")
        stale_text = text
        for literal in allowed_literals.get(relative, ()):
            stale_text = stale_text.replace(literal, "")
        if relative not in allowed_paths:
            if STALE_IDENTIFIER.search(stale_text):
                failures.append(f"stale identifier in content: {relative}")
        if is_public_document(path) and PORTUGUESE_PROSE.search(text):
            failures.append(f"possible Brazilian Portuguese prose: {relative}")
    return failures


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--root", type=Path, default=Path.cwd())
    result.add_argument("--allowlist", type=Path)
    return result


def main() -> int:
    options = parser().parse_args()
    root = options.root.resolve()
    failures = inspect(root, options.allowlist)
    for failure in failures:
        print(failure)
    if failures:
        print(f"branding gate failed with {len(failures)} finding(s)", file=sys.stderr)
        return 1
    print(f"branding gate passed for {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
