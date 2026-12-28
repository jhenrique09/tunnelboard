# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Offline, deterministic localization for Python-owned presentation surfaces."""

from __future__ import annotations

import ctypes
import json
import locale as locale_module
import os
import platform
import re
import string
import subprocess
import threading
import time
from dataclasses import dataclass, field
from importlib import resources
from types import MappingProxyType
from typing import Mapping


SOURCE_LOCALE = "en"
SUPPORTED_LOCALES = (SOURCE_LOCALE, "pt-BR")
SUPPORTED_PREFERENCES = ("system", *SUPPORTED_LOCALES)
MAX_MESSAGE_CODE_LENGTH = 96
MAX_MESSAGE_ARGUMENTS = 8
MAX_ARGUMENT_NAME_LENGTH = 48
MAX_ARGUMENT_STRING_LENGTH = 160
MAX_ARGUMENT_TOTAL_LENGTH = 512
# How long the detected system locale is reused. Reading it starts a process on
# macOS, and the status observation asks for it every few seconds.
SYSTEM_LOCALE_CACHE_SECONDS = 60.0
MESSAGE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
ARGUMENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
Scalar = str | int | float | bool | None


class LocalizationError(ValueError):
    """A catalogue, locale, or structured message is invalid."""


def normalize_locale(value: object) -> str | None:
    """Return a supported BCP 47 locale without treating identifiers as paths."""
    if not isinstance(value, str):
        return None
    identifier = value.strip().split(".", 1)[0].split("@", 1)[0].replace("_", "-")
    if not identifier or len(identifier) > 35:
        return None
    lowered = identifier.lower()
    if lowered == "en" or lowered.startswith("en-"):
        return "en"
    if lowered == "pt-br":
        return "pt-BR"
    return None


def parse_accept_language(value: object) -> tuple[str, ...]:
    """Parse a bounded Accept-Language value in preference order."""
    if not isinstance(value, str) or len(value) > 512:
        return ()
    weighted: list[tuple[float, int, str]] = []
    for offset, item in enumerate(value.split(",")[:16]):
        language, *parameters = item.strip().split(";")
        quality = 1.0
        for parameter in parameters:
            name, separator, raw = parameter.strip().partition("=")
            if separator and name.lower() == "q":
                try:
                    quality = float(raw)
                except ValueError:
                    quality = 0.0
        normalized = normalize_locale(language)
        if normalized and 0.0 < quality <= 1.0:
            weighted.append((quality, -offset, normalized))
    weighted.sort(reverse=True)
    return tuple(dict.fromkeys(item[2] for item in weighted))


def _linux_locale(environ: Mapping[str, str]) -> str | None:
    for name in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        raw = environ.get(name, "")
        for candidate in raw.split(":")[:8]:
            normalized = normalize_locale(candidate)
            if normalized:
                return normalized
    return None


def _macos_locale() -> str | None:
    try:
        result = subprocess.run(
            ["defaults", "read", "-g", "AppleLanguages"],
            capture_output=True,
            text=True,
            timeout=1,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or len(result.stdout) > 4096:
        return None
    for candidate in re.findall(r'"?([A-Za-z]{2,3}(?:[-_][A-Za-z]{2,8})?)"?', result.stdout):
        normalized = normalize_locale(candidate)
        if normalized:
            return normalized
    return None


def _windows_locale() -> str | None:
    try:
        buffer = ctypes.create_unicode_buffer(85)
        length = ctypes.windll.kernel32.GetUserDefaultLocaleName(buffer, len(buffer))
    except (AttributeError, OSError):
        return None
    return normalize_locale(buffer.value) if length else None


_system_locale_cache: tuple[float, str] | None = None
_system_locale_lock = threading.Lock()


def clear_system_locale_cache() -> None:
    """Forget the cached system locale so the next call detects it again."""
    global _system_locale_cache
    with _system_locale_lock:
        _system_locale_cache = None


def system_locale(
    *,
    system: str | None = None,
    environ: Mapping[str, str] | None = None,
    platform_locale: str | None = None,
) -> str:
    """Resolve a supported system locale and always fall back to English.

    A call without arguments describes this host, and its answer is reused for
    `SYSTEM_LOCALE_CACHE_SECONDS`. A call that names a system, an environment, or
    a platform locale is always evaluated.
    """
    global _system_locale_cache
    if system is not None or environ is not None or platform_locale is not None:
        return _detect_system_locale(system, environ, platform_locale)
    with _system_locale_lock:
        cached = _system_locale_cache
        if cached is not None and time.monotonic() - cached[0] < SYSTEM_LOCALE_CACHE_SECONDS:
            return cached[1]
    detected = _detect_system_locale(None, None, None)
    with _system_locale_lock:
        _system_locale_cache = (time.monotonic(), detected)
    return detected


def _detect_system_locale(
    system: str | None,
    environ: Mapping[str, str] | None,
    platform_locale: str | None,
) -> str:
    selected_system = system or platform.system()
    detected = normalize_locale(platform_locale)
    if detected is None:
        if selected_system == "Darwin":
            detected = _macos_locale()
        elif selected_system == "Windows":
            detected = _windows_locale()
        else:
            detected = _linux_locale(environ or os.environ)
    if detected is None:
        try:
            detected = normalize_locale(locale_module.getlocale()[0])
        except (TypeError, ValueError):
            detected = None
    return detected or SOURCE_LOCALE


def effective_locale(
    preference: str,
    *,
    accept_language: object = None,
    detected_system_locale: str | None = None,
) -> str:
    if preference not in SUPPORTED_PREFERENCES:
        return SOURCE_LOCALE
    if preference != "system":
        return preference
    hints = parse_accept_language(accept_language)
    if hints:
        return hints[0]
    return normalize_locale(detected_system_locale) or system_locale()


def _validate_arguments(arguments: Mapping[str, Scalar]) -> Mapping[str, Scalar]:
    if not isinstance(arguments, Mapping) or len(arguments) > MAX_MESSAGE_ARGUMENTS:
        raise LocalizationError("message arguments must be a bounded mapping")
    clean: dict[str, Scalar] = {}
    total = 0
    for name, value in arguments.items():
        if (
            not isinstance(name, str)
            or len(name) > MAX_ARGUMENT_NAME_LENGTH
            or not ARGUMENT_NAME_RE.fullmatch(name)
        ):
            raise LocalizationError("message argument name is invalid")
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            raise LocalizationError("message arguments must be scalar values")
        if isinstance(value, str) and len(value) > MAX_ARGUMENT_STRING_LENGTH:
            raise LocalizationError("message argument string is too long")
        total += len(name) + len(str(value))
        if total > MAX_ARGUMENT_TOTAL_LENGTH:
            raise LocalizationError("message arguments are too large")
        clean[name] = value
    return MappingProxyType(clean)


@dataclass(frozen=True)
class Message:
    """A stable operator message that contains no translated prose."""

    code: str
    arguments: Mapping[str, Scalar] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if (
            not isinstance(self.code, str)
            or len(self.code) > MAX_MESSAGE_CODE_LENGTH
            or not MESSAGE_CODE_RE.fullmatch(self.code)
        ):
            raise LocalizationError("message code is invalid")
        object.__setattr__(self, "arguments", _validate_arguments(self.arguments))

    def to_dict(self) -> dict[str, object]:
        return {"code": self.code, "arguments": dict(self.arguments)}


def message(code: str, **arguments: Scalar) -> Message:
    return Message(code, arguments)


def _argument_names(template: str) -> frozenset[str]:
    names: set[str] = set()
    try:
        parts = string.Formatter().parse(template)
        for _literal, field_name, _format_spec, _conversion in parts:
            if field_name is None:
                continue
            if not ARGUMENT_NAME_RE.fullmatch(field_name):
                raise LocalizationError("catalogue field name is invalid")
            names.add(field_name)
    except ValueError as error:
        raise LocalizationError("catalogue template is invalid") from error
    return frozenset(names)


class LocalizationService:
    """Load reviewed package catalogues and format messages without evaluation."""

    def __init__(self, catalogues: Mapping[str, Mapping[str, str]] | None = None) -> None:
        loaded = dict(catalogues) if catalogues is not None else self._load_embedded()
        self._catalogues = self._validate(loaded)

    @staticmethod
    def _load_embedded() -> dict[str, dict[str, str]]:
        root = resources.files(__package__).joinpath("catalogues")
        loaded: dict[str, dict[str, str]] = {}
        for locale in SUPPORTED_LOCALES:
            with root.joinpath(f"{locale}.json").open("r", encoding="utf-8") as stream:
                document = json.load(stream)
            loaded[locale] = document
        return loaded

    @staticmethod
    def _validate(
        catalogues: Mapping[str, Mapping[str, str]],
    ) -> Mapping[str, Mapping[str, str]]:
        if set(catalogues) != set(SUPPORTED_LOCALES):
            raise LocalizationError("catalogue locale set is invalid")
        source = catalogues[SOURCE_LOCALE]
        if not isinstance(source, Mapping) or not source:
            raise LocalizationError("source catalogue is invalid")
        keys = set(source)
        validated: dict[str, Mapping[str, str]] = {}
        for locale in SUPPORTED_LOCALES:
            catalogue = catalogues[locale]
            if not isinstance(catalogue, Mapping) or set(catalogue) != keys:
                raise LocalizationError(f"catalogue key parity failed for {locale}")
            clean: dict[str, str] = {}
            for code, template in catalogue.items():
                if not MESSAGE_CODE_RE.fullmatch(code) or not isinstance(template, str):
                    raise LocalizationError(f"invalid catalogue entry in {locale}")
                if _argument_names(template) != _argument_names(source[code]):
                    raise LocalizationError(f"catalogue argument parity failed for {code}")
                clean[code] = template
            validated[locale] = MappingProxyType(clean)
        return MappingProxyType(validated)

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(self._catalogues[SOURCE_LOCALE])

    def format(self, value: Message, locale: str) -> str:
        return self.format_text(value.code, value.arguments, locale)

    def format_text(
        self, code: str, arguments: Mapping[str, Scalar], locale: str
    ) -> str:
        selected = normalize_locale(locale) or SOURCE_LOCALE
        template = self._catalogues.get(selected, self._catalogues[SOURCE_LOCALE]).get(code)
        if template is None:
            template = self._catalogues[SOURCE_LOCALE].get("error.generic")
        try:
            return template.format_map(dict(arguments)) if template else "Something went wrong."
        except (KeyError, ValueError, TypeError):
            return self._catalogues[SOURCE_LOCALE].get(
                "error.generic", "Something went wrong."
            )


DEFAULT_LOCALIZER = LocalizationService()


def localize(value: Message, locale: str) -> str:
    return DEFAULT_LOCALIZER.format(value, locale)


def localize_text(code: str, arguments: Mapping[str, Scalar], locale: str) -> str:
    """Localize text for the operator's own terminal or private log.

    A `Message` bounds its arguments because it is stored and sent to the interface.
    Text printed here is neither, and a container runtime's error can be any length:
    refusing it would replace the reason of a failure with a crash.
    """
    return DEFAULT_LOCALIZER.format_text(code, arguments, locale)
