"""Reviewed, offline browser pages for interactive sign-in callbacks."""

from __future__ import annotations

import html
import json
from importlib.resources import files
from types import MappingProxyType

CALLBACK_OUTCOMES = ("completed", "failed", "stale")


def _catalogues() -> MappingProxyType:
    loaded: dict[str, dict[str, str]] = {}
    root = files(__package__).joinpath("callback_catalogues")
    for locale in ("en", "pt-BR"):
        document = json.loads(root.joinpath(f"{locale}.json").read_text(encoding="utf-8"))
        if not isinstance(document, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in document.items()
        ):
            raise RuntimeError(f"invalid callback catalogue: {locale}")
        loaded[locale] = document
    if loaded["en"].keys() != loaded["pt-BR"].keys():
        raise RuntimeError("callback catalogue keys do not match")
    return MappingProxyType(
        {locale: MappingProxyType(catalogue) for locale, catalogue in loaded.items()}
    )


_CATALOGUES = _catalogues()


def callback_body(outcome: str) -> bytes:
    """Render one allowlisted outcome; browser locale selection changes text only."""
    if outcome not in CALLBACK_OUTCOMES:
        raise ValueError("unknown callback outcome")
    title_key = f"callback.{outcome}.title"
    body_key = f"callback.{outcome}.body"
    values = {
        locale: {
            "title": html.escape(catalogue[title_key]),
            "body": html.escape(catalogue[body_key]),
        }
        for locale, catalogue in _CATALOGUES.items()
    }
    pt_title = json.dumps(
        _CATALOGUES["pt-BR"][title_key], ensure_ascii=False
    ).replace("</", "<\\/")
    mark = "&#10003;" if outcome == "completed" else "&#33;"
    markup = f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>{values['en']['title']}</title>
<script>var pt=(navigator.languages||[navigator.language]).some(function(v){{return String(v).toLowerCase()==='pt-br'}});document.documentElement.lang=pt?'pt-BR':'en';if(pt)document.title={pt_title};</script>
<style>:root{{color-scheme:dark;font-family:system-ui,sans-serif}}body{{min-height:100vh;margin:0;display:grid;place-items:center;background:#071017;color:#e8f1f5}}main{{max-width:32rem;margin:1rem;padding:2rem;border:1px solid #29414d;background:#0d1921;text-align:center}}h1{{margin:.5rem 0;font-size:1.4rem}}p{{margin:.5rem 0;color:#9fb1ba;line-height:1.5}}.mark{{color:#54d6a1;font-size:2rem}}html:not([lang='pt-BR']) .pt{{display:none}}html[lang='pt-BR'] .en{{display:none}}</style></head><body><main>
<div class=mark aria-hidden=true>{mark}</div>
<section class=en><h1>{values['en']['title']}</h1><p>{values['en']['body']}</p></section>
<section class=pt><h1>{values['pt-BR']['title']}</h1><p>{values['pt-BR']['body']}</p></section>
</main></body></html>"""
    return markup.encode("utf-8")


def html_response(body: bytes) -> bytes:
    """Return a complete, non-cacheable loopback HTTP response."""
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Cache-Control: no-store\r\n"
        b"Connection: close\r\n"
        b"Content-Length: "
        + str(len(body)).encode("ascii")
        + b"\r\n\r\n"
        + body
    )


def callback_response(outcome: str) -> bytes:
    return html_response(callback_body(outcome))


SUCCESS_CALLBACK_BODY = callback_body("completed")
SUCCESS_CALLBACK_RESPONSE = html_response(SUCCESS_CALLBACK_BODY)
