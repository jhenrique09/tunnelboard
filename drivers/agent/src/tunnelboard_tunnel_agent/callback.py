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
<style>
:root{{color-scheme:light;font-family:"DM Sans","Google Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;--desk:#e9e9e4;--card:#fff;--line:#e7e7e2;--ink:#1b1d1f;--ink2:#5a6066;--acc:#0b6ba8;--acc-soft:#ecf3f8;--ok:#1e7a4b;--danger:#b3261e;--shadow:0 1px 2px rgba(20,22,25,.05),0 12px 40px rgba(20,22,25,.1)}}
@media(prefers-color-scheme:dark){{:root{{color-scheme:dark;--desk:#0f1114;--card:#1c1f23;--line:#2a2e34;--ink:#f1f2f3;--ink2:#b2b8bf;--acc:#82bbe2;--acc-soft:#1d2830;--ok:#69c08c;--danger:#e6867d;--shadow:0 1px 2px rgba(0,0,0,.4),0 16px 48px rgba(0,0,0,.42)}}}}
*{{box-sizing:border-box}}body{{min-width:320px;min-height:100vh;margin:0;display:grid;place-items:center;padding:1.25rem;color:var(--ink);background:var(--desk);-webkit-font-smoothing:antialiased}}main{{width:min(100%,30rem);padding:2.5rem;border:1px solid var(--line);border-radius:16px;background:var(--card);box-shadow:var(--shadow);text-align:center}}.brand{{display:inline-flex;align-items:center;gap:.55rem;margin-bottom:2rem;color:var(--ink2);font-size:.82rem;font-weight:500}}.brand-mark{{display:grid;width:1.75rem;height:1.75rem;place-items:center;border-radius:8px;color:var(--acc);background:var(--acc-soft);font-size:.7rem;font-weight:700;letter-spacing:-.03em}}.mark{{display:grid;width:3.5rem;height:3.5rem;margin:0 auto 1.15rem;place-items:center;border-radius:14px;color:var(--ok);background:color-mix(in srgb,var(--ok) 11%,transparent);font-size:1.55rem;font-weight:600}}body[data-outcome='failed'] .mark,body[data-outcome='stale'] .mark{{color:var(--danger);background:color-mix(in srgb,var(--danger) 10%,transparent)}}h1{{margin:0;color:var(--ink);font-size:1.45rem;font-weight:500;letter-spacing:-.015em;line-height:1.3}}p{{max-width:24rem;margin:.7rem auto 0;color:var(--ink2);font-size:.92rem;line-height:1.55;text-wrap:pretty}}html:not([lang='pt-BR']) .pt{{display:none}}html[lang='pt-BR'] .en{{display:none}}@media(max-width:520px){{main{{padding:2rem 1.35rem}}}}
</style></head><body data-outcome={outcome}><main>
<div class=brand><span class=brand-mark aria-hidden=true>TB</span><span>TunnelBoard</span></div>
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
