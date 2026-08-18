"""Shared browser page for successful interactive sign-in callbacks."""

from __future__ import annotations


CALLBACK_CLOSE_DELAY_SECONDS = 3
SUCCESS_CALLBACK_BODY = b"".join(
    (
        b"<!doctype html><html lang=en><head><meta charset=utf-8>",
        b"<meta name=viewport content=\"width=device-width,initial-scale=1\">",
        b"<title>Sign-in complete</title>",
        b"<style>",
        b":root{color-scheme:dark;font-family:system-ui,sans-serif}",
        b"body{min-height:100vh;margin:0;display:grid;place-items:center;",
        b"background:#071017;color:#e8f1f5}",
        b"main{max-width:32rem;margin:1rem;padding:2rem;border:1px solid #29414d;",
        b"background:#0d1921;text-align:center}",
        b"h1{margin:.5rem 0;font-size:1.4rem}",
        b"p{margin:.5rem 0;color:#9fb1ba;line-height:1.5}",
        b".mark{color:#54d6a1;font-size:2rem}",
        b"</style></head><body><main>",
        b"<div class=mark aria-hidden=true>&#10003;</div>",
        b"<h1>Sign-in complete</h1>",
        b"<p>Return to VPN Hub while the connection is established.</p>",
        (
            f"<p>This window will close automatically in "
            f"{CALLBACK_CLOSE_DELAY_SECONDS} seconds.</p>"
        ).encode("ascii"),
        b"</main><script>window.setTimeout(() => window.close(), ",
        str(CALLBACK_CLOSE_DELAY_SECONDS * 1000).encode("ascii"),
        b");</script></body></html>",
    )
)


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


SUCCESS_CALLBACK_RESPONSE = html_response(SUCCESS_CALLBACK_BODY)
