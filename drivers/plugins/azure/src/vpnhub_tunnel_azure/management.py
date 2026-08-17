"""A client for OpenVPN's management interface.

This is what makes an expiring bearer token workable as an OpenVPN password. The
client is started with `management-query-passwords` and no credential file, so it
asks here every time it needs one — including on every renegotiation, roughly hourly,
for as long as the tunnel lives. A file would answer the first question and then hand
back an expired token for the rest.

It is also a better state source than the log: `>STATE:` is a typed, documented
notification, where log lines are prose that changes between releases.
"""

from __future__ import annotations

import asyncio
from typing import Awaitable, Callable

from vpnhub_tunnel_agent.redact import redact_line


CONNECT_TIMEOUT = 15.0
READY_POLL_INTERVAL = 0.2
MAX_LINE = 8192

# The credential prompt names its realm; `Auth` is the username/password one. The
# others (`Private Key`, `HTTP Proxy`) are not configured here.
AUTH_REALM = "Auth"

CredentialSource = Callable[[], Awaitable[tuple[str, str]]]


class ManagementError(RuntimeError):
    """The management interface could not be reached or spoke unexpectedly."""


def quote(value: str) -> str:
    """Escape a value for the management protocol's quoted-string form.

    A token is opaque and a UPN is user-controlled; neither may be allowed to end
    the quoted string early and have the remainder read as a command.
    """
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


class ManagementClient:
    """Answers OpenVPN's questions and records what it reports."""

    def __init__(
        self,
        host: str,
        port: int,
        credentials: CredentialSource,
        *,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self._credentials = credentials
        self._log = logger or (lambda _message: None)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._pump: asyncio.Task[None] | None = None
        self.state = "CONNECTING"
        self.fatal: str | None = None
        self.auth_failed = False
        self.released = False

    @property
    def connected(self) -> bool:
        return self.state == "CONNECTED"

    async def start(self, deadline: float = CONNECT_TIMEOUT) -> None:
        """Attach once the client is listening, which is not immediate."""
        loop = asyncio.get_running_loop()
        limit = loop.time() + deadline
        last: OSError | None = None
        while loop.time() < limit:
            try:
                self._reader, self._writer = await asyncio.open_connection(
                    self.host, self.port
                )
                break
            except OSError as error:
                last = error
                await asyncio.sleep(READY_POLL_INTERVAL)
        else:
            raise ManagementError(
                f"the tunnel client never opened its management interface: {last}"
            )
        self._pump = asyncio.create_task(self._read_loop())
        # State notifications are opt-in, and they are the reason this exists.
        await self.send("state on")

    async def send(self, command: str) -> None:
        if self._writer is None:
            raise ManagementError("the management interface is not connected")
        self._writer.write(f"{command}\n".encode("utf-8"))
        await self._writer.drain()

    async def release_hold(self) -> None:
        """Let the client start connecting.

        It is started with `management-hold` so that nothing is attempted before a
        token exists; otherwise the first connection attempt races the sign-in.
        """
        await self.send("hold release")
        self.released = True

    async def stop(self) -> None:
        pump, self._pump = self._pump, None
        if pump is not None:
            pump.cancel()
            await asyncio.gather(pump, return_exceptions=True)
        writer, self._writer = self._writer, None
        self._reader = None
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _read_loop(self) -> None:
        reader = self._reader
        if reader is None:
            return
        while True:
            try:
                raw = await reader.readline()
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
                return
            if not raw:
                return
            await self._handle(raw.decode("utf-8", "replace").strip()[:MAX_LINE])

    async def _handle(self, line: str) -> None:
        if not line:
            return
        if line.startswith(">STATE:"):
            # >STATE:<unix time>,<state>,<description>,<local ip>,<remote ip>,...
            parts = line[len(">STATE:") :].split(",")
            if len(parts) >= 2 and parts[1]:
                self.state = parts[1]
            return
        if line.startswith(">PASSWORD:"):
            await self._answer_password(line[len(">PASSWORD:") :])
            return
        if line.startswith(">FATAL:"):
            self.fatal = redact_line(line[len(">FATAL:") :])
            return
        if line.startswith(">HOLD:") and not self.released:
            # Held on purpose; the driver releases it once a token exists.
            return
        if line.startswith(">LOG:") or line.startswith(">INFO:"):
            return
        if line.startswith("ERROR:"):
            self._log(f"management: {redact_line(line)}")

    async def _answer_password(self, notice: str) -> None:
        if notice.startswith("Verification Failed"):
            # The gateway refused this credential. Whether that is a stale token or
            # a real rejection is the driver's to decide; here it is only recorded.
            self.auth_failed = True
            return
        if "Need" not in notice or AUTH_REALM not in notice:
            return
        username, password = await self._credentials()
        try:
            await self.send(f"username {quote(AUTH_REALM)} {quote(username)}")
            await self.send(f"password {quote(AUTH_REALM)} {quote(password)}")
        finally:
            del username, password
