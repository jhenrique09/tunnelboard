# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""One bounded way to run a host command and read its result.

Every caller gets a completed process back, never an exception: a command that
did not finish in time exits 124 and one that could not start exits 127, the
codes a shell uses for the same two failures. The timeout is a required choice,
so no wrapper can wait on a command for ever by omission.
"""

from __future__ import annotations

import os
import subprocess
import sys
from typing import MutableMapping, Sequence


TIMEOUT_EXIT_CODE = 124
NOT_STARTED_EXIT_CODE = 127


def restore_library_path(
    environment: MutableMapping[str, str] = os.environ,
    *,
    frozen: bool | None = None,
) -> None:
    """Keep the packaged application's own libraries out of every program it starts.

    The packaged Linux launcher points LD_LIBRARY_PATH at the bundled libraries. The
    loader read it when this process started, so dropping it now changes nothing
    here, but a container runtime, pkexec or a WebKit helper that inherited it would
    load libraries built for another distribution.
    """
    if not (bool(getattr(sys, "frozen", False)) if frozen is None else frozen):
        return
    original = environment.pop("LD_LIBRARY_PATH_ORIG", None)
    if original is not None:
        environment["LD_LIBRARY_PATH"] = original
    else:
        environment.pop("LD_LIBRARY_PATH", None)


def run(
    arguments: Sequence[str],
    *,
    timeout: float,
    stdin: str | None = None,
    timeout_message: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run `arguments` without a shell, capturing text output.

    `stdin`, when given, is written to the process and never logged.
    """
    command = list(arguments)
    # Without an answer to deliver, stdin stays the caller's, as before.
    options = {} if stdin is None else {"input": stdin}
    try:
        return subprocess.run(
            command,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            **options,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            command,
            TIMEOUT_EXIT_CODE,
            "",
            timeout_message or f"the command did not finish within {timeout:g} seconds",
        )
    except OSError as error:
        return subprocess.CompletedProcess(command, NOT_STARTED_EXIT_CODE, "", str(error))
