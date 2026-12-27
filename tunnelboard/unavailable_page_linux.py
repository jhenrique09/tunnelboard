# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Trust the unavailable page's authority in the browsers of one Linux user.

The routing service installer adds the authority to the system's store, which not
every browser reads: on Debian, Chrome and Firefox only use their own databases, and
packaged browsers may see neither. Chrome and the browsers built on it read the
user's shared NSS database, and Firefox keeps one database per profile, so the
authority is added to those too. Nothing here is written outside the user's home
directory and no administrator rights are involved.
"""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .errors import TunnelBoardError
from .unavailable_page import (
    AUTHORITY_COMMON_NAME,
    UnavailablePageTrust,
    pem_certificates,
    validate_authority_certificate,
)


DATABASE_FILE = "cert9.db"
# Trusted to issue website certificates, and for nothing else.
WEBSITE_AUTHORITY_TRUST = "C,,"
# Where packaged browsers keep their own databases, relative to the home directory.
OTHER_SHARED_DATABASES = (
    ".var/app/*/.pki/nssdb",
    "snap/*/current/.pki/nssdb",
)
FIREFOX_PROFILES = (
    ".mozilla/firefox/*",
    ".config/mozilla/firefox/*",
    ".var/app/org.mozilla.firefox/.mozilla/firefox/*",
    ".var/app/org.mozilla.firefox/config/mozilla/firefox/*",
    "snap/firefox/common/.mozilla/firefox/*",
    # Browsers built on Firefox keep the same kind of profile in their own folders.
    *(
        f"{root}{folder}/*"
        for root in ("", ".var/app/*/")
        for folder in (".librewolf", ".waterfox", ".zen", ".floorp")
    ),
    ".config/librewolf/librewolf/*",
)
# Entries sharing the authority's name are removed one at a time.
MAX_ENTRIES = 16
# A browser that just created its database may still be writing it.
NEW_DATABASE_SETTLE_SECONDS = 5.0


class LinuxUnavailablePageTrust(UnavailablePageTrust):
    """Trust the service's authority for websites in the user's NSS databases."""

    def __init__(
        self,
        client_factory,
        *,
        home: Path | None = None,
        certutil: str | None = None,
        **options: Any,
    ) -> None:
        super().__init__(client_factory, system="Linux", **options)
        self.home = home or Path.home()
        self.certutil = certutil or shutil.which("certutil")
        self._claimed: set[Path] = set()

    @property
    def supported(self) -> bool:
        return self.certutil is not None

    def _shared_database(self) -> Path:
        """The database Chrome reads, whether or not it exists yet."""
        default = self.home / ".pki/nssdb"
        data_home = Path(os.environ.get("XDG_DATA_HOME") or self.home / ".local/share")
        relocated = data_home / "pki/nssdb"
        return relocated if not default.is_dir() and relocated.is_dir() else default

    def _other_databases(self) -> list[Path]:
        found = {
            path
            for pattern in (*OTHER_SHARED_DATABASES, *FIREFOX_PROFILES)
            for path in self.home.glob(pattern)
            if (path / DATABASE_FILE).is_file()
        }
        return sorted(found - {self._shared_database()})

    def _databases(self) -> list[Path]:
        shared = self._shared_database()
        existing = [shared] if (shared / DATABASE_FILE).is_file() else []
        return [*existing, *self._other_databases()]

    def _run_certutil(
        self, action: str, database: Path, *arguments: str
    ) -> subprocess.CompletedProcess:
        # The empty password file keeps a protected database from asking for its
        # password: it fails at once instead.
        with tempfile.NamedTemporaryFile(prefix="tunnelboard-nss-") as password:
            return self.runner(
                [
                    str(self.certutil),
                    action,
                    "-d",
                    f"sql:{database}",
                    "-f",
                    password.name,
                    *arguments,
                ],
                timeout=20,
            )

    def _entries(self, database: Path) -> list[bytes]:
        """The authorities under the page's name in one database, as DER."""
        listed = self._run_certutil("-L", database, "-n", AUTHORITY_COMMON_NAME, "-a")
        if listed.returncode != 0:
            return []
        return [ssl.PEM_cert_to_DER_cert(item) for item in pem_certificates(listed.stdout)]

    def _trusts_websites(self, database: Path) -> bool:
        listed = self._run_certutil("-L", database)
        for line in (listed.stdout or "").splitlines() if listed.returncode == 0 else ():
            name, _, flags = line.strip().rpartition(" ")
            if name.strip() == AUTHORITY_COMMON_NAME:
                return "C" in flags.split(",")[0]
        return False

    def _clear(self, database: Path) -> None:
        for _attempt in range(MAX_ENTRIES):
            if not self._entries(database):
                return
            deleted = self._run_certutil("-D", database, "-n", AUTHORITY_COMMON_NAME)
            if deleted.returncode != 0:
                break
        if self._entries(database):
            raise TunnelBoardError(
                f"the certificate could not be removed from {database}"
            )

    def _trust(self, database: Path, authority: str) -> None:
        self._clear(database)
        added = self._run_certutil(
            "-A",
            database,
            "-n",
            AUTHORITY_COMMON_NAME,
            "-t",
            WEBSITE_AUTHORITY_TRUST,
            "-i",
            authority,
        )
        if added.returncode != 0:
            # A refused trust change can still leave the certificate behind.
            self._clear(database)
            raise TunnelBoardError(f"the certificate could not be added to {database}")

    def claim_new_browsers(self) -> bool:
        """Notice a Firefox profile created while the application runs, once each.

        Connection monitoring calls this on every poll, so it only looks at files.
        """
        settled = time.time() - NEW_DATABASE_SETTLE_SECONDS
        found = set()
        for database in self._other_databases():
            try:
                if (
                    database not in self._claimed
                    and (database / DATABASE_FILE).stat().st_mtime <= settled
                ):
                    found.add(database)
            except OSError:
                continue
        self._claimed |= found
        return bool(found)

    def ensure(self, settings: Any, before=None) -> str:
        with self._change_lock:
            outcome = super().ensure(settings, before)
            if outcome == "trusted" and self._trust_new_browsers(settings):
                return "installed"
            return outcome

    def _trust_new_browsers(self, settings: Any) -> bool:
        """Reach a Firefox profile created after the authority was trusted."""
        certificate = self._certificate(settings, "read").get("certificate")
        if not certificate:
            return False
        der = validate_authority_certificate(certificate)
        missing = [item for item in self._other_databases() if der not in self._entries(item)]
        if not missing:
            return False
        directory, paths = self._files({"authority": certificate})
        with directory:
            return self._trust_each(missing, paths["authority"])

    def _trust_each(self, databases: list[Path], authority: str) -> bool:
        """Trust the authority where possible; whether any database accepted it."""
        accepted = False
        for database in databases:
            try:
                self._trust(database, authority)
                accepted = True
            except (TunnelBoardError, OSError, subprocess.SubprocessError):
                # A Firefox profile with a primary password refuses the change. That
                # browser keeps warning; the others still show the page.
                continue
        return accepted

    def _add(self, authority: str) -> bool:
        shared = self._shared_database()
        if not (shared / DATABASE_FILE).is_file():
            shared.mkdir(mode=0o700, parents=True, exist_ok=True)
            if self._run_certutil("-N", shared, "--empty-password").returncode != 0:
                raise TunnelBoardError(f"the certificate store {shared} could not be created")
        self._trust(shared, authority)
        self._trust_each(self._other_databases(), authority)
        return True

    def _verify(self, settings: Any) -> bool:
        certificate = self._certificate(settings, "read").get("certificate")
        if not certificate:
            return False
        shared = self._shared_database()
        return (
            (shared / DATABASE_FILE).is_file()
            and self._entries(shared) == [validate_authority_certificate(certificate)]
            and self._trusts_websites(shared)
        )

    def _certificates_by_name(self) -> list[str]:
        found = {entry for database in self._databases() for entry in self._entries(database)}
        return [ssl.DER_cert_to_PEM_cert(entry) for entry in sorted(found)]

    def _untrust(self, certificate: str) -> None:
        der = validate_authority_certificate(certificate)
        for database in self._databases():
            if der in self._entries(database):
                self._clear(database)


def forget_page_authorities(home: Path | None = None) -> None:
    """Remove the page's authority from this user's browsers, best effort.

    Package removal runs this, when the service that owns the authority may already
    be stopped. A database that refuses must not stop the rest of the removal.
    """
    trust = LinuxUnavailablePageTrust(lambda _settings: None, home=home)
    if not trust.supported:
        return
    for database in trust._databases():
        try:
            trust._clear(database)
        except (TunnelBoardError, OSError, subprocess.SubprocessError):
            continue
