# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Trust the unavailable page's authority for one Windows user.

The authority goes into the current user's root store, limited to website
certificates, which Edge, Chrome, and Firefox read. Windows itself asks the operator
to confirm every change to that store, and no administrator rights are involved.
"""

from __future__ import annotations

import ctypes
import ssl
from pathlib import Path
from typing import Any

from .errors import TunnelBoardError
from .unavailable_page import (
    UnavailablePageTrust,
    pem_certificates,
    validate_authority_certificate,
)


ROOT_STORE = "ROOT"
SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1"
# The same usage as DER: a sequence holding that one object identifier.
_WEBSITES_ONLY = bytes.fromhex("300a06082b06010505070301")
_X509_ASN_ENCODING = 0x1
_STORE_PROVIDER_SYSTEM = 10
_CURRENT_USER = 1 << 16
_FIND_EXISTING = 13 << 16
_REPLACE_EXISTING = 3
_ENHANCED_KEY_USAGE_PROPERTY = 9
# What Windows reports when the operator answers "No" to its confirmation.
_ERROR_CANCELLED = 1223


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_char_p)]


class UserCertificateStore:
    """One certificate store of the current user, through the Windows API."""

    def __init__(self, name: str = ROOT_STORE) -> None:
        self.name = name

    def _library(self):
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        dword, pointer, boolean = ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int
        for function, result, arguments in (
            ("CertOpenStore", pointer, (pointer, dword, pointer, dword, ctypes.c_wchar_p)),
            ("CertCloseStore", boolean, (pointer, dword)),
            ("CertCreateCertificateContext", pointer, (dword, ctypes.c_char_p, dword)),
            ("CertFreeCertificateContext", boolean, (pointer,)),
            ("CertSetCertificateContextProperty", boolean, (pointer, dword, dword, pointer)),
            ("CertAddCertificateContextToStore", boolean, (pointer, pointer, dword, pointer)),
            (
                "CertFindCertificateInStore",
                pointer,
                (pointer, dword, dword, dword, pointer, pointer),
            ),
            ("CertDeleteCertificateFromStore", boolean, (pointer,)),
        ):
            entry = getattr(crypt32, function)
            entry.restype, entry.argtypes = result, arguments
        return crypt32

    def _change(self, der: bytes, change) -> bool:
        """Run one change; false when the operator refused it."""
        crypt32 = self._library()
        store = crypt32.CertOpenStore(
            _STORE_PROVIDER_SYSTEM, 0, None, _CURRENT_USER, self.name
        )
        if not store:
            raise TunnelBoardError("the Windows certificate store could not be opened")
        try:
            context = crypt32.CertCreateCertificateContext(_X509_ASN_ENCODING, der, len(der))
            if not context:
                raise TunnelBoardError("Windows did not accept the certificate")
            try:
                if change(crypt32, store, context):
                    return True
                error = ctypes.get_last_error()
            finally:
                crypt32.CertFreeCertificateContext(context)
        finally:
            crypt32.CertCloseStore(store, 0)
        if error == _ERROR_CANCELLED:
            return False
        raise TunnelBoardError(
            f"the Windows certificate store refused the change (error {error & 0xFFFFFFFF:#x})"
        )

    def add(self, der: bytes) -> bool:
        def change(crypt32, store, context) -> bool:
            usage = _Blob(len(_WEBSITES_ONLY), _WEBSITES_ONLY)
            # Set before adding, so the authority is never trusted for anything else.
            return bool(
                crypt32.CertSetCertificateContextProperty(
                    context, _ENHANCED_KEY_USAGE_PROPERTY, 0, ctypes.byref(usage)
                )
                and crypt32.CertAddCertificateContextToStore(
                    store, context, _REPLACE_EXISTING, None
                )
            )

        return self._change(der, change)

    def remove(self, der: bytes) -> bool:
        def change(crypt32, store, context) -> bool:
            found = crypt32.CertFindCertificateInStore(
                store, _X509_ASN_ENCODING, 0, _FIND_EXISTING, context, None
            )
            # Deleting releases the context it was given, whatever the outcome.
            return not found or bool(crypt32.CertDeleteCertificateFromStore(found))

        return self._change(der, change)

    def entries(self) -> list[tuple[bytes, bool]]:
        """Every certificate, and whether it is trusted for websites."""
        return [
            (der, usages is True or SERVER_AUTHENTICATION in usages)
            for der, _encoding, usages in ssl.enum_certificates(self.name)
        ]


class WindowsUnavailablePageTrust(UnavailablePageTrust):
    """Trust the service's authority for websites in the user's root store."""

    def __init__(self, client_factory, *, certificates: Any = None, **options: Any) -> None:
        super().__init__(client_factory, system="Windows", **options)
        self.certificates = certificates or UserCertificateStore()

    @property
    def supported(self) -> bool:
        return True

    def _add(self, authority: str) -> bool:
        certificate = pem_certificates(Path(authority).read_text(encoding="ascii"))[0]
        return self.certificates.add(validate_authority_certificate(certificate))

    def _verify(self, settings: Any) -> bool:
        certificate = self._certificate(settings, "read").get("certificate")
        if not certificate:
            return False
        return (validate_authority_certificate(certificate), True) in self.certificates.entries()

    def _certificates_by_name(self) -> list[str]:
        found = []
        for der, _websites in self.certificates.entries():
            candidate = ssl.DER_cert_to_PEM_cert(der)
            try:
                validate_authority_certificate(candidate)
            except TunnelBoardError:
                continue
            found.append(candidate)
        return found

    def _untrust(self, certificate: str) -> None:
        der = validate_authority_certificate(certificate)
        if any(der == entry for entry, _websites in self.certificates.entries()):
            if not self.certificates.remove(der):
                raise TunnelBoardError(
                    "the certificate is still trusted; the request was cancelled or refused"
                )
