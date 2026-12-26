"""Passwords of the company directory (LDAP or Active Directory). Off until LDAP_URL is set.

Nazar asks the directory one thing: does it accept this name and password. It never stores that password, reads no
groups and creates no accounts, so who may do what is still decided here. The connection is always encrypted and the
certificate is always checked.
"""

from __future__ import annotations

import os
import ssl
from urllib.parse import urlsplit


class DirectoryError(RuntimeError):
    """The directory cannot be asked. It says nothing about the password."""


def ready() -> bool:
    return bool(os.getenv("LDAP_URL") and "{username}" in os.getenv("LDAP_USER", ""))


def accepts(username: str, password: str) -> bool:
    # An empty password is an anonymous sign-in for LDAP, which servers accept from anybody.
    if not password or "\x00" in password:
        return False
    if not ready():
        raise DirectoryError("not configured")
    from ldap3 import NONE, SIMPLE, Connection, Server, Tls
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.dn import escape_rdn

    where = urlsplit(os.environ["LDAP_URL"])
    if where.scheme not in ("ldaps", "ldap") or not where.hostname:
        raise DirectoryError("LDAP_URL")
    pattern = os.environ["LDAP_USER"]
    name = pattern.replace("{username}", escape_rdn(username) if "=" in pattern else username)  # fmt: skip
    try:
        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT, ca_certs_file=os.getenv("LDAP_CA_FILE") or None)  # fmt: skip
        server = Server(where.hostname, port=where.port or (636 if where.scheme == "ldaps" else 389), use_ssl=where.scheme == "ldaps", tls=tls, get_info=NONE, connect_timeout=5)  # fmt: skip
        line = Connection(server, user=name, password=password, authentication=SIMPLE, receive_timeout=5, raise_exceptions=False)  # fmt: skip
        try:
            line.open()
            # Plain LDAP becomes encrypted before the password is sent, or it is not sent.
            if where.scheme == "ldap" and not line.start_tls():
                raise DirectoryError("tls")
            if line.bind():
                return True
            if line.result.get("description") == "invalidCredentials":
                return False
            raise DirectoryError(str(line.result.get("description")))
        finally:
            line.unbind()
    except (LDAPException, OSError, ValueError) as error:
        raise DirectoryError(type(error).__name__) from error
