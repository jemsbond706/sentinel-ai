"""Policy for which real networks an organization may check.

Live checks only reach addresses inside networks that an organization administrator
added on purpose. Dangerous or meaningless ranges are always refused. Public
(Internet-routable) ranges need an explicit server-side opt-in.
"""

import os
from collections.abc import Iterable
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)

Network = IPv4Network | IPv6Network
Address = IPv4Address | IPv6Address

MIN_IPV4_PREFIX = 16  # at most 65,536 addresses per approved network
MIN_IPV6_PREFIX = 112
MAX_DISCOVERY_HOSTS = 1024  # one discovery job covers at most a /22

ALWAYS_DENIED = tuple(
    ip_network(value)
    for value in (
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",  # link-local, includes cloud metadata endpoints
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fe80::/10",
        "ff00::/8",
    )
)


class ScopeError(ValueError):
    """The requested range cannot be approved. Code and message are safe to show."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def public_allowed() -> bool:
    return os.getenv("LIVE_ALLOW_PUBLIC_NETWORKS", "false").lower() == "true"


def parse_network(value: str) -> Network:
    if not isinstance(value, str) or not value.strip() or len(value) > 49:
        raise ScopeError("invalid", "Enter a network such as 192.168.1.0/24.")
    text = value.strip()
    try:
        network = ip_network(text if "/" in text else text + "/32", strict=True)
    except ValueError as error:
        raise ScopeError(
            "invalid",
            "Use a network address with a prefix, for example 192.168.1.0/24 "
            "(host bits must be zero).",
        ) from error
    return network


def validate_network(value: str) -> Network:
    network = parse_network(value)
    minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
    if network.prefixlen < minimum:
        raise ScopeError(
            "too_large", f"The network is too large. Use /{minimum} or smaller."
        )
    for denied in ALWAYS_DENIED:
        if network.version == denied.version and network.overlaps(denied):
            raise ScopeError(
                "reserved",
                "Loopback, link-local, multicast and reserved ranges are not allowed.",
            )
    if network.is_global and not public_allowed():
        raise ScopeError(
            "public",
            "Public ranges are disabled. Set LIVE_ALLOW_PUBLIC_NETWORKS=true on the "
            "server only for networks you own.",
        )
    return network


def address_in_scope(address: str | Address, networks: Iterable[str | Network]) -> bool:
    try:
        host = ip_address(str(address))
    except ValueError:
        return False
    for denied in ALWAYS_DENIED:
        if host.version == denied.version and host in denied:
            return False
    for network in networks:
        candidate = ip_network(str(network), strict=False)
        if candidate.version == host.version and host in candidate:
            return True
    return False


def validate_discovery(value: str, networks: Iterable[str | Network]) -> Network:
    requested = parse_network(value)
    if requested.num_addresses > MAX_DISCOVERY_HOSTS:
        raise ScopeError(
            "discovery_too_large",
            "Scan at most 1024 addresses at a time (for example a /22).",
        )
    for network in networks:
        candidate = ip_network(str(network), strict=False)
        if candidate.version == requested.version and requested.subnet_of(candidate):
            return requested
    raise ScopeError(
        "outside", "The range must be inside one of your approved networks."
    )


def hosts(network: Network) -> list[str]:
    if network.num_addresses == 1:
        return [str(network.network_address)]
    return [str(host) for host in network.hosts()]
