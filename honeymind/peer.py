"""Forwarded addresses are trusted only behind explicitly listed proxies."""

from ipaddress import ip_address


def source_address(peer, forwarded="", trusted_proxies=()):
    try:
        actual = str(ip_address(peer))
        trusted = {str(ip_address(p)) for p in trusted_proxies}
        if actual not in trusted or not forwarded:
            return actual
        if len(forwarded) > 2048:
            return actual
        chain = [str(ip_address(p.strip())) for p in forwarded.split(",")]
        for address in reversed(chain):
            if address not in trusted:
                return address
        return actual
    except ValueError:
        return peer
