"""
WebShield safe network transport.

Resolves hostnames and rejects private, local, and reserved
network destinations before establishing connections.
"""

import ipaddress
import socket


def resolve_public_addresses(hostname, port):
    """
    Resolve a hostname and return validated public IP addresses.

    If even one resolved address is private or reserved,
    reject the entire hostname.
    """

    if not hostname:
        raise ValueError("A valid hostname is required.")

    try:
        results = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )

    except socket.gaierror as exc:
        raise ValueError(
            "The hostname could not be resolved."
        ) from exc

    if not results:
        raise ValueError(
            "The hostname did not resolve to an IP address."
        )

    validated_addresses = []

    for result in results:
        ip_text = result[4][0].split("%")[0]

        try:
            ip = ipaddress.ip_address(ip_text)

        except ValueError as exc:
            raise ValueError(
                "The hostname resolved to an invalid IP address."
            ) from exc

        if not ip.is_global:
            raise ValueError(
                "Private, local, and reserved network destinations "
                "are not allowed."
            )

        normalized_ip = str(ip)

        if normalized_ip not in validated_addresses:
            validated_addresses.append(normalized_ip)

    return validated_addresses