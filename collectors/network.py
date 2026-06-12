"""Netzwerk-Interfaces (Name, MAC, IPv4)."""

import socket
from typing import Any, Dict, List

import psutil


def get_network_info() -> List[Dict[str, Any]]:
    """
    Liefert eine Liste von Netzwerk-Interfaces mit:
    - Name
    - MAC-Adresse
    - IPv4-Adresse
    """
    interfaces: List[Dict[str, Any]] = []
    addrs = psutil.net_if_addrs()

    link_families: list[int] = []

    af_link = getattr(psutil, "AF_LINK", None)
    if af_link is not None:
        link_families.append(af_link)

    af_packet = getattr(socket, "AF_PACKET", None)
    if af_packet is not None:
        link_families.append(af_packet)

    for if_name, addr_list in addrs.items():
        mac = None
        ipv4 = None

        for addr in addr_list:
            if addr.family in link_families:
                mac = addr.address

            if addr.family == socket.AF_INET:
                ipv4 = addr.address

        interfaces.append(
            {
                "name": if_name,
                "mac": mac,
                "ipv4": ipv4,
            }
        )

    return interfaces
