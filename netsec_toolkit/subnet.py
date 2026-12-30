"""Calculateur de sous-réseau IPv4 à partir d'une notation CIDR."""
import ipaddress


def calculate_subnet(cidr: str) -> dict:
    """Retourne les informations d'un réseau IPv4 donné en notation CIDR.

    Exemple : calculate_subnet("192.168.1.10/24")
    """
    # strict=False permet d'accepter une adresse d'hôte (192.168.1.10/24)
    # et pas seulement l'adresse du réseau (192.168.1.0/24).
    network = ipaddress.ip_network(cidr, strict=False)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Seul IPv4 est pris en charge par cet outil.")

    total = network.num_addresses
    if network.prefixlen >= 31:
        # /31 (liaison point à point) et /32 (hôte unique) : pas de
        # distinction réseau/broadcast utilisable comme en /24.
        usable = total
        first = str(network.network_address)
        last = str(network.broadcast_address)
    else:
        usable = total - 2  # on retire l'adresse réseau et le broadcast
        first = str(network.network_address + 1)
        last = str(network.broadcast_address - 1)

    return {
        "cidr": str(network),
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address),
        "netmask": str(network.netmask),
        "prefix_length": network.prefixlen,
        "total_addresses": total,
        "usable_hosts": usable,
        "first_usable_host": first,
        "last_usable_host": last,
        "is_private": network.is_private,
    }
