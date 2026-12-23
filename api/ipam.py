import ipaddress


def network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 CIDR.") from exc


def subnet_details(cidr: str) -> dict:
    net = network(cidr)
    hosts = net.num_addresses
    if net.version == 4 and net.prefixlen < 31:
        usable = max(0, hosts - 2)
        first = str(net.network_address + 1)
        last = str(net.broadcast_address - 1)
    else:
        usable = hosts
        first = str(net.network_address)
        last = str(net[-1])
    return {
        "cidr": net.with_prefixlen,
        "version": net.version,
        "networkAddress": str(net.network_address),
        "broadcastAddress": str(net.broadcast_address) if net.version == 4 else None,
        "prefixLength": net.prefixlen,
        "netmask": str(net.netmask),
        "wildcardMask": str(ipaddress.ip_address((1 << net.max_prefixlen) - 1 - int(net.netmask))) if net.version == 4 else None,
        "hostCount": hosts,
        "usableHosts": usable,
        "firstUsable": first,
        "lastUsable": last,
        "addressRange": f"{first} – {last}",
    }
