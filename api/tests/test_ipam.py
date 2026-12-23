import pytest

from ipam import network, subnet_details


def test_ipv4_subnet_details():
    result = subnet_details("192.168.1.129/24")
    assert result["cidr"] == "192.168.1.0/24"
    assert result["usableHosts"] == 254
    assert result["firstUsable"] == "192.168.1.1"
    assert result["lastUsable"] == "192.168.1.254"


def test_small_ipv4_ranges():
    assert subnet_details("192.0.2.8/31")["usableHosts"] == 2
    assert subnet_details("192.0.2.9/32")["firstUsable"] == "192.0.2.9"


def test_ipv6_subnet_details():
    result = subnet_details("2001:db8::/126")
    assert result["version"] == 6
    assert result["broadcastAddress"] is None
    assert result["usableHosts"] == 4


def test_rejects_invalid_cidr():
    with pytest.raises(ValueError):
        network("192.168.1.0/99")
