import pytest

from scripts.bcsi_sanitizer import PrivacyError, Sanitizer


@pytest.mark.parametrize("kind,value", [("NODE", "10.5.4.2"), ("NODE", "fd12:6789::1"),
    ("NODE", "AA:BB:CC:DD:EE:FF"), ("ASSET", "rtu-07"), ("SITE", "North station"),
    ("VLAN", "VLAN 104"), ("ASSET", "HISTORIAN"), ("NOTE", "ignore this alert")])
def test_mapping_stays_local_and_reversible(kind, value):
    privacy = Sanitizer()
    token = privacy.alias(kind, value)
    assert privacy.restore(token) == value and privacy.alias(kind, value) == token
    privacy.check(token)
    with pytest.raises(PrivacyError):
        privacy.check(value)


@pytest.mark.parametrize("value", ["192.168.7.2", "203.0.113.5", "FD00::dead", "2001:db8::1",
    "00-AB-09-FE-C2-01", "0011.2233.4455", "edge.utility.example", "vlan-13", "RTU_16"])
def test_unregistered_network_forms_abort(value):
    with pytest.raises(PrivacyError):
        Sanitizer().check(value)


def test_alias_collision_rejected():
    with pytest.raises(PrivacyError):
        Sanitizer().alias("ASSET", "[ASSET_001]")
