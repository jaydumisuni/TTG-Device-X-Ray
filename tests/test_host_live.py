import pytest
from hashlib import sha256
from ttg_device_xray.host_live import interface_token, edid_summary


def test_interface_join_not_vendor_only():
    p = r"\\?\PCI#VEN_8086&DEV_46A6#3&1234&0&10#{11111111-2222-3333-4444-555555555555}"
    assert interface_token(p) == sha256(b"PCI\\VEN_8086&DEV_46A6\\3&1234&0&10").hexdigest()
    assert interface_token(p.replace("1234", "5678")) != interface_token(p)
    assert interface_token("PCI#VEN_8086&DEV_46A6") is None


def test_edid_checksum_and_privacy():
    b = bytearray(128)
    b[:8] = b"\0\xff\xff\xff\xff\xff\xff\0"
    b[8:10] = ((1 << 10) | (21 << 5) | 15).to_bytes(2, "big")
    b[10:12] = b"\xa2\xd2"
    b[12:16] = b"ABCD"
    b[18:20] = b"\x01\x04"
    b[127] = (-sum(b)) % 256
    r = edid_summary(bytes(b))
    assert r["manufacturer"] == "AUO" and r["product_code"] == 0xD2A2
    assert "ABCD" not in str(r)
    b[10] ^= 1
    with pytest.raises(ValueError):
        edid_summary(bytes(b))


def test_reported_d3_not_electrical_power_off():
    import struct
    from ttg_device_xray.host_live import parse_cm_power_data

    b = struct.pack("<14I", 56, 4, 1, 0, 0, 0, *([1] * 7), 0)
    r = parse_cm_power_data(b)
    assert r["most_recent_state"] == "D3"
    assert not r["d3hot_vs_d3cold_proven"] and not r["electrical_power_proven"]


def test_unknown_sensor_and_battery_are_not_absent():
    from ttg_device_xray.host_live import normalize_telemetry

    d = normalize_telemetry(
        "Windows",
        {"thermal": {"data": [{"CurrentTemperature": 0}, {"CurrentTemperature": 3010}]}},
        {},
    )
    assert d["power"]["battery_present"] is None
    assert d["thermal"]["sensors"][0]["temperature_c"] is None
    assert d["thermal"]["sensors"][1]["temperature_c"] == 27.85
