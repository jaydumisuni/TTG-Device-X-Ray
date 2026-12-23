import binascii
import struct
import pytest
from ttg_device_xray.host_firmware import parse_boot_option, parse_ddr4_spd


def test_efi_option_and_bounds():
    desc = "Linux".encode("utf-16-le") + b"\0\0"
    path = "\\EFI\\BOOT\\BOOTX64.EFI".encode("utf-16-le") + b"\0\0"
    node = struct.pack("<BBH", 4, 4, len(path) + 4) + path + b"\x7f\xff\x04\x00"
    raw = struct.pack("<IIH", 7, 1, len(node)) + desc + node + b"private argument"
    result = parse_boot_option(raw)
    assert result["active"] and result["device_path"][0]["file_path"] == "\\EFI\\BOOT\\BOOTX64.EFI"
    assert "private argument" not in str(result)
    with pytest.raises(ValueError):
        parse_boot_option(raw[:12])


def test_ddr4_crc_and_size():
    b = bytearray(512)
    b[2] = 12
    b[4] = 5
    b[12] = 1
    b[13] = 3
    b[329:349] = b"PART".ljust(20, b" ")
    b[325:329] = b"TEST"
    b[126:128] = binascii.crc_hqx(b[:126], 0).to_bytes(2, "little")
    r = parse_ddr4_spd(bytes(b))
    assert r["capacity_bytes"] == 8 * 1024**3 and r["part_number"] == "PART"
    assert "TEST" not in str(r)
    b[4] ^= 1
    with pytest.raises(ValueError):
        parse_ddr4_spd(bytes(b))


def _cells(*v):
    return struct.pack(">" + str(len(v)) + "I", *v)


def test_dt_interrupt_and_gpio_controller_refs():
    from ttg_device_xray.host_firmware import summarize_devicetree

    nodes = {
        "/": {"#address-cells": _cells(2), "#size-cells": _cells(1), "interrupt-parent": _cells(7)},
        "/gic": {"phandle": _cells(7), "#interrupt-cells": _cells(3), "interrupt-controller": b""},
        "/gpio": {"phandle": _cells(8), "#gpio-cells": _cells(2), "gpio-controller": b""},
        "/dev@1000": {
            "reg": _cells(0, 4096, 256),
            "interrupts": _cells(0, 40, 4),
            "reset-gpios": _cells(8, 12, 1),
        },
    }
    r = summarize_devicetree(nodes)
    assert r["status"] == "observed"
    d = next(x for x in r["nodes"] if x["path"] == "/dev@1000")
    assert d["reg"] == [{"address_cells": [0, 4096], "size_cells": [256]}]
    assert d["interrupts"][0]["controller_path"] == "/gic"
    assert d["interrupts"][0]["cells"] == [0, 40, 4]
    assert d["gpio_refs"]["reset-gpios"][0]["cells"] == [12, 1]
    assert not d["interrupts"][0]["physical_mapping_proven"]
    nodes["/dev@1000"]["interrupts-extended"] = _cells(99, 0, 40, 4)
    r = summarize_devicetree(nodes)
    assert r["status"] == "partial"
    assert not next(x for x in r["nodes"] if x["path"] == "/dev@1000")["interrupts"]


def test_dt_phandle_collision_never_resolves():
    from ttg_device_xray.host_firmware import summarize_devicetree

    r = summarize_devicetree(
        {
            "/": {},
            "/a": {"phandle": _cells(1), "#interrupt-cells": _cells(1)},
            "/b": {"phandle": _cells(1)},
            "/c": {"interrupts-extended": _cells(1, 5)},
        }
    )
    assert r["status"] == "partial"
    assert not next(x for x in r["nodes"] if x["path"] == "/c")["interrupts"]


def test_fdt_bounds_and_private_property_exclusion():
    from ttg_device_xray.host_firmware import parse_fdt

    # minimal version-17 tree, including a private property that must not survive.
    names = b"model\0serial-number\0"

    def prop(off, value):
        return _cells(3, len(value), off) + value + b"\0" * (-len(value) % 4)

    body = _cells(1) + b"\0" * 4 + prop(0, b"Test\0") + prop(6, b"PRIVATE\0") + _cells(2, 9)
    start = 56
    strings = start + len(body)
    total = strings + len(names)
    raw = (
        _cells(0xD00DFEED, total, start, strings, 40, 17, 16, 0, len(names), len(body))
        + b"\0" * 16
        + body
        + names
    )
    assert parse_fdt(raw) == {"/": {"model": b"Test\0"}}
    with pytest.raises(ValueError):
        parse_fdt(raw[:-1])


def test_live_dt_adapter_uses_active_tree(tmp_path):
    from ttg_device_xray.host_firmware import linux_devicetree

    root = tmp_path / "firmware/devicetree/base"
    root.mkdir(parents=True)
    (root / "model").write_bytes(b"Board\0")
    (root / "serial-number").write_bytes(b"PRIVATE\0")
    (root / "chosen").mkdir()
    (root / "chosen" / "bootargs").write_bytes(b"PRIVATE\0")
    r = linux_devicetree(tmp_path)
    assert r["status"] == "observed" and r["nodes"][0]["model"] == "Board"
    assert "PRIVATE" not in str(r)


def test_ddr5_crc_conservative_capacity_and_private_fields():
    from ttg_device_xray.host_firmware import parse_ddr5_spd

    b = bytearray(1024)
    b[1] = 0x10
    b[2] = 0x12
    b[3] = 3
    b[4] = 4
    b[6] = 0x20
    b[235] = 0x22  # 2 subchannels, each 32-bit
    b[517:521] = b"TEST"
    b[521:551] = b"DDR5 PART".ljust(30, b" ")
    b[510:512] = binascii.crc_hqx(b[:510], 0).to_bytes(2, "little")
    r = parse_ddr5_spd(bytes(b))
    assert r["capacity_bytes"] == 16 * 1024**3 and r["part_number"] == "DDR5 PART"
    assert not r["part_number_crc_covered"] and "TEST" not in str(r)
    b[234] = 0x40
    b[510:512] = binascii.crc_hqx(b[:510], 0).to_bytes(2, "little")
    assert parse_ddr5_spd(bytes(b))["capacity_bytes"] is None
    b[4] ^= 1
    with pytest.raises(ValueError):
        parse_ddr5_spd(bytes(b))


def test_spd_same_endpoint_nvmem_and_fallback(tmp_path):
    import os
    from ttg_device_xray.host_firmware import read_spd_endpoint

    if os.name == "nt":
        pytest.skip("Linux sysfs interface fixture")
    root = tmp_path / "sys"
    entry = root / "devices" / "1-0050"
    entry.mkdir(parents=True)
    driver = root / "bus/i2c/drivers/ee1004"
    driver.mkdir(parents=True)
    (entry / "driver").symlink_to(driver, target_is_directory=True)
    nested = entry / entry.name
    nested.mkdir()
    bus = root / "bus/nvmem/devices"
    bus.mkdir(parents=True)
    (bus / entry.name).symlink_to(nested, target_is_directory=True)
    b = bytearray(512)
    b[2] = 0x0C
    b[4] = 4
    b[12] = 1
    b[13] = 3
    b[126:128] = binascii.crc_hqx(b[:126], 0).to_bytes(2, "little")
    (entry / "eeprom").write_bytes(b)
    (nested / "nvmem").write_bytes(b)
    r = read_spd_endpoint(entry, root, "ee1004")
    assert r["module"]["same_endpoint_routes_agree"]
    assert not r["module"]["physical_slot_proven"]
    (entry / "eeprom").unlink()
    r = read_spd_endpoint(entry, root, "ee1004")
    assert r["status"] == "observed" and r["routes"][0]["status"] == "unavailable"
    (entry / "eeprom").write_bytes(b)
    b[4] ^= 1
    (nested / "nvmem").write_bytes(b)
    assert read_spd_endpoint(entry, root, "ee1004")["status"] == "conflict"
    b[126:128] = binascii.crc_hqx(b[:126], 0).to_bytes(2, "little")
    (nested / "nvmem").write_bytes(b)
    assert read_spd_endpoint(entry, root, "ee1004")["module"] is None
    (bus / entry.name).unlink()
    other = root / "devices" / "other"
    other.mkdir()
    (other / "nvmem").write_bytes(b)
    (bus / entry.name).symlink_to(other, target_is_directory=True)
    r = read_spd_endpoint(entry, root, "ee1004")
    assert r["status"] == "observed" and any(
        x["status"] == "identity_unresolved" for x in r["routes"]
    )


def madt_fixture(records):
    raw = bytearray(44)
    raw[:4] = b"APIC"
    struct.pack_into("<I", raw, 36, 0xFEE00000)
    for record in records:
        raw.extend(record)
    struct.pack_into("<I", raw, 4, len(raw))
    raw[8] = 5
    raw[9] = (-sum(raw)) % 256
    return bytes(raw)


def test_madt_topology_without_claiming_active_routing():
    from ttg_device_xray.host_firmware import parse_madt

    io = struct.pack("<BBBxII", 1, 12, 2, 0xFEC00000, 0)
    override = struct.pack("<BBBBIH", 2, 10, 0, 0, 2, 0)
    x2 = struct.pack("<BBHIII", 9, 16, 0, 12, 1, 17)
    d = parse_madt(madt_fixture([io, override, x2]))
    assert d["controllers"][0]["gsi_end"] is None
    assert d["source_overrides"][0]["global_system_interrupt"] == 2
    assert d["processors"][0]["uid"] == 17
    assert not d["physical_pin_routing_proven"]


def test_madt_rejects_corruption_duplicates_and_reserved_flags():
    from ttg_device_xray.host_firmware import parse_madt

    io = struct.pack("<BBBxII", 1, 12, 2, 0xFEC00000, 0)
    for raw in (
        madt_fixture([io, io]),
        madt_fixture([b"\x01\x00"]),
        madt_fixture([struct.pack("<BBBBIH", 2, 10, 0, 0, 2, 2)]),
    ):
        with pytest.raises(ValueError):
            parse_madt(raw)
    raw = bytearray(madt_fixture([io]))
    raw[-1] ^= 1
    with pytest.raises(ValueError):
        parse_madt(bytes(raw))


def test_ddr4_factory_timing_domains():
    b = bytearray(512)
    b[1] = 0x11
    b[2] = 0x0C
    b[4] = 5
    b[12] = 1
    b[13] = 3
    b[18] = 5
    b[19] = 12
    b[20:24] = (1 << 15 | 1 << 17).to_bytes(4, "little")
    b[24] = 110
    b[25] = 112
    b[26] = 112
    b[27] = 0x10
    b[28] = 224
    b[29] = 104
    b[123] = 255
    b[126:128] = binascii.crc_hqx(b[:126], 0).to_bytes(2, "little")
    f = parse_ddr4_spd(bytes(b))["factory_timing"]
    assert f["derived_max_transfer_rate_mt_s"] == 3200
    assert f["limits_ps"]["taa_min"] == 13749
    assert f["supported_cas_cycles"] == [22, 24]
    assert f["active_controller_timing"] is False
    b[18] ^= 1
    with pytest.raises(ValueError):
        parse_ddr4_spd(bytes(b))
    b[18] ^= 1
    b[17] = 1
    b[126:128] = binascii.crc_hqx(b[:126], 0).to_bytes(2, "little")
    assert parse_ddr4_spd(bytes(b))["factory_timing"]["status"] == "unsupported"
    b[17] = 0
    b[19] = 4
    b[126:128] = binascii.crc_hqx(b[:126], 0).to_bytes(2, "little")
    f = parse_ddr4_spd(bytes(b))["factory_timing"]
    assert f["clock_limit_conflict"] and f["derived_max_transfer_rate_mt_s"] is None


def test_ddr5_factory_timing_and_full_width_cas_bitmap():
    from ttg_device_xray.host_firmware import parse_ddr5_spd

    b = bytearray(1024)
    b[1] = 0x10
    b[2] = 0x12
    b[3] = 3
    for off, n in ((20, 400), (22, 625), (30, 16000), (32, 16000), (34, 16000), (36, 32000)):
        b[off : off + 2] = n.to_bytes(2, "little")
    b[24:29] = (1 << 10 | 1 << 35).to_bytes(5, "little")
    b[510:512] = binascii.crc_hqx(b[:510], 0).to_bytes(2, "little")
    f = parse_ddr5_spd(bytes(b))["factory_timing"]
    assert f["derived_max_transfer_rate_mt_s"] == 5000
    assert f["supported_cas_cycles"] == [40, 90]
    assert f["limits_ps"]["taa_min"] == 16000
    assert f["status"] == "observed"
    b[20:22] = b"\xff\xff"
    b[510:512] = binascii.crc_hqx(b[:510], 0).to_bytes(2, "little")
    assert parse_ddr5_spd(bytes(b))["factory_timing"]["derived_max_transfer_rate_mt_s"] is None


def test_factory_refresh_limits_crc_and_units():
    from ttg_device_xray.host_firmware import parse_ddr5_spd

    d = bytearray(512)
    d[1] = 0x11
    d[2] = 12
    for off, n in ((30, 4400), (32, 2800), (34, 2080)):
        d[off : off + 2] = n.to_bytes(2, "little")
    d[126:128] = binascii.crc_hqx(d[:126], 0).to_bytes(2, "little")
    t = parse_ddr4_spd(bytes(d))["factory_timing"]
    assert t["refresh_limits_ps"] == {"trfc1_min": 550000, "trfc2_min": 350000, "trfc4_min": 260000}
    assert t["refresh_status"] == "observed"
    d[30] ^= 1
    with pytest.raises(ValueError):
        parse_ddr4_spd(bytes(d))
    d[30:32] = (65535).to_bytes(2, "little")
    d[32:34] = bytes(2)
    d[126:128] = binascii.crc_hqx(d[:126], 0).to_bytes(2, "little")
    t = parse_ddr4_spd(bytes(d))["factory_timing"]
    assert t["refresh_limits_ps"] == {"trfc1_min": None, "trfc2_min": None, "trfc4_min": 260000}
    assert t["refresh_status"] == "partial"
    b = bytearray(1024)
    b[1] = 0x10
    b[2] = 0x12
    for off, n in ((42, 295), (44, 160), (46, 130)):
        b[off : off + 2] = n.to_bytes(2, "little")
    b[510:512] = binascii.crc_hqx(b[:510], 0).to_bytes(2, "little")
    t = parse_ddr5_spd(bytes(b))["factory_timing"]
    assert t["refresh_limits_ps"] == {
        "trfc1_min": 295000,
        "trfc2_min": 160000,
        "trfcsb_min": 130000,
    }
    assert t["refresh_status"] == "observed"
