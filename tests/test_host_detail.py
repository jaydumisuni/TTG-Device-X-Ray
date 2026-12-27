import struct
import pytest
from ttg_device_xray.host_detail import (
    parse_memory_table,
    parse_windows_cores,
    cpu_list,
    linux_cores,
)


def record(typ, length, handle, strings=b"", fields=()):
    b = bytearray(length)
    struct.pack_into("<BBH", b, 0, typ, length, handle)
    for offset, size, val in fields:
        b[offset : offset + size] = val.to_bytes(size, "little")
    return bytes(b) + strings + b"\0\0"


def test_smbios_memory_and_privacy():
    raw = record(16, 23, 1, fields=((7, 4, 0x80000000), (13, 2, 2), (15, 8, 64 * 1024**3)))
    raw += record(
        17,
        40,
        2,
        b"DIMM0\0BANK0\0Maker\0SECRET_SERIAL\0Part",
        (
            (4, 2, 1),
            (12, 2, 0x7FFF),
            (14, 1, 12),
            (16, 1, 1),
            (17, 1, 2),
            (18, 1, 26),
            (21, 2, 3200),
            (23, 1, 3),
            (24, 1, 4),
            (26, 1, 5),
            (28, 4, 32768),
            (32, 2, 3200),
        ),
    )
    raw += record(127, 4, 0xFFFF)
    r = parse_memory_table(raw)
    assert r["total_known_bytes"] == 32 * 1024**3
    assert r["arrays"][0]["capacity_bytes"] == 64 * 1024**3
    assert r["modules"][0]["part_number"] == "Part"
    assert "SECRET_SERIAL" not in str(r)
    assert not r["direct_spd_read"]
    with pytest.raises(ValueError):
        parse_memory_table(raw[:-2])


def test_smbios_empty_and_unknown():
    raw = record(16, 15, 1, fields=((7, 4, 1024), (13, 2, 2)))
    raw += record(17, 21, 2, fields=((4, 2, 1), (12, 2, 0)))
    raw += record(17, 21, 3, fields=((4, 2, 1), (12, 2, 0xFFFF)))
    raw += record(127, 4, 0xFFFF)
    r = parse_memory_table(raw)
    assert r["modules"][0]["populated"] is False
    assert r["modules"][1]["populated"] is None


def core(mask, efficiency=0, group=0):
    b = bytearray(48)
    struct.pack_into("<II", b, 0, 0, 48)
    b[9] = efficiency
    struct.pack_into("<H", b, 30, 1)
    struct.pack_into("<QH", b, 32, mask, group)
    return bytes(b)


def test_cpu_groups_and_overlap():
    r = parse_windows_cores(core(3, 1) + core(4) + core(1, 0, 1))
    assert r["physical_core_count"] == 3 and r["logical_count"] == 4
    assert r["efficiency_class_counts"] == {"1": 1, "0": 2}
    with pytest.raises(ValueError):
        parse_windows_cores(core(3) + core(2))
    with pytest.raises(ValueError):
        parse_windows_cores(core(3)[:-1])


def test_cpu_list_validation():
    assert cpu_list("0-3,8") == {0, 1, 2, 3, 8}
    for bad in ("", "4-1", "0-99999", "a", "-1"):
        with pytest.raises(ValueError):
            cpu_list(bad)


def test_linux_cpu_topology(tmp_path):
    root = tmp_path / "devices/system/cpu"
    root.mkdir(parents=True)
    (root / "online").write_text("0-1")
    for n in (0, 1):
        p = root / f"cpu{n}" / "topology"
        p.mkdir(parents=True)
        for name, val in (
            ("thread_siblings_list", "0-1"),
            ("physical_package_id", "0"),
            ("core_id", "0"),
        ):
            (p / name).write_text(val)
    assert linux_cores(tmp_path)["physical_core_count"] == 1
    (root / "cpu1/topology/thread_siblings_list").write_text("1")
    with pytest.raises(ValueError):
        linux_cores(tmp_path)


def test_privileged_reader_refuses_other_paths(monkeypatch):
    from pathlib import Path
    from ttg_device_xray import host_detail as h

    def denied(*args):
        raise PermissionError()

    monkeypatch.setattr(h, "read_bytes", denied)
    with pytest.raises(PermissionError):
        h.linux_firmware_bytes(Path("/sys/firmware/dmi/tables/DMI"))
    with pytest.raises(ValueError):
        h.linux_firmware_bytes(Path("/etc/shadow"), True)


def test_linux_irq_join_preserves_controller_local_identity(tmp_path):
    from ttg_device_xray.host_detail import linux_irq_map, correlate_irq_resources

    p = tmp_path / "kernel/irq/16"
    p.mkdir(parents=True)
    for k, v in {
        "hwirq": "3",
        "chip_name": "GIC",
        "name": "edge",
        "type": "edge",
        "wakeup": "disabled",
        "actions": "x,y",
    }.items():
        (p / k).write_text(v)
    data = linux_irq_map(tmp_path)
    assert data["status"] == "observed" and data["rows"][0]["hwirq"] == 3
    result = correlate_irq_resources(
        {"rows": [{"key": "pci", "irq": 16, "msi_irqs": [17]}, {"key": "noirq", "irq": 0}]}, data
    )
    assert len(result["rows"]) == 2 and result["unresolved_count"] == 1
    assert result["rows"][0]["descriptor"]["chip_name"] == "GIC"
    assert not result["physical_pin_routing_proven"]
    (p / "hwirq").unlink()
    assert linux_irq_map(tmp_path)["status"] == "partial"


def test_gpio_metadata_decoder_does_not_infer_values():
    from ttg_device_xray.host_detail import decode_gpio_line_info

    raw = bytearray(256)
    struct.pack_into("=32s32sIIQ", raw, 0, b"line", b"driver", 7, 0, 5)
    r = decode_gpio_line_info(bytes(raw), 7)
    assert r["used"] and r["input"] and not r["output"] and not r["line_value_read"]
    assert not r["physical_pin_proven"]
    with pytest.raises(ValueError):
        decode_gpio_line_info(bytes(raw), 8)


def test_gpio_sysfs_inventory_partial(tmp_path):
    from ttg_device_xray.host_detail import linux_gpio_inventory

    p = tmp_path / "bus/gpio/devices/gpiochip0"
    (p / "firmware_node").mkdir(parents=True)
    (p / "dev").write_text("254:0")
    (p / "firmware_node/path").write_text(r"\_SB_.PCI0.GPI0")
    r = linux_gpio_inventory(tmp_path)
    assert r["status"] == "partial"
    assert r["controllers"][0]["firmware_path"] == r"\_SB_.PCI0.GPI0"
    assert r["controllers"][0]["line_inventory_status"] == "unavailable"


def test_pinctrl_ranges_preserve_holes_and_identity():
    from ttg_device_xray.host_detail import parse_pinctrl_ranges

    text = "GPIO ranges handled:\n0: INT3450:00 GPIOS [512 - 536] PINS [0 - 24]\n32: INT3450:00 GPIOS [544 - 569] PINS [25 - 50]"
    rows = parse_pinctrl_ranges(text, "INT3450:00", 512, 364)
    assert rows[0]["gpio_offset_last"] == 24 and rows[1]["gpio_offset_first"] == 32
    with pytest.raises(ValueError):
        parse_pinctrl_ranges(text, "OTHER", 512, 364)
    with pytest.raises(ValueError):
        parse_pinctrl_ranges(
            text + "\n33: INT3450:00 GPIOS [545 - 546] PINS [100 - 101]", "INT3450:00", 512, 364
        )
    with pytest.raises(ValueError):
        parse_pinctrl_ranges(text, "INT3450:00", 512, 30)


def test_typed_memory_timing_domains():
    from ttg_device_xray.host_detail import memory_timing_domains

    memory = {
        "modules": [
            {
                "handle": 1,
                "locator": "DIMM A",
                "populated": True,
                "speed_mt_s": 3200,
                "configured_speed_mt_s": 2666,
            },
            {"handle": 2, "populated": False, "speed_mt_s": 3200},
            {"handle": 3, "populated": True, "configured_speed_mt_s": True},
        ]
    }
    factory = {"derived_max_transfer_rate_mt_s": 3200, "active_controller_timing": False}
    module = {"i2c_device": "1-0050", "base_crc_verified": True, "factory_timing": factory}
    row = memory_timing_domains(memory, {"modules": [module]})
    assert row["firmware_reported"][0]["firmware_configured_speed_mt_s"] == 2666
    assert row["firmware_reported"][1]["firmware_configured_speed_mt_s"] is None
    assert len(row["factory_spd"]) == 1
    assert row["live_controller"]["transfer_rate_mt_s"] is None
    assert row["physical_slot_binding_proven"] is False
    assert not memory_timing_domains(memory, {"modules": [module, module]})["factory_spd"]
    assert not memory_timing_domains(memory, {"modules": [dict(module, base_crc_verified=False)]})[
        "factory_spd"
    ]


def test_firmware_rank_and_width_evidence():
    for rank, data, total, size, expected in (
        (2, 64, 64, 32768, (2, 64, 64)),
        (1, 64, 72, 16384, (1, 64, 72)),
        (0, 64, 64, 8192, (None, 64, 64)),
        (0xF2, 64, 64, 8192, (None, 64, 64)),
        (2, 65535, 65535, 8192, (2, None, None)),
        (2, 72, 64, 8192, (2, None, None)),
        (2, 64, 64, 0, (None, None, None)),
        (2, 64, 64, 65535, (None, None, None)),
    ):
        b = bytearray(32)
        b[0] = 17
        b[1] = 32
        b[2:4] = b"\x01\x00"
        b[8:10] = total.to_bytes(2, "little")
        b[10:12] = data.to_bytes(2, "little")
        b[12:14] = size.to_bytes(2, "little")
        b[27] = rank
        row = parse_memory_table(bytes(b) + b"\x00\x00" + b"\x7f\x04\xff\xff\x00\x00")["modules"][0]
        assert (
            tuple(
                row[k]
                for k in (
                    "firmware_reported_ranks",
                    "firmware_reported_data_width_bits",
                    "firmware_reported_total_width_bits",
                )
            )
            == expected
        )
    b = bytearray(21)
    b[0] = 17
    b[1] = 21
    b[12:14] = (8192).to_bytes(2, "little")
    row = parse_memory_table(bytes(b) + b"\x00\x00" + b"\x7f\x04\xff\xff\x00\x00")["modules"][0]
    assert row["firmware_reported_ranks"] is None


def test_firmware_memory_address_mapping():
    raw = record(16, 23, 1, fields=((7, 4, 0x80000000), (15, 8, 64 * 1024**3), (13, 2, 2)))
    raw += record(17, 21, 2, fields=((4, 2, 1), (12, 2, 32768)))
    raw += record(17, 21, 3, fields=((4, 2, 1), (12, 2, 16384)))
    raw += record(19, 15, 4, fields=((4, 4, 0), (8, 4, 48 * 1024**2 - 1), (12, 2, 1), (14, 1, 2)))
    raw += record(
        20,
        19,
        5,
        fields=(
            (4, 4, 0),
            (8, 4, 32 * 1024**2 - 1),
            (12, 2, 2),
            (14, 2, 4),
            (16, 1, 255),
            (17, 1, 1),
            (18, 1, 1),
        ),
    )
    raw += record(
        20,
        19,
        6,
        fields=(
            (4, 4, 32 * 1024**2),
            (8, 4, 48 * 1024**2 - 1),
            (12, 2, 3),
            (14, 2, 4),
            (16, 1, 255),
            (17, 1, 2),
            (18, 1, 1),
        ),
    )
    r = parse_memory_table(raw + record(127, 4, 0xFFFF))["firmware_address_map"]
    assert r["status"] == "observed" and r["array_maps"][0]["partition_width"] == 2
    assert r["device_maps"][0]["address_range"] == {
        "start_bytes": 0,
        "end_exclusive_bytes": 32 * 1024**3,
    }
    assert [m["interleave_position"] for m in r["device_maps"]] == [1, 2]
    assert r["device_maps"][0]["partition_row_position"] is None
    assert r["unmapped_populated_handles"] == []
    assert not r["live_channel_configuration_proven"] and not r["physical_address_routing_proven"]


def test_firmware_memory_address_mapping_extended_and_unresolved():
    raw = record(16, 15, 1, fields=((7, 4, 1024), (13, 2, 1)))
    raw += record(17, 21, 2, fields=((4, 2, 1), (12, 2, 1024)))
    raw += record(
        19,
        31,
        3,
        fields=(
            (4, 4, 0xFFFFFFFF),
            (8, 4, 0xFFFFFFFF),
            (12, 2, 1),
            (14, 1, 255),
            (15, 8, 0x100000000),
            (23, 8, 0x13FFFFFFF),
        ),
    )
    for fields, resolved in [
        (
            (
                (4, 4, 0xFFFFFFFF),
                (8, 4, 0xFFFFFFFF),
                (12, 2, 2),
                (14, 2, 3),
                (16, 1, 255),
                (17, 1, 255),
                (18, 1, 255),
                (19, 8, 0x100000000),
                (27, 8, 0x13FFFFFFF),
            ),
            True,
        ),
        (
            (
                (4, 4, 0xFFFFFFFF),
                (8, 4, 0xFFFFFFFF),
                (12, 2, 9),
                (14, 2, 3),
                (19, 8, 0x100000000),
                (27, 8, 0x13FFFFFFF),
            ),
            False,
        ),
        (
            (
                (4, 4, 0xFFFFFFFF),
                (8, 4, 0xFFFFFFFF),
                (12, 2, 2),
                (14, 2, 3),
                (19, 8, 0x100000000),
                (27, 8, 0x140000000),
            ),
            False,
        ),
        (((4, 4, 0xFFFFFFFF), (8, 4, 0), (12, 2, 2), (14, 2, 3)), False),
    ]:
        r = parse_memory_table(raw + record(20, 35, 4, fields=fields) + record(127, 4, 0xFFFF))[
            "firmware_address_map"
        ]
        assert r["device_maps"][0]["reference_resolved"] is resolved
        assert r["status"] == ("observed" if resolved else "partial")
        assert not r["live_channel_configuration_proven"]
        if resolved:
            assert r["device_maps"][0]["interleave_position"] is None
    r = parse_memory_table(record(17, 21, 2, fields=((12, 2, 1024),)) + record(127, 4, 0xFFFF))[
        "firmware_address_map"
    ]
    assert r["status"] == "unavailable" and r["unmapped_populated_handles"] == [2]


def test_typed_memory_timing_domains_accepts_admitted_live_controller():
    from ttg_device_xray.host_detail import memory_timing_domains

    memory = {
        "modules": [
            {
                "handle": 1,
                "locator": "DIMM A",
                "populated": True,
                "speed_mt_s": 3200,
                "configured_speed_mt_s": 3200,
            }
        ]
    }
    factory = {"source": "CRC", "limits_ps": {"taa_min": 13750}}
    spd = {
        "modules": [
            {
                "i2c_device": "smbus:0",
                "base_crc_verified": True,
                "part_number": "TEST",
                "factory_timing": factory,
            }
        ]
    }
    live = {
        "status": "observed",
        "memory_type": "DDR4",
        "clock_mhz": 1596.176,
        "transfer_rate_mt_s": 3192.352,
        "active_controller_count": 2,
        "active_memory_channels": 2,
        "active_timing_banks": [{"controller": 0, "bank": 0, "tCL": 22}],
        "active_channel_method": "cross-domain",
    }
    row = memory_timing_domains(memory, spd, live)
    assert row["status"] == "observed"
    assert row["live_controller"]["clock_mhz"] == 1596.176
    assert row["live_controller"]["active_memory_channels"] == 2
    assert row["firmware_reported"][0]["firmware_configured_speed_mt_s"] == 3200
    assert row["factory_spd"][0]["factory_timing"] is factory
