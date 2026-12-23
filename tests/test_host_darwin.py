from ttg_device_xray.host_darwin import allow, PROFILER_FIELDS, decode_pci_registry, collect
from ttg_device_xray.models import CommandEvidence


def test_macos_privacy_allowlist():
    raw = [
        {
            "machine_model": "MacBookPro16,4",
            "serial_number": "PRIVATE",
            "platform_UUID": "PRIVATE",
            "_items": [{"dimm_size": "8 GB", "dimm_serial_number": "PRIVATE"}],
        }
    ]
    assert allow(raw, PROFILER_FIELDS) == [
        {"machine_model": "MacBookPro16,4", "_items": [{"dimm_size": "8 GB"}]}
    ]


def test_macos_pci_little_endian_and_private_blobs():
    r = decode_pci_registry(
        [
            {
                "vendor-id": b"\x86\x80\0\0",
                "device-id": b"\xa6\x46\0\0",
                "IORegistryEntryID": 123,
                "serial-number": "PRIVATE",
            }
        ]
    )
    assert r["devices"][0]["vendor_id"] == 0x8086
    assert r["devices"][0]["device_id"] == 0x46A6
    assert "PRIVATE" not in str(r)


def test_macos_unavailable_is_not_success():
    class Missing:
        def run(self, argv, timeout=20):
            return CommandEvidence(command=argv, return_code=1, stdout="")

    result = collect(Missing())
    assert result["acpi"]["status"] == "unavailable"
    assert result["board_bios"]["status"] == "unavailable"
    assert result["cpu"]["status"] == "partial"


def test_loaded_kexts_exclude_addresses_and_uuids():
    from ttg_device_xray.host_darwin import decode_loaded_kexts

    r = decode_loaded_kexts(
        "  1  0  0xffffff800000 0x1000 0x1000 as.vit9696.Lilu (1.7.1) DEADBEEF <1 2>\\n".replace(
            "\\n", "\n"
        )
    )
    assert r["loaded"] == [{"bundle_identifier": "as.vit9696.Lilu", "version": "1.7.1"}]
    assert "DEADBEEF" not in str(r) and "ffffff" not in str(r)


def test_acpi_registry_topology_and_privacy():
    from ttg_device_xray.host_darwin import decode_acpi_registry

    r = decode_acpi_registry(
        [
            {
                "IORegistryEntryName": "Root",
                "serial-number": "PRIVATE",
                "IORegistryEntryChildren": [
                    {
                        "IORegistryEntryName": "I2C0",
                        "IORegistryEntryChildren": [{"IORegistryEntryName": "TPD0"}],
                    }
                ],
            }
        ]
    )
    assert r["nodes"][-1]["parent"] == "/Root/I2C0"
    assert not r["nodes"][-1]["firmware_namespace_path_proven"]
    assert "PRIVATE" not in str(r)


def test_catalina_acpi_dictionary_root():
    from ttg_device_xray.host_darwin import decode_acpi_registry

    root = {
        "IORegistryEntryName": "Root",
        "IORegistryEntryChildren": [{"IORegistryEntryName": "TPD0"}],
    }
    assert decode_acpi_registry(root) == decode_acpi_registry([root])


def test_service_binding_tree_and_privacy():
    from ttg_device_xray.host_darwin import decode_service_bindings

    r = decode_service_bindings(
        [
            {
                "IORegistryEntryName": "GPU",
                "IORegistryEntryID": 7,
                "IORegistryEntryChildren": [
                    {
                        "IORegistryEntryName": ".Display_boot",
                        "IOObjectClass": "IONDRVFramebuffer",
                        "serial-number": "PRIVATE",
                        "IORegistryEntryChildren": [{"IORegistryEntryName": "display0"}],
                    }
                ],
            }
        ]
    )
    a = r["devices"][0]["services"]
    assert a[0]["IOObjectClass"] == "IONDRVFramebuffer" and a[1]["parent_index"] == 0
    assert "PRIVATE" not in str(r)


def test_thermal_and_boot_flags_allowlist():
    from ttg_device_xray.host_darwin import parse_thermal_limits, boot_flag_summary
    import pytest

    r = parse_thermal_limits("CPU_Speed_Limit = 100\nCPU_Available_CPUs = 20")
    assert r["limits"]["CPU_Available_CPUs"] == 20 and not r["temperature_measured"]
    with pytest.raises(ValueError):
        parse_thermal_limits("CPU_Speed_Limit = 101")
    r = boot_flag_summary("-igfxvesa secret=PRIVATE")
    assert r["igfx_vesa_requested"] and "PRIVATE" not in str(r)
