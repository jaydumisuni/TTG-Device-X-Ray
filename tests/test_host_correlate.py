from ttg_device_xray.host_correlate import windows_acpi_path, correlate
from ttg_device_xray.host_evidence import hash_value, source_generation
import pytest


def test_path_normalization():
    assert (
        windows_acpi_path("ACPI(_SB_)#ACPI(PC00)#ACPI(I2C0)#ACPI(TPD0)") == r"\_SB_.PC00.I2C0.TPD0"
    )
    assert windows_acpi_path("PCIROOT(0)#PCI(1500)") is None


def test_exact_path_table_binding_and_dynamic_identity():
    meta = {"signature": "DSDT", "sha256": "a" * 64, "length": 40}
    path = r"\_SB_.I2C0.TPD0"
    host = {
        "schema": "ttg.xray.host-hardware.v1",
        "system": "Windows",
        "source_generation": source_generation(),
        "host_read_only": True,
        "write_allowed": False,
        "sections": {
            "acpi": {"data": {"tables": [meta]}},
            "pci_pnp": {
                "data": [
                    {
                        "devices": [
                            {
                                "id": "x",
                                "name": "Touchpad",
                                "parent": "p",
                                "location_paths": ["ACPI(_SB_)#ACPI(I2C0)#ACPI(TPD0)"],
                                "hardware_ids": ["ACPI\\ASUF1204"],
                            }
                        ]
                    }
                ]
            },
        },
    }
    host["sections"]["resources"] = {
        "data": [
            {
                "allocations": [
                    {"device_id": "x", "kind": "Win32_IRQResource", "irq": 1025},
                    {"device_id": "y", "kind": "Win32_IRQResource", "irq": 3},
                ]
            }
        ]
    }
    host["evidence_sha256"] = hash_value(host)
    index = {
        "schema": "ttg.xray.acpi-static-index.v1",
        "input_tables": [meta],
        "table_results": [{"index_status": "observed"}],
        "firmware_executed": False,
        "write_allowed": False,
        "definitions": [
            {"kind": "Device", "path": path},
            {"kind": "Name", "path": path + "._HID", "literal_value": "ASUE120A"},
        ],
        "resources": [],
        "assignment_candidates": [
            {
                "kind": "Store",
                "source_literal": "ASUF1204",
                "target_path_candidates": [path + "._HID"],
            }
        ],
    }
    index["evidence_sha256"] = hash_value(index)
    r = correlate(host, index)
    assert r["matched"] == 1 and r["rows"][0]["hid_status"] == "dynamic_candidate_matches_observed"
    assert not r["rows"][0]["runtime_aml_evaluation_proven"]
    assert [x["irq"] for x in r["rows"][0]["os_allocated_resources"]] == [1025]
    assert not r["rows"][0]["firmware_pin_routing_proven"]
    index["input_tables"] = [{**meta, "sha256": "b" * 64}]
    index.pop("evidence_sha256")
    index["evidence_sha256"] = hash_value(index)
    with pytest.raises(ValueError):
        correlate(host, index)
