import pytest
from ttg_device_xray.host_evidence import hash_value, verify, compare, source_generation, reconcile


def snapshot(time="2026-12-02T10:00:00+00:00", ident="a" * 64, nodes=()):
    r = {
        "schema": "ttg.xray.host-hardware.v1",
        "write_allowed": False,
        "host_read_only": True,
        "source_generation": source_generation(),
        "os_instance_sha256": ident,
        "finished_at": time,
        "sections": {"pci_pnp": {"status": "observed", "data": [{"key": k} for k in nodes]}},
    }
    r["evidence_sha256"] = hash_value(r)
    return r


def test_digest_rejects_tampering():
    r = snapshot()
    assert verify(r)["report_integrity_verified"]
    r["write_allowed"] = True
    with pytest.raises(ValueError):
        verify(r)


def test_comparison_identity_and_order():
    old = snapshot(nodes=("1", "2"))
    new = snapshot("2026-12-02T10:01:00+00:00", nodes=("2", "3"))
    assert compare(old, new)["added"] == ["3"]
    assert compare(old, new)["removed"] == ["1"]
    with pytest.raises(ValueError):
        compare(new, old)
    with pytest.raises(ValueError):
        compare(old, snapshot(ident="b" * 64))


def test_conflicting_cpu_and_memory_observations():
    sections = {
        "cpu": {"data": [{"NumberOfCores": 14, "NumberOfLogicalProcessors": 20}]},
        "memory": {"data": [{"Modules": [{"Capacity": 32}]}]},
    }
    detail = {
        "core_topology": {"data": {"physical_core_count": 14, "logical_count": 16}},
        "smbios_memory": {"data": {"modules": [{"size_known": True}], "total_known_bytes": 64}},
    }
    r = reconcile("Windows", sections, detail)
    assert r["conflict_count"] == 2
    assert r["checks"][0]["status"] == "agree"


def test_spd_conflict_is_not_resolved_by_count():
    modules = [{"populated": True, "part_number": "A", "capacity_bytes": 8}]
    spd = [{"part_number": "B", "capacity_bytes": 8}]
    detail = {
        "smbios_memory": {"data": {"modules": modules}},
        "direct_spd": {"data": {"modules": spd}},
    }
    r = reconcile("Linux", {}, detail)
    assert any(
        x["check"] == "spd_module_evidence" and x["status"] == "conflict" for x in r["checks"]
    )


def test_hardware_frontier_preserves_missing_slot_and_irq_domain():
    from ttg_device_xray.host_evidence import hardware_frontier

    slots = [
        {"populated": True, "locator": "DIMM1", "part_number": "A", "capacity_bytes": 8},
        {"populated": True, "locator": "DIMM2", "part_number": "A", "capacity_bytes": 8},
    ]
    module = {
        "i2c_device": "1-0050",
        "base_crc_verified": True,
        "part_number": "A",
        "capacity_bytes": 8,
    }
    detail = {
        "smbios_memory": {"data": {"modules": slots}},
        "direct_spd": {"data": {"modules": [module]}},
        "irq_resource_correlation": {
            "data": {
                "rows": [
                    {
                        "device_key": "PCI",
                        "linux_irq": 16,
                        "descriptor": {"linux_irq": 16, "chip_name": "GPIO", "hwirq": 7},
                    }
                ]
            }
        },
        "pinctrl": {
            "data": {
                "controllers": [
                    {
                        "chip": "gpiochip0",
                        "label": "GPIO",
                        "mapping_status": "observed",
                        "line_count": 8,
                        "mappings": [{"gpio_offset": 7, "controller_pin": 20}],
                    }
                ]
            }
        },
    }
    f = hardware_frontier("Linux", {}, detail)
    a = f["memory"]["direct_spd_endpoints"][0]
    assert len(a["candidate_reported_slots"]) == 2 and not a["physical_slot_proven"]
    assert f["memory"]["unresolved_reported_slot_count"] == 2
    edges = f["interrupts"]["edges"]
    assert len(edges) == 3 and edges[1]["to"]["domain"] != edges[2]["from"]["domain"]
    assert not f["interrupts"]["physical_pin_routing_proven"]


def test_frontier_rejects_self_claimed_physical_qualification():
    from ttg_device_xray.host_evidence import hardware_frontier, runtime_observation

    r = snapshot()
    r.pop("evidence_sha256")
    r.update(system="Linux", detail={}, runtime_observation=runtime_observation("Linux"))
    r["hardware_frontier"] = hardware_frontier("Linux", r["sections"], r["detail"])
    r["evidence_sha256"] = hash_value(r)
    assert verify(r)["report_integrity_verified"]
    r.pop("evidence_sha256")
    r["hardware_frontier"]["memory"]["physical_coverage_proven"] = True
    r["evidence_sha256"] = hash_value(r)
    with pytest.raises(ValueError):
        verify(r)


def test_madt_typed_edges_do_not_establish_physical_pin():
    from ttg_device_xray.host_evidence import hardware_frontier

    detail = {
        "interrupt_firmware": {
            "data": {
                "controllers": [{"id": 0}],
                "source_overrides": [{"source_irq": 0, "global_system_interrupt": 2}],
            }
        }
    }
    r = hardware_frontier("Linux", {}, detail)["interrupts"]
    assert r["firmware_controller_count"] == 1
    assert r["edges"][0]["from"]["domain"] == "firmware_isa_irq"
    assert r["edges"][0]["to"]["domain"] == "firmware_global_system_interrupt"
    assert not r["physical_pin_routing_proven"]
