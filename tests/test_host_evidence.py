import pytest
from ttg_device_xray.host_evidence import hash_value, verify, compare, source_generation, reconcile

def snapshot(time="2026-12-02T10:00:00+00:00", ident="a"*64, nodes=()):
    r={"schema":"ttg.xray.host-hardware.v1","write_allowed":False,
       "host_read_only":True,"source_generation":source_generation(),
       "os_instance_sha256":ident,"finished_at":time,
       "sections":{"pci_pnp":{"status":"observed","data":[{"key":k} for k in nodes]}}}
    r["evidence_sha256"]=hash_value(r)
    return r

def test_digest_rejects_tampering():
    r=snapshot()
    assert verify(r)["report_integrity_verified"]
    r["write_allowed"]=True
    with pytest.raises(ValueError):
        verify(r)

def test_comparison_identity_and_order():
    old=snapshot(nodes=("1","2"))
    new=snapshot("2026-12-02T10:01:00+00:00",nodes=("2","3"))
    assert compare(old,new)["added"]==["3"]
    assert compare(old,new)["removed"]==["1"]
    with pytest.raises(ValueError):
        compare(new,old)
    with pytest.raises(ValueError):
        compare(old,snapshot(ident="b"*64))

def test_conflicting_cpu_and_memory_observations():
    sections={"cpu":{"data":[{"NumberOfCores":14,"NumberOfLogicalProcessors":20}]},
              "memory":{"data":[{"Modules":[{"Capacity":32}]}]}}
    detail={"core_topology":{"data":{"physical_core_count":14,"logical_count":16}},
            "smbios_memory":{"data":{"modules":[{"size_known":True}],"total_known_bytes":64}}}
    r=reconcile("Windows",sections,detail)
    assert r["conflict_count"]==2
    assert r["checks"][0]["status"]=="agree"

def test_spd_conflict_is_not_resolved_by_count():
    modules=[{"populated":True,"part_number":"A","capacity_bytes":8}]
    spd=[{"part_number":"B","capacity_bytes":8}]
    detail={"smbios_memory":{"data":{"modules":modules}},
            "direct_spd":{"data":{"modules":spd}}}
    r=reconcile("Linux",{},detail)
    assert any(x["check"]=="spd_module_evidence" and x["status"]=="conflict" for x in r["checks"])
