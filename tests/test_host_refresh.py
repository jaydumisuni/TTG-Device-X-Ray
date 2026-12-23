import pytest
from ttg_device_xray.host_refresh import delta
from ttg_device_xray.host_evidence import hash_value


def snapshot(t, nodes, complete=True, boot="b"):
    body = {
        "schema": "ttg.xray.host-refresh.v1",
        "system": "Linux",
        "os_instance_sha256": "a",
        "boot_sha256": boot,
        "source_generation": "g",
        "started_at": t,
        "finished_at": t,
        "write_allowed": False,
        "buses": {"usb": {"complete": complete, "nodes": nodes}},
    }
    return {**body, "evidence_sha256": hash_value(body)}


def test_hotplug_diff_and_incomplete_suppression():
    a = snapshot(
        "2026-12-02T10:00:00+00:00", [{"key": "1", "identity": [1]}, {"key": "2", "identity": [2]}]
    )
    b = snapshot(
        "2026-12-02T10:00:01+00:00", [{"key": "2", "identity": [3]}, {"key": "3", "identity": [3]}]
    )
    r = delta(a, b)["buses"]["usb"]
    assert r["added"] == ["3"] and r["removed"] == ["1"]
    assert r["changed"][0]["identity_fields_changed"]
    partial = snapshot("2026-12-02T10:00:01+00:00", [], False)
    assert delta(a, partial)["buses"]["usb"]["removed"] is None
    with pytest.raises(ValueError):
        delta(b, a)
    with pytest.raises(ValueError):
        delta(a, snapshot("2026-12-02T10:00:01+00:00", [], boot="c"))
