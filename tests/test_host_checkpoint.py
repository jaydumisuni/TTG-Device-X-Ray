import json
import subprocess
import pytest
from ttg_device_xray.host_checkpoint import Journal, atomic_new


def test_checkpoint_reuses_completed_phase_and_retries_failed(tmp_path):
    root = tmp_path / "job"
    binding = {"system": "fixture", "source": "v1", "boot": "a"}
    journal = Journal(root, binding)
    r, reused = journal.run("cpu", lambda attempt: {"data": [1]})
    assert not reused and r["state"] == "completed"

    def timeout(_):
        raise subprocess.TimeoutExpired("fixture", 1)

    r, _ = journal.run("firmware", timeout)
    assert r["state"] == "failed"
    recovered = Journal(root, binding, True)
    r, reused = recovered.run("cpu", lambda _: pytest.fail("completed phase was repeated"))
    assert reused and r["value"]["data"] == [1]
    r, reused = recovered.run("firmware", lambda _: {"data": [2]})
    assert not reused and r["state"] == "completed"
    assert len(recovered.records("firmware")) == 2
    with pytest.raises(ValueError):
        Journal(root, {**binding, "boot": "b"}, True)


def test_checkpoint_tamper_detected(tmp_path):
    root = tmp_path / "job"
    j = Journal(root, {"source": "v1"})
    j.run("cpu", lambda _: {"data": 1})
    p = next(root.glob("cpu-*.json"))
    raw = json.loads(p.read_text())
    raw["value"]["data"] = 2
    p.write_text(json.dumps(raw))
    with pytest.raises(ValueError):
        j.records("cpu")


def test_archive_validation_failure_not_reused(tmp_path):
    j = Journal(tmp_path / "job", {"source": "v1"})

    def invalid(_):
        raise ValueError("tamper")

    with pytest.raises(ValueError):
        j.run("acpi", lambda _: {"data": 1}, invalid)
    with pytest.raises(ValueError):
        j.run("acpi", lambda _: pytest.fail("corrupt evidence used"), invalid)


def test_checkpoint_publication_never_overwrites(tmp_path):
    p = tmp_path / "receipt.json"
    atomic_new(p, {"value": 1})
    with pytest.raises(FileExistsError):
        atomic_new(p, {"value": 2})
    assert json.loads(p.read_text()) == {"value": 1}
