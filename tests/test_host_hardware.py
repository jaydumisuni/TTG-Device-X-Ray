from collections import Counter
import struct
from ttg_device_xray.host_hardware import (
    acpi_table,
    acpi_summary,
    archive_table,
    linux_acpi,
    scan_host,
    windows_probe,
)
from ttg_device_xray.models import CommandEvidence
import pytest


def table(sig=b"SSDT", marker=0):
    data = bytearray(37)
    struct.pack_into("<4sI", data, 0, sig, len(data))
    data[8] = 2
    data[-1] = marker
    data[9] = (-sum(data)) % 256
    return bytes(data)


def test_duplicate_signatures_count_not_collapsed():
    entries = [acpi_table(table(b"DSDT")), acpi_table(table(marker=1)), acpi_table(table(marker=2))]
    r = acpi_summary(entries, {"DSDT": 1, "SSDT": 2}, [], "fixture")
    assert r["data"]["definition_tables_complete"]
    assert Counter(x["signature"] for x in entries)["SSDT"] == 2
    assert entries[1]["sha256"] != entries[2]["sha256"]
    assert not acpi_summary(entries[:2], {"DSDT": 1, "SSDT": 2}, [], "fixture")["data"][
        "definition_tables_complete"
    ]


@pytest.mark.parametrize(
    "raw", [b"", b"SSDT", table(b"MSDM"), table()[:-1], table()[:-1] + b"\\xff"]
)
def test_invalid_or_sensitive_tables_refused(raw):
    with pytest.raises(ValueError):
        acpi_table(raw)


def test_registry_conflict_never_complete():
    rows = [acpi_table(table(b"DSDT")), acpi_table(table())]
    assert (
        acpi_summary(rows, {"DSDT": 1, "SSDT": 1}, ["conflict"], "fixture")["status"] == "partial"
    )


def test_linux_visibility_not_firmware_completeness(tmp_path):
    root = tmp_path / "firmware/acpi/tables"
    root.mkdir(parents=True)
    (root / "DSDT").write_bytes(table(b"DSDT"))
    (root / "SSDT1").write_bytes(table())
    (root / "MSDM").write_bytes(table(b"MSDM"))
    r = linux_acpi(tmp_path)
    assert r["data"]["counts"] == {"DSDT": 1, "SSDT": 1}
    assert r["data"]["definition_table_counts_match"]
    assert not r["data"]["definition_tables_complete"]


class Fake:
    def __init__(self, code=0, stdout="[]"):
        self.code, self.stdout = code, stdout

    def run(self, argv, timeout=20):
        assert argv[0] == "powershell.exe"
        return CommandEvidence(command=argv, return_code=self.code, stdout=self.stdout)


def test_probe_error_distinguished_from_empty():
    assert windows_probe("cpu", Fake(1))["status"] == "unavailable"
    assert windows_probe("cpu", Fake())["status"] == "empty_observation"
    assert windows_probe("cpu", Fake(stdout='{"not":"list"}'))["status"] == "unavailable"


def test_unsupported_platform_not_success():
    r = scan_host(system="UnknownOS")
    assert not r["physical_completeness_claimed"] and not r["write_allowed"]
    assert all(x["status"] == "unavailable" for x in r["sections"].values())


def test_explicit_archive_hash_and_no_overwrite(tmp_path):
    raw = table(marker=4)
    item = archive_table(raw, tmp_path, "dynamic/SSDT2")
    saved = tmp_path / item["archive_file"]
    assert saved.read_bytes() == raw
    assert "/" not in item["archive_file"]
    with pytest.raises(FileExistsError):
        archive_table(raw, tmp_path, "dynamic/SSDT2")
    with pytest.raises(ValueError):
        archive_table(table(b"MSDM"), tmp_path, "MSDM")
    assert len(list(tmp_path.iterdir())) == 1


def test_archive_requires_new_directory(tmp_path):
    with pytest.raises(FileExistsError):
        scan_host(system="Darwin", archive=tmp_path)
