import struct
import pytest
from ttg_device_xray.host_detail import parse_memory_table, parse_windows_cores, cpu_list, linux_cores

def record(typ, length, handle, strings=b"", fields=()):
    b=bytearray(length)
    struct.pack_into("<BBH", b, 0, typ, length, handle)
    for offset, size, val in fields:
        b[offset:offset+size]=val.to_bytes(size,"little")
    return bytes(b)+strings+b"\0\0"

def test_smbios_memory_and_privacy():
    raw=record(16,23,1,fields=((7,4,0x80000000),(13,2,2),(15,8,64*1024**3)))
    raw+=record(17,40,2,b"DIMM0\0BANK0\0Maker\0SECRET_SERIAL\0Part",(
        (4,2,1),(12,2,0x7fff),(14,1,12),(16,1,1),(17,1,2),(18,1,26),
        (21,2,3200),(23,1,3),(24,1,4),(26,1,5),(28,4,32768),(32,2,3200)))
    raw+=record(127,4,0xffff)
    r=parse_memory_table(raw)
    assert r["total_known_bytes"]==32*1024**3
    assert r["arrays"][0]["capacity_bytes"]==64*1024**3
    assert r["modules"][0]["part_number"]=="Part"
    assert "SECRET_SERIAL" not in str(r)
    assert not r["direct_spd_read"]
    with pytest.raises(ValueError):
        parse_memory_table(raw[:-2])

def test_smbios_empty_and_unknown():
    raw=record(16,15,1,fields=((7,4,1024),(13,2,2)))
    raw+=record(17,21,2,fields=((4,2,1),(12,2,0)))
    raw+=record(17,21,3,fields=((4,2,1),(12,2,0xffff)))
    raw+=record(127,4,0xffff)
    r=parse_memory_table(raw)
    assert r["modules"][0]["populated"] is False
    assert r["modules"][1]["populated"] is None

def core(mask, efficiency=0, group=0):
    b=bytearray(48)
    struct.pack_into("<II",b,0,0,48)
    b[9]=efficiency
    struct.pack_into("<H",b,30,1)
    struct.pack_into("<QH",b,32,mask,group)
    return bytes(b)

def test_cpu_groups_and_overlap():
    r=parse_windows_cores(core(3,1)+core(4)+core(1,0,1))
    assert r["physical_core_count"]==3 and r["logical_count"]==4
    assert r["efficiency_class_counts"]=={"1":1,"0":2}
    with pytest.raises(ValueError):
        parse_windows_cores(core(3)+core(2))
    with pytest.raises(ValueError):
        parse_windows_cores(core(3)[:-1])

def test_cpu_list_validation():
    assert cpu_list("0-3,8")=={0,1,2,3,8}
    for bad in ("", "4-1", "0-99999", "a", "-1"):
        with pytest.raises(ValueError):
            cpu_list(bad)

def test_linux_cpu_topology(tmp_path):
    root=tmp_path/"devices/system/cpu"
    root.mkdir(parents=True)
    (root/"online").write_text("0-1")
    for n in (0,1):
        p=root/f"cpu{n}"/"topology"
        p.mkdir(parents=True)
        for name,val in (("thread_siblings_list","0-1"),("physical_package_id","0"),("core_id","0")):
            (p/name).write_text(val)
    assert linux_cores(tmp_path)["physical_core_count"]==1
    (root/"cpu1/topology/thread_siblings_list").write_text("1")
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
