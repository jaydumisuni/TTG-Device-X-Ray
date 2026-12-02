"""Bounded host detail decoders; no device writes or automatic elevation."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
import struct
import subprocess
from typing import Any

LIMIT = 4 * 1024 * 1024
ROWS = 512


def read_bytes(path: Path, limit: int = LIMIT) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("read bound exceeded")
    return data


def linux_firmware_bytes(path: Path, allow_privileged: bool = False) -> bytes:
    """Only explicit, noninteractive OS-authorized reads of fixed firmware interfaces."""
    try:
        return read_bytes(path)
    except PermissionError:
        if not allow_privileged:
            raise
    path_str = str(path)
    if not (path_str == "/sys/firmware/dmi/tables/DMI" or re.fullmatch(
        r"/sys/firmware/acpi/tables/(?:dynamic/)?(?:DSDT|SSDT[0-9]*)", path_str
    )):
        raise ValueError("privileged firmware read outside allowed interface")
    # The interpreter runs a fixed, bounded read; no project source, shell,
    # environment-injected code, arbitrary path, write or interactive prompt.
    program = (
        "import sys; p=sys.argv[1]; "
        "f=open(p,'rb'); b=f.read(4194305); f.close(); "
        "sys.exit(3) if len(b)>4194304 else sys.stdout.buffer.write(b)"
    )
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "--", "/usr/bin/python3", "-I", "-B", "-c", program, path_str],
        capture_output=True, timeout=10, check=False, shell=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
    )
    if result.returncode or len(result.stdout) > LIMIT:
        raise PermissionError("explicit privileged read unavailable")
    return result.stdout


def parse_memory_table(raw: bytes) -> dict:
    """Decode only SMBIOS types 16/17; never emit serials, UUIDs or asset tags."""
    if not 6 <= len(raw) <= LIMIT:
        raise ValueError("SMBIOS size outside bound")
    arrays, modules = [], []
    handles = set()
    pos = 0
    end_seen = False
    for _ in range(4096):
        if pos + 4 > len(raw):
            break
        typ, length, handle = struct.unpack_from("<BBH", raw, pos)
        if length < 4 or pos + length > len(raw) or handle in handles:
            raise ValueError("invalid SMBIOS record or duplicate handle")
        handles.add(handle)
        stop = raw.find(b"\0\0", pos + length)
        if stop < 0:
            raise ValueError("unterminated SMBIOS strings")
        fields = raw[pos:pos+length]
        strings = raw[pos+length:stop].split(b"\0")
        def number(offset: int, size: int) -> int | None:
            return int.from_bytes(fields[offset:offset+size], "little") if offset+size <= length else None
        def string(offset: int) -> str | None:
            idx = number(offset, 1)
            if not idx:
                return None
            if idx > len(strings):
                raise ValueError("invalid SMBIOS string index")
            return strings[idx-1].decode("utf-8", "replace").strip()[:256]
        if typ == 16:
            if length < 15:
                raise ValueError("short memory array")
            cap = number(7, 4)
            ext = number(15, 8) if cap == 0x80000000 else None
            arrays.append({"handle": handle, "capacity_bytes": ext if cap == 0x80000000 else cap*1024,
                           "slots": number(13, 2), "use_code": number(5, 1)})
        elif typ == 17:
            if length < 21:
                raise ValueError("short memory device")
            size = number(12, 2)
            capacity = (None if size == 0xffff else
                        ((number(28, 4) or 0) & 0x7fffffff)*1024**2 if size == 0x7fff else
                        (size & 0x7fff)*1024 if size & 0x8000 else size*1024**2)
            if size == 0x7fff and not capacity:
                capacity = None
            def speed(offset: int, extended: int) -> int | None:
                value = number(offset, 2)
                value = number(extended, 4) if value == 0xffff else value
                return value or None
            modules.append({
                "handle": handle, "array_handle": number(4, 2),
                "capacity_bytes": capacity, "size_known": capacity is not None,
                "populated": None if size == 0xffff else size != 0,
                "form_factor_code": number(14, 1), "memory_type_code": number(18, 1),
                "locator": string(16), "bank": string(17), "manufacturer": string(23),
                "part_number": string(26), "speed_mt_s": speed(21, 84),
                "configured_speed_mt_s": speed(32, 88), "configured_voltage_mv": number(38, 2) or None,
            })
        pos = stop+2
        if typ == 127:
            end_seen = True
            break
    if not end_seen:
        raise ValueError("SMBIOS end marker absent or record bound exceeded")
    orphan = [x["handle"] for x in modules if x["array_handle"] not in {a["handle"] for a in arrays}]
    return {"arrays": arrays, "modules": modules, "orphan_modules": orphan,
            "total_known_bytes": sum(x["capacity_bytes"] or 0 for x in modules),
            "source_kind": "firmware-reported SMBIOS, not direct SPD",
            "direct_spd_read": False}


def windows_memory() -> dict:
    import ctypes as ct
    from ctypes import wintypes as wt
    api = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800).GetSystemFirmwareTable
    api.argtypes = [wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD]
    api.restype = wt.UINT
    provider = int.from_bytes(b"RSMB", "big")
    n = api(provider, 0, None, 0)
    if not 8 <= n <= LIMIT:
        raise ValueError("SMBIOS provider unavailable")
    buf = ct.create_string_buffer(n)
    if api(provider, 0, buf, n) != n:
        raise ValueError("SMBIOS size changed")
    raw = buf.raw
    if struct.unpack_from("<I", raw, 4)[0] != n-8:
        raise ValueError("invalid raw SMBIOS length")
    result = parse_memory_table(raw[8:])
    result["smbios_version"] = [raw[1], raw[2]]
    return result


def parse_windows_cores(raw: bytes, pointer_size: int = 8) -> dict:
    if pointer_size not in (4, 8) or not 32 <= len(raw) <= LIMIT:
        raise ValueError("invalid processor buffer")
    pos, rows, seen = 0, [], set()
    while pos < len(raw):
        if pos+32 > len(raw):
            raise ValueError("short processor record")
        relation, length = struct.unpack_from("<II", raw, pos)
        count = struct.unpack_from("<H", raw, pos+30)[0]
        stride = pointer_size+8
        if relation != 0 or count < 1 or length != 32+count*stride or pos+length > len(raw):
            raise ValueError("invalid processor relationship")
        groups = []
        for i in range(count):
            off = pos+32+i*stride
            mask = int.from_bytes(raw[off:off+pointer_size], "little")
            group = struct.unpack_from("<H", raw, off+pointer_size)[0]
            logical = [bit for bit in range(pointer_size*8) if mask & (1 << bit)]
            if not logical or any((group, bit) in seen for bit in logical):
                raise ValueError("overlapping or empty core affinity")
            seen.update((group, bit) for bit in logical)
            groups.append({"group": group, "logical_processors": logical})
        rows.append({"efficiency_class": raw[pos+9], "smt_flag": bool(raw[pos+8] & 1),
                     "groups": groups})
        if len(rows) > ROWS:
            raise ValueError("core count bound")
        pos += length
    return {"cores": rows, "physical_core_count": len(rows), "logical_count": len(seen),
            "efficiency_class_counts": dict(Counter(str(r["efficiency_class"]) for r in rows)),
            "scope": "active OS processor cores; efficiency classes are OS-reported"}


def windows_cores() -> dict:
    import ctypes as ct
    from ctypes import wintypes as wt
    fn = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800).GetLogicalProcessorInformationEx
    fn.argtypes = [ct.c_int, ct.c_void_p, ct.POINTER(wt.DWORD)]
    fn.restype = wt.BOOL
    if ct.sizeof(ct.c_void_p) != 8:
        raise ValueError("64-bit Windows process required for reliable affinity")
    size = wt.DWORD()
    fn(0, None, ct.byref(size))
    if not 32 <= size.value <= LIMIT:
        raise ValueError("processor query unavailable")
    buf = ct.create_string_buffer(size.value)
    if not fn(0, buf, ct.byref(size)) or size.value > len(buf):
        raise ValueError("processor query changed")
    return parse_windows_cores(buf.raw[:size.value])


def cpu_list(value: str) -> set[int]:
    result: set[int] = set()
    for item in value.strip().split(","):
        if not re.fullmatch(r"\d{1,5}(-\d{1,5})?", item):
            raise ValueError("invalid CPU list")
        ends = [int(x) for x in item.split("-")]
        start, end = ends[0], ends[-1]
        if end < start or end >= 65536 or end-start >= ROWS or len(result)+end-start+1 > ROWS:
            raise ValueError("CPU list bound")
        result.update(range(start, end+1))
    return result


def linux_cores(sys: Path) -> dict:
    root = sys/"devices/system/cpu"
    online = cpu_list(read_bytes(root/"online", 4096).decode("ascii"))
    groups: dict[tuple[int, ...], dict] = {}
    for n in sorted(online):
        p = root/f"cpu{n}"/"topology"
        siblings = cpu_list(read_bytes(p/"thread_siblings_list", 4096).decode("ascii")) & online
        if n not in siblings:
            raise ValueError("CPU not in own sibling set")
        members = tuple(sorted(siblings))
        row = {"logical_processors": list(members),
               "package_id": int(read_bytes(p/"physical_package_id", 128)),
               "core_id": int(read_bytes(p/"core_id", 128))}
        if members in groups and groups[members] != row:
            raise ValueError("inconsistent core topology")
        groups[members] = row
    flattened = [x for key in groups for x in key]
    if len(flattened) != len(set(flattened)) or set(flattened) != online:
        raise ValueError("overlapping or missing CPUs")
    if cpu_list(read_bytes(root/"online", 4096).decode("ascii")) != online:
        raise ValueError("online CPUs changed during scan")
    return {"cores": list(groups.values()), "physical_core_count": len(groups),
            "logical_count": len(online), "scope": "online CPUs only"}


def linux_bus_graph(sys: Path) -> dict:
    def text(p: Path) -> str | None:
        try:
            return read_bytes(p, 4096).decode("utf-8", "replace").strip()
        except (OSError, ValueError):
            return None
    buses, errors = {}, []
    for name in ("pci", "usb", "i2c", "hid", "acpi", "platform", "spi", "gpio"):
        root = sys/"bus"/name/"devices"
        if not root.is_dir():
            buses[name] = {"status": "unavailable", "nodes": []}
            continue
        try:
            entries = sorted(root.iterdir())
            nodes = []
            for entry in entries[:ROWS]:
                target = entry.resolve(strict=True)
                if not target.is_relative_to(sys.resolve()):
                    errors.append(name+": path outside sysfs")
                    continue
                path = str(target.relative_to(sys.resolve()))
                driver = target/"driver"
                nodes.append({"key": entry.name, "path": path,
                              "parent_path": str(target.parent.relative_to(sys.resolve())),
                              "driver": driver.resolve().name if driver.is_symlink() else None,
                              "identity_fields": {k:text(target/k) for k in ("vendor","device","subsystem_vendor","subsystem_device","idVendor","idProduct","bcdDevice","busnum","devnum","modalias")},
                              "modalias": text(target/"modalias"),
                              "acpi_firmware_path": text(target/"firmware_node/path"),
                              "name": text(target/"name"),
                              "irq": text(target/"irq"),
                              "runtime_status": text(target/"power/runtime_status")})
            changed = [x.name for x in entries] != sorted(x.name for x in root.iterdir())
            if name=="usb" and not changed:
                changed = any(row["identity_fields"]["devnum"] != text(root/row["key"]/"devnum")
                              for row in nodes)
            incomplete = len(nodes)!=min(len(entries),ROWS)
            buses[name] = {"status": "partial" if len(entries)>ROWS or changed or incomplete else "observed",
                           "reported_count": len(entries), "nodes": nodes, "changed": changed}
        except (OSError, ValueError, RuntimeError):
            buses[name] = {"status": "partial", "nodes": [], "reason": "enumeration changed or denied"}
    return {"buses": buses, "errors": errors, "scope": "OS enumerated nodes, not wire-level probe"}



def linux_resources(sys: Path) -> dict:
    root = sys/"bus/pci/devices"
    if not root.is_dir():
        raise ValueError("PCI inventory unavailable")
    entries = sorted(root.iterdir())
    rows, errors = [], []
    for entry in entries[:ROWS]:
        try:
            bars = []
            raw = read_bytes(entry/"resource", 65536).decode("ascii")
            for i, line in enumerate(raw.splitlines()):
                fields = line.split()
                if len(fields) != 3 or i >= 64:
                    raise ValueError("malformed PCI resource")
                start, end, flags = (int(x, 16) for x in fields)
                if start > end:
                    raise ValueError("inverted PCI resource")
                if start or end or flags:
                    bars.append({"index": i, "start": start, "end": end, "flags": flags})
            irq = read_bytes(entry/"irq", 64).decode("ascii").strip()
            msi = entry/"msi_irqs"
            rows.append({"key": entry.name, "irq": int(irq), "resources": bars,
                         "msi_irqs": sorted(int(x.name) for x in msi.iterdir()) if msi.is_dir() else []})
        except (OSError, ValueError):
            errors.append(entry.name)
    return {"rows": rows, "errors": errors, "truncated": len(entries)>ROWS,
            "scope": "OS PCI IRQ and resource map; firmware GPIO/interrupt definitions not decoded"}


def capture(system: str, sys: Path = Path("/sys"), allow_privileged: bool = False) -> dict:
    methods = {}
    if system == "Windows":
        methods = {"core_topology": windows_cores, "smbios_memory": windows_memory}
    elif system == "Linux":
        from .host_firmware import linux_uefi, linux_spd, linux_sensors, linux_devicetree
        methods = {"core_topology": lambda: linux_cores(sys),
                   "smbios_memory": lambda: parse_memory_table(linux_firmware_bytes(sys/"firmware/dmi/tables/DMI", allow_privileged)),
                   "bus_graph": lambda: linux_bus_graph(sys),
                   "allocated_resources": lambda: linux_resources(sys),
                   "uefi_boot": lambda: linux_uefi(sys),
                   "direct_spd": lambda: linux_spd(sys),
                   "hwmon": lambda: linux_sensors(sys),
                   "devicetree": lambda: linux_devicetree(sys)}
    result: dict[str, Any] = {}
    for name, fn in methods.items():
        try:
            value = fn()
            status = value.get("status", "observed")
            if value.get("errors") or value.get("truncated"):
                status = "partial" if status != "unavailable" else status
            result[name] = {"status": status, "data": value}
        except (OSError, ValueError, AttributeError, RuntimeError, subprocess.TimeoutExpired) as exc:
            result[name] = {"status": "unavailable", "reason": type(exc).__name__, "data": None}
    if system=="Windows":
        result["direct_spd"]={"status":"unavailable","data":{"modules":[],
            "reason":"no admitted native direct SPD provider; SMBIOS is not SPD",
            "physical_coverage_proven":False}}
    if system in {"Windows","Linux"}:
        memory=result.get("smbios_memory",{}).get("data") or {}
        spd=result.get("direct_spd",{})
        evidence=spd.get("data")
        if isinstance(evidence,dict):
            modules=memory.get("modules",[])
            populated=sum(x.get("populated") is True for x in modules)
            unknown=sum(x.get("populated") is None for x in modules)
            observed_count=len(evidence.get("modules",[]))
            evidence["smbios_populated_slots"]=populated if modules else None
            evidence["smbios_unknown_slots"]=unknown if modules else None
            evidence["direct_spd_observed_count"]=observed_count
            evidence["count_matches_known_populated_slots"]=bool(modules and not unknown and populated==observed_count)
            evidence["physical_coverage_proven"]=False
            if spd.get("status")=="observed" and (not evidence["count_matches_known_populated_slots"] or
                 any(x.get("capacity_bytes") is None for x in evidence["modules"])):
                spd["status"]="partial"
                evidence["status"]="partial"
    from .host_live import capture as capture_live
    result.update(capture_live(system, sys))
    return result
