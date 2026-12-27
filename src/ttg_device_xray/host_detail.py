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
    if not (
        path_str in {"/sys/firmware/dmi/tables/DMI", "/sys/firmware/acpi/tables/APIC"}
        or re.fullmatch(r"/sys/firmware/acpi/tables/(?:dynamic/)?(?:DSDT|SSDT[0-9]*)", path_str)
    ):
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
        capture_output=True,
        timeout=10,
        check=False,
        shell=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
    )
    if result.returncode or len(result.stdout) > LIMIT:
        raise PermissionError("explicit privileged read unavailable")
    return result.stdout


def _firmware_memory_mapping(
    arrays: list, modules: list, array_maps: list, device_maps: list
) -> dict:
    """Resolve firmware declarations, not measured address routing or channel state."""
    by_array = {a["handle"]: a for a in arrays}
    by_module = {m["handle"]: m for m in modules}
    by_map = {m["handle"]: m for m in array_maps}
    for row in array_maps:
        row["reference_resolved"] = (
            row["array_handle"] in by_array and row["address_range"] is not None
        )
    for row in device_maps:
        parent = by_map.get(row["array_map_handle"])
        module = by_module.get(row["device_handle"])
        region = row["address_range"]
        parent_region = parent["address_range"] if parent else None
        row["reference_resolved"] = bool(
            parent
            and parent["reference_resolved"]
            and module
            and module["populated"] is True
            and module["array_handle"] == parent["array_handle"]
            and region
            and parent_region
            and parent_region["start_bytes"]
            <= region["start_bytes"]
            < region["end_exclusive_bytes"]
            <= parent_region["end_exclusive_bytes"]
        )
    populated = {m["handle"] for m in modules if m["populated"] is True}
    covered = {r["device_handle"] for r in device_maps if r["reference_resolved"]}
    complete = bool(
        populated
        and populated == covered
        and array_maps
        and device_maps
        and all(r["reference_resolved"] for r in array_maps + device_maps)
    )
    return {
        "status": "observed"
        if complete
        else "partial"
        if array_maps or device_maps
        else "unavailable",
        "source_kind": "SMBIOS types 19/20 firmware declarations",
        "array_maps": array_maps,
        "device_maps": device_maps,
        "unmapped_populated_handles": sorted(populated - covered),
        "live_channel_configuration_proven": False,
        "physical_address_routing_proven": False,
    }


def parse_memory_table(raw: bytes) -> dict:
    """Decode SMBIOS types 16/17/19/20; never emit serials, UUIDs or asset tags."""
    if not 6 <= len(raw) <= LIMIT:
        raise ValueError("SMBIOS size outside bound")
    arrays, modules, array_maps, device_maps = [], [], [], []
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
        fields = raw[pos : pos + length]
        strings = raw[pos + length : stop].split(b"\0")

        def number(offset: int, size: int) -> int | None:
            return (
                int.from_bytes(fields[offset : offset + size], "little")
                if offset + size <= length
                else None
            )

        def string(offset: int) -> str | None:
            idx = number(offset, 1)
            if not idx:
                return None
            if idx > len(strings):
                raise ValueError("invalid SMBIOS string index")
            return strings[idx - 1].decode("utf-8", "replace").strip()[:256]

        if typ == 16:
            if length < 15:
                raise ValueError("short memory array")
            cap = number(7, 4)
            ext = number(15, 8) if cap == 0x80000000 else None
            arrays.append(
                {
                    "handle": handle,
                    "capacity_bytes": ext if cap == 0x80000000 else cap * 1024,
                    "slots": number(13, 2),
                    "use_code": number(5, 1),
                }
            )
        elif typ == 17:
            if length < 21:
                raise ValueError("short memory device")
            size = number(12, 2)
            capacity = (
                None
                if size == 0xFFFF
                else ((number(28, 4) or 0) & 0x7FFFFFFF) * 1024**2
                if size == 0x7FFF
                else (size & 0x7FFF) * 1024
                if size & 0x8000
                else size * 1024**2
            )
            if size == 0x7FFF and not capacity:
                capacity = None

            def speed(offset: int, extended: int) -> int | None:
                value = number(offset, 2)
                value = number(extended, 4) if value == 0xFFFF else value
                return value or None

            populated = size != 0 and size != 0xFFFF
            rank = number(27, 1)
            rank = rank if populated and rank is not None and 1 <= rank <= 15 else None
            data_width, total_width = number(10, 2), number(8, 2)
            if not (
                populated
                and data_width is not None
                and total_width is not None
                and 0 < data_width <= total_width < 65535
            ):
                data_width = total_width = None
            modules.append(
                {
                    "handle": handle,
                    "array_handle": number(4, 2),
                    "firmware_reported_ranks": rank,
                    "firmware_reported_data_width_bits": data_width,
                    "firmware_reported_total_width_bits": total_width,
                    "capacity_bytes": capacity,
                    "size_known": capacity is not None,
                    "populated": None if size == 0xFFFF else size != 0,
                    "form_factor_code": number(14, 1),
                    "memory_type_code": number(18, 1),
                    "locator": string(16),
                    "bank": string(17),
                    "manufacturer": string(23),
                    "part_number": string(26),
                    "speed_mt_s": speed(21, 84),
                    "configured_speed_mt_s": speed(32, 88),
                    "configured_voltage_mv": number(38, 2) or None,
                }
            )
        elif typ in (19, 20):
            minimum = 15 if typ == 19 else 19
            if length < minimum:
                raise ValueError("short SMBIOS memory mapping")
            start, end = number(4, 4), number(8, 4)
            extended = start == end == 0xFFFFFFFF
            if extended:
                start = number(minimum, 8)
                end = number(minimum + 8, 8)
                unit = 1
            else:
                unit = 1024
                if start == 0xFFFFFFFF or end == 0xFFFFFFFF:
                    start = end = None
            region = (
                {"start_bytes": start * unit, "end_exclusive_bytes": (end + 1) * unit}
                if start is not None
                and end is not None
                and start <= end
                and (end + 1) * unit <= 1 << 64
                else None
            )
            row = {
                "handle": handle,
                "address_range": region,
                "address_encoding": "extended_bytes" if extended else "legacy_kib",
            }
            if typ == 19:
                width = number(14, 1)
                array_maps.append(
                    {
                        **row,
                        "array_handle": number(12, 2),
                        "partition_width": width if width not in (0, 255) else None,
                    }
                )
            else:
                position, depth, partition = number(17, 1), number(18, 1), number(16, 1)
                device_maps.append(
                    {
                        **row,
                        "device_handle": number(12, 2),
                        "array_map_handle": number(14, 2),
                        "partition_row_position": partition if partition not in (0, 255) else None,
                        "interleave_position": position if position != 255 else None,
                        "interleaved_data_depth": depth if depth != 255 else None,
                    }
                )
        pos = stop + 2
        if typ == 127:
            end_seen = True
            break
    if not end_seen:
        raise ValueError("SMBIOS end marker absent or record bound exceeded")
    orphan = [
        x["handle"] for x in modules if x["array_handle"] not in {a["handle"] for a in arrays}
    ]
    return {
        "arrays": arrays,
        "modules": modules,
        "orphan_modules": orphan,
        "firmware_address_map": _firmware_memory_mapping(arrays, modules, array_maps, device_maps),
        "total_known_bytes": sum(x["capacity_bytes"] or 0 for x in modules),
        "source_kind": "firmware-reported SMBIOS, not direct SPD",
        "direct_spd_read": False,
    }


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
    if struct.unpack_from("<I", raw, 4)[0] != n - 8:
        raise ValueError("invalid raw SMBIOS length")
    result = parse_memory_table(raw[8:])
    result["smbios_version"] = [raw[1], raw[2]]
    return result


def parse_windows_cores(raw: bytes, pointer_size: int = 8) -> dict:
    if pointer_size not in (4, 8) or not 32 <= len(raw) <= LIMIT:
        raise ValueError("invalid processor buffer")
    pos, rows, seen = 0, [], set()
    while pos < len(raw):
        if pos + 32 > len(raw):
            raise ValueError("short processor record")
        relation, length = struct.unpack_from("<II", raw, pos)
        count = struct.unpack_from("<H", raw, pos + 30)[0]
        stride = pointer_size + 8
        if relation != 0 or count < 1 or length != 32 + count * stride or pos + length > len(raw):
            raise ValueError("invalid processor relationship")
        groups = []
        for i in range(count):
            off = pos + 32 + i * stride
            mask = int.from_bytes(raw[off : off + pointer_size], "little")
            group = struct.unpack_from("<H", raw, off + pointer_size)[0]
            logical = [bit for bit in range(pointer_size * 8) if mask & (1 << bit)]
            if not logical or any((group, bit) in seen for bit in logical):
                raise ValueError("overlapping or empty core affinity")
            seen.update((group, bit) for bit in logical)
            groups.append({"group": group, "logical_processors": logical})
        rows.append(
            {"efficiency_class": raw[pos + 9], "smt_flag": bool(raw[pos + 8] & 1), "groups": groups}
        )
        if len(rows) > ROWS:
            raise ValueError("core count bound")
        pos += length
    return {
        "cores": rows,
        "physical_core_count": len(rows),
        "logical_count": len(seen),
        "efficiency_class_counts": dict(Counter(str(r["efficiency_class"]) for r in rows)),
        "scope": "active OS processor cores; efficiency classes are OS-reported",
    }


def windows_cores() -> dict:
    import ctypes as ct
    from ctypes import wintypes as wt

    fn = ct.WinDLL(
        "kernel32.dll", use_last_error=True, winmode=0x800
    ).GetLogicalProcessorInformationEx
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
    return parse_windows_cores(buf.raw[: size.value])


def cpu_list(value: str) -> set[int]:
    result: set[int] = set()
    for item in value.strip().split(","):
        if not re.fullmatch(r"\d{1,5}(-\d{1,5})?", item):
            raise ValueError("invalid CPU list")
        ends = [int(x) for x in item.split("-")]
        start, end = ends[0], ends[-1]
        if (
            end < start
            or end >= 65536
            or end - start >= ROWS
            or len(result) + end - start + 1 > ROWS
        ):
            raise ValueError("CPU list bound")
        result.update(range(start, end + 1))
    return result


def linux_cores(sys: Path) -> dict:
    root = sys / "devices/system/cpu"
    online = cpu_list(read_bytes(root / "online", 4096).decode("ascii"))
    groups: dict[tuple[int, ...], dict] = {}
    for n in sorted(online):
        p = root / f"cpu{n}" / "topology"
        siblings = cpu_list(read_bytes(p / "thread_siblings_list", 4096).decode("ascii")) & online
        if n not in siblings:
            raise ValueError("CPU not in own sibling set")
        members = tuple(sorted(siblings))
        row = {
            "logical_processors": list(members),
            "package_id": int(read_bytes(p / "physical_package_id", 128)),
            "core_id": int(read_bytes(p / "core_id", 128)),
        }
        if members in groups and groups[members] != row:
            raise ValueError("inconsistent core topology")
        groups[members] = row
    flattened = [x for key in groups for x in key]
    if len(flattened) != len(set(flattened)) or set(flattened) != online:
        raise ValueError("overlapping or missing CPUs")
    if cpu_list(read_bytes(root / "online", 4096).decode("ascii")) != online:
        raise ValueError("online CPUs changed during scan")
    return {
        "cores": list(groups.values()),
        "physical_core_count": len(groups),
        "logical_count": len(online),
        "scope": "online CPUs only",
    }


def linux_bus_graph(sys: Path) -> dict:
    def text(p: Path) -> str | None:
        try:
            return read_bytes(p, 4096).decode("utf-8", "replace").strip()
        except (OSError, ValueError):
            return None

    buses, errors = {}, []
    for name in ("pci", "usb", "i2c", "hid", "acpi", "platform", "spi", "gpio"):
        root = sys / "bus" / name / "devices"
        if not root.is_dir():
            buses[name] = {"status": "unavailable", "nodes": []}
            continue
        try:
            entries = sorted(root.iterdir())
            nodes = []
            for entry in entries[:ROWS]:
                target = entry.resolve(strict=True)
                if not target.is_relative_to(sys.resolve()):
                    errors.append(name + ": path outside sysfs")
                    continue
                path = str(target.relative_to(sys.resolve()))
                driver = target / "driver"
                nodes.append(
                    {
                        "key": entry.name,
                        "path": path,
                        "parent_path": str(target.parent.relative_to(sys.resolve())),
                        "driver": driver.resolve().name if driver.is_symlink() else None,
                        "identity_fields": {
                            k: text(target / k)
                            for k in (
                                "vendor",
                                "device",
                                "subsystem_vendor",
                                "subsystem_device",
                                "idVendor",
                                "idProduct",
                                "bcdDevice",
                                "busnum",
                                "devnum",
                                "modalias",
                            )
                        },
                        "modalias": text(target / "modalias"),
                        "acpi_firmware_path": text(target / "firmware_node/path"),
                        "name": text(target / "name"),
                        "irq": text(target / "irq"),
                        "runtime_status": text(target / "power/runtime_status"),
                    }
                )
            changed = [x.name for x in entries] != sorted(x.name for x in root.iterdir())
            if name == "usb" and not changed:
                changed = any(
                    row["identity_fields"]["devnum"] != text(root / row["key"] / "devnum")
                    for row in nodes
                )
            incomplete = len(nodes) != min(len(entries), ROWS)
            buses[name] = {
                "status": "partial" if len(entries) > ROWS or changed or incomplete else "observed",
                "reported_count": len(entries),
                "nodes": nodes,
                "changed": changed,
            }
        except (OSError, ValueError, RuntimeError):
            buses[name] = {
                "status": "partial",
                "nodes": [],
                "reason": "enumeration changed or denied",
            }
    return {"buses": buses, "errors": errors, "scope": "OS enumerated nodes, not wire-level probe"}


def linux_resources(sys: Path) -> dict:
    root = sys / "bus/pci/devices"
    if not root.is_dir():
        raise ValueError("PCI inventory unavailable")
    entries = sorted(root.iterdir())
    rows, errors = [], []
    for entry in entries[:ROWS]:
        try:
            bars = []
            raw = read_bytes(entry / "resource", 65536).decode("ascii")
            for i, line in enumerate(raw.splitlines()):
                fields = line.split()
                if len(fields) != 3 or i >= 64:
                    raise ValueError("malformed PCI resource")
                start, end, flags = (int(x, 16) for x in fields)
                if start > end:
                    raise ValueError("inverted PCI resource")
                if start or end or flags:
                    bars.append({"index": i, "start": start, "end": end, "flags": flags})
            irq = read_bytes(entry / "irq", 64).decode("ascii").strip()
            msi = entry / "msi_irqs"
            rows.append(
                {
                    "key": entry.name,
                    "irq": int(irq),
                    "resources": bars,
                    "msi_irqs": sorted(int(x.name) for x in msi.iterdir()) if msi.is_dir() else [],
                }
            )
        except (OSError, ValueError):
            errors.append(entry.name)
    return {
        "rows": rows,
        "errors": errors,
        "truncated": len(entries) > ROWS,
        "scope": "OS PCI IRQ and resource map; firmware GPIO/interrupt definitions not decoded",
    }


def linux_irq_map(sys: Path) -> dict:
    """Kernel IRQ number and controller-local hardware IRQ are distinct domains."""
    root = sys / "kernel/irq"
    if not root.is_dir():
        return {"status": "unavailable", "rows": [], "reason": "kernel IRQ interface absent"}
    names = sorted(
        (p for p in root.iterdir() if p.name.isascii() and p.name.isdecimal()),
        key=lambda p: int(p.name),
    )
    rows = []
    errors = []
    for p in names[:4096]:
        row = {
            "linux_irq": int(p.name),
            "hwirq": None,
            "chip_name": None,
            "handler_name": None,
            "trigger_type": None,
            "wakeup": None,
            "actions": [],
            "physical_pin_proven": False,
        }
        for key, field in (
            ("hwirq", "hwirq"),
            ("chip_name", "chip_name"),
            ("name", "handler_name"),
            ("type", "trigger_type"),
            ("wakeup", "wakeup"),
            ("actions", "actions"),
        ):
            try:
                raw = read_bytes(p / key, 4096).decode("utf-8", "replace").strip()
                if key == "hwirq":
                    row[field] = int(raw, 16 if raw.lower().startswith("0x") else 10)
                    if row[field] < 0:
                        raise ValueError("negative hwirq")
                elif key == "actions":
                    row[field] = [v.strip() for v in raw.split(",") if v.strip()]
                else:
                    row[field] = raw or None
            except (OSError, ValueError):
                row[field] = [] if key == "actions" else None
                errors.append({"irq": row["linux_irq"], "field": key})
        rows.append(row)
    changed = {p.name for p in names} != {
        p.name for p in root.iterdir() if p.name.isascii() and p.name.isdecimal()
    }
    return {
        "status": "partial"
        if errors or changed or len(names) > 4096
        else "observed"
        if rows
        else "empty_observation",
        "rows": rows,
        "errors": errors,
        "reported_count": len(names),
        "changed": changed,
        "truncated": len(names) > 4096,
        "scope": "Linux IRQ descriptors; hwirq is controller-local, never a physical board pin",
    }


def correlate_irq_resources(allocated: dict, irq_map: dict) -> dict:
    irq_rows = irq_map.get("rows", [])
    mapping = {}
    for row in irq_rows:
        n = row["linux_irq"]
        if n in mapping:
            raise ValueError("duplicate Linux IRQ descriptor")
        mapping[n] = row
    result = []
    for row in allocated.get("rows", []):
        irqs = []
        # PCI IRQ 0 is a sentinel; never join to the legacy timer IRQ.
        if type(row.get("irq")) is int and row["irq"] > 0:
            irqs.append((row["irq"], "pci_irq"))
        for n in row.get("msi_irqs", []):
            if type(n) is int and n > 0:
                irqs.append((n, "msi"))
        for n, kind in irqs:
            match = mapping.get(n)
            result.append(
                {
                    "device_key": row["key"],
                    "linux_irq": n,
                    "allocation_kind": kind,
                    "descriptor": match,
                    "status": "observed" if match else "unresolved",
                    "physical_pin_proven": False,
                }
            )
    return {
        "rows": result,
        "unresolved_count": sum(x["status"] == "unresolved" for x in result),
        "scope": "exact Linux IRQ number join, not controller-to-board pin translation",
        "physical_pin_routing_proven": False,
    }


def linux_gpio_inventory(sys: Path) -> dict:
    """Inventory kernel GPIO controllers and firmware paths without requesting lines."""
    root = sys / "bus/gpio/devices"
    if not root.is_dir():
        return {"status": "unavailable", "controllers": [], "reason": "GPIO bus unavailable"}
    rows = []
    errors = []
    entries = sorted(p for p in root.iterdir() if re.fullmatch(r"gpiochip[0-9]+", p.name))
    for p in entries[:128]:
        try:
            target = p.resolve(strict=True)
            if not target.is_relative_to(sys.resolve()):
                raise ValueError("unexpected sysfs path")
            row = {
                "key": p.name,
                "sysfs_path": str(target.relative_to(sys.resolve())),
                "firmware_path": None,
                "device_number": None,
                "line_count": None,
                "label": None,
                "line_inventory_status": "unavailable",
                "physical_pin_mapping_proven": False,
            }
            for key, field in (
                ("firmware_node/path", "firmware_path"),
                ("dev", "device_number"),
                ("ngpio", "line_count"),
                ("label", "label"),
            ):
                try:
                    value = read_bytes(target / key, 4096).decode("utf-8", "replace").strip()
                    row[field] = int(value) if field == "line_count" else value or None
                except (OSError, ValueError):
                    pass
            # GPIO uAPI v2 metadata-only calls on existing nodes, no line
            # requests, state reads, configuration writes or elevation.
            if sys == Path("/sys"):
                try:
                    row.update(gpio_line_metadata(Path("/dev") / p.name, row["device_number"]))
                except (OSError, ValueError, ImportError) as exc:
                    row["line_inventory_reason"] = type(exc).__name__
            rows.append(row)
        except (OSError, ValueError, RuntimeError):
            errors.append(p.name)
    changed = [p.name for p in entries] != sorted(
        p.name for p in root.iterdir() if re.fullmatch(r"gpiochip[0-9]+", p.name)
    )
    return {
        "status": "partial"
        if errors
        or changed
        or len(entries) > 128
        or any(x["line_inventory_status"] != "observed" for x in rows)
        else "observed"
        if rows
        else "empty_observation",
        "controllers": rows,
        "errors": errors,
        "changed": changed,
        "truncated": len(entries) > 128,
        "scope": "kernel GPIO chip and line metadata; no line acquisition, physical level or mux measurement",
    }


def decode_gpio_line_info(raw: bytes, expected_offset: int) -> dict:
    if len(raw) != 256:
        raise ValueError("unexpected GPIO line info size")
    name, consumer, offset, attrs, flags = struct.unpack_from("=32s32sIIQ", raw)
    if offset != expected_offset or attrs > 10:
        raise ValueError("GPIO line info identity mismatch")

    def clean(v):
        return v.split(b"\0", 1)[0].decode("utf-8", "replace") or None

    return {
        "offset": offset,
        "name": clean(name),
        "consumer": clean(consumer),
        "flags": flags,
        "used": bool(flags & 1),
        "active_low": bool(flags & 2),
        "input": bool(flags & 4),
        "output": bool(flags & 8),
        "edge_rising": bool(flags & 16),
        "edge_falling": bool(flags & 32),
        "physical_pin_proven": False,
        "line_value_read": False,
    }


def gpio_line_metadata(path: Path, device_number: str | None) -> dict:
    import fcntl
    import os
    import stat

    if (
        not re.fullmatch(r"/dev/gpiochip[0-9]+", str(path))
        or not isinstance(device_number, str)
        or not re.fullmatch(r"[0-9]+:[0-9]+", device_number)
    ):
        raise ValueError("unverified GPIO device")
    # Linux generic ioctl encoding applies on the supported x86/ARM Linux ABIs.
    import platform

    if platform.machine().lower() not in {
        "x86_64",
        "amd64",
        "i386",
        "i686",
        "aarch64",
        "arm64",
        "armv7l",
        "armv6l",
    }:
        raise ValueError("GPIO ioctl ABI not admitted")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISCHR(st.st_mode)
            or f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}" != device_number
        ):
            raise ValueError("GPIO character device identity mismatch")
        chip = bytearray(68)
        # GPIO_GET_CHIPINFO_IOCTL and GPIO_V2_GET_LINEINFO_IOCTL, UAPI linux/gpio.h.
        fcntl.ioctl(fd, 0x8044B401, chip, True)
        name, label, count = struct.unpack("=32s32sI", chip)

        def clean(v):
            return v.split(b"\0", 1)[0].decode("utf-8", "replace") or None

        if clean(name) != path.name or count > 4096:
            raise ValueError("GPIO chip count or identity mismatch")
        lines = []
        errors = []
        for offset in range(count):
            buf = bytearray(256)
            struct.pack_into("=I", buf, 64, offset)
            try:
                fcntl.ioctl(fd, 0xC100B405, buf, True)
                lines.append(decode_gpio_line_info(bytes(buf), offset))
            except (OSError, ValueError):
                errors.append(offset)
        # Kernel metadata may change while walking; do not claim atomic snapshot.
        return {
            "line_inventory_status": "partial" if errors else "observed",
            "line_count": count,
            "label": clean(label),
            "lines": lines,
            "line_errors": errors,
            "atomic_snapshot": False,
        }
    finally:
        os.close(fd)


def parse_pinctrl_ranges(text: str, label: str, base: int, count: int) -> list[dict]:
    """Translate only kernel-declared linear GPIO ranges. Never fill holes."""
    rows = []
    used = set()
    pins = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line == "GPIO ranges handled:":
            continue
        m = re.fullmatch(r"(\d+): (\S+) GPIOS \[(\d+) - (\d+)\] PINS \[(\d+) - (\d+)\]", line)
        if not m:
            raise ValueError("unrecognized pinctrl range record")
        ident, name, lo, hi, first, last = m.groups()
        if name != label:
            raise ValueError("pinctrl range controller label mismatch")
        lo, hi, first, last = map(int, (lo, hi, first, last))
        if (
            hi < lo
            or last < first
            or hi - lo != last - first
            or not base <= lo <= hi < base + count
        ):
            raise ValueError("invalid pinctrl range boundaries")
        if hi - lo >= 4096 or last >= 2**31:
            raise ValueError("pinctrl range exceeds bound")
        offsets = set(range(lo - base, hi - base + 1))
        pad = set(range(first, last + 1))
        if offsets & used or pad & pins:
            raise ValueError("overlapping pinctrl ranges")
        used |= offsets
        pins |= pad
        rows.append(
            {
                "range_id": int(ident),
                "gpio_offset_first": lo - base,
                "gpio_offset_last": hi - base,
                "controller_pin_first": first,
                "controller_pin_last": last,
            }
        )
    return rows


def pinctrl_read(path: Path, allow_privileged: bool = False) -> str:
    try:
        return read_bytes(path, 1024 * 1024).decode("utf-8", "replace")
    except PermissionError:
        if not allow_privileged:
            raise
    if not re.fullmatch(
        r"/sys/kernel/debug/pinctrl/[A-Za-z0-9_.:-]{1,128}/(?:gpio-ranges|pinmux-pins)", str(path)
    ):
        raise ValueError("privileged pinctrl read outside admitted path")
    # Only bounded metadata reads; no shell, device state change, elevated project code.
    program = "import sys; f=open(sys.argv[1],'rb'); b=f.read(1048577); f.close(); sys.exit(3) if len(b)>1048576 else sys.stdout.buffer.write(b)"
    r = subprocess.run(
        ["/usr/bin/sudo", "-n", "--", "/usr/bin/python3", "-I", "-B", "-c", program, str(path)],
        capture_output=True,
        timeout=10,
        check=False,
        shell=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
    )
    if r.returncode or len(r.stdout) > 1024 * 1024:
        raise PermissionError("pinctrl metadata denied")
    return r.stdout.decode("utf-8", "replace")


def linux_pinctrl(sys: Path = Path("/sys"), allow_privileged: bool = False) -> dict:
    """Read Linux pinctrl debugfs metadata correlated to legacy sysfs chip identity."""
    import platform

    if platform.system() != "Linux" and sys == Path("/sys"):
        raise ValueError("Linux only")
    gpio = sys / "class/gpio"
    if not gpio.is_dir():
        return {"status": "unavailable", "controllers": [], "reason": "GPIO class unavailable"}
    controllers = []
    errors = []
    inventory = linux_gpio_inventory(sys)
    chips = inventory["controllers"]
    entries = sorted(p for p in gpio.iterdir() if re.fullmatch(r"gpiochip[0-9]+", p.name))
    for p in entries[:128]:
        try:
            label = read_bytes(p / "label", 256).decode("ascii").strip()
            base = int(read_bytes(p / "base", 64))
            count = int(read_bytes(p / "ngpio", 64))
            if (
                not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", label)
                or not 0 <= base < 2**31
                or not 1 <= count <= 4096
            ):
                raise ValueError("invalid GPIO class metadata")
            parent = (p / "device").resolve(strict=True)
            if not parent.is_relative_to(sys.resolve()):
                raise ValueError("GPIO parent outside sysfs")
            matching = [x for x in chips if (sys / x["sysfs_path"]).parent.resolve() == parent]
            if len(matching) != 1:
                raise ValueError("ambiguous modern GPIO chip identity")
            # Controller label alone is not enough: require matching kernel parent name.
            if parent.name != label:
                raise ValueError("pinctrl controller identity not established")
            folder = sys / "kernel/debug/pinctrl" / label
            row = {
                "chip": matching[0]["key"],
                "firmware_path": matching[0]["firmware_path"],
                "label": label,
                "legacy_gpio_base": base,
                "line_count": count,
                "ranges": [],
                "mapping_status": "unavailable",
                "board_wiring_proven": False,
            }
            try:
                raw = pinctrl_read(folder / "gpio-ranges", allow_privileged)
                ranges = parse_pinctrl_ranges(raw, label, base, count)
                named = {}
                pin_names = pinctrl_read(folder / "pinmux-pins", allow_privileged)
                for line in pin_names.splitlines():
                    m = re.match(r"^pin (\d+) \(([^)\r\n]{1,128})\):", line)
                    if m:
                        pin = int(m.group(1))
                        if pin in named:
                            raise ValueError("duplicate pin identity")
                        named[pin] = m.group(2)
                mapping = []
                for r in ranges:
                    for i in range(r["gpio_offset_last"] - r["gpio_offset_first"] + 1):
                        pin = r["controller_pin_first"] + i
                        mapping.append(
                            {
                                "gpio_offset": r["gpio_offset_first"] + i,
                                "controller_pin": pin,
                                "pin_name": named.get(pin),
                            }
                        )
                row.update(
                    ranges=ranges,
                    mappings=mapping,
                    mapped_count=len(mapping),
                    unmapped_offsets=sorted(
                        set(range(count)) - {x["gpio_offset"] for x in mapping}
                    ),
                    mapping_status="observed"
                    if mapping and all(x["pin_name"] for x in mapping)
                    else "partial",
                )
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                row["mapping_reason"] = type(exc).__name__
            controllers.append(row)
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append({"key": p.name, "reason": type(exc).__name__})
    return {
        "status": "partial"
        if errors
        or len(entries) > 128
        or any(x["mapping_status"] != "observed" for x in controllers)
        else "observed"
        if controllers
        else "empty_observation",
        "controllers": controllers,
        "errors": errors,
        "scope": "kernel GPIO line-offset to pinctrl pad index/name; debugfs formats are driver-specific, not a physical board wiring proof",
        "physical_pin_routing_proven": False,
        "privileged_reads_requested": allow_privileged,
    }


def memory_timing_domains(memory: dict, spd: dict, live: dict | None = None) -> dict:
    """Keep module-rated limits, firmware configuration and live timing disjoint."""

    def positive_rate(value):
        return value if type(value) is int and value > 0 else None

    firmware = [
        {
            "handle": x.get("handle"),
            "locator": x.get("locator"),
            "firmware_reported_speed_mt_s": positive_rate(x.get("speed_mt_s")),
            "firmware_configured_speed_mt_s": positive_rate(x.get("configured_speed_mt_s")),
        }
        for x in memory.get("modules", [])
        if x.get("populated") is True
    ]
    endpoints = Counter(x.get("i2c_device") for x in spd.get("modules", []))
    factory = []
    for module in spd.get("modules", []):
        key = module.get("i2c_device")
        timing = module.get("factory_timing")
        if (
            not isinstance(key, str)
            or endpoints[key] != 1
            or module.get("base_crc_verified") is not True
            or not isinstance(timing, dict)
        ):
            continue
        factory.append(
            {
                "endpoint": key,
                "part_number": module.get("part_number"),
                "factory_timing": timing,
                "physical_slot_proven": False,
            }
        )
    live_controller = {
        "status": "unavailable",
        "reason": "no admitted live controller timing observation",
        "clock_mhz": None,
        "transfer_rate_mt_s": None,
        "active_memory_channels": None,
        "active_timing_banks": [],
    }
    if isinstance(live, dict) and live.get("status") == "observed":
        live_controller = {
            "status": "observed",
            "memory_type": live.get("memory_type"),
            "clock_mhz": live.get("clock_mhz"),
            "transfer_rate_mt_s": live.get("transfer_rate_mt_s"),
            "active_controller_count": live.get("active_controller_count"),
            "active_memory_channels": live.get("active_memory_channels"),
            "active_timing_banks": live.get("active_timing_banks", []),
            "active_channel_method": live.get("active_channel_method"),
        }
    status = (
        "observed"
        if live_controller["status"] == "observed" and factory
        else (
            "partial"
            if firmware or factory or live_controller["status"] == "observed"
            else "unavailable"
        )
    )
    return {
        "status": status,
        "firmware_reported": firmware,
        "factory_spd": factory,
        "live_controller": live_controller,
        "physical_slot_binding_proven": False,
        "scope": "separate evidence domains; no firmware or factory rate promoted to live measurement",
    }


def capture(system: str, sys: Path = Path("/sys"), allow_privileged: bool = False) -> dict:
    methods = {}
    if system == "Windows":
        from .host_firmware import windows_madt

        methods = {
            "core_topology": windows_cores,
            "smbios_memory": windows_memory,
            "interrupt_firmware": windows_madt,
        }
    elif system == "Linux":
        from .host_firmware import (
            linux_uefi,
            linux_spd,
            linux_sensors,
            linux_devicetree,
            linux_madt,
        )

        methods = {
            "core_topology": lambda: linux_cores(sys),
            "smbios_memory": lambda: parse_memory_table(
                linux_firmware_bytes(sys / "firmware/dmi/tables/DMI", allow_privileged)
            ),
            "bus_graph": lambda: linux_bus_graph(sys),
            "allocated_resources": lambda: linux_resources(sys),
            "irq_descriptors": lambda: linux_irq_map(sys),
            "interrupt_firmware": lambda: linux_madt(sys, allow_privileged),
            "gpio_controllers": lambda: linux_gpio_inventory(sys),
            "pinctrl": lambda: linux_pinctrl(sys),
            "uefi_boot": lambda: linux_uefi(sys),
            "direct_spd": lambda: linux_spd(sys),
            "hwmon": lambda: linux_sensors(sys),
            "devicetree": lambda: linux_devicetree(sys),
        }
    result: dict[str, Any] = {}
    for name, fn in methods.items():
        try:
            value = fn()
            status = value.get("status", "observed")
            if value.get("errors") or value.get("truncated"):
                status = "partial" if status != "unavailable" else status
            result[name] = {"status": status, "data": value}
        except (
            OSError,
            ValueError,
            AttributeError,
            RuntimeError,
            subprocess.TimeoutExpired,
        ) as exc:
            result[name] = {"status": "unavailable", "reason": type(exc).__name__, "data": None}
    if system == "Linux":
        allocation = result.get("allocated_resources", {}).get("data") or {}
        irqs = result.get("irq_descriptors", {}).get("data") or {}
        try:
            joined = correlate_irq_resources(allocation, irqs)
            status = (
                "partial"
                if joined["unresolved_count"]
                or any(
                    result.get(k, {}).get("status") != "observed"
                    for k in ("allocated_resources", "irq_descriptors")
                )
                else "observed"
            )
            result["irq_resource_correlation"] = {"status": status, "data": joined}
        except (ValueError, KeyError, TypeError):
            result["irq_resource_correlation"] = {"status": "unavailable", "data": None}
    if system == "Windows":
        try:
            from .host_pawnio import windows_pawnio_memory

            pawnio = windows_pawnio_memory()
            direct = {k: v for k, v in pawnio.items() if k != "live_controller"}
            result["direct_spd"] = {"status": pawnio.get("status", "partial"), "data": direct}
            live = pawnio.get("live_controller") or {}
            result["memory_controller_live"] = {
                "status": live.get("status", "unavailable"),
                "data": live if live else None,
            }
        except (OSError, ValueError, AttributeError, RuntimeError, TimeoutError):
            result["direct_spd"] = {
                "status": "unavailable",
                "data": {
                    "modules": [],
                    "reason": "no admitted native direct SPD provider; SMBIOS is not SPD",
                    "physical_coverage_proven": False,
                },
            }
            result["memory_controller_live"] = {"status": "unavailable", "data": None}
    if system in {"Windows", "Linux"}:
        memory = result.get("smbios_memory", {}).get("data") or {}
        spd = result.get("direct_spd", {})
        evidence = spd.get("data")
        if isinstance(evidence, dict):
            modules = memory.get("modules", [])
            populated = sum(x.get("populated") is True for x in modules)
            unknown = sum(x.get("populated") is None for x in modules)
            observed_count = len(evidence.get("modules", []))
            evidence["smbios_populated_slots"] = populated if modules else None
            evidence["smbios_unknown_slots"] = unknown if modules else None
            evidence["direct_spd_observed_count"] = observed_count
            evidence["count_matches_known_populated_slots"] = bool(
                modules and not unknown and populated == observed_count
            )
            evidence["physical_coverage_proven"] = False
            if spd.get("status") == "observed" and (
                not evidence["count_matches_known_populated_slots"]
                or any(x.get("capacity_bytes") is None for x in evidence["modules"])
            ):
                spd["status"] = "partial"
                evidence["status"] = "partial"
    if system in {"Windows", "Linux"}:
        domains = memory_timing_domains(
            result.get("smbios_memory", {}).get("data") or {},
            result.get("direct_spd", {}).get("data") or {},
            result.get("memory_controller_live", {}).get("data") or {},
        )
        result["memory_timing_domains"] = {"status": domains["status"], "data": domains}
    from .host_live import capture as capture_live

    result.update(capture_live(system, sys))
    return result
