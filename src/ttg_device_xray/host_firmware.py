"""Native read-only UEFI, kernel-bound SPD and sensor observations."""

from __future__ import annotations

import binascii
from pathlib import Path
import re
import struct
from uuid import UUID

from .host_detail import read_bytes


EFI_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def parse_boot_option(raw: bytes) -> dict:
    # Linux efivarfs prepends four bytes of variable attributes.
    if len(raw) < 12 or len(raw) > 65536:
        raise ValueError("invalid EFI load option length")
    variable_attributes, load_attributes, path_len = struct.unpack_from("<IIH", raw)
    pos = 10
    while pos + 2 <= len(raw) and raw[pos : pos + 2] != b"\0\0":
        pos += 2
    if pos + 2 > len(raw):
        raise ValueError("unterminated load option description")
    description = raw[10:pos].decode("utf-16-le", "strict")
    pos += 2
    end = pos + path_len
    if end > len(raw):
        raise ValueError("device path length exceeds load option")
    nodes = []
    while pos < end:
        if pos + 4 > end:
            raise ValueError("short EFI device-path header")
        typ, subtype, size = struct.unpack_from("<BBH", raw, pos)
        if size < 4 or pos + size > end or len(nodes) >= 256:
            raise ValueError("invalid EFI device-path node size")
        data = raw[pos + 4 : pos + size]
        item = {"type": typ, "subtype": subtype, "length": size}
        if (typ, subtype) == (4, 1) and size == 42:
            num, start, blocks = struct.unpack_from("<IQQ", data)
            item.update(
                partition_number=num,
                start_lba=start,
                size_lba=blocks,
                partition_format=data[36],
                signature_type=data[37],
            )
            if data[37] == 2:
                item["gpt_partition_guid"] = str(UUID(bytes_le=data[20:36]))
        elif (typ, subtype) == (4, 4):
            if len(data) % 2 or not data.endswith(b"\0\0"):
                raise ValueError("invalid EFI file path")
            item["file_path"] = data.decode("utf-16-le", "strict").rstrip("\0")
        elif (typ, subtype) == (1, 1) and size == 6:
            item.update(function=data[0], device=data[1])
        nodes.append(item)
        pos += size
    if path_len and (not nodes or (nodes[-1]["type"], nodes[-1]["subtype"]) != (127, 255)):
        raise ValueError("EFI device path missing end-entire node")
    return {
        "description": description[:512],
        "active": bool(load_attributes & 1),
        "variable_attributes": variable_attributes,
        "load_attributes": load_attributes,
        "device_path": nodes,
        "optional_data_length": len(raw) - end,
        "optional_data_excluded": True,
    }


def linux_uefi(sys: Path) -> dict:
    root = sys / "firmware/efi/efivars"
    if not root.is_dir():
        return {"status": "unavailable", "reason": "EFI variable interface unavailable"}

    def read(name: str) -> bytes:
        data = read_bytes(root / (name + "-" + EFI_GUID), 65536)
        if len(data) < 4:
            raise ValueError("short EFI variable header")
        return data

    result = {
        "boot_order": None,
        "boot_current": None,
        "boot_next": None,
        "entries": [],
        "errors": [],
        "scope": "OS-readable EFI global boot variables only",
    }
    for name, field in (
        ("BootOrder", "boot_order"),
        ("BootCurrent", "boot_current"),
        ("BootNext", "boot_next"),
    ):
        try:
            data = read(name)[4:]
            if len(data) % 2 or (name != "BootOrder" and len(data) != 2):
                raise ValueError("invalid EFI boot variable")
            values = [f"{v:04X}" for (v,) in struct.iter_unpack("<H", data)]
            result[field] = values if name == "BootOrder" else values[0]
        except FileNotFoundError:
            if name != "BootNext":
                result["errors"].append(name + ": absent")
        except (OSError, ValueError):
            result["errors"].append(name + ": denied or invalid")
    names = sorted(
        x.name for x in root.iterdir() if re.fullmatch(r"Boot[0-9A-Fa-f]{4}-" + EFI_GUID, x.name)
    )
    for name in names[:512]:
        try:
            item = parse_boot_option(read(name[:8]))
            item["number"] = name[4:8].upper()
            result["entries"].append(item)
        except (OSError, ValueError, UnicodeError):
            result["errors"].append(name[:8] + ": denied or invalid")
    if len(names) > 512:
        result["errors"].append("boot entry bound")
    found = {x["number"] for x in result["entries"]}
    if result["boot_order"] is not None:
        result["unresolved_order_entries"] = sorted(set(result["boot_order"]) - found)
    if result["boot_current"] is not None and result["boot_current"] not in found:
        result["errors"].append("BootCurrent not resolved")
    result["status"] = (
        "partial" if result["errors"] or result.get("unresolved_order_entries") else "observed"
    )
    return result


def _factory_timing(data: bytes, generation: str) -> dict:
    """Decode base-region factory limits only, after the caller verifies CRC."""
    row = {
        "source": "CRC-verified JEDEC base SPD",
        "memory_type": generation,
        "active_controller_timing": False,
        "overclocking_profiles_decoded": False,
        "time_unit": "ps",
        "limits_ps": {},
        "supported_cas_cycles": None,
        "derived_max_transfer_rate_mt_s": None,
        "refresh_limits_ps": {},
        "refresh_status": "unavailable",
    }
    if data[1] >> 4 != 1 or (generation == "DDR4" and data[17] != 0):
        return {**row, "status": "unsupported", "reason": "unsupported SPD revision or timebase"}

    def positive(value):
        return value if value > 0 else None

    if generation == "DDR4":

        def time(coarse, fine):
            return (
                positive(
                    125 * data[coarse]
                    + int.from_bytes(data[fine : fine + 1], "little", signed=True)
                )
                if data[coarse]
                else None
            )

        limits = {
            "tck_min": time(18, 125),
            "tck_max": time(19, 124),
            "taa_min": time(24, 123),
            "trcd_min": time(25, 122),
            "trp_min": time(26, 121),
            "tras_min": positive(125 * ((data[27] & 15) * 256 + data[28])),
            "trc_min": positive(
                125 * ((data[27] >> 4) * 256 + data[29])
                + int.from_bytes(data[120:121], "little", signed=True)
            ),
        }
        bitmap = int.from_bytes(data[20:24], "little")
        if not (bitmap & (1 << 30)):
            start = 23 if bitmap & (1 << 31) else 7
            cas = [start + i for i in range(30) if bitmap & (1 << i)]
        else:
            cas = []
    else:

        def time(offset):
            n = int.from_bytes(data[offset : offset + 2], "little")
            return n if 0 < n < 65535 else None

        limits = {
            name: time(offset)
            for name, offset in (
                ("tck_min", 20),
                ("tck_max", 22),
                ("taa_min", 30),
                ("trcd_min", 32),
                ("trp_min", 34),
                ("tras_min", 36),
            )
        }
        bitmap = int.from_bytes(data[24:29], "little")
        cas = [20 + 2 * i for i in range(40) if bitmap & (1 << i)]
    # DDR4 refresh fields are in medium-timebase units; DDR5 fields are ns.
    # They are base-region CRC-covered, not measurements of the running IMC.
    refresh_layout = (
        (("trfc1_min", 30), ("trfc2_min", 32), ("trfc4_min", 34))
        if generation == "DDR4"
        else (("trfc1_min", 42), ("trfc2_min", 44), ("trfcsb_min", 46))
    )
    scale = 125 if generation == "DDR4" else 1000
    refresh = {}
    for name, offset in refresh_layout:
        value = int.from_bytes(data[offset : offset + 2], "little")
        refresh[name] = value * scale if 0 < value < 65535 else None
    row["refresh_limits_ps"] = refresh
    count = sum(v is not None for v in refresh.values())
    row["refresh_status"] = (
        "observed" if count == len(refresh) else "partial" if count else "unavailable"
    )
    if (
        limits["tck_min"] is not None
        and limits["tck_max"] is not None
        and limits["tck_max"] < limits["tck_min"]
    ):
        limits["tck_min"] = limits["tck_max"] = None
        row["clock_limit_conflict"] = True
    row["limits_ps"] = limits
    row["supported_cas_cycles"] = cas or None
    if limits["tck_min"]:
        row["derived_max_transfer_rate_mt_s"] = round(2_000_000 / limits["tck_min"], 3)
    row["status"] = (
        "observed"
        if all(v is not None for v in limits.values()) and cas
        else "partial"
        if any(v is not None for v in limits.values()) or cas
        else "unavailable"
    )
    return row


def parse_ddr4_spd(data: bytes) -> dict:
    if len(data) != 512 or data[2] != 0x0C:
        raise ValueError("expected 512-byte DDR4 SPD")
    if binascii.crc_hqx(data[:126], 0) != int.from_bytes(data[126:128], "little"):
        raise ValueError("DDR4 SPD base CRC mismatch")
    density = {
        0: 256,
        1: 512,
        2: 1024,
        3: 2048,
        4: 4096,
        5: 8192,
        6: 16384,
        7: 32768,
        8: 12288,
        9: 24576,
    }.get(data[4] & 15)
    width = {0: 4, 1: 8, 2: 16, 3: 32}.get(data[12] & 7)
    bus = {0: 8, 1: 16, 2: 32, 3: 64}.get(data[13] & 7)
    ranks = ((data[12] >> 3) & 7) + 1
    # Stacked/asymmetric organizations need further decoding. Do not infer.
    monolithic = not bool(data[6] & 128)
    symmetric = not bool(data[12] & 64)
    capacity = (
        density * 1024**2 // 8 * bus // width * ranks
        if monolithic and symmetric and density and width and bus and bus >= width
        else None
    )
    part = data[329:349].decode("ascii", "replace").strip(" \0\ufffd")
    return {
        "memory_type": "DDR4",
        "spd_revision": f"{data[1] >> 4}.{data[1] & 15}",
        "base_crc_verified": True,
        "factory_timing": _factory_timing(data, "DDR4"),
        "capacity_bytes": capacity,
        "ranks": ranks,
        "device_width_bits": width,
        "primary_bus_width_bits": bus,
        "monolithic": monolithic,
        "symmetric": symmetric,
        "part_number": part or None,
        "module_type_code": data[3] & 15,
        "serial_excluded": True,
        "scope": "kernel-bound DDR4 SPD; not an SMBIOS slot assignment",
    }


def parse_ddr5_spd(data: bytes) -> dict:
    """Conservative JEDEC DDR5 base-region decode; complex organizations remain unknown."""
    if len(data) != 1024 or data[2] != 0x12:
        raise ValueError("expected complete 1024-byte DDR5 SPD")
    if binascii.crc_hqx(data[:510], 0) != int.from_bytes(data[510:512], "little"):
        raise ValueError("DDR5 SPD base CRC mismatch")
    density = {1: 4, 2: 8, 3: 12, 4: 16, 5: 24, 6: 32, 7: 48, 8: 64}.get(data[4] & 31)
    width = {0: 4, 1: 8, 2: 16, 3: 32}.get((data[6] >> 5) & 7)
    bus = {0: 8, 1: 16, 2: 32, 3: 64}.get(data[235] & 7)
    subchannels = {0: 1, 1: 2}.get((data[235] >> 5) & 7)
    ranks = ((data[234] >> 3) & 7) + 1
    symmetric = not bool(data[234] & 64)
    single_die = not bool(data[4] & 224)
    secondary_absent = (data[8] & 31) == 0
    module_type = data[3] & 15
    supported = (
        data[1] >> 4 == 1
        and module_type in (2, 3)
        and symmetric
        and single_die
        and secondary_absent
        and density
        and width
        and bus
        and subchannels
        and bus >= width
        and bus % width == 0
    )
    capacity = density * 1024**3 // 8 * (bus // width) * subchannels * ranks if supported else None
    part = data[521:551]
    part_number = part.decode("ascii").strip() if all(32 <= x <= 126 for x in part) else None
    return {
        "memory_type": "DDR5",
        "spd_revision": f"{data[1] >> 4}.{data[1] & 15}",
        "base_crc_verified": True,
        "factory_timing": _factory_timing(data, "DDR5"),
        "capacity_bytes": capacity,
        "ranks": ranks,
        "device_width_bits": width,
        "primary_bus_width_bits": bus,
        "subchannels": subchannels,
        "symmetric": symmetric,
        "single_die": single_die,
        "module_type_code": module_type,
        "part_number": part_number or None,
        "part_number_crc_covered": False,
        "serial_excluded": True,
        "scope": "kernel-bound DDR5 SPD; capacity decoded only for supported symmetric single-die UDIMM/SODIMM",
    }


def read_spd_endpoint(entry: Path, sys: Path, driver_name: str) -> dict:
    """Use only existing SPD driver interfaces for this exact endpoint."""
    target = entry.resolve(strict=True)
    root = sys.resolve()
    if not target.is_relative_to(root):
        raise ValueError("unexpected SPD endpoint")
    if driver_name not in {"ee1004", "spd5118"}:
        raise ValueError("unsupported SPD driver")
    driver = entry / "driver"
    if not driver.is_symlink() or driver.resolve().name != driver_name:
        raise ValueError("SPD driver identity changed")
    size = 512 if driver_name == "ee1004" else 1024
    decode = parse_ddr4_spd if size == 512 else parse_ddr5_spd
    candidates = [("kernel_eeprom", target / "eeprom")]
    # NVMEM must be a child registered beneath the same bound I2C endpoint.
    nv = sys / "bus/nvmem/devices" / entry.name
    good = []
    receipts = []
    invalid = False
    if nv.is_symlink():
        try:
            resolved = nv.resolve(strict=True)
            if resolved.parent == target and resolved.name == entry.name:
                candidates.append(("kernel_nvmem", resolved / "nvmem"))
            else:
                receipts.append({"route": "kernel_nvmem", "status": "identity_unresolved"})
        except (OSError, RuntimeError):
            receipts.append({"route": "kernel_nvmem", "status": "unavailable"})
    for name, path in candidates:
        try:
            if path.is_symlink() or not path.resolve(strict=True).is_relative_to(target):
                raise ValueError("unbound SPD interface")
            raw = read_bytes(path, size)
            decoded = decode(raw)
            good.append((raw, decoded))
            receipts.append({"route": name, "status": "observed", "base_crc_verified": True})
        except (OSError, RuntimeError):
            receipts.append({"route": name, "status": "unavailable"})
        except ValueError:
            invalid = True
            receipts.append({"route": name, "status": "invalid"})
    if (
        entry.resolve(strict=True) != target
        or not driver.is_symlink()
        or driver.resolve().name != driver_name
    ):
        return {
            "status": "conflict",
            "routes": receipts,
            "module": None,
            "reason": "endpoint changed",
        }
    if invalid or any(raw != good[0][0] for raw, _ in good[1:]):
        return {
            "status": "conflict",
            "routes": receipts,
            "module": None,
            "reason": "invalid or contradictory SPD bytes",
        }
    if not good:
        return {"status": "unavailable", "routes": receipts, "module": None}
    item = good[0][1]
    item.update(
        kernel_driver=driver_name,
        i2c_device=entry.name,
        acquisition_routes=receipts,
        physical_slot_proven=False,
        same_endpoint_routes_agree=len(good) > 1,
        part_number_crc_covered=False,
    )
    return {"status": "observed", "routes": receipts, "module": item}


def linux_spd(sys: Path) -> dict:
    root = sys / "bus/i2c/devices"
    if not root.is_dir():
        return {"status": "unavailable", "modules": [], "reason": "I2C interface unavailable"}
    rows, errors, attempts = [], [], []
    entries = sorted(x for x in root.iterdir() if re.fullmatch(r"\d+-00[0-9a-fA-F]{2}", x.name))
    for entry in entries[:512]:
        # The existing kernel driver is the sole authority for the type;
        # never bind a driver, open /dev/i2c, or probe arbitrary addresses.
        driver = entry / "driver"
        if not driver.is_symlink():
            continue
        name = driver.resolve().name
        if name not in {"ee1004", "spd5118"}:
            continue
        try:
            if not (entry.resolve().is_relative_to(sys.resolve())):
                raise ValueError("unexpected sysfs path")
            result = read_spd_endpoint(entry, sys, name)
            attempts.append(
                {
                    "i2c_device": entry.name,
                    "kernel_driver": name,
                    "status": result["status"],
                    "routes": result["routes"],
                }
            )
            if result["module"] is not None:
                rows.append(result["module"])
            else:
                errors.append(entry.name + ": " + result["status"])
        except (OSError, ValueError):
            errors.append(entry.name + ": denied or invalid")
    return {
        "status": "partial"
        if errors or len(entries) > 512
        else "observed"
        if rows
        else "unavailable",
        "modules": rows,
        "errors": errors,
        "attempts": attempts,
        "supported_drivers": ["ee1004", "spd5118"],
        "scope": "currently kernel-bound DDR4/DDR5 SPD devices only; missing modules not inferred",
    }


def linux_sensors(sys: Path) -> dict:
    root = sys / "class/hwmon"
    if not root.is_dir():
        return {"status": "unavailable", "sensors": []}
    rows, errors = [], []
    for entry in sorted(root.iterdir())[:128]:
        try:
            name = read_bytes(entry / "name", 128).decode("ascii").strip()
        except (OSError, ValueError):
            errors.append(entry.name)
            continue
        for path in sorted(entry.glob("*_input"))[:128]:
            m = re.fullmatch(r"(temp|fan|in|curr|power|energy)(\d+)_input", path.name)
            if not m:
                continue
            prefix, index = m.groups()
            try:
                value = int(read_bytes(path, 128))
                label = entry / f"{prefix}{index}_label"
                text = (
                    read_bytes(label, 256).decode("utf-8", "replace").strip()
                    if label.is_file()
                    else None
                )
                rows.append(
                    {
                        "controller": name,
                        "key": entry.name + "/" + path.name,
                        "label": text,
                        "value": value,
                        "unit": {
                            "temp": "milli_celsius",
                            "fan": "rpm",
                            "in": "millivolt",
                            "curr": "milliampere",
                            "power": "microwatt",
                            "energy": "microjoule",
                        }[prefix],
                    }
                )
            except (OSError, ValueError):
                errors.append(entry.name + "/" + path.name)
    return {
        "status": "partial" if errors else "observed" if rows else "unavailable",
        "sensors": rows,
        "errors": errors,
        "scope": "OS hwmon readings, not independent physical sensor calibration",
    }


# Devicetree hardware description. No chosen node, serials, MACs or opaque
# private properties enter the report. Values remain bus/controller relative.
_DT_PROPS = frozenset(
    {
        "model",
        "compatible",
        "device_type",
        "status",
        "reg",
        "#address-cells",
        "#size-cells",
        "phandle",
        "linux,phandle",
        "interrupt-parent",
        "interrupts",
        "interrupts-extended",
        "#interrupt-cells",
        "interrupt-controller",
        "interrupt-map",
        "interrupt-map-mask",
        "ranges",
        "gpio-controller",
        "#gpio-cells",
        "gpios",
        "interrupt-names",
    }
)
_DT_LIMIT = 4 * 1024 * 1024
_DT_NODES = 4096
_DT_PROP_MAX = 65536


def _dt_node_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9,._+@-]{1,128}", name)) and name not in {".", ".."}


def _dt_admit(path: str) -> bool:
    return path not in {
        "/chosen",
        "/aliases",
        "/__symbols__",
        "/__fixups__",
        "/__local_fixups__",
    } and not path.startswith(
        ("/chosen/", "/aliases/", "/__symbols__/", "/__fixups__/", "/__local_fixups__/")
    )


def parse_fdt(raw: bytes) -> dict[str, dict[str, bytes]]:
    """Bounded FDT v17+ structural decoder for offline evidence."""
    if not 40 <= len(raw) <= _DT_LIMIT:
        raise ValueError("FDT size outside bound")
    magic, total, so, st, rv, version, compat, boot, szstr, szstruct = struct.unpack_from(
        ">10I", raw
    )
    if (
        magic != 0xD00DFEED
        or total > len(raw)
        or total < 40
        or version < 17
        or compat > 17
        or compat > version
    ):
        raise ValueError("invalid FDT header")
    if (
        so < 40
        or so % 4
        or st < 40
        or rv < 40
        or rv % 8
        or rv + 16 > total
        or so + szstruct > total
        or st + szstr > total
        or not (so + szstruct <= st or st + szstr <= so)
    ):
        raise ValueError("invalid FDT block bounds")
    # Reserve-map entries are not exported; check for a bounded terminator.
    p = rv
    while p + 16 <= min(so, st, total):
        a, n = struct.unpack_from(">QQ", raw, p)
        p += 16
        if not a and not n:
            break
    else:
        raise ValueError("unterminated reserve map")
    strings = raw[st : st + szstr]
    end = so + szstruct
    pos = so
    stack = []
    nodes = {}
    seen = set()
    ended = False

    def text(data: bytes, start: int, limit: int) -> tuple[str, int]:
        stop = data.find(b"\0", start, limit)
        if stop < 0 or stop - start > 256:
            raise ValueError("unterminated FDT name")
        return data[start:stop].decode("ascii"), stop + 1

    while pos + 4 <= end:
        tag = struct.unpack_from(">I", raw, pos)[0]
        pos += 4
        if tag == 1:
            name, pos = text(raw, pos, end)
            pos = (pos + 3) & ~3
            if (not stack and (name or seen)) or (stack and not _dt_node_name(name)):
                raise ValueError("invalid FDT node name")
            stack.append(name)
            if len(stack) > 64 or len(seen) >= _DT_NODES:
                raise ValueError("FDT node bound")
            path = "/" + "/".join(stack[1:])
            if path in seen:
                raise ValueError("duplicate FDT path")
            seen.add(path)
            if _dt_admit(path):
                nodes[path] = {}
        elif tag == 2:
            if not stack:
                raise ValueError("FDT end-node without node")
            stack.pop()
        elif tag == 3:
            if not stack or pos + 8 > end:
                raise ValueError("invalid FDT property")
            size, offset = struct.unpack_from(">II", raw, pos)
            pos += 8
            if size > _DT_PROP_MAX or pos + size > end or offset >= len(strings):
                raise ValueError("FDT property bound")
            name, _ = text(strings, offset, len(strings))
            path = "/" + "/".join(stack[1:])
            if path in nodes and (name in _DT_PROPS or name.endswith("-gpios")):
                if name in nodes[path]:
                    raise ValueError("duplicate FDT property")
                nodes[path][name] = raw[pos : pos + size]
            pos = (pos + size + 3) & ~3
        elif tag == 4:
            continue
        elif tag == 9:
            if stack or "/" not in nodes:
                raise ValueError("invalid FDT end")
            ended = True
            break
        else:
            raise ValueError("unknown FDT token")
    if not ended:
        raise ValueError("FDT end missing")
    return nodes


def summarize_devicetree(nodes: dict[str, dict[str, bytes]]) -> dict:
    """Decode controller-relative interrupt/GPIO references, without inventing IRQs."""
    if "/" not in nodes or len(nodes) > _DT_NODES:
        raise ValueError("invalid tree")
    errors = []

    def cells(data):
        if len(data) % 4 or len(data) > _DT_PROP_MAX:
            raise ValueError("invalid cell array")
        return list(struct.unpack(">" + str(len(data) // 4) + "I", data))

    def single(p, k, default=None):
        if k not in p:
            return default
        v = cells(p[k])
        if len(v) != 1:
            raise ValueError("expected single cell")
        return v[0]

    def strings(data):
        if not data.endswith(b"\0"):
            raise ValueError("unterminated DT string")
        return [v.decode("ascii", "replace")[:256] for v in data[:-1].split(b"\0")][:64]

    def parent(path):
        return path.rsplit("/", 1)[0] or "/"

    handles = {}
    for path, p in nodes.items():
        try:
            a, b = single(p, "phandle"), single(p, "linux,phandle")
            if a is not None and b is not None and a != b:
                raise ValueError("conflicting phandle")
            h = a if a is not None else b
            if h is not None:
                if h in (0, 0xFFFFFFFF) or h in handles:
                    raise ValueError("duplicate or reserved phandle")
                handles[h] = path
        except ValueError as e:
            errors.append({"path": path, "property": "phandle", "reason": str(e)})
    if errors:
        # Ambiguous phandle namespace cannot establish trustworthy references.
        handles = {}

    def resolve(h):
        if h not in handles:
            raise ValueError("unknown controller phandle")
        return handles[h]

    def count(path, k):
        n = single(nodes[path], k)
        if n is None or not 1 <= n <= 16:
            raise ValueError("controller cell count unavailable or unsupported")
        return n

    def controller(path):
        seen = set()
        while path not in seen:
            seen.add(path)
            p = nodes[path]
            h = single(p, "interrupt-parent")
            if h is not None:
                path = resolve(h)
            elif path == "/":
                break
            else:
                path = parent(path)
            if path not in nodes:
                break
            if "#interrupt-cells" in nodes[path]:
                return path
        raise ValueError("interrupt parent unresolved")

    def refs(data, cellname, marked, empty_gpio=False):
        v = cells(data)
        out = []
        i = 0
        while i < len(v):
            h = v[i]
            i += 1
            if empty_gpio and h == 0:
                out.append({"status": "empty_gpio_specifier"})
                continue
            path = resolve(h)
            n = count(path, cellname)
            if i + n > len(v):
                raise ValueError("truncated controller specifier")
            out.append(
                {
                    "controller_path": path,
                    "cells": v[i : i + n],
                    "controller_declared": marked in nodes[path],
                    "nexus_translation_required": "interrupt-map" in nodes[path],
                    "physical_mapping_proven": False,
                }
            )
            i += n
        return out

    rows = []
    for path, p in sorted(nodes.items()):
        row = {
            "path": path,
            "parent": parent(path) if path != "/" else None,
            "compatible": [],
            "status": "okay",
            "reg": [],
            "interrupts": [],
            "gpio_refs": {},
            "interrupt_controller": "interrupt-controller" in p,
            "gpio_controller": "gpio-controller" in p,
            "interrupt_nexus": "interrupt-map" in p,
            "address_translation_proven": False,
        }

        def capture(k, fn):
            try:
                fn()
            except (ValueError, KeyError) as e:
                errors.append({"path": path, "property": k, "reason": str(e)})

        for prop in ("model", "compatible", "device_type", "status"):
            if prop in p:
                capture(
                    prop,
                    lambda prop=prop: row.update(
                        {prop: strings(p[prop]) if prop == "compatible" else strings(p[prop])[0]}
                    ),
                )
        if path != "/" and "reg" in p:

            def reg():
                par = nodes[parent(path)]
                a = single(par, "#address-cells", 2)
                s = single(par, "#size-cells", 1)
                if not (0 <= a <= 4 and 0 <= s <= 4 and a + s):
                    raise ValueError("unsupported reg width")
                v = cells(p["reg"])
                if len(v) % (a + s):
                    raise ValueError("truncated reg tuple")
                row["reg"] = [
                    {"address_cells": v[i : i + a], "size_cells": v[i + a : i + a + s]}
                    for i in range(0, len(v), a + s)
                ]

            capture("reg", reg)
        if "interrupts-extended" in p:
            capture(
                "interrupts-extended",
                lambda: row.update(
                    interrupts=refs(
                        p["interrupts-extended"], "#interrupt-cells", "interrupt-controller"
                    )
                ),
            )
        elif "interrupts" in p:

            def irq():
                target = controller(path)
                n = count(target, "#interrupt-cells")
                v = cells(p["interrupts"])
                if len(v) % n:
                    raise ValueError("truncated interrupt specifier")
                row["interrupts"] = [
                    {
                        "controller_path": target,
                        "cells": v[i : i + n],
                        "controller_declared": "interrupt-controller" in nodes[target],
                        "nexus_translation_required": "interrupt-map" in nodes[target],
                        "physical_mapping_proven": False,
                    }
                    for i in range(0, len(v), n)
                ]

            capture("interrupts", irq)
        for k in p:
            if k == "gpios" or k.endswith("-gpios"):
                capture(
                    k,
                    lambda k=k: row["gpio_refs"].update(
                        {k: refs(p[k], "#gpio-cells", "gpio-controller", True)}
                    ),
                )
        rows.append(row)
    return {
        "status": "partial" if errors else "observed",
        "nodes": rows,
        "errors": errors,
        "scope": "firmware-declared Devicetree topology and controller-relative specifiers; no interrupt-map or physical address translation asserted",
        "physical_interrupt_mapping_proven": False,
        "private_properties_excluded": True,
    }


def linux_devicetree(sys: Path) -> dict:
    # Linux documents /proc/device-tree as the stable ABI link.
    root = Path("/proc/device-tree") if sys == Path("/sys") else sys / "firmware/devicetree/base"
    if not root.is_dir():
        return {
            "status": "unavailable",
            "nodes": [],
            "reason": "active Devicetree interface absent",
        }
    base = root.resolve()
    nodes = {}
    total = 0
    count = 0
    import os

    for folder, dirs, files in os.walk(base, followlinks=False):
        d = Path(folder)
        path = "/" + d.relative_to(base).as_posix() if d != base else "/"
        if not _dt_admit(path):
            dirs[:] = []
            continue
        dirs[:] = sorted(x for x in dirs if _dt_node_name(x) and not (d / x).is_symlink())
        count += 1
        if count > _DT_NODES or path.count("/") > 64:
            raise ValueError("active tree node bound")
        props = {}
        for name in sorted(files):
            if name not in _DT_PROPS and not name.endswith("-gpios"):
                continue
            f = d / name
            if f.is_symlink() or not f.is_file():
                raise ValueError("unexpected DT property interface")
            b = read_bytes(f, _DT_PROP_MAX)
            total += len(b)
            if total > _DT_LIMIT:
                raise ValueError("active tree property bound")
            props[name] = b
        nodes[path] = props
    result = summarize_devicetree(nodes)
    result["source"] = "Linux /proc/device-tree active firmware description"
    return result


def parse_madt(raw: bytes) -> dict:
    """Decode bounded, checksummed ACPI MADT x86 topology declarations.

    Source overrides do not establish active OS mappings or board wiring.
    Unsupported controller types are retained as record counts.
    """
    from .host_hardware import acpi_table

    table = acpi_table(raw)
    if table["signature"] != "APIC" or len(raw) < 44:
        raise ValueError("invalid MADT")
    address, flags = struct.unpack_from("<II", raw, 36)
    controllers = []
    processors = []
    overrides = []
    unknown = {}
    pos = 44
    count = 0
    local_override = None
    while pos < len(raw):
        if pos + 2 > len(raw) or count >= 4096:
            raise ValueError("MADT record bound")
        typ, size = struct.unpack_from("<BB", raw, pos)
        if size < 2 or pos + size > len(raw):
            raise ValueError("invalid MADT record length")
        v = raw[pos : pos + size]
        if typ == 0:
            if size != 8:
                raise ValueError("invalid LAPIC record")
            uid, apic, enabled = struct.unpack_from("<BBI", v, 2)
            processors.append({"kind": "local_apic", "uid": uid, "apic_id": apic, "flags": enabled})
        elif typ == 1:
            if size != 12:
                raise ValueError("invalid I/O APIC record")
            ident, base, gsi = struct.unpack_from("<BxII", v, 2)
            controllers.append(
                {"kind": "io_apic", "id": ident, "address": base, "gsi_base": gsi, "gsi_end": None}
            )
        elif typ == 2:
            if size != 10:
                raise ValueError("invalid source override")
            bus, irq, gsi, f = struct.unpack_from("<BBIH", v, 2)
            if bus != 0 or f & ~15 or f & 3 == 2 or (f >> 2) & 3 == 2:
                raise ValueError("reserved interrupt override encoding")
            overrides.append(
                {
                    "bus": "ISA",
                    "source_irq": irq,
                    "global_system_interrupt": gsi,
                    "polarity_code": f & 3,
                    "trigger_code": (f >> 2) & 3,
                }
            )
        elif typ == 5:
            if size != 12 or local_override is not None:
                raise ValueError("invalid LAPIC address override")
            local_override = struct.unpack_from("<Q", v, 4)[0]
        elif typ == 9:
            if size != 16:
                raise ValueError("invalid x2APIC record")
            apic, enabled, uid = struct.unpack_from("<III", v, 4)
            processors.append(
                {"kind": "local_x2apic", "uid": uid, "apic_id": apic, "flags": enabled}
            )
        else:
            unknown[str(typ)] = unknown.get(str(typ), 0) + 1
        pos += size
        count += 1
    for rows, keys in (
        (controllers, ("id",)),
        (controllers, ("gsi_base",)),
        (overrides, ("bus", "source_irq")),
    ):
        if len({tuple(x[k] for k in keys) for x in rows}) != len(rows):
            raise ValueError("ambiguous MADT identity")
    return {
        "table": table,
        "local_apic_address": local_override if local_override is not None else address,
        "flags": flags,
        "processors": processors,
        "controllers": controllers,
        "source_overrides": overrides,
        "other_record_types": unknown,
        "record_count": count,
        "status": "partial" if unknown else "observed",
        "physical_pin_routing_proven": False,
        "scope": "firmware-declared controller topology; controller GSI range end and active OS routes not inferred",
    }


def linux_madt(sys: Path, allow_privileged: bool = False) -> dict:
    from .host_detail import linux_firmware_bytes

    return parse_madt(linux_firmware_bytes(sys / "firmware/acpi/tables/APIC", allow_privileged))


def windows_madt() -> dict:
    import ctypes as ct
    from ctypes import wintypes as wt

    api = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800).GetSystemFirmwareTable
    api.argtypes = [wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD]
    api.restype = wt.UINT
    provider = int.from_bytes(b"ACPI", "big")
    tid = int.from_bytes(b"APIC", "little")
    n = api(provider, tid, None, 0)
    if not 44 <= n <= 4 * 1024 * 1024:
        raise ValueError("MADT unavailable")
    b = ct.create_string_buffer(n)
    if api(provider, tid, b, n) != n:
        raise ValueError("MADT size changed")
    return parse_madt(b.raw)
