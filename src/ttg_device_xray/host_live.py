"""Native display-path and power evidence, deliberately separate from hardware effects."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import re
import struct

from .host_detail import read_bytes


def interface_token(value: str) -> str | None:
    """Convert documented Windows PCI device interface path to a devnode identity."""
    match = re.fullmatch(r"\\\\\?\\(PCI#[^#]+#[^#]+)#\{[0-9A-Fa-f-]{36}\}", value, re.I)
    if not match:
        return None
    return sha256(match.group(1).replace("#", "\\").upper().encode()).hexdigest()


def windows_display_paths() -> dict:
    import ctypes as c
    from ctypes import wintypes as w

    class Luid(c.Structure):
        _fields_ = [("low", w.DWORD), ("high", w.LONG)]

    class Rational(c.Structure):
        _fields_ = [("num", w.UINT), ("den", w.UINT)]

    class Source(c.Structure):
        _fields_ = [("adapter", Luid), ("id", w.UINT), ("mode", w.UINT), ("status", w.UINT)]

    class Target(c.Structure):
        _fields_ = [
            ("adapter", Luid),
            ("id", w.UINT),
            ("mode", w.UINT),
            ("technology", w.UINT),
            ("rotation", w.UINT),
            ("scaling", w.UINT),
            ("refresh", Rational),
            ("scanline", w.UINT),
            ("available", w.BOOL),
            ("status", w.UINT),
        ]

    class PathInfo(c.Structure):
        _fields_ = [("source", Source), ("target", Target), ("flags", w.UINT)]

    # DISPLAYCONFIG_MODE_INFO: 16-byte header and 48-byte union.
    class ModeInfo(c.Structure):
        _fields_ = [("kind", w.UINT), ("id", w.UINT), ("adapter", Luid), ("data", c.c_uint64 * 6)]

    class Header(c.Structure):
        _fields_ = [("type", w.UINT), ("size", w.UINT), ("adapter", Luid), ("id", w.UINT)]

    class AdapterName(c.Structure):
        _fields_ = [("header", Header), ("path", w.WCHAR * 128)]

    class TargetName(c.Structure):
        _fields_ = [
            ("header", Header),
            ("flags", w.UINT),
            ("technology", w.UINT),
            ("manufacturer", w.WORD),
            ("product", w.WORD),
            ("connector", w.UINT),
            ("friendly", w.WCHAR * 64),
            ("path", w.WCHAR * 128),
        ]

    if (
        c.sizeof(PathInfo),
        c.sizeof(ModeInfo),
        c.sizeof(Header),
        c.sizeof(AdapterName),
        c.sizeof(TargetName),
    ) != (72, 64, 20, 276, 420):
        raise ValueError("unexpected CCD ABI layout")
    dll = c.WinDLL("user32.dll", use_last_error=True, winmode=0x800)
    sizes = dll.GetDisplayConfigBufferSizes
    sizes.argtypes = [w.UINT, c.POINTER(w.UINT), c.POINTER(w.UINT)]
    sizes.restype = w.LONG
    query = dll.QueryDisplayConfig
    query.argtypes = [
        w.UINT,
        c.POINTER(w.UINT),
        c.POINTER(PathInfo),
        c.POINTER(w.UINT),
        c.POINTER(ModeInfo),
        c.c_void_p,
    ]
    query.restype = w.LONG
    device = dll.DisplayConfigGetDeviceInfo
    device.argtypes = [c.POINTER(Header)]
    device.restype = w.LONG
    # QDC_ONLY_ACTIVE_PATHS; no state changes.
    for _ in range(3):
        n, m = w.UINT(), w.UINT()
        rc = sizes(2, c.byref(n), c.byref(m))
        if rc or n.value > 256 or m.value > 1024:
            raise ValueError("CCD sizes unavailable or outside bound: " + str(rc))
        paths = (PathInfo * max(n.value, 1))()
        modes = (ModeInfo * max(m.value, 1))()
        rc = query(2, c.byref(n), paths, c.byref(m), modes, None)
        if rc == 122:
            continue
        if rc:
            raise ValueError("CCD active-path query failed: " + str(rc))
        break
    else:
        raise ValueError("CCD topology changing")

    def adapter(luid):
        name = AdapterName()
        name.header = Header(4, c.sizeof(name), luid, 0)
        rc = device(c.byref(name.header))
        return (interface_token(name.path) if not rc else None, int(rc))

    rows = []
    for item in paths[: n.value]:
        t = item.target
        target = TargetName()
        target.header = Header(2, c.sizeof(target), t.adapter, t.id)
        rc = device(c.byref(target.header))
        source_id, source_rc = adapter(item.source.adapter)
        target_id, target_rc = adapter(t.adapter)
        # An OS active path establishes routing, not physical mux wiring or
        # electrical power status of either adapter.
        rows.append(
            {
                "source_device_id": source_id,
                "target_device_id": target_id,
                "source_adapter_query_code": source_rc,
                "target_adapter_query_code": target_rc,
                "target_name_query_code": int(rc),
                "output_technology": int(t.technology),
                "active": bool(item.flags & 1),
                "target_available": bool(t.available),
                "refresh_numerator": int(t.refresh.num),
                "refresh_denominator": int(t.refresh.den),
                "monitor_name": target.friendly if not rc else None,
                "edid_manufacturer_code": int(target.manufacturer) if not rc else None,
                "edid_product_code": int(target.product) if not rc else None,
                "target_index": int(t.id),
                "source_index": int(item.source.id),
            }
        )
    status = (
        "partial"
        if any(
            not x["target_device_id"]
            or not x["source_device_id"]
            or x["target_name_query_code"]
            or not x["target_available"]
            for x in rows
        )
        else "observed"
        if rows
        else "empty_observation"
    )
    return {
        "status": status,
        "paths": rows,
        "scope": "Windows CCD active display paths, not physical mux wiring",
        "electrical_gpu_power_proven": False,
    }


def edid_summary(raw: bytes) -> dict:
    if (
        len(raw) < 128
        or len(raw) > 32768
        or len(raw) % 128
        or raw[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00"
    ):
        raise ValueError("invalid EDID length or header")
    if len(raw) != 128 * (1 + raw[126]) or any(
        sum(raw[i : i + 128]) % 256 for i in range(0, len(raw), 128)
    ):
        raise ValueError("EDID block count or checksum mismatch")
    vendor = int.from_bytes(raw[8:10], "big")
    letters = [(vendor >> i) & 31 for i in (10, 5, 0)]
    if any(x < 1 or x > 26 for x in letters):
        raise ValueError("invalid EDID manufacturer")
    return {
        "manufacturer": "".join(chr(64 + x) for x in letters),
        "product_code": int.from_bytes(raw[10:12], "little"),
        "edid_version": f"{raw[18]}.{raw[19]}",
        "extensions": raw[126],
        "checksum_verified": True,
        "serial_excluded": True,
    }


def linux_display_paths(sys: Path) -> dict:
    root = sys / "class/drm"
    if not root.is_dir():
        return {"status": "unavailable", "paths": [], "scope": "DRM unavailable"}
    rows, errors = [], []
    entries = sorted(root.glob("card*-*"))
    for p in entries[:512]:
        m = re.fullmatch(r"(card\d+)-(.+)", p.name)
        if not m:
            continue
        try:
            status = read_bytes(p / "status", 128).decode("ascii").strip()
            adapter = (root / m.group(1) / "device").resolve(strict=True)
            if not adapter.is_relative_to(sys.resolve()):
                raise ValueError("DRM adapter outside sysfs")
            enabled = None
            try:
                enabled = read_bytes(p / "enabled", 128).decode("ascii").strip()
            except OSError:
                pass
            row = {
                "connector": p.name,
                "connector_type": m.group(2),
                "status": status,
                "enabled": enabled,
                "adapter_path": str(adapter.relative_to(sys.resolve())),
                "adapter_key": adapter.name,
                "edid": None,
            }
            if status == "connected":
                try:
                    row["edid"] = edid_summary(read_bytes(p / "edid", 32768))
                except (OSError, ValueError):
                    errors.append(p.name + ": EDID unavailable")
            rows.append(row)
        except (OSError, ValueError):
            errors.append(p.name + ": path unavailable")
    return {
        "status": "partial"
        if errors or len(entries) > 512
        else "observed"
        if rows
        else "empty_observation",
        "paths": rows,
        "errors": errors,
        "scope": "Linux DRM connector-to-device mapping, not physical mux wiring",
        "electrical_gpu_power_proven": False,
    }


def parse_cm_power_data(raw: bytes) -> dict:
    """CM_POWER_DATA is an OS-reported last-known state, not a rail measurement."""
    if len(raw) < 56:
        raise ValueError("short CM_POWER_DATA")
    values = struct.unpack_from("<14I", raw)
    if values[0] < 56 or values[0] > len(raw):
        raise ValueError("invalid CM_POWER_DATA size")
    state = {0: "unspecified", 1: "D0", 2: "D1", 3: "D2", 4: "D3"}.get(values[1])
    if state is None:
        raise ValueError("invalid device power state")
    return {
        "most_recent_state": state,
        "capabilities_flags": values[2],
        "d1_latency_us": values[3],
        "d2_latency_us": values[4],
        "d3_latency_us": values[5],
        "system_power_state_mapping_codes": list(values[6:13]),
        "deepest_system_wake_code": values[13],
        "d3hot_vs_d3cold_proven": False,
        "electrical_power_proven": False,
        "scope": "OS most recent reported device power state",
    }


def normalize_telemetry(system: str, sections: dict, detail: dict) -> dict:
    def sec(name):
        return sections.get(name, {}).get("data")

    def det(name):
        return detail.get(name, {}).get("data") or {}

    def first(data):
        return data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else {}

    def valid(value, minimum, maximum):
        return value if type(value) is int and minimum <= value <= maximum else None

    def kelvin_tenths(value):
        value = valid(value, 1731, 5731)
        return round(value / 10 - 273.15, 2) if value is not None else None

    sensors = []
    battery = []
    if system == "Windows":
        for index, x in enumerate(sec("thermal") or []):
            if not isinstance(x, dict):
                continue
            sensors.append(
                {
                    "source": "Windows ACPI thermal zone",
                    "index": index,
                    "temperature_c": kelvin_tenths(x.get("CurrentTemperature")),
                    "critical_c": kelvin_tenths(x.get("CriticalTripPoint")),
                    "passive_c": kelvin_tenths(x.get("PassiveTripPoint")),
                    "physical_sensor_identity_known": False,
                }
            )
        data = first(sec("battery"))
        for index, x in enumerate(data.get("Status", [])):
            battery.append(
                {
                    "index": index,
                    "charging": x.get("Charging"),
                    "discharging": x.get("Discharging"),
                    "power_online": x.get("PowerOnline"),
                    "remaining_mwh": valid(x.get("RemainingCapacity"), 0, 10000000),
                    "voltage_mv": valid(x.get("Voltage"), 0, 100000),
                    "charge_mw": valid(x.get("ChargeRate"), 0, 10000000),
                    "discharge_mw": valid(x.get("DischargeRate"), 0, 10000000),
                    "units_scope": "WMI battery provider reported units; per-device capacity join not inferred",
                }
            )
        native = det("system_power")
        presence = native.get("battery_present")
        ac = native.get("ac_online")
    elif system == "Linux":
        for x in det("hwmon").get("sensors", []):
            if x.get("unit") == "milli_celsius":
                v = valid(x.get("value"), -100000, 300000)
                sensors.append(
                    {
                        "source": "Linux hwmon",
                        "controller": x.get("controller"),
                        "key": x.get("key"),
                        "label": x.get("label"),
                        "temperature_c": v / 1000 if v is not None else None,
                        "physical_sensor_identity_known": False,
                    }
                )
        rows = sec("battery") or []

        def number(x, field, scale=1):
            try:
                value = int(x[field])
                return value / scale if 0 <= value <= 10**12 else None
            except (TypeError, ValueError, KeyError):
                return None

        for x in rows:
            if x.get("type") == "Battery":
                battery.append(
                    {
                        "key": x.get("key"),
                        "status": x.get("status"),
                        "charge_percent": number(x, "capacity"),
                        "remaining_mwh": number(x, "energy_now", 1000),
                        "voltage_mv": number(x, "voltage_now", 1000),
                        "power_mw": number(x, "power_now", 1000),
                        "full_mwh": number(x, "energy_full", 1000),
                    }
                )
        observed = [
            x.get("online")
            for x in rows
            if x.get("type") != "Battery" and x.get("online") in {"0", "1"}
        ]
        presence = True if battery else None
        ac = any(x == "1" for x in observed) if observed else None
    else:
        presence = ac = None
    return {
        "thermal": {
            "sensors": sensors,
            "valid_temperature_count": sum(x.get("temperature_c") is not None for x in sensors),
            "all_physical_sensors_observed": False,
        },
        "power": {
            "battery_present": presence,
            "ac_online": ac,
            "batteries": battery,
            "battery_detection_scope": "OS-visible; unknown is not physical absence",
            "electrical_rail_measurement_proven": False,
        },
        "scope": "normalized OS observations, not independently calibrated electrical telemetry",
    }


def windows_system_power() -> dict:
    import ctypes as c
    from ctypes import wintypes as w

    class Status(c.Structure):
        _fields_ = [
            ("ac", c.c_ubyte),
            ("flags", c.c_ubyte),
            ("percent", c.c_ubyte),
            ("saver", c.c_ubyte),
            ("life", w.DWORD),
            ("full", w.DWORD),
        ]

    fn = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800).GetSystemPowerStatus
    fn.argtypes = [c.POINTER(Status)]
    fn.restype = w.BOOL
    s = Status()
    if not fn(c.byref(s)):
        raise ValueError("system power status unavailable")
    return {
        "ac_online": True if s.ac == 1 else False if s.ac == 0 else None,
        "battery_present": None if s.flags == 255 else not bool(s.flags & 128),
        "charging": None if s.flags == 255 or s.flags & 128 else bool(s.flags & 8),
        "charge_percent": s.percent if s.percent <= 100 else None,
        "battery_lifetime_seconds": s.life if s.life != 0xFFFFFFFF else None,
        "battery_full_lifetime_seconds": s.full if s.full != 0xFFFFFFFF else None,
        "battery_saver": bool(s.saver) if s.saver in (0, 1) else None,
        "scope": "Windows system-reported power status; not electrical rail measurements",
    }


def linux_pci_power(sys: Path) -> dict:
    root = sys / "bus/pci/devices"
    if not root.is_dir():
        return {"status": "unavailable", "devices": []}
    rows, errors = [], []
    for p in sorted(root.iterdir())[:512]:
        try:
            cl = read_bytes(p / "class", 128).decode("ascii").strip()
            if not cl.lower().startswith("0x03"):
                continue
            row = {"device": p.name, "class": cl}
            for field in (
                "power_state",
                "power/runtime_status",
                "power/runtime_active_time",
                "power/runtime_suspended_time",
            ):
                try:
                    row[field] = read_bytes(p / field, 128).decode("ascii").strip()
                except (OSError, ValueError):
                    row[field] = None
            row["electrical_power_proven"] = False
            rows.append(row)
        except (OSError, ValueError):
            errors.append(p.name)
    return {
        "status": "partial" if errors else "observed" if rows else "empty_observation",
        "devices": rows,
        "errors": errors,
        "scope": "PCI runtime and reported D-state; not direct electrical power",
    }


def capture(system: str, sys: Path = Path("/sys")) -> dict:
    methods = (
        {"display_paths": windows_display_paths, "system_power": windows_system_power}
        if system == "Windows"
        else {
            "display_paths": lambda: linux_display_paths(sys),
            "gpu_power": lambda: linux_pci_power(sys),
        }
        if system == "Linux"
        else {}
    )
    out = {}
    for name, fn in methods.items():
        try:
            v = fn()
            out[name] = {"status": v.get("status", "observed"), "data": v}
        except (OSError, ValueError, AttributeError) as exc:
            out[name] = {"status": "unavailable", "data": None, "reason": str(exc)[:160]}
    return out
