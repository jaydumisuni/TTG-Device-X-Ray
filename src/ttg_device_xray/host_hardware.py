"""Native, read-only PC hardware observations. No product runtime dependency."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
from typing import Any

from .command import CommandRunner, Runner

MAX_TABLE = 4 * 1024 * 1024
MAX_TABLES = 128
MAX_ROWS = 512
SECTIONS = (
    "cpu",
    "board_bios",
    "memory",
    "pci_pnp",
    "storage",
    "display",
    "battery",
    "thermal",
    "sleep",
    "uefi",
    "acpi",
    "resources",
    "drivers",
)


def observed(source: str, data: Any, status: str = "observed", **extra: Any) -> dict:
    return {"source": source, "status": status, "data": data, **extra}


def unavailable(source: str, reason: str) -> dict:
    return observed(source, None, "unavailable", reason=reason)


def digest(value: bytes) -> str:
    return sha256(value).hexdigest()


def acpi_table(raw: bytes) -> dict:
    if len(raw) < 36 or len(raw) > MAX_TABLE:
        raise ValueError("ACPI length outside bounds")
    signature, length = struct.unpack_from("<4sI", raw)
    if not re.fullmatch(rb"[A-Z0-9_]{4}", signature):
        raise ValueError("invalid ACPI signature")
    if signature == b"MSDM":
        raise ValueError("licensing table excluded")
    if length != len(raw) or sum(raw) % 256 != 0:
        raise ValueError("ACPI header length or checksum mismatch")
    return {
        "signature": signature.decode("ascii"),
        "length": length,
        "revision": raw[8],
        "oem_id": raw[10:16].decode("ascii", "replace").strip(),
        "oem_table_id": raw[16:24].decode("ascii", "replace").strip("\x00 "),
        "sha256": digest(raw),
    }


def archive_table(raw: bytes, directory: Path | None, slot: str) -> dict:
    """Export only validated definition tables into an explicit new archive."""
    item = acpi_table(raw)
    if item["signature"] not in {"DSDT", "SSDT"}:
        raise ValueError("not an ACPI definition table")
    if directory is not None:
        safe_slot = re.sub(r"[^A-Za-z0-9_-]", "_", slot)[:40]
        name = f"{safe_slot}-{item['sha256']}.aml"
        with (directory / name).open("xb") as stream:
            stream.write(raw)
        item["archive_file"] = name
    return item


def acpi_summary(
    entries: list[dict], expected: dict[str, int] | None, errors: list[str], source: str
) -> dict:
    actual = Counter(x["signature"] for x in entries)
    counts_match = expected is not None and all(
        actual.get(k, 0) == expected.get(k, 0) for k in ("DSDT", "SSDT")
    )
    complete = counts_match and not errors and actual["DSDT"] == 1
    return observed(
        source,
        {
            "tables": entries,
            "counts": dict(actual),
            "expected_definition_counts": expected,
            "definition_table_counts_match": counts_match,
            "definition_tables_complete": complete,
            "errors": errors,
            "licensing_tables_excluded": True,
            "namespace_disassembled": False,
        },
        "observed" if complete else "partial",
    )


def windows_acpi(archive: Path | None = None) -> dict:
    import ctypes
    import winreg

    source = "Windows firmware API + HKLM HARDWARE ACPI definition table registry"
    entries: list[dict] = []
    errors: list[str] = []
    expected = None
    try:
        api = ctypes.windll.kernel32
        provider = int.from_bytes(b"ACPI", "big")
        n = api.EnumSystemFirmwareTables(provider, None, 0)
        if n <= 0 or n > MAX_TABLES * 4 or n % 4:
            raise ValueError("firmware enumeration outside bounds")
        buf = ctypes.create_string_buffer(n)
        if api.EnumSystemFirmwareTables(provider, buf, n) != n:
            raise ValueError("firmware enumeration changed")
        ids = Counter(buf.raw[i : i + 4] for i in range(0, n, 4))
        expected = {"DSDT": 1, "SSDT": ids[b"SSDT"]}
        tid = int.from_bytes(b"DSDT", "little")
        size = api.GetSystemFirmwareTable(provider, tid, None, 0)
        if not 36 <= size <= MAX_TABLE:
            raise ValueError("DSDT API unavailable or outside bounds")
        buf = ctypes.create_string_buffer(size)
        if api.GetSystemFirmwareTable(provider, tid, buf, size) != size:
            raise ValueError("DSDT changed")
        direct_raw = buf.raw
        direct = acpi_table(direct_raw)
        if direct["signature"] != "DSDT":
            raise ValueError("unexpected DSDT signature")
    except (OSError, ValueError, AttributeError) as exc:
        errors.append(type(exc).__name__ + ": firmware API incomplete")
        direct = None
    root = r"HARDWARE\ACPI"
    visits = 0

    def walk(path: str, slot: str, depth: int) -> None:
        nonlocal visits
        visits += 1
        if depth > 8 or visits > 1024 or len(entries) >= MAX_TABLES:
            errors.append("registry traversal bound")
            return
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                subkeys, values, _ = winreg.QueryInfoKey(key)
                if subkeys > MAX_TABLES or values > MAX_TABLES:
                    errors.append("registry key exceeds bound")
                    return
                for i in range(values):
                    _, raw, typ = winreg.EnumValue(key, i)
                    if typ != winreg.REG_BINARY or not isinstance(raw, bytes):
                        continue
                    if raw[:4] not in (b"DSDT", b"SSDT"):
                        continue
                    try:
                        if len(entries) >= MAX_TABLES:
                            raise ValueError("table count limit")
                        item = archive_table(raw, archive, slot)
                        entries.append(dict(item, registry_slot=slot))
                    except (OSError, ValueError) as exc:
                        errors.append(
                            type(exc).__name__ + ": definition table rejected or export failed"
                        )
                for i in range(subkeys):
                    walk(path + "\\" + winreg.EnumKey(key, i), slot, depth + 1)
        except OSError:
            errors.append("registry table inaccessible: " + slot)

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as key:
            n = winreg.QueryInfoKey(key)[0]
            if n > MAX_TABLES:
                raise ValueError("registry root outside bounds")
            for i in range(n):
                slot = winreg.EnumKey(key, i)
                if slot == "DSDT" or re.fullmatch(r"SSD[0-9A-Z]", slot):
                    walk(root + "\\" + slot, slot, 0)
    except (OSError, ValueError):
        errors.append("registry unavailable")
    if direct is not None:
        matched = [x for x in entries if x["signature"] == "DSDT"]
        if not matched:
            try:
                entries.append(
                    dict(archive_table(direct_raw, archive, "API-DSDT"), registry_slot=None)
                )
            except (OSError, ValueError):
                errors.append("DSDT export failed")
            errors.append("DSDT recovered only from API")
        elif len(matched) != 1 or matched[0]["sha256"] != direct["sha256"]:
            errors.append("DSDT registry/API disagreement")
    return acpi_summary(entries, expected, errors, source)


WINDOWS_PROBES = {
    "cpu": "Get-CimInstance Win32_Processor | Select-Object Name,Manufacturer,Architecture,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed",
    "board_bios": "@{Board=@(Get-CimInstance Win32_BaseBoard | Select Manufacturer,Product,Version); BIOS=@(Get-CimInstance Win32_BIOS | Select Manufacturer,SMBIOSBIOSVersion,ReleaseDate); System=@(Get-CimInstance Win32_ComputerSystem | Select Manufacturer,Model,SystemType,TotalPhysicalMemory)}",
    "memory": "@{Modules=@(Get-CimInstance Win32_PhysicalMemory | Select BankLabel,DeviceLocator,Manufacturer,PartNumber,Capacity,Speed,ConfiguredClockSpeed,SMBIOSMemoryType,FormFactor,ConfiguredVoltage); Arrays=@(Get-CimInstance Win32_PhysicalMemoryArray | Select MemoryDevices,MaxCapacity,MaxCapacityEx)}",
    "storage": "@{Disks=@(Get-Disk | Select Number,FriendlyName,BusType,Size,PartitionStyle,IsBoot,IsSystem,HealthStatus);Partitions=@(Get-Partition | Select DiskNumber,PartitionNumber,DriveLetter,Offset,Size,GptType,IsBoot,IsSystem);Volumes=@(Get-Volume | Select DriveLetter,FileSystem,Size,SizeRemaining,HealthStatus)}",
    "display": "@{Adapters=@(Get-CimInstance Win32_VideoController | Select Name,AdapterCompatibility,VideoProcessor,DriverVersion,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate,Status);Monitors=@(Get-CimInstance -Namespace root/wmi WmiMonitorID | ForEach-Object {@{Manufacturer=-join ($_.ManufacturerName|Where-Object {$_}|ForEach-Object {[char]$_});Product=-join ($_.ProductCodeID|Where-Object {$_}|ForEach-Object {[char]$_});Active=$_.Active}})}",
    "battery": "@{Battery=@(Get-CimInstance Win32_Battery | Select Name,EstimatedChargeRemaining,BatteryStatus,DesignVoltage); Capacity=@(Get-CimInstance -Namespace root/wmi BatteryFullChargedCapacity | Select FullChargedCapacity); Status=@(Get-CimInstance -Namespace root/wmi BatteryStatus | Select PowerOnline,Charging,Discharging,DischargeRate,ChargeRate,RemainingCapacity,Voltage)}",
    "thermal": "Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature | Select CurrentTemperature,CriticalTripPoint,PassiveTripPoint",
    "resources": r"""
$sha=[Security.Cryptography.SHA256]::Create()
function Token([string]$v){if(!$v){return $null};[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($v.ToUpperInvariant()))).Replace('-','').ToLowerInvariant()}
$all=@(Get-CimInstance Win32_PnPAllocatedResource)
$rows=@(foreach($a in ($all|Select-Object -First 4096)){
 $r=$a.Antecedent
 [pscustomobject]@{device_id=(Token $a.Dependent.DeviceID);kind=$r.CimClass.CimClassName;irq=$r.IRQNumber;start=$r.StartingAddress;dma=$r.DMAChannel}
})
@{reported_count=$all.Count;truncated=($all.Count -gt 4096);allocations=$rows;irq=@(Get-CimInstance Win32_IRQResource | Select IRQNumber,Shareable,TriggerLevel,TriggerType,Vector);ports=@(Get-CimInstance Win32_PortResource | Select StartingAddress,EndingAddress);memory=@(Get-CimInstance Win32_DeviceMemoryAddress | Select StartingAddress,EndingAddress);scope='OS allocated resources, not firmware _CRS or GPIO pin routing'}
$sha.Dispose()
""",
    "drivers": r"""
$sha=[Security.Cryptography.SHA256]::Create()
function Token([string]$v){if(!$v){return $null};[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($v.ToUpperInvariant()))).Replace('-','').ToLowerInvariant()}
$all=@(Get-CimInstance Win32_PnPSignedDriver)
$bindings=@(foreach($a in ($all|Select-Object -First 1024)){
 [pscustomobject]@{device_id=(Token $a.DeviceID);name=$a.DeviceName;provider=$a.DriverProviderName;version=$a.DriverVersion;inf=$a.InfName;signed=$a.IsSigned;driver_name=$a.DriverName}
})
$services=@(Get-CimInstance Win32_SystemDriver | Select Name,State,Started,StartMode,Status)
@{reported_count=$all.Count;truncated=($all.Count -gt 1024);bindings=$bindings;services=$services;scope='Windows signed-driver inventory and service state; not proof of functional driver behavior'}
$sha.Dispose()
""",
    "sleep": "& powercfg.exe /a; if($LASTEXITCODE -ne 0){throw 'powercfg failed'}",
    "uefi": "& bcdedit.exe /enum firmware; if($LASTEXITCODE -ne 0){throw 'firmware boot enumeration failed'}",
}


def windows_pnp() -> dict:
    """Enumerate present devnodes with the local Windows Configuration Manager."""
    import ctypes as ct
    from ctypes import wintypes as wt
    from uuid import UUID

    source = "Windows Configuration Manager present-device tree"
    ulong = wt.ULONG
    pu = ct.POINTER(ulong)

    class PropertyKey(ct.Structure):
        _fields_ = [("fmtid", ct.c_ubyte * 16), ("pid", ulong)]

    def key(guid: str, pid: int) -> PropertyKey:
        return PropertyKey((ct.c_ubyte * 16).from_buffer_copy(UUID(guid).bytes_le), pid)

    try:
        dll = ct.WinDLL("cfgmgr32.dll", use_last_error=True, winmode=0x800)
        functions = {
            "CM_Get_Device_ID_List_SizeW": [pu, wt.LPCWSTR, ulong],
            "CM_Get_Device_ID_ListW": [wt.LPCWSTR, wt.LPWSTR, ulong, ulong],
            "CM_Locate_DevNodeW": [pu, wt.LPCWSTR, ulong],
            "CM_Get_DevNode_PropertyW": [
                ulong,
                ct.POINTER(PropertyKey),
                pu,
                ct.POINTER(ct.c_ubyte),
                pu,
                ulong,
            ],
            "CM_Get_Parent": [pu, ulong, ulong],
            "CM_Get_Device_IDW": [ulong, wt.LPWSTR, ulong, ulong],
            "CM_Get_DevNode_Status": [pu, pu, ulong, ulong],
        }
        for name, args in functions.items():
            fn = getattr(dll, name)
            fn.argtypes, fn.restype = args, ulong
    except (OSError, AttributeError):
        return unavailable(source, "native Configuration Manager unavailable")

    def enumerate_present() -> list[str]:
        # CM_GETIDLIST_FILTER_PRESENT; retry on device-list size races.
        for _ in range(3):
            size = ulong()
            rc = dll.CM_Get_Device_ID_List_SizeW(ct.byref(size), None, 0x100)
            if rc or not 2 <= size.value <= 1024 * 1024:
                raise ValueError("present device list size unavailable or outside bound")
            buf = ct.create_unicode_buffer(size.value)
            rc = dll.CM_Get_Device_ID_ListW(None, buf, size.value, 0x100)
            if rc == 0:
                return sorted(set(x for x in buf[:].split("\x00") if x))
            if rc != 0x1A:  # CR_BUFFER_SMALL
                break
        raise ValueError("present device list changed or unavailable")

    guid = "a45c254e-df1c-4efd-8020-67d146a850e0"
    props = {
        "description": key(guid, 2),
        "hardware_ids": key(guid, 3),
        "compatible_ids": key(guid, 4),
        "service": key(guid, 6),
        "class": key(guid, 9),
        "manufacturer": key(guid, 13),
        "name": key(guid, 14),
        "location_paths": key(guid, 37),
        "driver_version": key("a8b865dd-2e3d-4094-ad97-e593a70c75d6", 3),
    }
    buffer = (ct.c_ubyte * 65536)()

    def get_property(node: int, prop: PropertyKey) -> tuple[Any, int]:
        size = ulong(len(buffer))
        kind = ulong()
        rc = dll.CM_Get_DevNode_PropertyW(
            node, ct.byref(prop), ct.byref(kind), buffer, ct.byref(size), 0
        )
        if rc:
            return None, int(rc)
        if size.value > len(buffer) or size.value % 2 or kind.value not in (0x12, 0x2012):
            return None, -1
        try:
            value = bytes(buffer[: size.value]).decode("utf-16-le", "strict").rstrip("\x00")
        except UnicodeError:
            return None, -1
        return (
            value.split("\x00")
            if kind.value == 0x2012 and value
            else []
            if kind.value == 0x2012
            else value
        ), 0

    def token(instance: str) -> str:
        return digest(instance.upper().encode("utf-8"))

    try:
        instances = enumerate_present()
    except ValueError as exc:
        return unavailable(source, str(exc))
    devices = []
    failures = []
    for instance in instances[:MAX_ROWS]:
        node = ulong()
        rc = dll.CM_Locate_DevNodeW(ct.byref(node), instance, 0)
        if rc:
            failures.append({"id": token(instance), "locate_code": int(rc)})
            continue
        row = {"id": token(instance), "bus": instance.split("\\", 1)[0]}
        errors = {}
        for name, prop in props.items():
            row[name], rc = get_property(node.value, prop)
            if rc:
                errors[name] = rc
        row["name"] = row["name"] or row["description"]
        row["property_errors"] = errors
        row["property_count"] = len(props) - len(errors)
        # Read the optional binary CM_POWER_DATA property separately.
        from .host_live import parse_cm_power_data

        power_key = key(guid, 32)
        size, kind = ulong(len(buffer)), ulong()
        power_rc = dll.CM_Get_DevNode_PropertyW(
            node.value, ct.byref(power_key), ct.byref(kind), buffer, ct.byref(size), 0
        )
        row["power_data"] = None
        row["power_data_result_code"] = int(power_rc)
        if not power_rc and kind.value == 0x1003 and size.value <= len(buffer):
            try:
                row["power_data"] = parse_cm_power_data(bytes(buffer[: size.value]))
            except ValueError:
                row["power_data_result_code"] = -1
        parent = ulong()
        rc = dll.CM_Get_Parent(ct.byref(parent), node.value, 0)
        parent_buf = ct.create_unicode_buffer(4096)
        if rc == 0:
            rc = dll.CM_Get_Device_IDW(parent.value, parent_buf, len(parent_buf), 0)
        row["parent"] = token(parent_buf.value) if rc == 0 else None
        row["parent_result_code"] = int(rc)
        state, problem = ulong(), ulong()
        rc = dll.CM_Get_DevNode_Status(ct.byref(state), ct.byref(problem), node.value, 0)
        row["status_flags"] = int(state.value) if rc == 0 else None
        row["problem_code"] = int(problem.value) if rc == 0 else None
        row["status_result_code"] = int(rc)
        devices.append(row)
    try:
        changed = instances != enumerate_present()
    except ValueError:
        changed = True
    truncated = len(instances) > MAX_ROWS
    # Missing optional properties are recorded individually, not a failure to
    # enumerate the device. Report incomplete core identity or stale topology.
    missing_core = [
        x["id"] for x in devices if not x["hardware_ids"] or x["status_result_code"] != 0
    ]
    return observed(
        source,
        [
            {
                "reported_count": len(instances),
                "truncated": truncated,
                "changed_during_scan": changed,
                "locate_failures": failures,
                "missing_core_properties": missing_core,
                "devices": devices,
            }
        ],
        "partial" if truncated or changed or failures or missing_core else "observed",
    )


def windows_probe(name: str, runner: Runner) -> dict:
    source = "Windows native CIM/PnP: " + name
    script = WINDOWS_PROBES[name]
    # A fixed local command per section; no caller-supplied script or network.
    command = (
        "$ErrorActionPreference='Stop'; "
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
        "$r=@(& {" + script + "}); ConvertTo-Json -InputObject $r -Depth 7 -Compress"
    )
    result = runner.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        timeout=25 if name == "drivers" else 12,
    )
    if result.return_code != 0 or result.timed_out:
        return unavailable(source, "timeout" if result.timed_out else "native query failed")
    if len(result.stdout) > 8 * 1024 * 1024:
        return unavailable(source, "output bound exceeded")
    try:
        data = json.loads(result.stdout)
    except (ValueError, TypeError):
        return unavailable(source, "invalid native output")
    if not isinstance(data, list):
        return unavailable(source, "unexpected native output")
    status = "observed" if data else "empty_observation"
    if (
        name in {"drivers", "resources"}
        and data
        and isinstance(data[0], dict)
        and data[0].get("truncated")
    ):
        status = "partial"
    return observed(source, data, status, raw_stdout_sha256=digest(result.stdout.encode()))


def read_text(path: Path, limit: int = 65536) -> str | None:
    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            return None
        return data.decode("utf-8", "replace").strip()
    except OSError:
        return None


def attributes(path: Path, names: tuple[str, ...]) -> dict:
    return {name: read_text(path / name) for name in names}


def sys_entries(path: Path, names: tuple[str, ...], pattern: str = "*") -> dict:
    try:
        rows = sorted(path.glob(pattern))
        if not path.is_dir():
            return unavailable(str(path), "sysfs interface unavailable")
        data = [{"key": row.name, **attributes(row, names)} for row in rows[:MAX_ROWS]]
        status = (
            "partial"
            if len(rows) > MAX_ROWS or any(all(row[k] is None for k in names) for row in data)
            else "observed"
            if data
            else "empty_observation"
        )
        return observed(str(path), data, status, truncated=len(rows) > MAX_ROWS)
    except OSError:
        return unavailable(str(path), "sysfs enumeration failed")


def linux_acpi(sys: Path, archive: Path | None = None, allow_privileged: bool = False) -> dict:
    from .host_detail import linux_firmware_bytes

    root = sys / "firmware/acpi/tables"
    entries: list[dict] = []
    errors: list[str] = []
    if not root.is_dir():
        return unavailable(str(root), "ACPI interface unavailable")
    try:
        # Definition tables only; dynamic tables are explicitly distinguished.
        files = [
            p
            for d in (root, root / "dynamic")
            if d.is_dir()
            for p in d.iterdir()
            if re.fullmatch(r"DSDT|SSDT[0-9]*", p.name)
        ]
        if len(files) > MAX_TABLES:
            errors.append("table count bound")
        for file in sorted(files)[:MAX_TABLES]:
            try:
                raw = linux_firmware_bytes(file, allow_privileged)
                item = archive_table(raw, archive, str(file.relative_to(root)))
                entries.append(dict(item, table_path=str(file.relative_to(root))))
            except (OSError, ValueError, subprocess.TimeoutExpired):
                errors.append("inaccessible or invalid: " + str(file.relative_to(root)))
        expected = {
            "DSDT": sum(x.name == "DSDT" for x in files),
            "SSDT": sum(x.name.startswith("SSDT") for x in files),
        }
        # sysfs enumeration is only the visible OS set, not independent firmware completeness.
        report = acpi_summary(entries, expected, errors, str(root))
        report["data"]["definition_tables_complete"] = False
        report["data"]["completeness_scope"] = "visible sysfs entries only"
        if report["status"] == "observed":
            report["status"] = "partial"
        return report
    except OSError:
        return unavailable(str(root), "ACPI enumeration denied")


def linux_sections(
    runner: Runner,
    sys: Path = Path("/sys"),
    proc: Path = Path("/proc"),
    archive: Path | None = None,
    allow_privileged: bool = False,
    include_acpi: bool = True,
) -> dict:
    dmi = sys / "class/dmi/id"
    cpu = read_text(proc / "cpuinfo", 1024 * 1024)
    rows = []
    if cpu:
        for block in cpu.split("\n\n")[:MAX_ROWS]:
            pairs = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            rows.append(
                {
                    k.strip(): v.strip()
                    for k, v in pairs.items()
                    if k.strip()
                    in {
                        "processor",
                        "vendor_id",
                        "model name",
                        "cpu family",
                        "model",
                        "stepping",
                        "physical id",
                        "core id",
                        "cpu cores",
                        "siblings",
                        "CPU implementer",
                        "CPU part",
                        "Hardware",
                    }
                }
            )
    pci = sys_entries(
        sys / "bus/pci/devices",
        (
            "vendor",
            "device",
            "subsystem_vendor",
            "subsystem_device",
            "class",
            "revision",
            "irq",
            "numa_node",
            "current_link_speed",
            "current_link_width",
            "power/runtime_status",
        ),
    )
    for row in pci.get("data") or []:
        path = sys / "bus/pci/devices" / row["key"]
        for name in ("driver", "iommu_group"):
            row[name] = (
                Path(os.path.realpath(path / name)).name if (path / name).is_symlink() else None
            )
        row["topology_path"] = (
            str(path.resolve().relative_to(sys.resolve()))
            if path.resolve().is_relative_to(sys.resolve())
            else None
        )
    board = attributes(
        dmi,
        (
            "board_vendor",
            "board_name",
            "board_version",
            "bios_vendor",
            "bios_version",
            "bios_date",
            "sys_vendor",
            "product_name",
        ),
    )
    result = {
        "cpu": observed(
            str(proc / "cpuinfo"),
            {"architecture": platform.machine(), "logical": rows, "logical_count": len(rows)},
            "partial" if not rows or len(rows) >= MAX_ROWS else "observed",
        ),
        "board_bios": observed(str(dmi), board, "observed" if all(board.values()) else "partial"),
        "memory": observed(
            str(proc / "meminfo"),
            {"meminfo": read_text(proc / "meminfo"), "module_spd": None},
            "partial",
            reason="module details not collected",
        ),
        "pci_pnp": pci,
        "display": sys_entries(sys / "class/drm", ("status", "enabled", "modes"), "card*-*"),
        "battery": sys_entries(
            sys / "class/power_supply",
            (
                "type",
                "status",
                "capacity",
                "energy_full",
                "energy_full_design",
                "energy_now",
                "power_now",
                "voltage_now",
                "online",
            ),
        ),
        "thermal": sys_entries(sys / "class/thermal", ("type", "temp"), "thermal_zone*"),
        "sleep": observed(
            str(sys / "power"), attributes(sys / "power", ("state", "mem_sleep")), "partial"
        ),
        "uefi": observed(
            str(sys / "firmware/efi"),
            {"efi_sysfs_present": (sys / "firmware/efi").is_dir(), "boot_entries": None},
            "partial",
        ),
    }
    if include_acpi:
        result["acpi"] = linux_acpi(sys, archive, allow_privileged)
    command = [
        "lsblk",
        "--json",
        "--bytes",
        "--output",
        "NAME,KNAME,TYPE,SIZE,FSTYPE,PTTYPE,PARTTYPE,PKNAME,MODEL,TRAN",
    ]
    scan = runner.run(command, timeout=12)
    try:
        if scan.return_code or scan.timed_out or len(scan.stdout) > 4 * 1024 * 1024:
            raise ValueError("lsblk unavailable")
        data = json.loads(scan.stdout)
        result["storage"] = observed(
            "Linux lsblk",
            data,
            "partial",
            reason="filesystem and partition types depend on OS visibility",
        )
    except (ValueError, TypeError):
        result["storage"] = unavailable("Linux lsblk", "native query failed")
    return result


def scan_host(
    runner: Runner | None = None,
    system: str | None = None,
    archive: Path | None = None,
    allow_privileged: bool = False,
) -> dict:
    runner = runner or CommandRunner()
    system = system or platform.system()
    if allow_privileged and system != "Linux":
        raise ValueError("explicit privileged firmware reads are Linux only")
    if archive is not None:
        archive.mkdir(exist_ok=False)
    start = datetime.now(timezone.utc).isoformat()
    if system == "Windows":
        sections = {name: windows_probe(name, runner) for name in WINDOWS_PROBES}
        sections["pci_pnp"] = windows_pnp()
        sections["acpi"] = windows_acpi(archive)
    elif system == "Linux":
        sections = linux_sections(runner, archive=archive, allow_privileged=allow_privileged)
    elif system == "Darwin":
        from .host_darwin import collect

        sections = collect(runner)
    else:
        sections = {
            name: unavailable(system, "native host adapter not implemented") for name in SECTIONS
        }
    from .host_detail import capture
    from .host_evidence import (
        source_generation,
        instance_identity,
        reconcile,
        runtime_observation,
        hardware_frontier,
    )
    from .host_live import normalize_telemetry

    detail = capture(system, allow_privileged=allow_privileged)
    body = {
        "detail": detail,
        "runtime_observation": runtime_observation(system),
        "hardware_frontier": hardware_frontier(system, sections, detail),
        "normalized_telemetry": normalize_telemetry(system, sections, detail),
        "source_generation": source_generation(),
        "os_instance_sha256": instance_identity(system),
        "consistency": reconcile(system, sections, detail),
        "privileged_firmware_reads_requested": allow_privileged,
        "schema": "ttg.xray.host-hardware.v1",
        "system": system,
        "started_at": start,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "host_read_only": True,
        "write_allowed": False,
        "signed": False,
        "scope": "OS-visible host hardware observations, not physical completeness",
        "physical_completeness_claimed": False,
        "sections": sections,
        "platform_adapter_qualification": "live_candidate"
        if system == platform.system() and system in {"Windows", "Linux", "Darwin"}
        else "fixture_or_unsupported",
    }
    body["evidence_sha256"] = digest(
        json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode()
    )
    return body
