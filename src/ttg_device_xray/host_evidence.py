"""Local snapshot integrity, provenance and contradiction checks.

A hash is not a signature or an authenticity/authorization claim.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

MAX_REPORT = 32 * 1024 * 1024
MAX_TABLE = 4 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def hash_value(value: object) -> str:
    return sha256(canonical(value)).hexdigest()


def source_generation() -> dict:
    root = Path(__file__).resolve().parent
    names = (
        "host_hardware.py",
        "host_detail.py",
        "host_evidence.py",
        "host_firmware.py",
        "host_pawnio.py",
        "host_darwin.py",
        "host_checkpoint.py",
        "host_live.py",
        "host_acpi.py",
        "host_correlate.py",
        "host_refresh.py",
        "cli.py",
        "command.py",
    )
    hashes = {
        name: sha256((root / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        for name in names
    }
    return {
        "files": hashes,
        "sha256": hash_value(hashes),
        "scope": "host scanner source files with LF-normalized line endings",
    }


def instance_identity(system: str) -> str | None:
    try:
        if system == "Linux":
            value = Path("/etc/machine-id").read_text(encoding="ascii").strip()
        elif system == "Windows":
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                value = winreg.QueryValueEx(key, "MachineGuid")[0]
        else:
            return None
        if not isinstance(value, str) or not value or len(value) > 128:
            return None
        return sha256(
            ("ttg.xray.os-instance.v1:" + system + ":" + value.lower()).encode()
        ).hexdigest()
    except (OSError, ValueError):
        return None


def first(value: object) -> dict:
    return value[0] if isinstance(value, list) and value and isinstance(value[0], dict) else {}


def reconcile(system: str, sections: dict, detail: dict) -> dict:
    checks = []

    def add(name: str, expected: object, actual: object, scope: str) -> None:
        status = (
            "unknown"
            if expected is None or actual is None
            else ("agree" if expected == actual else "conflict")
        )
        checks.append(
            {
                "check": name,
                "expected": expected,
                "actual": actual,
                "status": status,
                "scope": scope,
            }
        )

    def sec(name: str) -> object:
        return sections.get(name, {}).get("data")

    def det(name: str) -> dict:
        return detail.get(name, {}).get("data") or {}

    topology = det("core_topology")
    memory = det("smbios_memory")
    if system == "Windows":
        cpus = sec("cpu")
        if not isinstance(cpus, list):
            cpus = []
        for cim, native in (
            ("NumberOfCores", "physical_core_count"),
            ("NumberOfLogicalProcessors", "logical_count"),
        ):
            vals = [x.get(cim) for x in cpus if isinstance(x, dict)]
            expected = (
                sum(vals)
                if vals and len(vals) == len(cpus) and all(type(v) is int and v > 0 for v in vals)
                else None
            )
            add(cim, expected, topology.get(native), "CIM vs active OS affinity topology")
        modules = first(sec("memory")).get("Modules")
        vals = [x.get("Capacity") for x in modules] if isinstance(modules, list) else []
        expected = sum(vals) if vals and all(type(v) is int and v > 0 for v in vals) else None
        known = memory.get("modules", [])
        actual = (
            memory.get("total_known_bytes")
            if known and all(x.get("size_known") for x in known)
            else None
        )
        add(
            "installed_memory_bytes",
            expected,
            actual,
            "CIM vs raw SMBIOS type 17; shared firmware origin",
        )
        power = det("system_power")
        status = first(sec("battery")).get("Status", [])
        if len(status) == 1 and type(status[0].get("PowerOnline")) is bool:
            add(
                "ac_online",
                status[0]["PowerOnline"],
                power.get("ac_online"),
                "CIM battery status versus Win32 system power status; not simultaneous",
            )
        display = det("display_paths")
        pnp = first(sec("pci_pnp"))
        drivers = first(sec("drivers"))
        present_ids = [x.get("id") for x in pnp.get("devices", [])]
        if present_ids:
            add(
                "present_device_instance_keys_unique",
                len(present_ids),
                len(set(present_ids)),
                "exact instance keys; identical VID/PID do not imply identical endpoint",
            )
        for path in display.get("paths", []):
            for side in ("source_device_id", "target_device_id"):
                key = path.get(side)
                add(
                    "display_path_" + side,
                    True,
                    (key in present_ids) if key and present_ids else None,
                    "CCD adapter interface token versus Configuration Manager present devnodes",
                )
        versions: dict[str, set] = {}
        for x in drivers.get("bindings", []):
            if x.get("device_id") and x.get("version"):
                versions.setdefault(x["device_id"], set()).add(x["version"])
        for x in pnp.get("devices", []):
            actual = versions.get(x.get("id"), set())
            if x.get("driver_version") and len(actual) == 1:
                add(
                    "driver_version:" + x["id"],
                    x["driver_version"],
                    next(iter(actual)),
                    "Configuration Manager vs signed-driver CIM inventory",
                )
            elif len(actual) > 1:
                checks.append(
                    {
                        "check": "driver_version:" + x["id"],
                        "status": "unknown",
                        "scope": "multiple inventory versions; active selection unresolved",
                    }
                )
    elif system == "Linux":
        spd = det("direct_spd")
        populated = [x for x in memory.get("modules", []) if x.get("populated") is True]
        spd_rows = spd.get("modules", [])
        checks.append(
            {
                "check": "direct_spd_slot_coverage",
                "status": "unknown"
                if not populated or len(spd_rows) != len(populated)
                else "agree",
                "expected": len(populated) if memory else None,
                "actual": len(spd_rows),
                "scope": "SPD count only; slot identity and memory compatibility not inferred",
            }
        )

        def module_key(x):
            part = x.get("part_number")
            size = x.get("capacity_bytes")
            return (
                (part.strip().upper(), size)
                if isinstance(part, str) and part.strip() and type(size) is int and size > 0
                else None
            )

        smbios_keys = Counter(k for x in populated if (k := module_key(x)) is not None)
        spd_keys = Counter(k for x in spd_rows if (k := module_key(x)) is not None)
        if spd_keys:
            for key, n in spd_keys.items():
                matching = smbios_keys.get(key, 0)
                checks.append(
                    {
                        "check": "spd_module_evidence",
                        "status": "agree"
                        if matching >= n
                        else "conflict"
                        if len(populated) == sum(smbios_keys.values())
                        else "unknown",
                        "expected": matching,
                        "actual": n,
                        "part_number": key[0],
                        "capacity_bytes": key[1],
                        "scope": "part/capacity multiplicity; no physical slot assignment",
                    }
                )
        cpu = sec("cpu")
        add(
            "logical_cpu_count",
            cpu.get("logical_count") if isinstance(cpu, dict) else None,
            topology.get("logical_count"),
            "/proc/cpuinfo vs online sysfs sibling topology",
        )
    return {
        "checks": checks,
        "conflict_count": sum(x["status"] == "conflict" for x in checks),
        "unknown_count": sum(x["status"] == "unknown" for x in checks),
        "scope": "selected cross-source consistency checks, not independent certification",
    }


def runtime_observation(system: str) -> dict:
    import platform

    actual = platform.system()
    return {
        "system": system,
        "machine": platform.machine() if actual == system else None,
        "execution_scope": "OS process architecture" if actual == system else "adapter fixture",
        "physical_platform_proven": False,
        "authority_granted": False,
    }


def hardware_frontier(system: str, sections: dict, detail: dict) -> dict:
    """Plan remaining evidence from observations; never turn a candidate join into a fact."""

    def det(name):
        value = detail.get(name, {}).get("data")
        return value if isinstance(value, dict) else {}

    def sec(name):
        return sections.get(name, {}).get("data")

    def module_key(row):
        part = row.get("part_number")
        capacity = row.get("capacity_bytes")
        return (
            (part.strip().upper(), capacity)
            if isinstance(part, str) and part.strip() and type(capacity) is int and capacity > 0
            else None
        )

    memory = det("smbios_memory")
    spd = det("direct_spd")
    slots = [x for x in memory.get("modules", []) if x.get("populated") is True]
    observed = []
    endpoints = Counter(x.get("i2c_device") for x in spd.get("modules", []))
    for row in spd.get("modules", []):
        endpoint = row.get("i2c_device")
        if (
            not isinstance(endpoint, str)
            or endpoints[endpoint] != 1
            or row.get("base_crc_verified") is not True
        ):
            continue
        key = module_key(row)
        possible = [
            {"handle": x.get("handle"), "locator": x.get("locator")}
            for x in slots
            if key is not None and module_key(x) == key
        ]
        observed.append(
            {
                "endpoint": endpoint,
                "memory_type": row.get("memory_type"),
                "capacity_bytes": row.get("capacity_bytes"),
                "crc_verified": True,
                "candidate_reported_slots": possible,
                "slot_binding": "unresolved",
                "physical_slot_proven": False,
                "routes": row.get("acquisition_routes", []),
            }
        )
    reported_count = len(slots) if memory.get("modules") else None
    if reported_count is None and system == "Darwin":
        data = sec("memory")
        if isinstance(data, list):
            items = [
                x
                for group in data
                if isinstance(group, dict)
                for x in group.get("_items", [])
                if isinstance(x, dict)
            ]
            reported_count = (
                sum(
                    isinstance(x.get("dimm_size"), str)
                    and bool(re.fullmatch(r"[1-9][0-9]* (?:GB|MB|TB)", x["dimm_size"]))
                    for x in items
                )
                if items
                else None
            )
    edges = []
    truncated = False

    def add(src, dst, relation, source):
        nonlocal truncated
        if len(edges) >= 16384:
            truncated = True
            return
        edges.append(
            {
                "from": src,
                "to": dst,
                "relation": relation,
                "source": source,
                "physical_wire_proven": False,
            }
        )

    for row in det("irq_resource_correlation").get("rows", []):
        irq = row.get("linux_irq")
        key = row.get("device_key")
        if not isinstance(key, str) or type(irq) is not int or irq <= 0:
            continue
        irq_node = {"domain": "linux_irq", "number": irq}
        add(
            {"domain": "pci_device", "key": key},
            irq_node,
            "os_allocated_irq",
            "Linux PCI resource inventory",
        )
        d = row.get("descriptor")
        if (
            isinstance(d, dict)
            and d.get("linux_irq") == irq
            and type(d.get("hwirq")) is int
            and d["hwirq"] >= 0
            and isinstance(d.get("chip_name"), str)
            and d["chip_name"]
        ):
            # Chip names are labels, not a proof of controller identity.
            add(
                irq_node,
                {
                    "domain": "controller_local_irq_observation",
                    "linux_irq": irq,
                    "chip_label": d["chip_name"],
                    "number": d["hwirq"],
                },
                "kernel_reported_hwirq",
                "Linux IRQ descriptor",
            )
    for row in det("pinctrl").get("controllers", []):
        chip = row.get("chip")
        label = row.get("label")
        firmware = row.get("firmware_path")
        if (
            not isinstance(chip, str)
            or not isinstance(label, str)
            or row.get("mapping_status") not in {"observed", "partial"}
        ):
            continue
        mapping = row.get("mappings", [])
        offsets = Counter(x.get("gpio_offset") for x in mapping)
        pins = Counter(x.get("controller_pin") for x in mapping)
        count = row.get("line_count")
        for m in mapping:
            offset = m.get("gpio_offset")
            pin = m.get("controller_pin")
            if (
                type(offset) is not int
                or type(pin) is not int
                or type(count) is not int
                or not 0 <= offset < count
                or pin < 0
                or offsets[offset] != 1
                or pins[pin] != 1
            ):
                continue
            add(
                {"domain": "gpio_offset", "chip": chip, "number": offset},
                {
                    "domain": "pinctrl_pad",
                    "controller": label,
                    "firmware_path": firmware,
                    "number": pin,
                },
                "kernel_declared_range",
                "Linux pinctrl range",
            )
    if system == "Windows":
        native = first(sec("pci_pnp"))
        keys = {x.get("id") for x in native.get("devices", []) if isinstance(x.get("id"), str)}
        for row in first(sec("resources")).get("allocations", []):
            key = row.get("device_id")
            irq = row.get("irq")
            if key in keys and type(irq) is int and irq >= 0:
                add(
                    {"domain": "windows_devnode", "key": key},
                    {"domain": "windows_irq", "number": irq},
                    "os_allocated_irq",
                    "Windows resource inventory",
                )
    for row in det("interrupt_firmware").get("source_overrides", []):
        add(
            {"domain": "firmware_isa_irq", "number": row["source_irq"]},
            {
                "domain": "firmware_global_system_interrupt",
                "number": row["global_system_interrupt"],
            },
            "madt_source_override",
            "ACPI MADT declaration",
        )
    # Edges from different domains are never joined by equal integers.
    return {
        "schema": "ttg.xray.hardware-frontier.v2",
        "memory": {
            "reported_populated_slots": reported_count,
            "direct_spd_endpoints": observed,
            "unresolved_reported_slot_count": reported_count,
            "physical_coverage_proven": False,
            "next_evidence": "exact slot-to-endpoint mapping and accessible read-only SPD interfaces",
            "route_attempts": spd.get("attempts", []),
        },
        "interrupts": {
            "edges": edges,
            "truncated": truncated,
            "firmware_controller_count": len(det("interrupt_firmware").get("controllers", [])),
            "physical_pin_routing_proven": False,
            "next_evidence": "explicit controller identity and domain translation witness; board wiring separate",
        },
        "platform": {
            "physical_platform_proven": False,
            "next_evidence": "independent generation-bound native/guest/physical qualification record",
        },
        "scope": "snapshot-derived observations and evidence frontier, not authorization or physical completeness",
    }


def read_report(path: Path) -> dict:
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT + 1)
    if len(raw) > MAX_REPORT:
        raise ValueError("host report exceeds bound")

    def unique(pairs):
        result = {}
        for key, val in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = val
        return result

    def reject_constant(_: str):
        raise ValueError("non-finite JSON number")

    value = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    if not isinstance(value, dict):
        raise ValueError("host report is not an object")
    return value


def verify(report: dict, archive: Path | None = None) -> dict:
    if report.get("schema") != "ttg.xray.host-hardware.v1":
        raise ValueError("unsupported host report schema")
    body = dict(report)
    stored = body.pop("evidence_sha256", None)
    if not isinstance(stored, str) or not HEX.fullmatch(stored) or hash_value(body) != stored:
        raise ValueError("host report digest mismatch")
    if body.get("write_allowed") is not False or body.get("host_read_only") is not True:
        raise ValueError("invalid observation authority")
    generation = body.get("source_generation")
    if not isinstance(generation, dict) or not isinstance(generation.get("files"), dict):
        raise ValueError("missing source binding")
    hashes = generation["files"]
    legacy = {
        "host_hardware.py",
        "host_detail.py",
        "host_evidence.py",
        "host_firmware.py",
        "host_darwin.py",
        "host_checkpoint.py",
        "host_live.py",
        "host_acpi.py",
        "host_correlate.py",
        "host_refresh.py",
        "cli.py",
        "command.py",
    }
    current = legacy | {"host_pawnio.py"}
    previous = legacy - {
        "host_checkpoint.py",
        "host_live.py",
        "host_acpi.py",
        "host_correlate.py",
        "host_refresh.py",
    }
    admitted = {
        frozenset(x)
        for x in (
            current,
            legacy,
            previous,
            legacy - {"host_refresh.py"},
            legacy - {"host_correlate.py", "host_refresh.py"},
            previous - {"host_darwin.py"},
        )
    }
    if frozenset(hashes) not in admitted or any(
        not isinstance(v, str) or not HEX.fullmatch(v) for v in hashes.values()
    ):
        raise ValueError("invalid source file digests")
    if hash_value(hashes) != generation.get("sha256"):
        raise ValueError("invalid source generation digest")
    if "hardware_frontier" in body:
        derived = hardware_frontier(body["system"], body["sections"], body["detail"])
        if body["hardware_frontier"].get("schema") == "ttg.xray.hardware-frontier.v1":
            if "interrupt_firmware" in body["detail"]:
                raise ValueError("legacy frontier cannot contain new firmware evidence")
            derived["schema"] = "ttg.xray.hardware-frontier.v1"
            derived["interrupts"].pop("firmware_controller_count")
        if derived != body["hardware_frontier"]:
            raise ValueError("derived hardware frontier mismatch")
        runtime = body.get("runtime_observation", {})
        if (
            runtime.get("system") != body["system"]
            or runtime.get("physical_platform_proven") is not False
            or runtime.get("authority_granted") is not False
        ):
            raise ValueError("invalid runtime observation boundary")
    acpi = body.get("sections", {}).get("acpi", {}).get("data") or {}
    tables = acpi.get("tables", [])
    archived = [x for x in tables if "archive_file" in x]
    checked = 0
    if archive is not None:
        if archive.is_symlink() or not archive.is_dir():
            raise ValueError("archive must be a real directory")
        expected = set()
        from .host_hardware import acpi_table

        for item in archived:
            name = item["archive_file"]
            if not isinstance(name, str) or not re.fullmatch(
                r"[A-Za-z0-9_-]{1,40}-[0-9a-f]{64}\.aml", name
            ):
                raise ValueError("invalid archive filename")
            if name in expected:
                raise ValueError("duplicate archive entry")
            expected.add(name)
            p = archive / name
            if p.is_symlink() or not p.is_file():
                raise ValueError("archive missing or nonregular entry")
            with p.open("rb") as stream:
                data = stream.read(MAX_TABLE + 1)
            actual = acpi_table(data)
            if any(item.get(k) != actual[k] for k in ("sha256", "signature", "length")) or actual[
                "signature"
            ] not in {"DSDT", "SSDT"}:
                raise ValueError("archive content mismatch")
            checked += 1
        if {p.name for p in archive.iterdir()} != expected:
            raise ValueError("archive inventory mismatch")
    return {
        "report_integrity_verified": True,
        "archive_expected": len(archived),
        "archive_verified": checked if archive is not None else None,
        "archive_all_verified": archive is not None and checked == len(archived),
        "source_generation": generation["sha256"],
        "source_matches_local": generation == source_generation(),
        "signed": False,
        "authority_granted": False,
        "scope": "local integrity only, no provenance authenticity or hardware attestation",
    }


def compare(before: dict, after: dict) -> dict:
    verify(before)
    verify(after)
    if any(x.get("checkpoint", {}).get("freshness") == "mixed_time" for x in (before, after)):
        raise ValueError("mixed-time checkpoint reports cannot establish a fresh device diff")
    a, b = before.get("os_instance_sha256"), after.get("os_instance_sha256")
    if (
        before.get("system") != after.get("system")
        or not isinstance(a, str)
        or not HEX.fullmatch(a)
        or a != b
    ):
        raise ValueError("snapshots do not bind to the same known OS instance")

    def time(report):
        t = datetime.fromisoformat(report["finished_at"])
        if t.tzinfo is None:
            raise ValueError("timestamp lacks timezone")
        return t.astimezone(timezone.utc)

    if time(after) < time(before):
        raise ValueError("snapshot order is reversed")

    def nodes(report):
        p = first(report.get("sections", {}).get("pci_pnp", {}).get("data"))
        if "devices" in p:
            return {x["id"]: x for x in p.get("devices", [])}, (
                not p.get("changed_during_scan")
                and not p.get("truncated")
                and not p.get("locate_failures")
            )
        data = report.get("sections", {}).get("pci_pnp", {}).get("data")
        return (
            (
                {x["key"]: x for x in data if isinstance(x, dict) and "key" in x},
                report.get("sections", {}).get("pci_pnp", {}).get("status") == "observed",
            )
            if isinstance(data, list)
            else ({}, False)
        )

    old, ok1 = nodes(before)
    new, ok2 = nodes(after)
    changes = sorted(k for k in old.keys() & new.keys() if hash_value(old[k]) != hash_value(new[k]))
    return {
        "same_os_instance": True,
        "device_scope": "Windows present devnodes or Linux PCI nodes only",
        "enumeration_complete_in_scope": ok1 and ok2,
        "added": sorted(new.keys() - old.keys()) if ok1 and ok2 else None,
        "removed": sorted(old.keys() - new.keys()) if ok1 and ok2 else None,
        "changed_observations": changes,
        "previous_generation": before["source_generation"]["sha256"],
        "current_generation": after["source_generation"]["sha256"],
        "authority_granted": False,
        "historical_comparison": True,
    }
