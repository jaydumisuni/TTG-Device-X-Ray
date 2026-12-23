"""Join observed host devices to offline ACPI evidence without executing AML."""

from __future__ import annotations

from collections import Counter, defaultdict
import re

from .host_acpi import lexical_path
from .host_evidence import first, hash_value, verify


def windows_acpi_path(value: str) -> str | None:
    parts = re.fullmatch(r"ACPI\(([A-Z0-9_]{1,4})\)(?:#ACPI\([A-Z0-9_]{1,4}\))*", value, re.I)
    if not parts:
        return None
    return lexical_path("\\", ".".join(re.findall(r"ACPI\(([A-Z0-9_]{1,4})\)", value.upper())))


def verify_static(index: dict) -> None:
    body = dict(index)
    stored = body.pop("evidence_sha256", None)
    if body.get("schema") != "ttg.xray.acpi-static-index.v1" or stored != hash_value(body):
        raise ValueError("ACPI static index integrity mismatch")
    if body.get("firmware_executed") is not False or body.get("write_allowed") is not False:
        raise ValueError("unexpected ACPI index authority")
    if any(x.get("index_status") != "observed" for x in body["table_results"]):
        raise ValueError("static index has unindexed tables")


def correlate(host: dict, static: dict) -> dict:
    verify(host)
    verify_static(static)
    acpi = host["sections"]["acpi"]["data"]
    if not isinstance(acpi, dict):
        raise ValueError("host ACPI evidence unavailable")
    original = Counter((x["signature"], x["sha256"], x["length"]) for x in acpi["tables"])
    indexed = Counter((x["signature"], x["sha256"], x["length"]) for x in static["input_tables"])
    if not original or original != indexed:
        raise ValueError("static index not bound to host table set")
    defs = defaultdict(list)
    resources = defaultdict(list)
    assignments = defaultdict(list)
    for d in static["definitions"]:
        defs[d["path"]].append(d)
    for x in static["resources"]:
        resources[x["owner"]].append(x)
    for x in static.get("assignment_candidates", []):
        for path in x["target_path_candidates"]:
            assignments[path].append(x)
    rows = []
    allocated = defaultdict(list)
    system = host["system"]
    if system == "Windows":
        pnp = first(host["sections"].get("pci_pnp", {}).get("data"))
        native = {x["id"]: x for x in pnp.get("devices", [])}
        allocation = first(host["sections"].get("resources", {}).get("data"))
        for x in allocation.get("allocations", []):
            if x.get("device_id") in native:
                allocated[x["device_id"]].append(
                    {k: x.get(k) for k in ("kind", "irq", "start", "dma")}
                )
        candidates = [
            (
                x["id"],
                x.get("name"),
                x.get("parent"),
                [
                    p
                    for v in x.get("location_paths") or []
                    if isinstance(v, str)
                    if (p := windows_acpi_path(v)) is not None
                ],
                x.get("hardware_ids") or [],
            )
            for x in native.values()
        ]
    elif system == "Linux":
        buses = host.get("detail", {}).get("bus_graph", {}).get("data") or {}
        native = {}
        for x in (host.get("detail", {}).get("allocated_resources", {}).get("data") or {}).get(
            "rows", []
        ):
            if isinstance(x.get("key"), str):
                allocated["pci:" + x["key"]].append(
                    {k: x.get(k) for k in ("irq", "msi_irqs", "resources")}
                )
        candidates = []
        for bus, data in buses.get("buses", {}).items():
            for x in data.get("nodes", []):
                key = bus + ":" + x["key"]
                native[key] = x
                path = x.get("acpi_firmware_path")
                paths = [lexical_path("\\", path)] if isinstance(path, str) else []
                candidates.append(
                    (key, x.get("name"), x.get("parent_path"), [p for p in paths if p], [])
                )
    else:
        raise ValueError("native ACPI correlation unsupported")
    for key, name, parent, paths, hardware in candidates:
        if not paths:
            continue
        for path in sorted(set(paths)):
            matched = [
                d
                for d in defs[path]
                if d["kind"] in {"Device", "Processor", "ThermalZone", "PowerResource"}
            ]
            children = [
                d for dpath, items in defs.items() if dpath.rsplit(".", 1)[0] == path for d in items
            ]
            # Resource records are directly contained in this device or its
            # named template/method, not all resources on its child buses.
            template_paths = {x["path"] for x in children if x["kind"] in {"Name", "Method"}}
            res = [r for owner in ({path} | template_paths) for r in resources[owner]]
            hid_path = path + "._HID"
            ids = [
                d.get("literal_value")
                for d in defs[hid_path]
                if isinstance(d.get("literal_value"), str)
            ]
            static_writes = [
                x
                for x in assignments[hid_path]
                if x["kind"] == "Store" and isinstance(x.get("source_literal"), str)
            ]
            observed_ids = {v.upper().split("\\")[-1] for v in hardware if isinstance(v, str)}
            possible = [x for x in static_writes if x["source_literal"].upper() in observed_ids]
            hid_status = (
                "agree"
                if any(v.upper() in observed_ids for v in ids)
                else "dynamic_candidate_matches_observed"
                if possible
                else "different_static_and_observed"
                if ids and observed_ids
                else "unknown"
            )
            rows.append(
                {
                    "native_device_id": key,
                    "native_name": name,
                    "native_parent": parent,
                    "path": path,
                    "matched_device_declarations": matched,
                    "device_declaration_match": len(matched) == 1,
                    "static_hid_literals": ids,
                    "os_hardware_ids": hardware,
                    "hid_status": hid_status,
                    "matching_static_hid_assignments": possible,
                    "resources": res,
                    "os_allocated_resources": allocated[key],
                    "os_allocation_status": "observed"
                    if allocated[key]
                    else "unavailable_or_not_reported",
                    "firmware_pin_routing_proven": False,
                    "allocation_scope": "exact OS device key, not a translation to physical GPIO pins",
                    "power_and_status_objects": [
                        x
                        for x in children
                        if x["path"].rsplit(".", 1)[-1]
                        in {
                            "_STA",
                            "_INI",
                            "_CRS",
                            "_PR0",
                            "_PR3",
                            "_PS0",
                            "_PS3",
                            "_OFF",
                            "_ON_",
                            "_S0W",
                        }
                    ],
                    "runtime_aml_evaluation_proven": False,
                }
            )
    body = {
        "schema": "ttg.xray.host-acpi-correlation.v1",
        "host_report_sha256": host["evidence_sha256"],
        "static_index_sha256": static["evidence_sha256"],
        "table_set_matches": True,
        "rows": rows,
        "matched": sum(x["device_declaration_match"] for x in rows),
        "unmatched_or_ambiguous": sum(not x["device_declaration_match"] for x in rows),
        "write_allowed": False,
        "authority_granted": False,
        "scope": "exact OS-reported ACPI path joined to lexical declaration candidates; no live AML execution",
    }
    return {**body, "evidence_sha256": hash_value(body)}
