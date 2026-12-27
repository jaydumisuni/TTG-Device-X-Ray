"""Read-only refresh/diff contract for OS-visible device inventories."""

from __future__ import annotations

from datetime import datetime, timezone
import platform

from .host_evidence import hash_value, instance_identity, source_generation
from .host_checkpoint import boot_identity


def capture(runner=None) -> dict:
    from .host_hardware import windows_pnp
    from .host_detail import linux_bus_graph
    from pathlib import Path

    system = platform.system()
    identity = instance_identity(system)
    boot = boot_identity(system)
    if not identity or not boot:
        raise ValueError("refresh requires known OS and boot identity")
    started = datetime.now(timezone.utc).isoformat()
    if system == "Windows":
        p = windows_pnp()
        data = (p.get("data") or [{}])[0]
        nodes = data.get("devices", [])
        buses = {
            "pnp": {
                "nodes": [
                    {
                        "key": x["id"],
                        "identity": x["hardware_ids"],
                        "parent": x["parent"],
                        "driver_version": x["driver_version"],
                        "status_flags": x["status_flags"],
                    }
                    for x in nodes
                ],
                "complete": bool(p.get("data"))
                and not data.get("truncated")
                and not data.get("changed_during_scan")
                and not data.get("locate_failures")
                and data.get("reported_count") == len(nodes),
            }
        }
    elif system == "Linux":
        graph = linux_bus_graph(Path("/sys"))
        buses = {
            name: {
                "nodes": [
                    {
                        "key": x["key"],
                        "identity": x.get("identity_fields"),
                        "path": x["path"],
                        "parent": x["parent_path"],
                        "driver": x["driver"],
                    }
                    for x in b.get("nodes", [])
                ],
                "complete": b.get("status") == "observed"
                and not b.get("changed")
                and b.get("reported_count") == len(b.get("nodes", [])),
            }
            for name, b in graph["buses"].items()
        }
    else:
        raise ValueError("refresh adapter unavailable")
    if identity != instance_identity(system) or boot != boot_identity(system):
        raise ValueError("host or boot changed during refresh")
    body = {
        "schema": "ttg.xray.host-refresh.v1",
        "system": system,
        "os_instance_sha256": identity,
        "boot_sha256": boot,
        "source_generation": source_generation()["sha256"],
        "started_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "buses": buses,
        "signed": False,
        "write_allowed": False,
        "authority_granted": False,
        "scope": "fresh OS-visible bus inventory; no physical completeness claim",
    }
    return {**body, "evidence_sha256": hash_value(body)}


def verify_refresh(snapshot: dict) -> None:
    body = dict(snapshot)
    stored = body.pop("evidence_sha256", None)
    if (
        body.get("schema") != "ttg.xray.host-refresh.v1"
        or stored != hash_value(body)
        or body.get("write_allowed") is not False
    ):
        raise ValueError("refresh evidence integrity mismatch")
    for b in body["buses"].values():
        keys = [x["key"] for x in b["nodes"]]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate native inventory keys")


def delta(before: dict, after: dict) -> dict:
    verify_refresh(before)
    verify_refresh(after)
    for key in ("system", "os_instance_sha256", "boot_sha256", "source_generation"):
        if not before.get(key) or before[key] != after.get(key):
            raise ValueError("refresh snapshot binding mismatch")
    a = datetime.fromisoformat(before["finished_at"])
    b = datetime.fromisoformat(after["started_at"])
    if a.tzinfo is None or b.tzinfo is None or b < a:
        raise ValueError("overlapping or reversed refresh intervals")
    buses = {}
    for name in sorted(set(before["buses"]) | set(after["buses"])):
        old = before["buses"].get(name, {})
        new = after["buses"].get(name, {})
        left = {x["key"]: x for x in old.get("nodes", [])}
        right = {x["key"]: x for x in new.get("nodes", [])}
        complete = old.get("complete") is True and new.get("complete") is True
        changed = []
        for key in sorted(left.keys() & right.keys()):
            if hash_value(left[key]) != hash_value(right[key]):
                changed.append(
                    {
                        "key": key,
                        "identity_fields_changed": left[key].get("identity")
                        != right[key].get("identity"),
                        "interpretation": "observations changed; physical replacement not inferred",
                    }
                )
        buses[name] = {
            "complete": complete,
            "added": sorted(right.keys() - left.keys()) if complete else None,
            "removed": sorted(left.keys() - right.keys()) if complete else None,
            "changed": changed,
        }
    return {
        "schema": "ttg.xray.host-refresh-delta.v1",
        "buses": buses,
        "before_sha256": before["evidence_sha256"],
        "after_sha256": after["evidence_sha256"],
        "physical_hotplug_proven": False,
        "authority_granted": False,
    }
