"""Local resumable host investigation; immutable phase receipts and bounded workers.

Resumed results are explicitly historical/mixed-time evidence, never a new
atomic snapshot. No external product, service, model or automatic elevation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from uuid import uuid4

from .host_evidence import hash_value, read_report, source_generation, instance_identity

MAX_PHASE = 24 * 1024 * 1024
PHASE_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def boot_identity(system: str) -> str | None:
    from .command import CommandRunner

    try:
        if system == "Linux":
            raw = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        elif system == "Windows":
            r = CommandRunner().run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')",
                ],
                timeout=8,
            )
            if r.return_code or r.timed_out:
                return None
            raw = r.stdout.strip()
        elif system == "Darwin":
            r = CommandRunner().run(["/usr/sbin/sysctl", "-n", "kern.boottime"], timeout=5)
            if r.return_code or r.timed_out:
                return None
            raw = r.stdout.strip()
        else:
            return None
        return hash_value({"system": system, "boot": raw}) if 0 < len(raw) <= 256 else None
    except (OSError, ValueError):
        return None


def plan(system: str) -> tuple[str, ...]:
    from .host_hardware import WINDOWS_PROBES

    if system == "Windows":
        return tuple("section_" + x for x in WINDOWS_PROBES) + ("section_pci_pnp", "detail", "acpi")
    if system in {"Linux", "Darwin"}:
        return ("sections", "detail", "acpi") if system == "Linux" else ("sections", "detail")
    raise ValueError("checkpoint adapter unsupported")


def atomic_new(path: Path, value: dict) -> None:
    """Publish a complete immutable file, never replace a previous receipt."""
    data = json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode("utf-8") + b"\n"
    if len(data) > MAX_PHASE:
        raise ValueError("checkpoint receipt exceeds bound")
    fd, name = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "nt":
            # Windows rename fails if destination exists, including on exFAT.
            os.rename(name, path)
        else:
            os.link(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def seal(value: dict) -> dict:
    return {**value, "digest": hash_value(value)}


def unseal(value: dict) -> dict:
    body = dict(value)
    d = body.pop("digest", None)
    if not isinstance(d, str) or d != hash_value(body):
        raise ValueError("checkpoint digest mismatch")
    return body


class Journal:
    def __init__(self, directory: Path, binding: dict, resume: bool = False):
        self.directory = directory
        manifest = directory / "manifest.json"
        if resume:
            if directory.is_symlink() or not directory.is_dir() or manifest.is_symlink():
                raise ValueError("invalid checkpoint directory")
            m = unseal(read_report(manifest))
            if m.get("binding") != binding:
                raise ValueError("checkpoint source, instance, boot or settings changed")
            self.session = m["session"]
            self.created_at = m["created_at"]
        else:
            directory.mkdir(mode=0o700, exist_ok=False)
            self.session = uuid4().hex
            self.created_at = now()
            atomic_new(
                manifest,
                seal(
                    {
                        "schema": "ttg.xray.host-checkpoint.v1",
                        "session": self.session,
                        "created_at": self.created_at,
                        "binding": binding,
                    }
                ),
            )
        if not re.fullmatch(r"[0-9a-f]{32}", self.session):
            raise ValueError("invalid checkpoint session")

    def records(self, phase: str) -> list[dict]:
        if not PHASE_ID.fullmatch(phase):
            raise ValueError("invalid phase")
        paths = sorted(self.directory.glob(phase + "-*.json"))
        if len(paths) > 128:
            raise ValueError("phase receipt bound exceeded")
        rows = []
        for p in paths:
            if p.is_symlink() or not p.is_file():
                raise ValueError("invalid receipt path")
            r = unseal(read_report(p))
            if r.get("session") != self.session or r.get("phase") != phase:
                raise ValueError("phase receipt identity mismatch")
            if r.get("state") not in {"completed", "failed"}:
                raise ValueError("invalid receipt state")
            rows.append(r)
        return sorted(rows, key=lambda x: (x["finished_at"], x["attempt"]))

    def run(self, phase: str, fn, validate=None) -> tuple[dict, bool]:
        records = self.records(phase)
        for r in reversed(records):
            if r["state"] == "completed":
                if validate:
                    validate(r)
                return r, True
        attempt = uuid4().hex
        started = now()
        try:
            value = fn(attempt)
            if not isinstance(value, dict):
                raise ValueError("invalid worker result")
            if value.get("status") == "unavailable" and value.get("reason") == "timeout":
                raise subprocess.TimeoutExpired(phase, 0)
            state = "completed"
        except (OSError, ValueError, subprocess.TimeoutExpired, RuntimeError) as exc:
            value = {"reason": type(exc).__name__, "data": None}
            state = "failed"
        row = {
            "session": self.session,
            "phase": phase,
            "attempt": attempt,
            "state": state,
            "started_at": started,
            "finished_at": now(),
            "value": value,
        }
        atomic_new(self.directory / f"{phase}-{attempt}.json", seal(row))
        if state == "completed" and validate:
            validate(row)
        return row, False


def worker(system: str, phase: str, privileged: bool, archive: Path | None) -> dict:
    from .host_hardware import windows_probe, windows_pnp, windows_acpi, linux_acpi, linux_sections
    from .host_detail import capture
    from .command import CommandRunner

    if phase not in plan(system):
        raise ValueError("unknown phase")
    runner = CommandRunner()
    if phase == "detail":
        return capture(system, allow_privileged=privileged)
    if phase == "acpi":
        if archive is None:
            raise ValueError("missing archive path")
        archive.mkdir(exist_ok=False)
        return (
            windows_acpi(archive)
            if system == "Windows"
            else linux_acpi(Path("/sys"), archive, privileged)
        )
    if phase == "sections":
        if system == "Linux":
            return linux_sections(runner, allow_privileged=privileged, include_acpi=False)
        from .host_darwin import collect

        return collect(runner)
    name = phase.removeprefix("section_")
    return windows_pnp() if name == "pci_pnp" else windows_probe(name, runner)


def invoke(system: str, phase: str, privileged: bool, archive: Path | None) -> dict:
    cmd = [
        sys.executable,
        "-m",
        "ttg_device_xray.host_checkpoint",
        "--worker",
        system,
        phase,
        "1" if privileged else "0",
        str(archive) if archive else "-",
    ]
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"TTG_XRAY_SIGNING_KEY", "TTG_XRAY_SIGNING_KEY_ID"}
    }
    timeout = 180 if phase in {"acpi", "sections"} else 45
    # Worker stdout is spooled to a private temporary file, not unbounded RAM.
    with tempfile.TemporaryFile() as out:
        r = subprocess.run(
            cmd,
            stdout=out,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            shell=False,
            env=env,
        )
        if r.returncode:
            raise ValueError("native phase worker failed")
        out.seek(0)
        raw = out.read(MAX_PHASE + 1)
    if len(raw) > MAX_PHASE:
        raise ValueError("worker output bound")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("worker output not an object")
    return data


def scan(directory: Path, resume: bool = False, allow_privileged: bool = False) -> dict:
    from .host_hardware import unavailable, SECTIONS
    from .host_evidence import reconcile, runtime_observation, hardware_frontier
    from .host_live import normalize_telemetry

    system = platform.system()
    if allow_privileged and system != "Linux":
        raise ValueError("privileged firmware reads are Linux only")
    gen = source_generation()
    ident = instance_identity(system)
    boot = boot_identity(system)
    if not ident or not boot:
        raise ValueError("checkpoint requires identifiable OS instance and boot")
    binding = {
        "system": system,
        "os_instance_sha256": ident,
        "boot_sha256": boot,
        "source_generation": gen["sha256"],
        "privileged": allow_privileged,
        "plan": list(plan(system)),
    }
    journal = Journal(directory, binding, resume)
    sections, detail, receipts = {}, {}, []
    archive_path = None
    for phase in plan(system):

        def perform(attempt: str, phase=phase):
            archive = directory / f"acpi-{attempt}" if phase == "acpi" else None
            v = invoke(system, phase, allow_privileged, archive)
            if phase == "acpi":
                v["checkpoint_archive"] = archive.name
            return v

        def validate(row: dict, phase=phase):
            if phase != "acpi":
                return
            value = row["value"]
            name = value.get("checkpoint_archive")
            if name != "acpi-" + row["attempt"]:
                raise ValueError("checkpoint archive identity mismatch")
            root = directory / name
            if root.is_symlink() or not root.is_dir():
                raise ValueError("checkpoint archive missing")
            from .host_hardware import acpi_table

            expected = set()
            for item in (value.get("data") or {}).get("tables", []):
                filename = item.get("archive_file")
                if (
                    not isinstance(filename, str)
                    or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}-[0-9a-f]{64}\.aml", filename)
                    or filename in expected
                ):
                    raise ValueError("invalid checkpoint archive filename")
                expected.add(filename)
                path = root / filename
                if path.is_symlink() or not path.is_file():
                    raise ValueError("invalid checkpoint archive entry")
                with path.open("rb") as f:
                    raw = f.read(4 * 1024 * 1024 + 1)
                if acpi_table(raw)["sha256"] != item.get("sha256"):
                    raise ValueError("checkpoint archive digest mismatch")
            if {p.name for p in root.iterdir()} != expected:
                raise ValueError("checkpoint archive inventory mismatch")

        row, reused = journal.run(phase, perform, validate)
        value = row["value"]
        receipts.append(
            {k: row[k] for k in ("phase", "state", "attempt", "started_at", "finished_at")}
            | {"reused": reused}
        )
        if row["state"] == "failed":
            err = unavailable("checkpoint " + phase, value["reason"])
            if phase == "sections":
                sections.update({k: err for k in SECTIONS if k != "acpi"})
            elif phase == "detail":
                detail = {"checkpoint_failure": err}
            elif phase == "acpi":
                sections["acpi"] = err
            else:
                sections[phase.removeprefix("section_")] = err
        elif phase == "sections":
            sections.update(value)
        elif phase == "detail":
            detail = value
        elif phase == "acpi":
            sections["acpi"] = value
            archive_path = value.get("checkpoint_archive")
        else:
            sections[phase.removeprefix("section_")] = value
    # No attestation of a single instant; reused readings retain original receipt times.
    if (
        instance_identity(system) != ident
        or boot_identity(system) != boot
        or source_generation() != gen
    ):
        raise ValueError("checkpoint binding changed during capture")
    body = {
        "schema": "ttg.xray.host-hardware.v1",
        "system": system,
        "source_generation": gen,
        "os_instance_sha256": ident,
        "started_at": journal.created_at,
        "finished_at": now(),
        "host_read_only": True,
        "write_allowed": False,
        "signed": False,
        "physical_completeness_claimed": False,
        "scope": "OS-visible phase observations, not an atomic snapshot",
        "platform_adapter_qualification": "live_candidate",
        "runtime_observation": runtime_observation(system),
        "hardware_frontier": hardware_frontier(system, sections, detail),
        "privileged_firmware_reads_requested": allow_privileged,
        "sections": sections,
        "detail": detail,
        "consistency": reconcile(system, sections, detail),
        "normalized_telemetry": normalize_telemetry(system, sections, detail),
        "checkpoint": {
            "session": journal.session,
            "resumed": resume,
            "receipts": receipts,
            "archive_relative_path": archive_path,
            "freshness": "mixed_time" if any(x["reused"] for x in receipts) else "capture_interval",
            "all_workers_completed": all(x["state"] == "completed" for x in receipts),
        },
    }
    return {**body, "evidence_sha256": hash_value(body)}


if __name__ == "__main__":
    if len(sys.argv) != 6 or sys.argv[1] != "--worker":
        raise SystemExit(2)
    _, _, system, phase, privileged, path = sys.argv
    if system != platform.system() or privileged not in {"0", "1"}:
        raise SystemExit(2)
    result = worker(system, phase, privileged == "1", None if path == "-" else Path(path))
    print(json.dumps(result, ensure_ascii=True, allow_nan=False))
