from __future__ import annotations

import re
from typing import Any

from ..analyzers.deep_diagnostics import (
    ERROR_SCRIPT,
    HEALTH_SCRIPT,
    classify_errors,
    inspect_header,
    parse_health,
)
from ..analyzers.security_state import state_report
from ..command import Runner
from ..models import TransportKind, TransportObservation


class AdbProbe:
    """Read-only Android probe with identity, storage and partition intelligence."""

    name = "adb"
    KERNEL_SECTOR_BYTES = 512

    PROPERTY_KEYS = {
        "brand": "ro.product.brand",
        "manufacturer": "ro.product.manufacturer",
        "model": "ro.product.model",
        "device": "ro.product.device",
        "product": "ro.product.name",
        "board": "ro.product.board",
        "soc": "ro.board.platform",
        "hardware": "ro.hardware",
        "android": "ro.build.version.release",
        "sdk": "ro.build.version.sdk",
        "build": "ro.build.display.id",
        "fingerprint": "ro.build.fingerprint",
        "security_patch": "ro.build.version.security_patch",
        "slot_suffix": "ro.boot.slot_suffix",
        "boot_device": "ro.boot.bootdevice",
        "baseband": "gsm.version.baseband",
        "bootloader": "ro.bootloader",
        "kernel": "ro.kernel.version",
        "verified_boot_state": "ro.boot.verifiedbootstate",
        "flash_locked": "ro.boot.flash.locked",
        "vbmeta_state": "ro.boot.vbmeta.device_state",
        "dynamic_partitions": "ro.boot.dynamic_partitions",
        "super_partition": "ro.boot.super_partition",
        "first_api_level": "ro.product.first_api_level",
        "vndk": "ro.vndk.version",
        "crypto_state": "ro.crypto.state",
        "treble": "ro.treble.enabled",
    }

    PARTITION_SCRIPT = r"""for p in /dev/block/by-name/*; do
n=${p##*/}; t=$(readlink -f "$p" 2>/dev/null); [ -n "$t" ] || continue
b=${t##*/}; s=$(cat "/sys/class/block/$b/size" 2>/dev/null); l=$(cat "/sys/class/block/$b/queue/logical_block_size" 2>/dev/null); r=$(cat "/sys/class/block/$b/ro" 2>/dev/null)
if [ -z "$s" ] && command -v blockdev >/dev/null 2>&1; then bytes=$(blockdev --getsize64 "$t" 2>/dev/null); case "$bytes" in ''|*[!0-9]*) ;; *) s=$((bytes / 512));; esac; fi
printf '%s|%s|%s|%s|%s|%s\n' "$n" "$p" "$t" "$s" "$l" "$r"
done"""

    STORAGE_SCRIPT = r"""for p in /sys/class/block/*; do
[ -e "$p" ] || continue; b=${p##*/}
[ -e "$p/partition" ] && continue
case "$b" in loop*|ram*|zram*|dm-*|sr*) continue;; esac
s=$(cat "$p/size" 2>/dev/null); case "$s" in ''|*[!0-9]*|0) continue;; esac
l=$(cat "$p/queue/logical_block_size" 2>/dev/null)
m=$(cat "$p/device/model" 2>/dev/null || cat "$p/device/name" 2>/dev/null); m=$(printf '%s' "$m" | tr '\n' ' ')
t=$(cat "$p/device/type" 2>/dev/null)
printf '%s|%s|%s|%s|%s\n' "$b" "$s" "$l" "$m" "$t"
done"""

    def __init__(self, runner: Runner, *, deep: bool = False) -> None:
        self.runner = runner
        self.deep = deep

    def _adb(self, serial: str, *args: str, timeout: int = 20):
        return self.runner.run(["adb", "-s", serial, *args], timeout=timeout)

    def probe(self) -> list[TransportObservation]:
        if not self.runner.exists("adb"):
            return [
                TransportObservation(
                    transport=TransportKind.ADB,
                    available=False,
                    connected=False,
                    mode="unavailable",
                    warnings=["adb executable was not found"],
                )
            ]

        listing = self.runner.run(["adb", "devices", "-l"])
        observations: list[TransportObservation] = []
        rows = [line.strip() for line in listing.stdout.splitlines() if line.strip()]

        for row in rows:
            if row.startswith("List of devices") or row.startswith("*"):
                continue
            parts = row.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            observation = TransportObservation(
                transport=TransportKind.ADB,
                available=True,
                connected=state == "device" or (self.deep and state == "recovery"),
                mode=state,
                identifiers={"serial": serial},
                commands=[listing],
            )
            if state != "device" and not (self.deep and state == "recovery"):
                observation.warnings.append(f"ADB device state is {state}")
                observations.append(observation)
                continue

            for key, prop_name in self.PROPERTY_KEYS.items():
                evidence = self._adb(serial, "shell", "getprop", prop_name)
                observation.commands.append(evidence)
                if evidence.return_code == 0 and evidence.stdout:
                    observation.identifiers[key] = evidence.stdout.strip()

            uname = self._adb(serial, "shell", "uname", "-a")
            shell_id = self._adb(serial, "shell", "id")
            su_id = self._adb(serial, "shell", "su", "-c", "id")
            observation.commands.extend([uname, shell_id, su_id])
            if uname.return_code == 0 and uname.stdout:
                observation.identifiers["kernel"] = uname.stdout.strip()
            observation.capabilities.update(
                {
                    "authorized": True,
                    "shell_root": "uid=0" in shell_id.stdout,
                    "su_root": su_id.return_code == 0 and "uid=0" in su_id.stdout,
                    "verified_boot_state": observation.identifiers.get("verified_boot_state", ""),
                    "bootloader_locked": self._bootloader_locked(observation.identifiers),
                }
            )

            if self.deep and state == "device":
                security_reads = {
                    "selinux": self._adb(serial, "shell", "getenforce"),
                    "build_type": self._adb(serial, "shell", "getprop", "ro.build.type"),
                    "debuggable": self._adb(serial, "shell", "getprop", "ro.debuggable"),
                    "secure": self._adb(serial, "shell", "getprop", "ro.secure"),
                    "management": self._adb(serial, "shell", "dpm", "list-owners"),
                }
                # Keep only normalized, non-identifying management/security evidence.
                observation.capabilities["security_state"] = state_report(
                    observation.identifiers, shell_id, security_reads
                )

            partition_evidence = self._adb(
                serial, "shell", "sh", "-c", self.PARTITION_SCRIPT, timeout=30
            )
            observation.commands.append(partition_evidence)
            if partition_evidence.return_code == 0 and partition_evidence.stdout:
                observation.partitions = self._parse_partition_inventory(partition_evidence.stdout)
            else:
                by_name = self._adb(serial, "shell", "ls", "-l", "/dev/block/by-name")
                observation.commands.append(by_name)
                if by_name.return_code == 0:
                    observation.partitions = self._parse_by_name(by_name.stdout)
                else:
                    observation.warnings.append("/dev/block/by-name was not readable")

            storage_evidence = self._adb(serial, "shell", "sh", "-c", self.STORAGE_SCRIPT)
            observation.commands.append(storage_evidence)
            storage = self._parse_storage_inventory(storage_evidence.stdout)
            if storage:
                primary = self._select_primary_storage(storage)
                observation.capabilities["storage_devices"] = storage
                observation.capabilities["storage"] = primary
                observation.identifiers["storage_type"] = primary.get("type", "")
                observation.identifiers["storage_model"] = primary.get("model", "")
                observation.identifiers["storage_capacity_bytes"] = str(
                    primary.get("capacity_bytes", 0)
                )
            else:
                inferred = self._infer_storage_from_partitions(observation.partitions)
                if inferred:
                    observation.capabilities["storage"] = inferred
                    observation.capabilities["storage_inferred"] = True
                    observation.identifiers["storage_type"] = inferred["type"]
                    observation.warnings.append(
                        "Storage technology was inferred from partition backing devices; "
                        "model and capacity remain unverified."
                    )

            mounts = self._adb(serial, "shell", "cat", "/proc/mounts")
            observation.commands.append(mounts)
            if mounts.return_code == 0:
                self._attach_mounts(observation.partitions, mounts.stdout)

            lpdump = self._adb(serial, "shell", "lpdump", timeout=30)
            observation.commands.append(lpdump)
            if lpdump.return_code == 0 and lpdump.stdout:
                logical = self._parse_lpdump(lpdump.stdout)
                observation.capabilities["logical_partitions"] = logical
                observation.capabilities["dynamic_partitions_detected"] = bool(logical)
            else:
                observation.capabilities["dynamic_partitions_detected"] = self._truthy(
                    observation.identifiers.get("dynamic_partitions", "")
                ) or any(item.get("name") == "super" for item in observation.partitions)

            if self.deep:
                health = self._adb(serial, "shell", "sh", "-c", HEALTH_SCRIPT)
                errors = self._adb(serial, "shell", "sh", "-c", ERROR_SCRIPT)
                observation.commands.extend([health, errors])
                parsed = (
                    parse_health(health.stdout) if health.return_code == 0 else parse_health("")
                )
                observation.capabilities["deep_storage"] = parsed
                observation.capabilities["deep_errors"] = (
                    classify_errors(errors.stdout) if errors.return_code == 0 else []
                )
                observation.capabilities["deep_storage_query_status"] = health.return_code
                observation.capabilities["deep_error_query_status"] = errors.return_code
                observation.capabilities["partition_integrity"] = self._inspect_partitions(
                    serial, observation
                )
                for partition in observation.partitions:
                    start = parsed["physical_start_sectors_512"].get(partition.get("block_device"))
                    if start is not None:
                        partition["start_sector_512"] = start
                        partition["start_offset_bytes"] = start * 512
            observation.capabilities["partition_count"] = len(observation.partitions)
            observation.capabilities["sized_partition_count"] = sum(
                1 for item in observation.partitions if int(item.get("size_bytes", 0) or 0) > 0
            )
            observation.capabilities["ab_slots"] = self._has_ab_slots(
                observation.partitions,
                observation.identifiers.get("slot_suffix", ""),
            )
            observations.append(observation)

        if not observations:
            observations.append(
                TransportObservation(
                    transport=TransportKind.ADB,
                    available=True,
                    connected=False,
                    mode="no-device",
                    commands=[listing],
                )
            )
        return observations

    def _inspect_partitions(
        self, serial: str, observation: TransportObservation
    ) -> list[dict[str, Any]]:
        results = []
        for partition in observation.partitions:
            name = partition.get("name", "")
            if name not in {
                "boot",
                "boot_a",
                "boot_b",
                "recovery",
                "recovery_a",
                "recovery_b",
                "system",
                "system_a",
                "system_b",
                "vendor",
                "vendor_a",
                "vendor_b",
            }:
                continue
            target = partition.get("target", "")
            size = partition.get("size_bytes", 0)
            if not re.fullmatch(r"/dev/block/[A-Za-z0-9_./-]+", target) or ".." in target:
                continue
            if not isinstance(size, int) or size < 4096:
                continue
            kind = "boot" if name.startswith(("boot", "recovery")) else "filesystem"
            row = {"name": name, "kind": kind, "size_bytes": size, "source": "adb-read-only"}
            header = self._adb(serial, "shell", "od", "-An", "-v", "-tx1", "-N", "4096", target)
            observation.commands.append(header)
            try:
                raw = bytes.fromhex(header.stdout) if header.return_code == 0 else b""
            except ValueError:
                raw = b""
            if len(raw) == 4096:
                row["status"], row["detail"] = inspect_header(raw, size, kind)
            else:
                row.update(status="UNKNOWN", detail="Partition header unavailable")
                if re.search(r"(?i)input/output error|\bI/O error\b", header.stderr):
                    row["read_error"] = "IO_ERROR"
            # Bounded whole-image hash only for boot-chain partitions, never userdata.
            if kind == "boot" and size <= 128 * 1024 * 1024 and len(raw) == 4096:
                checksum = self._adb(serial, "shell", "sha256sum", target, timeout=45)
                observation.commands.append(checksum)
                match = re.match(r"^([0-9a-fA-F]{64})\s", checksum.stdout)
                if checksum.return_code == 0 and match:
                    row["sha256"] = match.group(1).lower()
                elif re.search(r"(?i)input/output error|\bI/O error\b", checksum.stderr):
                    row["read_error"] = "IO_ERROR"
            results.append(row)
        return results

    @staticmethod
    def _truthy(value: str) -> bool:
        return value.strip().lower() in {"1", "true", "yes", "y"}

    @staticmethod
    def _bootloader_locked(ids: dict[str, str]) -> bool | None:
        if ids.get("vbmeta_state", "").lower() == "unlocked":
            return False
        value = ids.get("flash_locked", "").strip()
        if value == "1":
            return True
        if value == "0":
            return False
        return None

    @staticmethod
    def _risk_for_partition(name: str) -> str:
        base = name.removesuffix("_a").removesuffix("_b").lower()
        critical = {
            "preloader",
            "xbl",
            "xbl_config",
            "abl",
            "bootloader",
            "lk",
            "gpt",
            "pgpt",
            "sgpt",
            "proinfo",
            "nvram",
            "nvdata",
            "persist",
            "efs",
            "modem",
            "md1img",
            "super",
            "vbmeta",
            "boot",
            "vendor_boot",
        }
        sensitive = {"frp", "metadata", "userdata", "misc", "dtbo", "recovery"}
        if base in critical:
            return "critical"
        if base in sensitive:
            return "sensitive"
        return "normal"

    @classmethod
    def _parse_partition_inventory(cls, text: str) -> list[dict[str, Any]]:
        partitions: list[dict[str, Any]] = []
        for line in text.splitlines():
            parts = line.strip().split("|")
            if len(parts) != 6:
                continue
            name, path, target, sectors, block_size, read_only = parts
            sector_count = int(sectors) if sectors.isdigit() else 0
            logical = int(block_size) if block_size.isdigit() else cls.KERNEL_SECTOR_BYTES
            partitions.append(
                {
                    "name": name,
                    "path": path,
                    "target": target,
                    "block_device": target.rsplit("/", 1)[-1],
                    "sector_count": sector_count,
                    "logical_block_size": logical,
                    "size_bytes": sector_count * cls.KERNEL_SECTOR_BYTES,
                    "read_only": read_only == "1",
                    "slot": cls._slot_for_name(name),
                    "risk": cls._risk_for_partition(name),
                    "source": "adb-sysfs-by-name",
                }
            )
        return sorted(partitions, key=lambda item: item["name"])

    @classmethod
    def _parse_by_name(cls, text: str) -> list[dict[str, Any]]:
        partitions: list[dict[str, Any]] = []
        pattern = re.compile(r"\s(?P<name>[^\s]+)\s+->\s+(?P<target>.+)$")
        for line in text.splitlines():
            match = pattern.search(line)
            if match:
                name = match.group("name")
                target = match.group("target").strip()
                partitions.append(
                    {
                        "name": name,
                        "path": f"/dev/block/by-name/{name}",
                        "target": target,
                        "block_device": target.rsplit("/", 1)[-1],
                        "size_bytes": 0,
                        "slot": cls._slot_for_name(name),
                        "risk": cls._risk_for_partition(name),
                        "source": "adb-by-name",
                    }
                )
        return partitions

    @classmethod
    def _parse_storage_inventory(cls, text: str) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for line in text.splitlines():
            fields = line.strip().split("|")
            if len(fields) != 5:
                continue
            block, sectors, logical, model, raw_type = fields
            sector_count = int(sectors) if sectors.isdigit() else 0
            block_size = int(logical) if logical.isdigit() else cls.KERNEL_SECTOR_BYTES
            lowered = " ".join([block, model, raw_type]).lower()
            if "mmc" in lowered:
                storage_type = "eMMC"
            elif block.startswith("sd") or "ufs" in lowered:
                storage_type = "UFS"
            elif block.startswith("nvme"):
                storage_type = "NVMe"
            else:
                storage_type = raw_type or "unknown"
            result.append(
                {
                    "block": block,
                    "sector_count": sector_count,
                    "logical_block_size": block_size,
                    "capacity_bytes": sector_count * cls.KERNEL_SECTOR_BYTES,
                    "model": model.strip(),
                    "type": storage_type,
                    "source": "adb-sysfs-block",
                }
            )
        return result

    @classmethod
    def _infer_storage_from_partitions(cls, partitions: list[dict[str, Any]]) -> dict[str, Any]:
        blocks = {
            str(item.get("block_device") or item.get("target", "").rsplit("/", 1)[-1])
            for item in partitions
        }
        if any(re.fullmatch(r"sd[a-z](?:\d+)?", block) for block in blocks):
            storage_type = "UFS"
        elif any(block.startswith("mmcblk") for block in blocks):
            storage_type = "eMMC"
        elif any(block.startswith("nvme") for block in blocks):
            storage_type = "NVMe"
        else:
            return {}
        return {
            "block": "inferred-from-partitions",
            "sector_count": 0,
            "logical_block_size": 0,
            "capacity_bytes": 0,
            "model": "",
            "type": storage_type,
            "source": "adb-partition-backing-device",
        }

    @staticmethod
    def _select_primary_storage(items: list[dict[str, Any]]) -> dict[str, Any]:
        return max(items, key=lambda item: int(item.get("capacity_bytes", 0)))

    @staticmethod
    def _attach_mounts(partitions: list[dict[str, Any]], text: str) -> None:
        by_target = {item.get("target"): item for item in partitions}
        by_name = {item.get("name"): item for item in partitions}
        for line in text.splitlines():
            fields = line.split()
            if len(fields) < 3:
                continue
            source, mountpoint, filesystem = fields[:3]
            candidate = by_target.get(source)
            if candidate is None:
                candidate = by_name.get(source.rsplit("/", 1)[-1])
            if candidate is not None:
                candidate["mountpoint"] = mountpoint
                candidate["filesystem"] = filesystem

    @staticmethod
    def _parse_lpdump(text: str) -> list[dict[str, Any]]:
        logical: list[dict[str, Any]] = []
        current: dict[str, Any] | None = None
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("Name:"):
                if current and current.get("name"):
                    logical.append(current)
                current = {"name": line.split(":", 1)[1].strip()}
            elif current is not None and line.startswith("Group:"):
                current["group"] = line.split(":", 1)[1].strip()
            elif current is not None and line.startswith("Attributes:"):
                current["attributes"] = line.split(":", 1)[1].strip()
            elif current is not None and line.startswith("Extent"):
                current["extent_count"] = int(current.get("extent_count", 0)) + 1
        if current and current.get("name"):
            logical.append(current)
        return logical

    @staticmethod
    def _slot_for_name(name: str) -> str:
        if name.endswith("_a"):
            return "a"
        if name.endswith("_b"):
            return "b"
        return ""

    @staticmethod
    def _has_ab_slots(partitions: list[dict[str, Any]], suffix: str) -> bool:
        if suffix in {"_a", "_b", "a", "b"}:
            return True
        names = {str(item.get("name", "")) for item in partitions}
        return any(name.endswith("_a") and f"{name[:-2]}_b" in names for name in names)
