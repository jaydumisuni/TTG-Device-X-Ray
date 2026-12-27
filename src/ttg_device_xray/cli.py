from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from .analyzers.deep_diagnostics import bundle_diagnostics, inspect_partition, load_reference
from .analyzers.ipsw import IpswAnalysisError, write_ipsw_report
from .bundle_seal import seal_bundle
from .command import CommandRunner
from .enhanced_pipeline import EnhancedXRayPipeline
from .models import ScanBundle, TransportObservation
from .pipeline import write_bundle
from .platform_tools import PlatformToolsRunner
from .profile_loader import ProfileLoader
from .regional_compare import RegionalCompareError, compare_regional_sources
from .regional_tree_manifest import (
    RegionalTreeManifestError,
    build_xiaomi_regional_manifest_from_tree,
)
from .repair_readiness import build_repair_readiness
from .transports.adb import AdbProbe
from .transports.apple import AppleProbe
from .transports.fastboot import FastbootProbe
from .transports.mtk_meta import MtkMetaProbe
from .transports.qualcomm_edl import QualcommEdlProbe
from .transports.samsung_download import SamsungDownloadProbe
from .transports.spd import SpdDownloadProbe
from .transports.spd_diagnostic import SpdDiagnosticProbe
from .transports.universal_usb import UniversalUsbProbe
from .transports.xiaomi_regional_manifest import XiaomiRegionalManifestProbe


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ttg-xray", description="TTG Device X-Ray")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Run a read-only device scan")
    scan.add_argument("--output", type=Path, default=Path("scans"))
    scan.add_argument("--mission", default="identify-and-plan")
    scan.add_argument(
        "--deep", action="store_true", help="Collect additional read-only diagnostics"
    )
    scan.add_argument(
        "--reference-manifest",
        type=Path,
        help="Compare available hashes with an operator-supplied exact-build manifest",
    )
    inspect = subparsers.add_parser("inspect-partition", help="Inspect a local raw partition image")
    inspect.add_argument("path", type=Path)
    inspect.add_argument("--kind", choices=["boot", "filesystem", "raw"], required=True)
    inspect.add_argument("--reference", type=Path)
    scan.add_argument(
        "--target-usb",
        action="append",
        default=[],
        metavar="VID:PID",
        help="Select any physically enumerated USB VID:PID as an investigation candidate "
        "without asserting a servicing protocol; may be repeated",
    )
    scan.add_argument(
        "--target-device",
        action="append",
        default=[],
        metavar="INVENTORY_ID",
        help="Select one enumerated endpoint by the 16-hex ID from discover",
    )
    scan.add_argument(
        "--profile-dir",
        type=Path,
        action="append",
        default=[],
        help="Additional profile directory; may be supplied more than once",
    )

    compare = subparsers.add_parser(
        "compare-regional",
        help="Compare two read-only Android firmware-regional manifests",
    )
    compare.add_argument(
        "left",
        type=Path,
        help="Left X-Ray bundle directory, transport_evidence.json, or manifest JSON",
    )
    compare.add_argument(
        "right",
        type=Path,
        help="Right X-Ray bundle directory, transport_evidence.json, or manifest JSON",
    )
    compare.add_argument("--output", type=Path, help="Optional JSON report path")

    regional_tree = subparsers.add_parser(
        "manifest-regional-tree",
        help="Build a read-only Android regional manifest from an extracted ROM tree",
    )
    regional_tree.add_argument("path", type=Path, help="Extracted firmware tree root")
    regional_tree.add_argument("--output", type=Path, help="Optional manifest JSON path")

    ipsw = subparsers.add_parser(
        "inspect-ipsw", help="Inspect an Apple IPSW BuildManifest without restoring"
    )
    ipsw.add_argument("path", type=Path)
    ipsw.add_argument("--output", type=Path)

    discover = subparsers.add_parser(
        "discover", help="Enumerate USB interfaces without model/VID allowlists"
    )
    discover.add_argument(
        "--target-usb",
        action="append",
        default=[],
        metavar="VID:PID",
        help="Mark an OS-present USB endpoint for read-only investigation",
    )
    discover.add_argument(
        "--target-device",
        action="append",
        default=[],
        metavar="INVENTORY_ID",
        help="Mark one enumerated USB interface by its inventory ID",
    )
    discover.add_argument(
        "--output",
        type=Path,
        help="Optional unsigned JSON inventory report (not a signed X-Ray scan)",
    )

    host = subparsers.add_parser(
        "host-scan", help="Collect native read-only host hardware evidence"
    )
    host.add_argument("--output", type=Path, help="New unsigned JSON report path")
    host.add_argument(
        "--acpi-dir", type=Path, help="New directory for validated definition table bytes"
    )
    host.add_argument(
        "--allow-privileged-firmware-reads",
        action="store_true",
        help="Linux only: explicitly permit bounded sudo -n firmware reads if denied",
    )
    host.add_argument(
        "--checkpoint-dir", type=Path, help="Local immutable phase journal; archives live inside it"
    )
    host.add_argument(
        "--resume",
        action="store_true",
        help="Resume a same-instance, same-boot, same-source journal",
    )

    verify = subparsers.add_parser(
        "host-verify", help="Verify local host report and optional ACPI archive integrity"
    )
    verify.add_argument("report", type=Path)
    verify.add_argument("--acpi-dir", type=Path)
    compare_host = subparsers.add_parser(
        "host-compare", help="Compare two verified snapshots of the same OS instance"
    )
    compare_host.add_argument("before", type=Path)
    compare_host.add_argument("after", type=Path)

    acpi = subparsers.add_parser(
        "host-acpi-analyze", help="Offline static ACPI namespace and resource index"
    )
    acpi.add_argument("--acpi-dir", type=Path, required=True)
    acpi.add_argument("--output-dir", type=Path, required=True)
    acpi.add_argument(
        "--decoder", type=Path, required=True, help="Locally reviewed ACPICA iASL binary"
    )
    acpi.add_argument("--decoder-sha256", required=True)

    correlate = subparsers.add_parser(
        "host-acpi-correlate", help="Join native host and static ACPI evidence"
    )
    correlate.add_argument("host_report", type=Path)
    correlate.add_argument("static_index", type=Path)
    correlate.add_argument("--output", type=Path, required=True)

    refresh = subparsers.add_parser(
        "host-refresh", help="Fresh OS bus snapshot with optional same-boot comparison"
    )
    refresh.add_argument("--output", type=Path, required=True)
    refresh.add_argument("--before", type=Path)

    pins = subparsers.add_parser("host-pinctrl", help="Read Linux pinctrl controller metadata")
    pins.add_argument("--output", type=Path, required=True)
    pins.add_argument(
        "--allow-privileged-pinctrl-reads",
        action="store_true",
        help="Explicitly allow bounded sudo -n metadata reads only",
    )

    artifact = subparsers.add_parser("inspect-artifact", help="Identify a bounded local executable without running it")
    artifact.add_argument("path", type=Path)
    artifact.add_argument("--known-sha256")
    security = subparsers.add_parser("security-compare", help="Compare historical read-only Android scan bundles")
    security.add_argument("before", type=Path)
    security.add_argument("after", type=Path)

    subparsers.add_parser("doctor", help="Check local transport tools")
    return parser


def _helper_status(prefix: str) -> dict[str, bool]:
    return {
        "helper_configured": bool(os.environ.get(f"{prefix}_HELPER", "").strip()),
        "evidence_file_configured": bool(os.environ.get(f"{prefix}_EVIDENCE_FILE", "").strip()),
    }


def _diagnostic_observation(observation: TransportObservation) -> dict[str, Any]:
    identifiers = observation.identifiers
    capabilities = observation.capabilities
    return {
        "transport": observation.transport.value,
        "mode": observation.mode,
        "available": observation.available,
        "connected": observation.connected,
        "evidence_scope": str(capabilities.get("evidence_scope", "")),
        "region": str(identifiers.get("region", "")),
        "usb_vid": str(identifiers.get("usb_vid", "")),
        "usb_pid": str(identifiers.get("usb_pid", "")),
        "pnp_present": capabilities.get("pnp_present"),
        "pnp_status": str(capabilities.get("pnp_status", "")),
        "transport_confirmed": capabilities.get("transport_confirmed"),
        "helper_configured": bool(capabilities.get("helper_configured", False)),
        "partition_count": len(observation.partitions),
        "warning_count": len(observation.warnings),
    }


def _diagnostic_candidates(bundle: ScanBundle) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for index, candidate in enumerate(bundle.candidates, start=1):
        identity = candidate.identity
        summaries.append(
            {
                "candidate_index": index,
                "link_confidence": candidate.link_confidence,
                "identity": {
                    "platform": identity.platform,
                    "brand": identity.brand,
                    "manufacturer": identity.manufacturer,
                    "marketing_model": identity.marketing_model,
                    "internal_model": identity.internal_model,
                    "board": identity.board,
                    "chipset": identity.chipset,
                    "active_mode": identity.active_mode,
                },
                "observations": [
                    _diagnostic_observation(observation) for observation in candidate.observations
                ],
            }
        )
    return summaries


def _run_regional_compare(args: argparse.Namespace) -> int:
    try:
        report = compare_regional_sources(args.left, args.right)
    except RegionalCompareError as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 2

    body = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(body, encoding="utf-8")
    print(body, end="")
    return 0


def _run_regional_tree_manifest(args: argparse.Namespace) -> int:
    try:
        manifest = build_xiaomi_regional_manifest_from_tree(args.path)
    except RegionalTreeManifestError as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 2

    body = json.dumps(manifest, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(body, encoding="utf-8")
    print(body, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    runner = CommandRunner()
    platform_tools = PlatformToolsRunner(runner)

    if args.command in {"host-verify", "host-compare"}:
        from .host_evidence import read_report, verify, compare

        try:
            payload = (
                verify(read_report(args.report), args.acpi_dir)
                if args.command == "host-verify"
                else compare(read_report(args.before), read_report(args.after))
            )
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(json.dumps({"error": type(exc).__name__, "scope": "host evidence validation"}))
            return 2
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    if args.command == "host-pinctrl":
        from .host_detail import linux_pinctrl
        from .host_evidence import hash_value, source_generation, instance_identity
        import platform
        from datetime import datetime, timezone

        try:
            if platform.system() != "Linux" or args.output.exists():
                raise ValueError("Linux only; new output path required")
            body = {
                "schema": "ttg.xray.host-pinctrl.v1",
                "system": "Linux",
                "source_generation": source_generation(),
                "os_instance_sha256": instance_identity("Linux"),
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "data": linux_pinctrl(allow_privileged=args.allow_privileged_pinctrl_reads),
                "write_allowed": False,
                "signed": False,
            }
            body["evidence_sha256"] = hash_value(body)
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(body, stream, indent=2, sort_keys=True)
            print(
                json.dumps(
                    {
                        "status": body["data"]["status"],
                        "controllers": len(body["data"]["controllers"]),
                        "evidence_sha256": body["evidence_sha256"],
                    }
                )
            )
        except (OSError, ValueError) as exc:
            print(json.dumps({"error": type(exc).__name__, "scope": "Linux pinctrl metadata"}))
            return 2
        return 0

    if args.command == "host-refresh":
        from .host_refresh import capture, delta
        from .host_evidence import read_report

        try:
            if args.output.exists():
                raise ValueError("refresh output already exists")
            snapshot = capture()
            difference = delta(read_report(args.before), snapshot) if args.before else None
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(snapshot, stream, indent=2, sort_keys=True)
            print(
                json.dumps(
                    {
                        "buses": {
                            k: {"count": len(v["nodes"]), "complete": v["complete"]}
                            for k, v in snapshot["buses"].items()
                        },
                        "difference": difference,
                        "evidence_sha256": snapshot["evidence_sha256"],
                    },
                    indent=2,
                )
            )
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(json.dumps({"error": type(exc).__name__, "scope": "host refresh"}))
            return 2
        return 0

    if args.command == "host-acpi-correlate":
        from .host_correlate import correlate
        from .host_evidence import read_report

        try:
            payload = correlate(read_report(args.host_report), read_report(args.static_index))
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(payload, stream, indent=2, sort_keys=True)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(json.dumps({"error": type(exc).__name__, "scope": "host ACPI correlation"}))
            return 2
        print(
            json.dumps(
                {
                    k: payload[k]
                    for k in (
                        "matched",
                        "unmatched_or_ambiguous",
                        "table_set_matches",
                        "evidence_sha256",
                    )
                },
                indent=2,
            )
        )
        return 0

    if args.command == "host-acpi-analyze":
        from .host_acpi import analyze_archive

        try:
            payload = analyze_archive(
                args.acpi_dir, args.output_dir, args.decoder, args.decoder_sha256
            )
        except (OSError, ValueError, TypeError) as exc:
            print(json.dumps({"error": type(exc).__name__, "scope": "offline ACPI analysis"}))
            return 2
        print(
            json.dumps(
                {
                    "input_tables": len(payload["input_tables"]),
                    "indexed_tables": sum(
                        x["index_status"] == "observed" for x in payload["table_results"]
                    ),
                    "definitions": len(payload["definitions"]),
                    "resources": len(payload["resources"]),
                    "collision_candidates": len(payload["collision_candidates"]),
                    "combined_namespace_attempt": payload["combined_namespace_attempt"],
                    "evidence_sha256": payload["evidence_sha256"],
                    "runtime_namespace_proven": False,
                },
                indent=2,
            )
        )
        return 0 if all(x["index_status"] == "observed" for x in payload["table_results"]) else 2

    if args.command == "host-scan":
        from .host_hardware import scan_host

        if args.output and args.output.exists():
            parser_error = {"error": "host report path already exists"}
            print(json.dumps(parser_error))
            return 2
        try:
            if args.checkpoint_dir:
                if args.acpi_dir:
                    raise ValueError("checkpoint manages its own ACPI archive")
                from .host_checkpoint import scan

                payload = scan(
                    args.checkpoint_dir, args.resume, args.allow_privileged_firmware_reads
                )
            else:
                if args.resume:
                    raise ValueError("resume requires checkpoint directory")
                payload = scan_host(
                    runner,
                    archive=args.acpi_dir,
                    allow_privileged=args.allow_privileged_firmware_reads,
                )
        except (OSError, ValueError) as exc:
            print(
                json.dumps(
                    {"error": type(exc).__name__, "scope": "host report or archive creation"}
                )
            )
            return 2
        body = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(body)
        print(body, end="")
        return (
            0
            if any(x["status"] in {"observed", "partial"} for x in payload["sections"].values())
            else 2
        )

    if args.command == "discover":
        try:
            inventory = UniversalUsbProbe(
                runner,
                target_usb=tuple(args.target_usb),
                target_device=tuple(args.target_device),
            ).probe()
        except ValueError as exc:
            print(json.dumps({"error": str(exc), "source": "universal_usb"}))
            return 2
        devices = [
            {
                "vid_pid": str(item.identifiers.get("usb_vid", ""))
                + ":"
                + str(item.identifiers.get("usb_pid", "")),
                "inventory_id": item.identifiers.get("inventory_id", ""),
                "os_interface": item.capabilities.get("os_interface_class", ""),
                "pnp_class": item.capabilities.get("os_pnp_class", ""),
                "selected": item.connected,
                "explicitly_selected": bool(item.capabilities.get("selected_explicitly", False)),
                "protocol_verified": False,
                "write_allowed": False,
            }
            for item in inventory
            if item.capabilities.get("usb_present") is True
        ]
        payload = {
            "schema": "ttg.xray.universal-usb-discovery.v1",
            "evidence_scope": "OS_PRESENT_USB_ONLY",
            "signed": False,
            "host_read_only": True,
            "protocol_verified": False,
            "write_allowed": False,
            "inventory_available": any(item.available for item in inventory),
            "inventory_count": len(devices),
            "inventory_truncated": any(
                item.capabilities.get("inventory_truncated") is True for item in inventory
            ),
            "candidate_count": sum(1 for item in devices if item["selected"]),
            "devices": devices,
            "next_step": (
                "Run signed scan --target-device INVENTORY_ID for one endpoint; "
                "USB presence is not a servicing capability"
            ),
        }
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(
                json.dumps(payload, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
        print(json.dumps(payload, indent=2))
        return 0 if payload["inventory_available"] else 2

    if args.command == "doctor":
        tools = {
            name: (
                platform_tools.exists(name) if name in {"adb", "fastboot"} else runner.exists(name)
            )
            for name in (
                "adb",
                "fastboot",
                "idevice_id",
                "ideviceinfo",
                "irecovery",
                "powershell",
                "pwsh",
                "lsusb",
            )
        }
        print(
            json.dumps(
                {
                    "tools": tools,
                    "transports": {
                        "mtk_meta": {
                            **_helper_status("TTG_MTK_META"),
                            "supported_vid_pid": ["0E8D:2000", "0E8D:2007"],
                        },
                        "qualcomm_edl": {
                            **_helper_status("TTG_QUALCOMM_EDL"),
                            "primary_vid_pid": "05C6:9008",
                        },
                        "spd_download": {
                            **_helper_status("TTG_SPD"),
                            "vendor_hint": "1782",
                        },
                        "spd_diagnostic": {
                            **_helper_status("TTG_SPD_DIAGNOSTIC"),
                            "observed_vid_pid": "1782:4D00",
                            "purpose": "diagnostic-presence-only; no download claim",
                        },
                        "samsung_download": {
                            **_helper_status("TTG_SAMSUNG_DOWNLOAD"),
                            "vendor_hint": "04E8",
                        },
                    },
                    "profiles": {
                        "extra_directory_configured": bool(
                            os.environ.get("TTG_XRAY_PROFILE_DIR", "").strip()
                        )
                    },
                    "bundle_seal": {
                        "signing_key_configured": bool(
                            os.environ.get("TTG_XRAY_SIGNING_KEY", "").strip()
                        ),
                        "signer_key_id": os.environ.get(
                            "TTG_XRAY_SIGNING_KEY_ID", "ttg-xray-local"
                        ),
                    },
                },
                indent=2,
            )
        )
        return 0

    if args.command in {"inspect-artifact", "security-compare"}:
        from .analyzers.artifact_identity import inspect_artifact
        from .analyzers.security_state import compare_security

        try:
            report = (inspect_artifact(args.path, args.known_sha256)
                      if args.command == "inspect-artifact"
                      else compare_security(args.before, args.after))
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(json.dumps({"error": type(exc).__name__, "scope": "read-only evidence"}))
            return 2
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.command == "inspect-partition":
        try:
            print(json.dumps(inspect_partition(args.path, args.kind, args.reference), indent=2))
            return 0
        except (OSError, ValueError) as exc:
            print(json.dumps({"error": str(exc)}))
            return 2

    if args.command == "compare-regional":
        return _run_regional_compare(args)

    if args.command == "manifest-regional-tree":
        return _run_regional_tree_manifest(args)

    if args.command == "inspect-ipsw":
        try:
            report = write_ipsw_report(args.path, args.output)
        except IpswAnalysisError as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        print(json.dumps(report, indent=2))
        return 0

    reference = None
    if args.reference_manifest:
        if not args.deep:
            print(json.dumps({"error": "--reference-manifest requires --deep"}))
            return 2
        try:
            reference = load_reference(args.reference_manifest)
        except (OSError, ValueError) as exc:
            print(json.dumps({"error": str(exc)}))
            return 2

    pipeline = EnhancedXRayPipeline(
        probes=[
            AdbProbe(platform_tools, deep=args.deep),
            XiaomiRegionalManifestProbe(platform_tools),
            FastbootProbe(platform_tools, deep=args.deep, readback_root=args.output),
            MtkMetaProbe(runner),
            QualcommEdlProbe(runner),
            SpdDownloadProbe(runner),
            SpdDiagnosticProbe(runner),
            UniversalUsbProbe(
                runner,
                target_usb=tuple(args.target_usb),
                target_device=tuple(args.target_device),
            ),
            SamsungDownloadProbe(runner),
            AppleProbe(runner),
        ]
    )
    bundle = pipeline.scan(mission=args.mission)

    profile_loader = ProfileLoader(args.profile_dir)
    profile_loader.apply_bundle_matches(bundle)
    profile_payload = bundle.profile_match.to_dict()
    repair_readiness = build_repair_readiness(profile_payload)
    bundle.plan["profile_match"] = profile_payload
    bundle.plan["repair_readiness"] = repair_readiness
    if bundle.profile_match.status == "MATCHED":
        bundle.plan["recommended_profile"] = bundle.profile_match.profile_id
        bundle.plan["adapter_contracts"] = bundle.profile_match.adapter_contracts
        bundle.plan["transport_priority"] = bundle.profile_match.transport_priority

    if args.deep:
        bundle.plan["deep_diagnostics"] = bundle_diagnostics(bundle, reference)
    target = write_bundle(bundle, args.output)
    if args.deep:
        (target / "deep_diagnostics.json").write_text(
            json.dumps(bundle.plan["deep_diagnostics"], indent=2), encoding="utf-8"
        )
    profile_loader.write_match(bundle, target)
    seal = seal_bundle(target, bundle)
    print(
        json.dumps(
            {
                "scan_id": bundle.scan_id,
                "candidate_count": len(bundle.candidates),
                "usb_inventory_count": sum(
                    1
                    for item in bundle.observations
                    if item.transport.value == "usb_inventory"
                    and item.capabilities.get("usb_present") is True
                ),
                "usb_inventory": [
                    {
                        "vid_pid": str(item.identifiers.get("usb_vid", ""))
                        + ":"
                        + str(item.identifiers.get("usb_pid", "")),
                        "inventory_id": item.identifiers.get("inventory_id", ""),
                        "os_interface_class": item.capabilities.get("os_interface_class"),
                        "os_pnp_class": item.capabilities.get("os_pnp_class"),
                        "selected_as_candidate": item.connected,
                        "mode": item.mode,
                        "protocol_verified": False,
                    }
                    for item in bundle.observations
                    if item.transport.value == "usb_inventory"
                    and item.capabilities.get("usb_present") is True
                ],
                "candidate_summaries": _diagnostic_candidates(bundle),
                "selected_candidate_id": bundle.selected_candidate_id,
                "verdict": bundle.certification.verdict.value,
                "certification_scope": "DEVICE_IDENTITY_EVIDENCE",
                "confidence": bundle.certification.confidence,
                "certification_dimensions": bundle.certification.dimensions.to_dict(),
                "identity": bundle.identity.to_dict(),
                "firmware_fingerprint": bundle.firmware.fingerprint_sha256,
                "storage": bundle.storage.to_dict(),
                "profile_match": profile_payload,
                "repair_readiness": repair_readiness,
                "deep_diagnostics": bundle.plan.get("deep_diagnostics"),
                "bundle_seal": seal,
                "output": str(target),
            },
            indent=2,
        )
    )
    return 0 if bundle.certification.verdict.value != "UNSAFE" else 2


if __name__ == "__main__":
    raise SystemExit(main())
