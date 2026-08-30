from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Iterable

from .transports.android_regional import AndroidRegionalProbe
from .transports.xiaomi_cust_selector import (
    parse_xiaomi_cust_selector,
    selector_consistency,
)
from .transports.xiaomi_regional_manifest import XiaomiRegionalManifestProbe


class RegionalTreeManifestError(ValueError):
    """Raised when an extracted Android firmware tree cannot be read safely."""


_PROPERTY_FILES = (
    Path("system/system/build.prop"),
    Path("system/build.prop"),
    Path("product/etc/build.prop"),
    Path("system_ext/etc/build.prop"),
    Path("vendor/build.prop"),
    Path("odm/etc/build.prop"),
    Path("mi_ext/etc/build.prop"),
)

_SELECTOR_FILES = (
    ("cust_variant", Path("cust/cust_variant")),
    ("business_prop", Path("cust/etc/business.prop")),
    ("request_config", Path("cust/etc/cust_apps_request_config")),
    ("apps_config", Path("cust/etc/cust_apps_config")),
)

_CUSTOMIZATION_ROOTS = (
    (Path("cust"), 5),
    (Path("mi_ext"), 8),
    (Path("product/etc/sysconfig"), 3),
    (Path("product/etc/permissions"), 3),
    (Path("system_ext/etc/sysconfig"), 3),
    (Path("system_ext/etc/permissions"), 3),
    (Path("vendor/etc"), 2),
    (Path("odm/etc"), 2),
)

_GOOGLE_APK_CANDIDATES: dict[str, tuple[Path, ...]] = {
    "com.google.android.gms": (Path("product/priv-app/GmsCore/GmsCore.apk"),),
    "com.google.android.gsf": (
        Path("system_ext/priv-app/GoogleServicesFramework/GoogleServicesFramework.apk"),
    ),
    "com.google.android.gsf.login": (
        Path("product/priv-app/GoogleLoginService/GoogleLoginService.apk"),
    ),
    "com.android.vending": (Path("product/priv-app/Phonesky/Phonesky.apk"),),
    "com.google.android.configupdater": (
        Path("product/priv-app/ConfigUpdater/ConfigUpdater.apk"),
    ),
    "com.google.android.partnersetup": (
        Path("product/priv-app/GooglePartnerSetup/GooglePartnerSetup.apk"),
    ),
    "com.google.android.onetimeinitializer": (
        Path("product/priv-app/GoogleOneTimeInitializer/GoogleOneTimeInitializer.apk"),
    ),
    "com.google.android.setupwizard": (
        Path("system_ext/priv-app/SetupWizard/SetupWizard.apk"),
    ),
    "com.google.android.syncadapters.contacts": (
        Path("product/app/GoogleContactsSyncAdapter/GoogleContactsSyncAdapter.apk"),
    ),
    "com.google.android.syncadapters.calendar": (
        Path("product/app/GoogleCalendarSyncAdapter/GoogleCalendarSyncAdapter.apk"),
    ),
    "com.google.android.backuptransport": (
        Path("product/priv-app/GoogleBackupTransport/GoogleBackupTransport.apk"),
    ),
    "com.google.android.feedback": (
        Path("system_ext/priv-app/GoogleFeedback/GoogleFeedback.apk"),
    ),
}

_PACKAGE_NAME_RE = re.compile(
    r"^(?:com|cn|org|net|tv|video)\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$"
)


def build_xiaomi_regional_manifest_from_tree(root: Path) -> dict[str, Any]:
    """Build a canonical read-only Xiaomi regional manifest from an extracted ROM tree.

    The input is expected to contain partition directories such as ``product``,
    ``system_ext``, ``vendor``, ``odm``, ``mi_ext`` and ``cust``. The collector
    never modifies the tree and deliberately records only evidence that can be
    recovered from firmware files without pretending to know current-user state.
    """

    tree = root.expanduser()
    if not tree.is_dir():
        raise RegionalTreeManifestError(f"regional tree not found: {tree}")

    properties = _regional_properties(tree)
    region_inference = AndroidRegionalProbe._infer_region(properties)
    selector = _xiaomi_selector(tree)
    selector_record = {
        **selector,
        "consistency": selector_consistency(selector, properties),
    }
    files = _customization_files(tree)
    collection = {
        "status": "COLLECTED",
        "return_code": 0,
        "timed_out": False,
        "file_count": len(files),
    }
    google_stack = _google_stack(tree)
    regional_packages = _regional_packages(tree, selector_record, google_stack)

    return {
        "schema": XiaomiRegionalManifestProbe.MANIFEST_SCHEMA,
        "kind": "firmware_regional_evidence",
        "region_inference": region_inference,
        "regional_properties": properties,
        "regional_packages": regional_packages,
        "google_stack": google_stack,
        "regional_overlays": _regional_overlays(tree),
        "customization_file_collection": collection,
        "customization_files": files,
        "xiaomi_customization_selector": selector_record,
        "xiaomi_mi_ext": _mi_ext_record(tree),
    }


def _regional_properties(tree: Path) -> dict[str, str]:
    wanted = set(AndroidRegionalProbe.PROPERTY_KEYS)
    properties: dict[str, str] = {}
    for relative in _PROPERTY_FILES:
        path = tree / relative
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key in wanted:
                properties[key] = value.strip()
    return properties


def _xiaomi_selector(tree: Path) -> dict[str, Any]:
    lines: list[str] = []
    for tag, relative in _SELECTOR_FILES:
        canonical = "/" + relative.as_posix()
        lines.append(f"TTG_XIAOMI_CUST_BEGIN|{tag}|{canonical}")
        path = tree / relative
        if path.is_file():
            try:
                body = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                body = "TTG_XIAOMI_CUST_MISSING"
            lines.append(body.rstrip("\n"))
        else:
            lines.append("TTG_XIAOMI_CUST_MISSING")
        lines.append(f"TTG_XIAOMI_CUST_END|{tag}")
    parsed = parse_xiaomi_cust_selector("\n".join(lines))
    if parsed.get("cust_variant") == "TTG_XIAOMI_CUST_MISSING":
        parsed["cust_variant"] = ""
    return parsed



def _regional_overlays(tree: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for partition in ("product", "system_ext", "vendor", "odm", "mi_ext"):
        root = tree / partition
        if not root.is_dir():
            continue
        for apk in root.rglob("*.apk"):
            if "overlay" not in {part.lower() for part in apk.relative_to(root).parts[:-1]}:
                continue
            identity = _overlay_identity_from_apk(apk)
            if identity is None:
                continue
            package, target = identity
            records.append({"target": target, "package": package, "enabled": None})
    regional = AndroidRegionalProbe._regional_overlays(records)
    unique = {(item["target"], item["package"]): item for item in regional}
    return [unique[key] for key in sorted(unique)]


def _overlay_identity_from_apk(path: Path) -> tuple[str, str] | None:
    try:
        with zipfile.ZipFile(path) as archive:
            payload = archive.read("AndroidManifest.xml")
    except (OSError, KeyError, zipfile.BadZipFile):
        return None
    return _overlay_identity_from_axml(payload)


def _overlay_identity_from_axml(payload: bytes) -> tuple[str, str] | None:
    metadata = _manifest_metadata_from_axml(payload)
    package = metadata.get("package", "")
    target = metadata.get("targetPackage", "")
    if package and target:
        return package, target
    return None


def _apk_package_from_apk(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as archive:
            payload = archive.read("AndroidManifest.xml")
    except (OSError, KeyError, zipfile.BadZipFile):
        return ""
    return _manifest_metadata_from_axml(payload).get("package", "")


def _manifest_metadata_from_axml(payload: bytes) -> dict[str, str]:
    if len(payload) < 8:
        return {}
    try:
        chunk_type, _, total_size = struct.unpack_from("<HHI", payload, 0)
    except struct.error:
        return {}
    if chunk_type != 0x0003 or total_size > len(payload):
        return {}

    strings: list[str] | None = None
    metadata: dict[str, str] = {}
    offset = 8
    while offset + 8 <= total_size:
        try:
            current_type, header_size, chunk_size = struct.unpack_from("<HHI", payload, offset)
        except struct.error:
            return {}
        if chunk_size < 8 or offset + chunk_size > total_size:
            return {}
        if current_type == 0x0001:
            strings = _decode_axml_string_pool(payload, offset)
        elif current_type == 0x0102 and strings is not None:
            element, attributes = _decode_axml_start_element(
                payload, offset, header_size, chunk_size, strings
            )
            if element == "manifest" and attributes.get("package"):
                metadata["package"] = attributes["package"]
            elif element == "overlay" and attributes.get("targetPackage"):
                metadata["targetPackage"] = attributes["targetPackage"]
        offset += chunk_size
    return metadata


def _decode_axml_string_pool(payload: bytes, offset: int) -> list[str]:
    try:
        _, header_size, chunk_size = struct.unpack_from("<HHI", payload, offset)
        string_count, _, flags, strings_start, _ = struct.unpack_from(
            "<IIIII", payload, offset + 8
        )
    except struct.error:
        return []
    if header_size < 28 or offset + chunk_size > len(payload):
        return []
    offsets_start = offset + header_size
    offsets_end = offsets_start + 4 * string_count
    if offsets_end > offset + chunk_size:
        return []
    try:
        relative_offsets = struct.unpack_from(
            "<" + "I" * string_count, payload, offsets_start
        ) if string_count else ()
    except struct.error:
        return []

    utf8 = bool(flags & 0x100)
    strings: list[str] = []
    for relative in relative_offsets:
        cursor = offset + strings_start + relative
        if cursor >= offset + chunk_size:
            return []
        try:
            if utf8:
                _, cursor = _decode_axml_utf8_length(payload, cursor)
                byte_length, cursor = _decode_axml_utf8_length(payload, cursor)
                end = cursor + byte_length
                if end > offset + chunk_size:
                    return []
                strings.append(payload[cursor:end].decode("utf-8", errors="replace"))
            else:
                char_length, cursor = _decode_axml_utf16_length(payload, cursor)
                end = cursor + char_length * 2
                if end > offset + chunk_size:
                    return []
                strings.append(payload[cursor:end].decode("utf-16le", errors="replace"))
        except (IndexError, struct.error):
            return []
    return strings


def _decode_axml_utf8_length(payload: bytes, offset: int) -> tuple[int, int]:
    first = payload[offset]
    offset += 1
    if first & 0x80:
        value = ((first & 0x7F) << 8) | payload[offset]
        return value, offset + 1
    return first, offset


def _decode_axml_utf16_length(payload: bytes, offset: int) -> tuple[int, int]:
    first = struct.unpack_from("<H", payload, offset)[0]
    offset += 2
    if first & 0x8000:
        second = struct.unpack_from("<H", payload, offset)[0]
        return ((first & 0x7FFF) << 16) | second, offset + 2
    return first, offset


def _decode_axml_start_element(
    payload: bytes,
    offset: int,
    header_size: int,
    chunk_size: int,
    strings: list[str],
) -> tuple[str, dict[str, str]]:
    if header_size < 16 or chunk_size < 36:
        return "", {}
    try:
        _, name_index = struct.unpack_from("<II", payload, offset + 16)
        attribute_start, attribute_size, attribute_count = struct.unpack_from(
            "<HHH", payload, offset + 24
        )
    except struct.error:
        return "", {}
    if name_index >= len(strings) or attribute_size < 20:
        return "", {}
    attributes_offset = offset + 16 + attribute_start
    attributes: dict[str, str] = {}
    for index in range(attribute_count):
        current = attributes_offset + index * attribute_size
        if current + 20 > offset + chunk_size:
            return "", {}
        try:
            _, attribute_name, raw_value = struct.unpack_from("<III", payload, current)
            _, _, data_type, data = struct.unpack_from("<HBBI", payload, current + 12)
        except struct.error:
            return "", {}
        if attribute_name >= len(strings):
            continue
        value_index = raw_value
        if value_index == 0xFFFFFFFF and data_type == 0x03:
            value_index = data
        if value_index == 0xFFFFFFFF or value_index >= len(strings):
            continue
        attributes[strings[attribute_name]] = strings[value_index]
    return strings[name_index], attributes

def _customization_files(tree: Path) -> list[dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for relative_root, max_depth in _CUSTOMIZATION_ROOTS:
        local_root = tree / relative_root
        if not local_root.is_dir():
            continue
        for path in local_root.rglob("*"):
            if not path.is_file():
                continue
            nested = path.relative_to(local_root)
            if len(nested.parts) > max_depth:
                continue
            canonical = _canonical_path(tree, path)
            if not XiaomiRegionalManifestProbe._is_region_relevant_path(canonical):
                continue
            try:
                size = path.stat().st_size
                digest = _sha256_file(path)
            except OSError:
                continue
            records[canonical] = {
                "path": canonical,
                "partition": XiaomiRegionalManifestProbe._partition_for_path(canonical),
                "size_bytes": size,
                "sha256": digest,
            }
    return [records[path] for path in sorted(records)][:1000]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_path(tree: Path, path: Path) -> str:
    relative = path.relative_to(tree)
    parts = relative.parts
    if len(parts) >= 2 and parts[0] == "system" and parts[1] == "system":
        parts = ("system", *parts[2:])
    return "/" + "/".join(parts)


def _google_stack(tree: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for package in AndroidRegionalProbe.GOOGLE_STACK_PACKAGES:
        local = _first_existing(tree, _GOOGLE_APK_CANDIDATES.get(package, ()))
        canonical = _canonical_path(tree, local) if local is not None else ""
        present = bool(canonical)
        result[package] = {
            "path": canonical,
            "partition": (
                XiaomiRegionalManifestProbe._partition_for_path(canonical)
                if canonical
                else "unknown"
            ),
            "known_to_package_manager": present,
            "known_system_package": present,
        }
    return result


def _first_existing(tree: Path, candidates: Iterable[Path]) -> Path | None:
    for relative in candidates:
        path = tree / relative
        if path.is_file():
            return path
    return None


def _regional_packages(
    tree: Path,
    selector: dict[str, Any],
    google_stack: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}

    for package, item in google_stack.items():
        path = str(item.get("path", ""))
        if not path or not AndroidRegionalProbe._is_regional_package(package):
            continue
        records[package] = {
            "package": package,
            "path": path,
            "partition": str(item.get("partition", "unknown")),
            "known_system_package": bool(item.get("known_system_package")),
        }

    preload = selector.get("preload_policy") if isinstance(selector, dict) else {}
    packages = preload.get("packages") if isinstance(preload, dict) else []
    if isinstance(packages, list):
        for item in packages:
            if not isinstance(item, dict):
                continue
            package = str(item.get("package", "")).strip()
            package_id = str(item.get("package_id", "")).strip()
            if not package or not AndroidRegionalProbe._is_regional_package(package):
                continue
            relative = Path(
                "cust/app/customized"
            ) / f"partner-{package_id}" / f"partner-{package_id}.apk"
            local = tree / relative
            canonical = _canonical_path(tree, local) if local.is_file() else ""
            records[package] = {
                "package": package,
                "path": canonical,
                "partition": (
                    XiaomiRegionalManifestProbe._partition_for_path(canonical)
                    if canonical
                    else "unknown"
                ),
                "known_system_package": False,
            }

    for path in tree.rglob("*.apk"):
        package = _apk_package_from_apk(path) or _package_name_from_path(path)
        if not package or not AndroidRegionalProbe._is_regional_package(package):
            continue
        canonical = _canonical_path(tree, path)
        records.setdefault(
            package,
            {
                "package": package,
                "path": canonical,
                "partition": XiaomiRegionalManifestProbe._partition_for_path(canonical),
                "known_system_package": not canonical.startswith("/cust/"),
            },
        )

    return [records[package] for package in sorted(records)]


def _package_name_from_path(path: Path) -> str:
    for raw in (path.stem, path.parent.name):
        candidate = raw.strip()
        if candidate.startswith("partner-"):
            candidate = candidate.removeprefix("partner-")
            candidate = re.sub(r"_\d+(?:_\d+)?(?:_track)?$", "", candidate)
        if _PACKAGE_NAME_RE.fullmatch(candidate):
            return candidate
    return ""


def _mi_ext_record(tree: Path) -> dict[str, Any]:
    root = tree / "mi_ext"
    record: dict[str, Any] = {
        "present": root.is_dir(),
        "status": "COLLECTED",
        "provenance": "extracted_tree",
    }
    build_prop = root / "etc/build.prop"
    if not build_prop.is_file():
        return record
    try:
        values = _parse_all_properties(build_prop)
    except OSError:
        return record
    for key in (
        "ro.miui.build.region",
        "ro.com.google.clientidbase",
        "ro.com.google.clientidbase.ms",
    ):
        if values.get(key):
            record[f"buildprop.{key}"] = values[key]
    return record


def _parse_all_properties(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values
