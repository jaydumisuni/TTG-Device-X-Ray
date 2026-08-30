from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

import pytest

from ttg_device_xray.cli import main
from ttg_device_xray.regional_tree_manifest import (
    RegionalTreeManifestError,
    build_xiaomi_regional_manifest_from_tree,
)


def _write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")



def _axml_string_pool(strings: list[str]) -> bytes:
    payload = bytearray()
    offsets: list[int] = []
    for value in strings:
        encoded = value.encode("utf-8")
        if len(value) >= 0x80 or len(encoded) >= 0x80:
            raise ValueError("test AXML strings must be short")
        offsets.append(len(payload))
        payload.extend(bytes((len(value), len(encoded))))
        payload.extend(encoded)
        payload.append(0)
    while len(payload) % 4:
        payload.append(0)
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(payload)
    return (
        struct.pack("<HHI", 0x0001, header_size, size)
        + struct.pack("<IIIII", len(strings), 0, 0x100, strings_start, 0)
        + struct.pack("<" + "I" * len(strings), *offsets)
        + bytes(payload)
    )


def _axml_start_element(
    strings: list[str],
    element: str,
    attributes: dict[str, str],
) -> bytes:
    name_index = strings.index(element)
    encoded_attributes = bytearray()
    for name, value in attributes.items():
        attribute_name = strings.index(name)
        value_index = strings.index(value)
        encoded_attributes.extend(
            struct.pack("<IIIHBBI", 0xFFFFFFFF, attribute_name, value_index, 8, 0, 3, value_index)
        )
    attribute_count = len(attributes)
    size = 16 + 20 + 20 * attribute_count
    return (
        struct.pack("<HHI", 0x0102, 16, size)
        + struct.pack("<II", 1, 0xFFFFFFFF)
        + struct.pack(
            "<IIHHHHHH",
            0xFFFFFFFF,
            name_index,
            20,
            20,
            attribute_count,
            0,
            0,
            0,
        )
        + bytes(encoded_attributes)
    )


def _write_manifest_apk(path: Path, package: str) -> None:
    strings = ["manifest", "package", package]
    chunks = _axml_string_pool(strings) + _axml_start_element(
        strings, "manifest", {"package": package}
    )
    axml = struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", axml)


def _write_overlay_apk(path: Path, package: str, target: str) -> None:
    strings = ["manifest", "package", package, "overlay", "targetPackage", target]
    chunks = (
        _axml_string_pool(strings)
        + _axml_start_element(strings, "manifest", {"package": package})
        + _axml_start_element(strings, "overlay", {"targetPackage": target})
    )
    axml = struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", axml)

def _global_tree(root: Path) -> Path:
    _write(
        root / "system/system/build.prop",
        "ro.build.display.id=AQ3A.240912.001\n"
        "ro.build.version.incremental=OS2.0.9.0.VMWMIXM\n"
        "ro.product.locale=en-GB\n"
        "ro.system.build.fingerprint=qti/missi/missi:15/AQ3A.240912.001/OS2.0.9.0.VMWMIXM:user/release-keys\n",
    )
    _write(
        root / "product/etc/build.prop",
        "ro.product.build.fingerprint=Xiaomi/sky/missi:15/AQ3A.240912.001/OS2.0.9.0.VMWMIXM:user/release-keys\n"
        "ro.miui.ui.version.code=816\n"
        "ro.miui.ui.version.name=V816\n"
        "ro.com.google.gmsversion=15_202501\n",
    )
    _write(
        root / "system_ext/etc/build.prop",
        "ro.system_ext.build.fingerprint=qti/missi/missi:15/AQ3A.240912.001/OS2.0.9.0.VMWMIXM:user/release-keys\n",
    )
    _write(
        root / "vendor/build.prop",
        "ro.vendor.build.fingerprint=Redmi/sky/sky:12/SKQ1.230118.001/OS2.0.9.0.VMWMIXM:user/release-keys\n",
    )
    _write(
        root / "mi_ext/etc/build.prop",
        "ro.product.mod_device=sky_global\n"
        "ro.miui.build.region=global\n"
        "ro.com.google.clientidbase=android-xiaomi\n",
    )
    _write(root / "cust/etc/business.prop", "ro.miui.business.version=sky.mi.1.1.0278\n")
    _write(
        root / "cust/etc/cust_apps_request_config",
        "repository_url=https://example.invalid device=sky romRegion=global "
        "romVersionType=stable profile=1 custprop=None testConfigId= "
        "currentSku=MI custVersion=sky.mi.1.1.0278",
    )
    _write(
        root / "cust/etc/cust_apps_config",
        json.dumps(
            {
                "status": 0,
                "targetProduct": "sky",
                "romRegion": "global",
                "romVersionType": "stable",
                "isTest": False,
                "appNum": 1,
                "data": [
                    {
                        "packageId": "cn.wps.moffice_eng_63",
                        "packageName": "cn.wps.moffice_eng",
                        "otaSkip": True,
                        "launcherIconLocation": 0,
                        "custConfig": [
                            {
                                "targetProduct": "sky",
                                "custVariants": "global",
                                "enable": True,
                                "subarea": "cust",
                            }
                        ],
                    }
                ],
            }
        ),
    )
    _write(
        root / "cust/app/customized/partner-cn.wps.moffice_eng_63/partner-cn.wps.moffice_eng_63.apk"
    )
    _write(root / "product/priv-app/GmsCore/GmsCore.apk")
    _write(root / "system_ext/priv-app/GoogleServicesFramework/GoogleServicesFramework.apk")
    _write(root / "product/priv-app/Phonesky/Phonesky.apk")
    _write_manifest_apk(
        root / "product/app/MiuiExample/MiuiExample.apk",
        "com.miui.example",
    )
    _write_overlay_apk(
        root / "product/overlay/TestMiuiSettingsOverlay.apk",
        "com.android.settings.overlay.miui",
        "com.android.settings",
    )
    return root


def test_build_xiaomi_regional_manifest_from_extracted_tree(tmp_path: Path) -> None:
    root = _global_tree(tmp_path / "tree")

    manifest = build_xiaomi_regional_manifest_from_tree(root)

    assert manifest["schema"] == "ttg.xray.android-regional-manifest.v3"
    assert manifest["kind"] == "firmware_regional_evidence"
    assert manifest["region_inference"] == {
        "region": "GLOBAL",
        "source": "ro.miui.build.region",
        "value": "global",
    }
    assert manifest["regional_properties"]["ro.build.version.incremental"] == "OS2.0.9.0.VMWMIXM"
    assert manifest["regional_properties"]["ro.product.mod_device"] == "sky_global"
    assert manifest["regional_properties"]["ro.com.google.gmsversion"] == "15_202501"

    selector = manifest["xiaomi_customization_selector"]
    assert selector["status"] == "COLLECTED"
    assert selector["cust_variant"] == ""
    assert selector["consistency"]["checks"]["cust_variant_matches_request_sku"] is None
    assert selector["business_version"] == "sky.mi.1.1.0278"
    assert selector["request"]["currentSku"] == "MI"
    assert selector["preload_policy"]["packages"][0]["package"] == "cn.wps.moffice_eng"

    assert manifest["xiaomi_mi_ext"]["present"] is True
    assert manifest["xiaomi_mi_ext"]["buildprop.ro.miui.build.region"] == "global"


def test_offline_tree_manifest_hashes_relevant_files_and_maps_google_stack(tmp_path: Path) -> None:
    root = _global_tree(tmp_path / "tree")

    manifest = build_xiaomi_regional_manifest_from_tree(root)

    files = {item["path"]: item for item in manifest["customization_files"]}
    assert files["/cust/etc/business.prop"]["partition"] == "cust"
    assert len(files["/cust/etc/business.prop"]["sha256"]) == 64
    assert files["/mi_ext/etc/build.prop"]["partition"] == "mi_ext"
    assert manifest["customization_file_collection"]["status"] == "COLLECTED"
    assert manifest["customization_file_collection"]["file_count"] == len(files)

    google = manifest["google_stack"]
    assert google["com.google.android.gms"] == {
        "path": "/product/priv-app/GmsCore/GmsCore.apk",
        "partition": "product",
        "known_to_package_manager": True,
        "known_system_package": True,
    }
    assert google["com.google.android.gsf"]["known_to_package_manager"] is True
    assert google["com.android.vending"]["known_to_package_manager"] is True

    packages = {item["package"]: item for item in manifest["regional_packages"]}
    assert packages["cn.wps.moffice_eng"]["partition"] == "cust"
    assert packages["com.google.android.gms"]["partition"] == "product"
    assert packages["com.miui.example"] == {
        "package": "com.miui.example",
        "path": "/product/app/MiuiExample/MiuiExample.apk",
        "partition": "product",
        "known_system_package": True,
    }

    assert manifest["regional_overlays"] == [
        {
            "target": "com.android.settings",
            "package": "com.android.settings.overlay.miui",
            "enabled": None,
        }
    ]


def test_manifest_regional_tree_cli_writes_canonical_json(tmp_path: Path) -> None:
    root = _global_tree(tmp_path / "tree")
    output = tmp_path / "global-manifest.json"

    rc = main(["manifest-regional-tree", str(root), "--output", str(output)])

    assert rc == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["kind"] == "firmware_regional_evidence"
    assert payload["region_inference"]["region"] == "GLOBAL"


def test_manifest_builder_rejects_missing_tree(tmp_path: Path) -> None:
    with pytest.raises(RegionalTreeManifestError, match="regional tree not found"):
        build_xiaomi_regional_manifest_from_tree(tmp_path / "missing")
