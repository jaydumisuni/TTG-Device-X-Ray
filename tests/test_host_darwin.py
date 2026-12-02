from ttg_device_xray.host_darwin import allow, PROFILER_FIELDS, decode_pci_registry, collect
from ttg_device_xray.models import CommandEvidence

def test_macos_privacy_allowlist():
    raw=[{"machine_model":"MacBookPro16,4","serial_number":"PRIVATE","platform_UUID":"PRIVATE",
          "_items":[{"dimm_size":"8 GB","dimm_serial_number":"PRIVATE"}]}]
    assert allow(raw,PROFILER_FIELDS)==[{"machine_model":"MacBookPro16,4","_items":[{"dimm_size":"8 GB"}]}]

def test_macos_pci_little_endian_and_private_blobs():
    r=decode_pci_registry([{"vendor-id":b"\x86\x80\0\0","device-id":b"\xa6\x46\0\0",
                            "IORegistryEntryID":123,"serial-number":"PRIVATE"}])
    assert r["devices"][0]["vendor_id"]==0x8086
    assert r["devices"][0]["device_id"]==0x46a6
    assert "PRIVATE" not in str(r)

def test_macos_unavailable_is_not_success():
    class Missing:
        def run(self,argv,timeout=20):
            return CommandEvidence(command=argv,return_code=1,stdout="")
    result=collect(Missing())
    assert result["acpi"]["status"]=="unavailable"
    assert result["board_bios"]["status"]=="unavailable"
    assert result["cpu"]["status"]=="partial"
