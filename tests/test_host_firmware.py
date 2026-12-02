import binascii
import struct
import pytest
from ttg_device_xray.host_firmware import parse_boot_option, parse_ddr4_spd

def test_efi_option_and_bounds():
    desc="Linux".encode("utf-16-le")+b"\0\0"
    path="\\EFI\\BOOT\\BOOTX64.EFI".encode("utf-16-le")+b"\0\0"
    node=struct.pack("<BBH",4,4,len(path)+4)+path+b"\x7f\xff\x04\x00"
    raw=struct.pack("<IIH",7,1,len(node))+desc+node+b"private argument"
    result=parse_boot_option(raw)
    assert result["active"] and result["device_path"][0]["file_path"]=="\\EFI\\BOOT\\BOOTX64.EFI"
    assert "private argument" not in str(result)
    with pytest.raises(ValueError):
        parse_boot_option(raw[:12])

def test_ddr4_crc_and_size():
    b=bytearray(512)
    b[2]=12
    b[4]=5
    b[12]=1
    b[13]=3
    b[329:349]=b"PART".ljust(20,b" ")
    b[325:329]=b"TEST"
    b[126:128]=binascii.crc_hqx(b[:126],0).to_bytes(2,"little")
    r=parse_ddr4_spd(bytes(b))
    assert r["capacity_bytes"]==8*1024**3 and r["part_number"]=="PART"
    assert "TEST" not in str(r)
    b[4]^=1
    with pytest.raises(ValueError):
        parse_ddr4_spd(bytes(b))
