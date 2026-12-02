"""Native read-only UEFI, kernel-bound SPD and sensor observations."""
from __future__ import annotations

import binascii
from pathlib import Path
import re
import struct
from uuid import UUID

from .host_detail import read_bytes


EFI_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def parse_boot_option(raw: bytes) -> dict:
    # Linux efivarfs prepends four bytes of variable attributes.
    if len(raw)<12 or len(raw)>65536:
        raise ValueError("invalid EFI load option length")
    variable_attributes, load_attributes, path_len=struct.unpack_from("<IIH",raw)
    pos=10
    while pos+2<=len(raw) and raw[pos:pos+2]!=b"\0\0":
        pos+=2
    if pos+2>len(raw):
        raise ValueError("unterminated load option description")
    description=raw[10:pos].decode("utf-16-le","strict")
    pos+=2
    end=pos+path_len
    if end>len(raw):
        raise ValueError("device path length exceeds load option")
    nodes=[]
    while pos<end:
        if pos+4>end:
            raise ValueError("short EFI device-path header")
        typ, subtype, size=struct.unpack_from("<BBH",raw,pos)
        if size<4 or pos+size>end or len(nodes)>=256:
            raise ValueError("invalid EFI device-path node size")
        data=raw[pos+4:pos+size]
        item={"type":typ,"subtype":subtype,"length":size}
        if (typ,subtype)==(4,1) and size==42:
            num,start,blocks=struct.unpack_from("<IQQ",data)
            item.update(partition_number=num,start_lba=start,size_lba=blocks,
                        partition_format=data[36],signature_type=data[37])
            if data[37]==2:
                item["gpt_partition_guid"]=str(UUID(bytes_le=data[20:36]))
        elif (typ,subtype)==(4,4):
            if len(data)%2 or not data.endswith(b"\0\0"):
                raise ValueError("invalid EFI file path")
            item["file_path"]=data.decode("utf-16-le","strict").rstrip("\0")
        elif (typ,subtype)==(1,1) and size==6:
            item.update(function=data[0],device=data[1])
        nodes.append(item)
        pos+=size
    if path_len and (not nodes or (nodes[-1]["type"],nodes[-1]["subtype"])!=(127,255)):
        raise ValueError("EFI device path missing end-entire node")
    return {"description":description[:512],"active":bool(load_attributes&1),
            "variable_attributes":variable_attributes,"load_attributes":load_attributes,
            "device_path":nodes,"optional_data_length":len(raw)-end,
            "optional_data_excluded":True}


def linux_uefi(sys: Path) -> dict:
    root=sys/"firmware/efi/efivars"
    if not root.is_dir():
        return {"status":"unavailable","reason":"EFI variable interface unavailable"}
    def read(name: str) -> bytes:
        data = read_bytes(root/(name+"-"+EFI_GUID),65536)
        if len(data)<4:
            raise ValueError("short EFI variable header")
        return data
    result={"boot_order":None,"boot_current":None,"boot_next":None,
            "entries":[],"errors":[],"scope":"OS-readable EFI global boot variables only"}
    for name,field in (("BootOrder","boot_order"),("BootCurrent","boot_current"),("BootNext","boot_next")):
        try:
            data=read(name)[4:]
            if len(data)%2 or (name!="BootOrder" and len(data)!=2):
                raise ValueError("invalid EFI boot variable")
            values=[f"{v:04X}" for (v,) in struct.iter_unpack("<H",data)]
            result[field]=values if name=="BootOrder" else values[0]
        except FileNotFoundError:
            if name!="BootNext":
                result["errors"].append(name+": absent")
        except (OSError,ValueError):
            result["errors"].append(name+": denied or invalid")
    names=sorted(x.name for x in root.iterdir() if re.fullmatch(
        r"Boot[0-9A-Fa-f]{4}-"+EFI_GUID,x.name))
    for name in names[:512]:
        try:
            item=parse_boot_option(read(name[:8]))
            item["number"]=name[4:8].upper()
            result["entries"].append(item)
        except (OSError,ValueError,UnicodeError):
            result["errors"].append(name[:8]+": denied or invalid")
    if len(names)>512:
        result["errors"].append("boot entry bound")
    found={x["number"] for x in result["entries"]}
    if result["boot_order"] is not None:
        result["unresolved_order_entries"]=sorted(set(result["boot_order"])-found)
    if result["boot_current"] is not None and result["boot_current"] not in found:
        result["errors"].append("BootCurrent not resolved")
    result["status"]="partial" if result["errors"] or result.get("unresolved_order_entries") else "observed"
    return result


def parse_ddr4_spd(data: bytes) -> dict:
    if len(data)!=512 or data[2]!=0x0c:
        raise ValueError("expected 512-byte DDR4 SPD")
    if binascii.crc_hqx(data[:126],0)!=int.from_bytes(data[126:128],"little"):
        raise ValueError("DDR4 SPD base CRC mismatch")
    density={0:256,1:512,2:1024,3:2048,4:4096,5:8192,6:16384,7:32768,8:12288,9:24576}.get(data[4]&15)
    width={0:4,1:8,2:16,3:32}.get(data[12]&7)
    bus={0:8,1:16,2:32,3:64}.get(data[13]&7)
    ranks=((data[12]>>3)&7)+1
    # Stacked/asymmetric organizations need further decoding. Do not infer.
    monolithic=not bool(data[6]&128)
    symmetric=not bool(data[12]&64)
    capacity=(density*1024**2//8*bus//width*ranks
              if monolithic and symmetric and density and width and bus and bus>=width else None)
    part=data[329:349].decode("ascii","replace").strip(" \0\ufffd")
    return {"memory_type":"DDR4","spd_revision":f"{data[1]>>4}.{data[1]&15}",
            "base_crc_verified":True,"capacity_bytes":capacity,"ranks":ranks,
            "device_width_bits":width,"primary_bus_width_bits":bus,"monolithic":monolithic,
            "symmetric":symmetric,"part_number":part or None,"module_type_code":data[3]&15,
            "serial_excluded":True,"scope":"kernel-bound DDR4 SPD; not an SMBIOS slot assignment"}


def linux_spd(sys: Path) -> dict:
    root=sys/"bus/i2c/devices"
    if not root.is_dir():
        return {"status":"unavailable","modules":[],"reason":"I2C interface unavailable"}
    rows,errors=[],[]
    entries=sorted(x for x in root.iterdir() if re.fullmatch(r"\d+-00[0-9a-fA-F]{2}",x.name))
    for entry in entries[:512]:
        # The existing kernel driver is the sole authority for the type;
        # never bind a driver, open /dev/i2c, or probe arbitrary addresses.
        driver=entry/"driver"
        if not driver.is_symlink() or driver.resolve().name!="ee1004":
            continue
        try:
            if not (entry.resolve().is_relative_to(sys.resolve())):
                raise ValueError("unexpected sysfs path")
            item=parse_ddr4_spd(read_bytes(entry/"eeprom",512))
            item["i2c_device"]=entry.name
            rows.append(item)
        except (OSError,ValueError):
            errors.append(entry.name+": denied or invalid")
    return {"status":"partial" if errors or len(entries)>512 else "observed" if rows else "unavailable",
            "modules":rows,"errors":errors,"supported_driver":"ee1004",
            "scope":"currently kernel-bound DDR4 SPD devices only; missing modules not inferred"}


def linux_sensors(sys: Path) -> dict:
    root=sys/"class/hwmon"
    if not root.is_dir():
        return {"status":"unavailable","sensors":[]}
    rows,errors=[],[]
    for entry in sorted(root.iterdir())[:128]:
        try:
            name=read_bytes(entry/"name",128).decode("ascii").strip()
        except (OSError,ValueError):
            errors.append(entry.name)
            continue
        for path in sorted(entry.glob("*_input"))[:128]:
            m=re.fullmatch(r"(temp|fan|in|curr|power|energy)(\d+)_input",path.name)
            if not m:
                continue
            prefix,index=m.groups()
            try:
                value=int(read_bytes(path,128))
                label=entry/f"{prefix}{index}_label"
                text=read_bytes(label,256).decode("utf-8","replace").strip() if label.is_file() else None
                rows.append({"controller":name,"key":entry.name+"/"+path.name,"label":text,
                             "value":value,"unit":{"temp":"milli_celsius","fan":"rpm","in":"millivolt",
                             "curr":"milliampere","power":"microwatt","energy":"microjoule"}[prefix]})
            except (OSError,ValueError):
                errors.append(entry.name+"/"+path.name)
    return {"status":"partial" if errors else "observed" if rows else "unavailable",
            "sensors":rows,"errors":errors,"scope":"OS hwmon readings, not independent physical sensor calibration"}
