"""macOS native collector candidate. Fixture-qualified until physical macOS proof."""
from __future__ import annotations

from hashlib import sha256
import json
import plistlib
import re
from typing import Any

from .command import Runner

MAX_OUTPUT=8*1024*1024
MAX_ROWS=512
# Allowlist native observation fields. Never emit machine serials, UUIDs,
# usernames, network addresses, mount paths or opaque IORegistry blobs.
PROFILER_FIELDS=frozenset({
    "_name","_items","machine_model","machine_name","chip_type","cpu_type",
    "number_processors","number_cores","physical_memory","current_processor_speed",
    "boot_rom_version","system_firmware_version","os_loader_version","smc_version_system",
    "dimm_size","dimm_type","dimm_speed","dimm_status","dimm_manufacturer","dimm_part_number",
    "sppci_model","sppci_vendor","sppci_device_type","sppci_bus","sppci_vram",
    "sppci_vram_shared","spdisplays_vendor","spdisplays_device-id","spdisplays_revision-id",
    "spdisplays_metal","spdisplays_resolution","spdisplays_pixels","spdisplays_refresh-rate",
    "spdisplays_display_type","spdisplays_connection_type","spdisplays_online",
    "spdisplays_main","spdisplays_mirror","spdisplays_ndrvs","spdisplays_display-product-id",
    "spdisplays_display-vendor-id","spdisplays_ambient_brightness","spdisplays_builtin",
    "spdisplays_display_type","spdisplays_metalfamily","spdisplays_total-vram",
})
BATTERY_FIELDS=frozenset({"AppleRawCurrentCapacity","AppleRawMaxCapacity","CurrentCapacity",
                         "MaxCapacity","DesignCapacity","Voltage","Amperage","InstantAmperage",
                         "CycleCount","Temperature","IsCharging","ExternalConnected","BatteryInstalled"})
DISK_FIELDS=frozenset({"DeviceIdentifier","Size","Content","WholeDisk","PartOfWhole",
                       "Partitions","APFSVolumes","APFSContainerReference","APFSPhysicalStores",
                       "AllDisks","AllDisksAndPartitions","VolumeKind","Internal","SolidState",
                       "VirtualOrPhysical","BusProtocol","FilesystemType"})


def allow(value: Any, fields: frozenset[str], depth: int=0) -> Any:
    if depth>12:
        raise ValueError("native report nesting bound")
    if isinstance(value,list):
        if len(value)>MAX_ROWS:
            raise ValueError("native report row bound")
        return [allow(x,fields,depth+1) for x in value]
    if isinstance(value,dict):
        return {k:allow(v,fields,depth+1) for k,v in value.items() if k in fields}
    if type(value) in (str,int,float,bool):
        return value[:1024] if isinstance(value,str) else value
    return None


def obs(source: str, data: Any, status: str="observed", **kwargs) -> dict:
    return {"source":source,"status":status,"data":data,**kwargs}


def query(runner: Runner, argv: list[str], fmt: str, timeout: int=20) -> Any:
    r=runner.run(argv,timeout=timeout)
    if r.return_code or r.timed_out or not r.stdout or len(r.stdout)>MAX_OUTPUT:
        raise ValueError("native query unavailable or outside bound")
    if fmt=="json":
        return json.loads(r.stdout)
    if fmt=="plist":
        return plistlib.loads(r.stdout.encode("utf-8"))
    return r.stdout


def profiler(runner: Runner, kind: str) -> dict:
    data=query(runner,["/usr/sbin/system_profiler","-json",kind],"json",30)
    if not isinstance(data,dict) or not isinstance(data.get(kind),list):
        raise ValueError("unexpected system_profiler result")
    return obs("macOS system_profiler "+kind,allow(data[kind],PROFILER_FIELDS),
               "observed" if data[kind] else "empty_observation")


def decode_pci_registry(value: Any) -> dict:
    if not isinstance(value,list) or len(value)>MAX_ROWS:
        raise ValueError("unexpected PCI registry output")
    def uint(v: Any) -> int | None:
        return int.from_bytes(v,"little") if isinstance(v,bytes) and len(v) in (2,4,8) else (
            v if type(v) is int and 0<=v<=0xffffffff else None)
    rows=[]
    for row in value:
        if not isinstance(row,dict):
            raise ValueError("invalid PCI registry object")
        vendor=uint(row.get("vendor-id"))
        device=uint(row.get("device-id"))
        rid=row.get("IORegistryEntryID")
        identifier=sha256(("darwin-registry-id:"+str(rid)).encode()).hexdigest() if type(rid) is int else None
        out={"registry_id":identifier,"name":str(row.get("IORegistryEntryName",""))[:160],
             "vendor_id":vendor,"device_id":device,
             "class_code":uint(row.get("class-code")),
             "revision_id":uint(row.get("revision-id")),
             "subsystem_vendor_id":uint(row.get("subsystem-vendor-id")),
             "subsystem_id":uint(row.get("subsystem-id")),
             "bundle_identifier":str(row.get("CFBundleIdentifier",""))[:256] or None,
             "location":str(row.get("IORegistryEntryLocation",""))[:160] or None}
        rows.append(out)
    return {"devices":rows,"scope":"IOPCIDevice entries visible to IORegistry; no inferred parent topology",
            "missing_identity":sum(x["vendor_id"] is None or x["device_id"] is None for x in rows)}


HID_FIELDS=frozenset({"VendorID","ProductID","PrimaryUsagePage","PrimaryUsage","Transport",
                      "Product","Manufacturer","IORegistryEntryName","IOClass","CFBundleIdentifier"})
APFS_FIELDS=frozenset({"Containers","ContainerReference","CapacityCeiling","CapacityFree",
                       "PhysicalStores","Volumes","DeviceIdentifier","Size","CapacityInUse",
                       "Roles","FileVault","Encrypted","Locked","Fusion"})


def decode_loaded_kexts(text: str) -> dict:
    """Do not export kernel addresses, UUIDs or dependency indices."""
    rows=[];unknown=0
    for line in text.splitlines():
        if not line.strip():continue
        match=re.search(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,})\s+\(([^()\r\n]{1,80})\)",line)
        if not match:
            unknown+=1;continue
        identifier,version=match.groups()
        rows.append({"bundle_identifier":identifier,"version":version.strip()})
        if len(rows)>4096:raise ValueError("loaded kext count bound")
    return {"loaded":rows,"unparsed_rows":unknown,
            "scope":"loaded kernel extension inventory, not per-device driver binding or functionality"}


def decode_acpi_registry(value: Any) -> dict:
    """Only OS-visible ACPI-plane names, parent paths and selected class identities."""
    if not isinstance(value,list):raise ValueError("unexpected ACPI registry root")
    rows=[]
    def walk(node,parent,depth):
        if depth>32 or len(rows)>=4096 or not isinstance(node,dict):
            raise ValueError("ACPI registry structure bound")
        name=node.get("IORegistryEntryName")
        if not isinstance(name,str) or not name or len(name)>160 or "/" in name:
            raise ValueError("invalid registry entry name")
        path=parent+"/"+name
        rid=node.get("IORegistryEntryID")
        rows.append({"path":path,"parent":parent or None,
            "registry_id":sha256(("darwin-registry-id:"+str(rid)).encode()).hexdigest() if type(rid) is int else None,
            "name":name,"class":node.get("IOObjectClass") if isinstance(node.get("IOObjectClass"),str) else None,
            "firmware_namespace_path_proven":False})
        children=node.get("IORegistryEntryChildren",[])
        if not isinstance(children,list):raise ValueError("invalid registry children")
        for c in children:walk(c,path,depth+1)
    for node in value:walk(node,"",0)
    return {"nodes":rows,"scope":"IOACPIPlane registry hierarchy, not complete AML namespace"}

def collect(runner: Runner) -> dict:
    def cpu():
        keys=("hw.physicalcpu","hw.logicalcpu","hw.physicalcpu_max","hw.logicalcpu_max","hw.optional.arm64","machdep.cpu.brand_string")
        result={}
        for key in keys:
            try:
                result[key]=query(runner,["/usr/sbin/sysctl","-n",key],"text",5)[:256]
            except (OSError,ValueError):
                result[key]=None
        return obs("macOS sysctl",result,"partial" if not result["hw.physicalcpu"] or not result["hw.logicalcpu"] else "observed")
    def pci():
        data=query(runner,["/usr/sbin/ioreg","-a","-r","-c","IOPCIDevice","-d","1"],"plist")
        decoded=decode_pci_registry(data)
        return obs("macOS IORegistry IOPCIDevice",decoded,"partial" if decoded["missing_identity"] else "observed")
    def battery():
        data=query(runner,["/usr/sbin/ioreg","-a","-r","-c","AppleSmartBattery","-d","1"],"plist")
        if not isinstance(data,list):
            raise ValueError("unexpected battery result")
        return obs("macOS IORegistry AppleSmartBattery",allow(data,BATTERY_FIELDS),"observed" if data else "empty_observation")
    def storage():
        data=query(runner,["/usr/sbin/diskutil","list","-plist"],"plist")
        if not isinstance(data,dict):
            raise ValueError("unexpected diskutil result")
        return obs("macOS diskutil list",allow(data,DISK_FIELDS),"partial",reason="OS-visible storage; APFS inner volumes require separate verification")
    def hid():
        data=query(runner,["/usr/sbin/ioreg","-a","-r","-c","IOHIDDevice","-d","1"],"plist")
        if not isinstance(data,list):raise ValueError("unexpected HID inventory")
        return obs("macOS IORegistry IOHIDDevice",allow(data,HID_FIELDS),"observed" if data else "empty_observation")
    def acpi_registry():
        data=query(runner,["/usr/sbin/ioreg","-a","-p","IOACPIPlane","-d","32"],"plist",30)
        decoded=decode_acpi_registry(data)
        return obs("macOS IORegistry IOACPIPlane",decoded,"partial",reason="OS registry plane is not firmware table extraction")
    def apfs():
        data=query(runner,["/usr/sbin/diskutil","apfs","list","-plist"],"plist",30)
        if not isinstance(data,dict) or not isinstance(data.get("Containers"),list):
            raise ValueError("unexpected APFS inventory")
        return obs("macOS diskutil apfs list",allow(data,APFS_FIELDS),"observed" if data["Containers"] else "empty_observation")
    def drivers():
        for cmd in (["/usr/bin/kmutil","showloaded","--list-only"],["/usr/sbin/kextstat","-l"]):
            try:
                d=decode_loaded_kexts(query(runner,cmd,"text",30))
                if d["loaded"]:
                    return obs("macOS "+cmd[0],d,"partial" if d["unparsed_rows"] else "observed")
            except (OSError,ValueError):pass
        raise ValueError("loaded kernel extension list unavailable")
    methods={"cpu":cpu,"board_bios":lambda:profiler(runner,"SPHardwareDataType"),
             "memory":lambda:profiler(runner,"SPMemoryDataType"),
             "display":lambda:profiler(runner,"SPDisplaysDataType"),
             "pci_pnp":pci,"battery":battery,"storage":storage,
             "hid":hid,"acpi_registry":acpi_registry,"apfs":apfs,"drivers":drivers,
             "sleep":lambda:obs("macOS pmset capabilities",query(runner,["/usr/bin/pmset","-g","cap"],"text"),"partial"),
             "os_version":lambda:obs("macOS sw_vers",{
                 k:query(runner,["/usr/bin/sw_vers",flag],"text")[:128]
                 for k,flag in (("product_version","-productVersion"),("build_version","-buildVersion"))})}
    sections={}
    for name,fn in methods.items():
        try:
            sections[name]=fn()
        except (OSError,ValueError,TypeError,plistlib.InvalidFileException):
            sections[name]=obs("macOS native collector "+name,None,"unavailable",reason="native query unavailable or invalid")
    for name in ("thermal","uefi","acpi","resources"):
        sections[name]=obs("macOS "+name,None,"unavailable",reason="native evidence adapter not yet qualified")
    return sections
