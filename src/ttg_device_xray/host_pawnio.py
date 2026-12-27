"""Windows direct memory acquisition through the signed PawnIO provider.

Only hash-pinned PawnIO modules are loaded. Normal reports exclude raw SPD bytes
and serial fields; raw-byte hashes bind the observation.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Callable

from .host_firmware import parse_ddr4_spd

ASSET_DIR = Path(__file__).resolve().parent / "assets" / "pawnio"
MODULE_HASHES = {
    "SmbusI801.bin": "a0f7d066e7efda28c0e754c1f52dbd8dc280d388ba8575b514a80cb67490530c",
    "IntelMCHBAR.bin": "3f82b832d99b4aac37d2a20fdb7c9baa2a3bc0488612c9019c9484eb0e8a6eae",
}
ADL_RPL_SMBUS_IDS = {0x7AA3, 0x51A3, 0x54A3, 0x7A23}
DDR4_TYPE = 0x0C


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _asset(name: str, root: Path = ASSET_DIR) -> Path:
    path = root / name
    if name in MODULE_HASHES and (not path.is_file() or _sha256(path) != MODULE_HASHES[name]):
        raise ValueError("PawnIO module identity mismatch")
    return path


def _jep106_table(root: Path = ASSET_DIR) -> dict[tuple[int, int], str]:
    path = root / "jep106.ids"
    table: dict[tuple[int, int], str] = {}
    bank = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        if line[0].isspace():
            if bank is None:
                raise ValueError("JEP106 entry without bank")
            code, name = line.split(None, 1)
            table[(bank - 1, int(code))] = name.strip()
        else:
            bank = int(line)
            if not 1 <= bank <= 127:
                raise ValueError("invalid JEP106 bank")
    return table


def _jep106(raw: bytes, offset: int, table: dict[tuple[int, int], str]) -> dict:
    if offset + 2 > len(raw):
        raise ValueError("short SPD manufacturer field")
    bank, code = raw[offset] & 0x7F, raw[offset + 1] & 0x7F
    return {"bank": bank, "code": code, "name": table.get((bank, code))}


def _program_files() -> Path:
    if os.name != "nt":
        raise OSError("PawnIO is Windows-only")
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion",
        0,
        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
    ) as key:
        value, typ = winreg.QueryValueEx(key, "ProgramFilesDir")
    if typ != winreg.REG_SZ:
        raise OSError("invalid ProgramFilesDir")
    return Path(value)


class _PawnModule:
    def __init__(self, module: Path, dll: Path):
        import ctypes as ct
        from ctypes import wintypes as wt

        self.ct, self.wt = ct, wt
        self.lib = ct.WinDLL(str(dll), use_last_error=True)
        self.lib.pawnio_open_win32.argtypes = [ct.POINTER(wt.HANDLE)]
        self.lib.pawnio_open_win32.restype = wt.BOOL
        self.lib.pawnio_load_win32.argtypes = [wt.HANDLE, ct.POINTER(ct.c_ubyte), ct.c_size_t]
        self.lib.pawnio_load_win32.restype = wt.BOOL
        self.lib.pawnio_execute_win32.argtypes = [
            wt.HANDLE,
            ct.c_char_p,
            ct.POINTER(ct.c_uint64),
            ct.c_size_t,
            ct.POINTER(ct.c_uint64),
            ct.c_size_t,
            ct.POINTER(ct.c_size_t),
        ]
        self.lib.pawnio_execute_win32.restype = wt.BOOL
        self.lib.pawnio_close_win32.argtypes = [wt.HANDLE]
        self.lib.pawnio_close_win32.restype = wt.BOOL
        data = module.read_bytes()
        self._blob = (ct.c_ubyte * len(data)).from_buffer_copy(data)
        self.handle = wt.HANDLE()
        if not self.lib.pawnio_open_win32(ct.byref(self.handle)):
            raise OSError(ct.get_last_error(), "pawnio_open")
        if not self.lib.pawnio_load_win32(self.handle, self._blob, len(data)):
            self.close()
            raise OSError(ct.get_last_error(), "pawnio_load")

    def call(self, name: str, inputs: tuple[int, ...] = (), output_count: int = 0) -> list[int]:
        ct = self.ct
        incoming = (ct.c_uint64 * len(inputs))(*inputs) if inputs else None
        outgoing = (ct.c_uint64 * output_count)() if output_count else None
        returned = ct.c_size_t()
        if not self.lib.pawnio_execute_win32(
            self.handle,
            name.encode("ascii"),
            incoming,
            len(inputs),
            outgoing,
            output_count,
            ct.byref(returned),
        ):
            raise OSError(ct.get_last_error(), name)
        if returned.value > output_count:
            raise ValueError("PawnIO output exceeds declared bound")
        return [int(outgoing[i]) for i in range(returned.value)] if outgoing else []

    def close(self) -> None:
        if getattr(self, "handle", None):
            self.lib.pawnio_close_win32(self.handle)
            self.handle = self.wt.HANDLE()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _decode_adl_imc(read32: Callable[[int], int], read64: Callable[[int], int]) -> dict:
    bclk_khz = read64(0x5F60) & 0xFFFFFFFF
    perf = read64(0x5918)
    bios = read32(0x5E04)
    if not 10_000 <= bclk_khz <= 500_000:
        raise ValueError("implausible memory-controller BCLK")
    frequency = ((perf >> 2) & 0xFF) * (bclk_khz / 1000.0)
    frequency *= 1 << ((bios >> 12) & 0x3)
    if (bios & 0xF00) == 0:
        frequency *= 133.34 / 100.0
    if not 100 <= frequency <= 5000:
        raise ValueError("implausible memory-controller frequency")
    sizes, banks = [], []
    for mc in range(2):
        base = mc * 0x10000
        dimm = read32(base + 0xD80C)
        size_half_gib = ((dimm >> 16) & 0x7F) + (dimm & 0x7F)
        sizes.append(size_half_gib)
        for ch in range(2):
            offset = base + ch * 0x800
            cas = read64(offset + 0xE070)
            pre = read64(offset + 0xE000)
            row = {
                "controller": mc,
                "bank": ch,
                "tCL": (cas >> 16) & 0x7F,
                "tRCD": (pre >> 51) & 0xFF,
                "tRP": pre & 0xFF,
                "tRAS": (pre >> 42) & 0x1FF,
            }
            row["tRC"] = row["tRAS"] + row["tRP"]
            banks.append(row)
    return {
        "memory_type": "DDR4",
        "clock_mhz": round(frequency, 3),
        "transfer_rate_mt_s": round(frequency * 2, 3),
        "controller_sizes_bytes": [x * 512 * 1024**2 for x in sizes],
        "active_controller_count": sum(x > 0 for x in sizes),
        "timing_register_banks": banks,
    }


def _select_active_timing_banks(imc: dict, modules: list[dict]) -> list[dict]:
    minima = []
    for module in modules:
        timing = module.get("factory_timing") or {}
        limits = timing.get("limits_ps") or {}
        if all(
            type(limits.get(k)) is int and limits[k] > 0 for k in ("taa_min", "trcd_min", "trp_min")
        ):
            minima.append(limits)
    if not minima:
        return []
    # Different installed modules may have different floors; use the least restrictive
    # real floor and require each live register timing to meet it at the measured clock.
    floor = {k: min(x[k] for x in minima) for k in ("taa_min", "trcd_min", "trp_min")}
    period_ps = 1_000_000 / imc["clock_mhz"]
    selected = []
    for bank in imc["timing_register_banks"]:
        if (
            bank["tCL"] * period_ps >= floor["taa_min"]
            and bank["tRCD"] * period_ps >= floor["trcd_min"]
            and bank["tRP"] * period_ps >= floor["trp_min"]
            and bank["tRAS"] > bank["tRP"] > 0
        ):
            selected.append(dict(bank))
    return selected


def _stable_live_imc(sample: Callable[[], dict], modules: list[dict], attempts: int = 16) -> dict:
    """Require two consecutive valid controller states; reject torn/impossible samples."""
    if not 2 <= attempts <= 32:
        raise ValueError("invalid live-sample bound")
    rates = []
    for module in modules:
        timing = module.get("factory_timing") or {}
        rate = timing.get("derived_max_transfer_rate_mt_s")
        if isinstance(rate, (int, float)) and not isinstance(rate, bool) and rate > 0:
            rates.append(float(rate))
    max_rate = min(rates) if rates else None
    previous = None
    invalid_samples = 0
    transitions = 0
    for attempt in range(1, attempts + 1):
        live = sample()
        active = _select_active_timing_banks(live, modules)
        live = dict(live)
        live["active_timing_banks"] = active
        live["active_memory_channels"] = (
            len(active) if len(active) == live.get("active_controller_count") else None
        )
        if live["active_memory_channels"] is None:
            invalid_samples += 1
            previous = None
            continue
        if max_rate is not None and live["transfer_rate_mt_s"] > max_rate * 1.05:
            invalid_samples += 1
            previous = None
            continue
        signature = (
            live["clock_mhz"],
            live["transfer_rate_mt_s"],
            tuple(live.get("controller_sizes_bytes", [])),
            tuple(
                (x["controller"], x["bank"], x["tCL"], x["tRCD"], x["tRP"], x["tRAS"], x["tRC"])
                for x in active
            ),
        )
        if signature == previous:
            live.update(
                {
                    "status": "observed",
                    "stable_consecutive_samples": 2,
                    "sample_attempts_used": attempt,
                    "sample_attempt_bound": attempts,
                    "discarded_invalid_samples": invalid_samples,
                    "observed_state_transitions": transitions,
                    "active_channel_method": "two consecutive live register states, SPD-bounded and timing-floor cross-checked",
                }
            )
            return live
        if previous is not None:
            transitions += 1
        previous = signature
    raise ValueError("live controller did not stabilize within bound")


def _with_smbus_mutex(fn: Callable[[], dict]) -> dict:
    import ctypes as ct
    from ctypes import wintypes as wt

    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ct.c_void_p, wt.BOOL, wt.LPCWSTR]
    kernel.CreateMutexW.restype = wt.HANDLE
    kernel.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    kernel.WaitForSingleObject.restype = wt.DWORD
    kernel.ReleaseMutex.argtypes = [wt.HANDLE]
    kernel.ReleaseMutex.restype = wt.BOOL
    kernel.CloseHandle.argtypes = [wt.HANDLE]
    kernel.CloseHandle.restype = wt.BOOL
    handle = kernel.CreateMutexW(None, False, "Access_SMBUS.HTP.Method")
    if not handle:
        raise OSError(ct.get_last_error(), "CreateMutex")
    try:
        wait = kernel.WaitForSingleObject(handle, 10_000)
        if wait not in (0, 0x80):
            raise TimeoutError("SMBus mutex unavailable")
        return fn()
    finally:
        kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)


def _read_ddr4_spd(module: _PawnModule) -> dict[int, bytes]:
    def xfer(address: int, direction: int, command: int, protocol: int, data: int = 0) -> int:
        incoming = (address, direction, command, protocol, data, 0, 0, 0, 0)
        out = module.call("ioctl_smbus_xfer", incoming, 5)
        return out[0] if out else 0

    def set_page(page: int) -> None:
        if page not in (0, 1):
            raise ValueError("invalid DDR4 SPD page")
        xfer(0x36 + page, 0, 0, 2, 0xFF)

    found: dict[int, bytes] = {}
    try:
        for slot in range(8):
            try:
                set_page(0)
                memory_type = xfer(0x50 + slot, 1, 2, 2) & 0xFF
            except OSError:
                continue
            if memory_type != DDR4_TYPE:
                continue
            data = bytearray(512)
            for address in range(512):
                set_page(address >> 8)
                data[address] = xfer(0x50 + slot, 1, address & 0xFF, 2) & 0xFF
            found[slot] = bytes(data)
    finally:
        try:
            set_page(0)
        except OSError:
            pass
    return found


def windows_pawnio_memory(asset_root: Path = ASSET_DIR) -> dict:
    if os.name != "nt":
        raise OSError("PawnIO is Windows-only")
    dll = _program_files() / "PawnIO" / "PawnIOLib.dll"
    if not dll.is_file():
        raise OSError("PawnIO provider unavailable")
    table = _jep106_table(asset_root)
    smbus_path = _asset("SmbusI801.bin", asset_root)
    mchbar_path = _asset("IntelMCHBAR.bin", asset_root)

    def acquire_spd() -> dict:
        with _PawnModule(smbus_path, dll) as smbus:
            identity = smbus.call("ioctl_identity", (), 3)
            if len(identity) != 3 or (identity[2] & 0xFFFF) != 0x8086:
                raise ValueError("unexpected SMBus provider identity")
            device_id = (identity[2] >> 16) & 0xFFFF
            raw = _read_ddr4_spd(smbus)
            return {"identity": identity, "device_id": device_id, "raw": raw}

    direct = _with_smbus_mutex(acquire_spd)
    modules = []
    for slot, raw in sorted(direct["raw"].items()):
        decoded = parse_ddr4_spd(raw)
        decoded.update(
            {
                "i2c_device": f"smbus:{slot}",
                "smbus_slot_index": slot,
                "raw_spd_bytes": len(raw),
                "raw_spd_sha256": hashlib.sha256(raw).hexdigest(),
                "module_manufacturer": _jep106(raw, 320, table),
                "dram_manufacturer": _jep106(raw, 350, table),
            }
        )
        modules.append(decoded)

    live = {"status": "unavailable", "reason": "unsupported Intel SMBus generation"}
    if direct["device_id"] in ADL_RPL_SMBUS_IDS:
        try:
            with _PawnModule(mchbar_path, dll) as mch:
                address = mch.call("ioctl_get_mchbar_addr", (), 1)
                if len(address) != 1 or not address[0]:
                    raise ValueError("MCHBAR unavailable")

                def r32(off: int) -> int:
                    out = mch.call("ioctl_read_dword", (off,), 1)
                    if len(out) != 1:
                        raise ValueError("short MCHBAR dword")
                    return out[0] & 0xFFFFFFFF

                def r64(off: int) -> int:
                    out = mch.call("ioctl_read_qword", (off,), 1)
                    if len(out) != 1:
                        raise ValueError("short MCHBAR qword")
                    return out[0] & 0xFFFFFFFFFFFFFFFF

                def sample() -> dict:
                    return _decode_adl_imc(r32, r64)

                live = _stable_live_imc(sample, modules)
                live["mchbar_address"] = address[0]
        except (OSError, ValueError, TimeoutError) as exc:
            live = {"status": "unavailable", "reason": type(exc).__name__, "detail": str(exc)[:160]}

    return {
        "status": "observed" if modules and live.get("status") == "observed" else "partial",
        "provider": {
            "name": "PawnIO",
            "runtime_dependency": "signed PawnIO provider only",
            "module_hashes": dict(MODULE_HASHES),
        },
        "modules": modules,
        "live_controller": live,
        "physical_coverage_proven": False,
        "scope": "direct SMBus SPD plus Intel MCHBAR live controller reads; serial bytes excluded from report",
    }
