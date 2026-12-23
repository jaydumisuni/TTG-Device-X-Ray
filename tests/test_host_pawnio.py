
from ttg_device_xray.host_pawnio import (
    _asset,
    _decode_adl_imc,
    _jep106,
    _jep106_table,
    _read_ddr4_spd,
    _select_active_timing_banks,
    _stable_live_imc,
)


def test_pawnio_assets_and_jep106_identity():
    assert _asset("SmbusI801.bin").name == "SmbusI801.bin"
    assert _asset("IntelMCHBAR.bin").name == "IntelMCHBAR.bin"
    table = _jep106_table()
    assert table[(0, 44)] == "Micron Technology"
    assert table[(2, 30)] == "Corsair"
    raw = bytearray(512)
    raw[350:352] = bytes([0x80, 0xAC])
    assert _jep106(bytes(raw), 350, table) == {"bank": 0, "code": 44, "name": "Micron Technology"}


def test_asset_hash_rejects_modified_module(tmp_path):
    (tmp_path / "SmbusI801.bin").write_bytes(b"wrong")
    try:
        _asset("SmbusI801.bin", tmp_path)
        assert False, "modified module admitted"
    except ValueError:
        pass


def test_direct_ddr4_page_reader():
    raw = bytearray((i & 0xFF) for i in range(512))
    raw[2] = 0x0C

    class FakeModule:
        def __init__(self):
            self.page = 0

        def call(self, name, inputs=(), output_count=0):
            assert name == "ioctl_smbus_xfer"
            address, direction, command, protocol, data = inputs[:5]
            assert protocol == 2 and output_count == 5
            if address in (0x36, 0x37) and direction == 0:
                self.page = address - 0x36
                return [0]
            if address == 0x50 and direction == 1:
                return [raw[self.page * 256 + command]]
            raise OSError("absent")

    result = _read_ddr4_spd(FakeModule())
    assert result == {0: bytes(raw)}


def test_adl_live_imc_and_active_bank_selection():
    r32, r64 = {}, {}
    r64[0x5F60] = 100_000
    r64[0x5918] = 16 << 2
    r32[0x5E04] = 0x100
    for mc, size in ((0, 64), (1, 32)):
        base = mc * 0x10000
        r32[base + 0xD80C] = size
        for ch, timing in ((0, (22, 22, 22, 53)), (1, (5, 8, 8, 28))):
            tcl, trcd, trp, tras = timing
            off = base + ch * 0x800
            r64[off + 0xE070] = tcl << 16
            r64[off + 0xE000] = (trcd << 51) | (tras << 42) | trp
    imc = _decode_adl_imc(lambda x: r32[x], lambda x: r64[x])
    assert imc["clock_mhz"] == 1600
    assert imc["transfer_rate_mt_s"] == 3200
    assert imc["active_controller_count"] == 2
    assert imc["controller_sizes_bytes"] == [32 * 1024**3, 16 * 1024**3]
    modules = [
        {"factory_timing": {"limits_ps": {"taa_min": 13750, "trcd_min": 13750, "trp_min": 13750}}}
    ]
    active = _select_active_timing_banks(imc, modules)
    assert [(x["controller"], x["bank"]) for x in active] == [(0, 0), (1, 0)]
    assert all(x["tCL"] == 22 and x["tRC"] == 75 for x in active)


def test_active_bank_selection_requires_factory_floor():
    imc = {
        "clock_mhz": 1600,
        "timing_register_banks": [
            {"controller": 0, "bank": 0, "tCL": 22, "tRCD": 22, "tRP": 22, "tRAS": 53}
        ],
    }
    assert _select_active_timing_banks(imc, []) == []


def test_stable_live_imc_rejects_torn_overclock_and_requires_repeat():
    modules = [
        {
            "factory_timing": {
                "derived_max_transfer_rate_mt_s": 3200,
                "limits_ps": {"taa_min": 13750, "trcd_min": 13750, "trp_min": 13750},
            }
        }
    ]
    good = {
        "memory_type": "DDR4",
        "clock_mhz": 1600.0,
        "transfer_rate_mt_s": 3200.0,
        "controller_sizes_bytes": [32 * 1024**3, 16 * 1024**3],
        "active_controller_count": 2,
        "timing_register_banks": [
            {"controller": 0, "bank": 0, "tCL": 22, "tRCD": 22, "tRP": 22, "tRAS": 53, "tRC": 75},
            {"controller": 1, "bank": 0, "tCL": 22, "tRCD": 22, "tRP": 22, "tRAS": 53, "tRC": 75},
        ],
    }
    torn = dict(good, clock_mhz=2660.0, transfer_rate_mt_s=5320.0)
    states = iter([torn, good, good])
    result = _stable_live_imc(lambda: next(states), modules, 3)
    assert result["clock_mhz"] == 1600.0
    assert result["active_memory_channels"] == 2
    assert result["stable_consecutive_samples"] == 2
    assert result["sample_attempts_used"] == 3
    assert result["discarded_invalid_samples"] == 1


def test_stable_live_imc_rejects_nonrepeating_states():
    modules = [
        {
            "factory_timing": {
                "derived_max_transfer_rate_mt_s": 3200,
                "limits_ps": {"taa_min": 13750, "trcd_min": 13750, "trp_min": 13750},
            }
        }
    ]

    def state(clock, cl):
        return {
            "memory_type": "DDR4",
            "clock_mhz": clock,
            "transfer_rate_mt_s": clock * 2,
            "controller_sizes_bytes": [32 * 1024**3, 16 * 1024**3],
            "active_controller_count": 2,
            "timing_register_banks": [
                {
                    "controller": 0,
                    "bank": 0,
                    "tCL": cl,
                    "tRCD": cl,
                    "tRP": cl,
                    "tRAS": 53,
                    "tRC": 75,
                },
                {
                    "controller": 1,
                    "bank": 0,
                    "tCL": cl,
                    "tRCD": cl,
                    "tRP": cl,
                    "tRAS": 53,
                    "tRC": 75,
                },
            ],
        }

    states = iter([state(1600, 22), state(1463, 21), state(1600, 22)])
    try:
        _stable_live_imc(lambda: next(states), modules, 3)
        assert False, "nonrepeating controller state admitted"
    except ValueError:
        pass
