import pytest
from ttg_device_xray.host_acpi import analyze_text, lexical_path, collisions


def test_nested_acpi_and_dynamic_resources():
    text = r"""DefinitionBlock ("", "DSDT", 2, "TEST", "TABLE", 0)
    {
      Scope (_SB.PC00.I2C0)
      {
        Device (TPD0)
        {
          Name (SBFB, ResourceTemplate () {
            I2cSerialBusV2 (0x0000, ControllerInitiated, 0x00061A80, AddressingMode7Bit, "\\_SB.PC00.I2C0", 0, ResourceConsumer, , Exclusive, )
          })
          Name (SBFG, ResourceTemplate () {
            GpioInt (Level, ActiveLow, Exclusive, PullDefault, 0, "\\_SB.GPI0", 0, ResourceConsumer, , ) { 0x00 }
          })
          Method (_INI, 0, NotSerialized) { If (One) { Name (TEST, 2) } }
          Name (_HID, "ASUF1204") // Fake Method (BAD, 0)
        }
      }
      External (_SB.PC00.I2C0.TPD0._INI, MethodObj)
    }"""
    r = analyze_text(text, "one")
    paths = {x["path"]: x for x in r["definitions"]}
    root = r"\_SB_.PC00.I2C0.TPD0"
    assert root in paths
    assert paths[root + "._HID"]["literal_value"] == "ASUF1204"
    assert paths[root + "._INI.TEST"]["conditional"]
    assert len(r["externals"]) == 1
    assert r["resources"][0]["owner"] == root + ".SBFB"
    assert r["resources"][0]["address_literal"] == 0
    assert r["resources"][0]["resource_source_literal"] == r"\_SB.PC00.I2C0"
    assert not r["resources"][1]["runtime_value_proven"]
    assert r["resources"][1]["pin_or_irq_literals"] == [0]


def test_collisions_not_runtime_claim():
    a = analyze_text("Scope (_SB) { Method (TEST, 0) { Return (Zero) } }", "a")
    b = analyze_text("Scope (_SB) { Method (TEST, 0) { Return (One) } }", "b")
    r = collisions([a, b])
    assert r[0]["path"] == r"\_SB_.TEST"
    assert r[0]["classification"] == "candidate_collision_not_runtime_proof"


def test_invalid_delimiters():
    with pytest.raises(ValueError):
        analyze_text("Device (TEST) {", "a")
    assert lexical_path(r"\_SB_.PC00", r"^GPI0") == r"\_SB_.GPI0"


def test_static_assignment_has_upward_candidates_not_runtime_value():
    r = analyze_text(
        r'Scope (_SB) { Device (TPD0) { Name (_HID, "INITIAL") Method (_INI, 0) { Store ("ASUF1204", _HID) } } }',
        "a",
    )
    a = r["assignment_candidates"][0]
    assert a["source_literal"] == "ASUF1204"
    assert r"\_SB_.TPD0._HID" in a["target_path_candidates"]
    assert not a["runtime_value_proven"]


def test_context_alternatives_never_drop_dsdt_or_select_runtime():
    from ttg_device_xray.host_acpi import context_sets

    conflicts = [
        {"definitions": [{"table": a}, {"table": b}]}
        for a, b in [("DSDT", "A"), ("B", "C"), ("D", "E")]
    ]
    r = context_sets(["DSDT", "A", "B", "C", "D", "E"], conflicts, "DSDT")
    assert len(r["sets"]) == 4
    assert all("DSDT" in x and "A" not in x and len(x) == 3 for x in r["sets"])
    assert not r["runtime_selection_proven"]
    assert context_sets(["DSDT", "A", "B", "C", "D", "E"], conflicts, "DSDT", limit=1)["truncated"]
