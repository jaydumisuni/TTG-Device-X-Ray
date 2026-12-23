"""Offline ACPI disassembly and conservative static declaration/resource index.

The ACPICA executable is a locally selected, hash-checked analysis component.
AML is never evaluated or sent to firmware. Static lexical paths are not a
runtime namespace, and collisions in conditional tables are not proven defects.
"""

from __future__ import annotations

from collections import defaultdict
from itertools import combinations
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from .host_hardware import acpi_table
from .host_evidence import hash_value, source_generation

MAX_DSL = 16 * 1024 * 1024
MAX_TOKENS = 2_000_000
MAX_DECLARATIONS = 50000
MAX_TABLES = 128
TOKEN = re.compile(
    r'\s+|/\*[\s\S]*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|[\\^]*[A-Za-z_][A-Za-z0-9_.]*|0[xX][0-9a-fA-F]+|[0-9]+|.'
)
BLOCKS = {"Scope", "Device", "Method", "Processor", "ThermalZone", "PowerResource"}
NAMES = {"Name", "Mutex", "Event", "OperationRegion", "Alias", "External", "DataTableRegion"}
RESOURCE = {
    "I2cSerialBus",
    "I2cSerialBusV2",
    "SpiSerialBus",
    "SpiSerialBusV2",
    "UartSerialBus",
    "UartSerialBusV2",
    "GpioInt",
    "GpioIo",
    "Interrupt",
    "IRQ",
    "IRQNoFlags",
    "Dma",
    "FixedDMA",
    "Memory32Fixed",
}
CONTROL = {"If", "Else", "ElseIf", "While", "Switch", "Case", "Default"}
ASSIGNMENTS = {
    "Store",
    "CreateBitField",
    "CreateByteField",
    "CreateWordField",
    "CreateDWordField",
    "CreateQWordField",
    "CreateField",
}


def tokens(text: str) -> list[tuple[str, int]]:
    if len(text) > MAX_DSL:
        raise ValueError("ASL text bound")
    out = []
    line = 1
    for m in TOKEN.finditer(text):
        value = m.group()
        if not (value.isspace() or value.startswith(("/*", "//"))):
            out.append((value, line))
            if len(out) > MAX_TOKENS:
                raise ValueError("ASL token bound")
        line += value.count("\n")
    return out


def lexical_path(base: str, value: str) -> str | None:
    if not value or value.startswith('"'):
        return None
    if value == "\\":
        return "\\"
    parts = base.lstrip("\\").split(".") if base != "\\" else []
    if value.startswith("\\"):
        parts = []
        value = value[1:]
    while value.startswith("^"):
        if not parts:
            return None
        parts.pop()
        value = value[1:]
    segments = value.split(".")
    if any(not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,3}", x) for x in segments):
        return None
    return "\\" + ".".join(parts + [x.ljust(4, "_") for x in segments])


def analyze_text(text: str, table: str) -> dict:
    ts = tokens(text)
    match = {}
    stack = []
    for i, (t, _) in enumerate(ts):
        if t in ("(", "{", "["):
            stack.append((t, i))
        elif t in (")", "}", "]"):
            if not stack or stack[-1][0] != {")": "(", "}": "{", "]": "["}[t]:
                raise ValueError("unbalanced ASL delimiters")
            _, j = stack.pop()
            match[j] = i
    if stack:
        raise ValueError("unclosed ASL delimiter")

    def args(start: int, end: int) -> list[list[str]]:
        result = [[]]
        i = start + 1
        while i < end:
            t = ts[i][0]
            if t == ",":
                result.append([])
            elif t in ("(", "{", "["):
                j = match[i]
                # ResourceTemplate contents and method expressions are bounded summaries.
                result[-1].append(t + "..." + ts[j][0])
                i = j
            else:
                result[-1].append(t)
            i += 1
        return result

    def scalar(a: list[str]) -> Any:
        if len(a) != 1:
            return None
        t = a[0]
        if t.startswith('"'):
            return t[1:-1][:256].replace("\\\\", "\\")
        if t in {"Zero", "One", "Ones"}:
            return {"Zero": 0, "One": 1, "Ones": "Ones"}[t]
        if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", t):
            return int(t, 16 if t.lower().startswith("0x") else 10)
        return None

    # Every scope and conditional body is associated with its opening brace.
    events = {}
    active = []
    named = []
    definitions = []
    externals = []
    resources = []
    unresolved = []
    assignments = []
    for i, (t, line) in enumerate(ts):
        while active and i > active[-1]["end"]:
            active.pop()
        while named and i > named[-1]["end"]:
            named.pop()
        if i in events:
            active.append(events[i])
        base = next((x["path"] for x in reversed(active) if x.get("path") is not None), "\\")
        method = next((x["path"] for x in reversed(active) if x.get("kind") == "Method"), None)
        conditional = any(x.get("conditional") for x in active)
        if t == "Else" and i + 1 < len(ts) and ts[i + 1][0] == "{":
            events[i + 1] = {"end": match[i + 1], "conditional": True, "kind": "Else"}
        if (
            t not in BLOCKS | NAMES | RESOURCE | CONTROL | ASSIGNMENTS
            or i + 1 >= len(ts)
            or ts[i + 1][0] != "("
        ):
            continue
        end = match[i + 1]
        aa = args(i + 1, end)
        next_i = end + 1
        block = next_i < len(ts) and ts[next_i][0] == "{"
        if t in CONTROL:
            if block:
                events[next_i] = {"end": match[next_i], "conditional": True, "kind": t}
            continue
        if t in ASSIGNMENTS:
            target = aa[-1] if len(aa) >= 2 else []
            spelling = target[0] if len(target) == 1 else ""
            candidates = []
            if spelling and not spelling.startswith(("Arg", "Local")):
                scope = base
                while True:
                    path = lexical_path(scope, spelling)
                    if path and path not in candidates:
                        candidates.append(path)
                    if spelling.startswith(("\\", "^")) or scope == "\\":
                        break
                    scope = scope.rsplit(".", 1)[0] if "." in scope else "\\"
            if candidates:
                assignments.append(
                    {
                        "kind": t,
                        "table": table,
                        "line": line,
                        "method": method,
                        "conditional": conditional,
                        "target_spelling": spelling,
                        "target_path_candidates": candidates,
                        "source_literal": scalar(aa[0]),
                        "arguments": [" ".join(a)[:128] for a in aa],
                        "runtime_value_proven": False,
                    }
                )
                if len(assignments) > MAX_DECLARATIONS:
                    raise ValueError("assignment index bound")
            continue
        if t in RESOURCE:
            owner = named[-1]["path"] if named else base
            raw_args = [" ".join(a)[:256] for a in aa]
            pins = []
            if block:
                for v, _ in ts[next_i + 1 : match[next_i]]:
                    if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", v):
                        pins.append(int(v, 16 if v.lower().startswith("0x") else 10))
                        if len(pins) > 1024:
                            raise ValueError("resource list bound")
            item = {
                "kind": t,
                "owner": owner,
                "lexical_scope": base,
                "method": method,
                "conditional": conditional,
                "line": line,
                "table": table,
                "arguments": raw_args,
                "pin_or_irq_literals": pins,
                "runtime_value_proven": False,
            }
            if t.startswith("I2cSerialBus") and len(aa) >= 5:
                item.update(
                    address_literal=scalar(aa[0]),
                    speed_hz_literal=scalar(aa[2]),
                    resource_source_literal=scalar(aa[4]),
                )
            elif t in {"GpioInt", "GpioIo"} and len(aa) >= 6:
                item["resource_source_literal"] = scalar(aa[5])
            resources.append(item)
            if len(resources) > MAX_DECLARATIONS:
                raise ValueError("resource index bound")
            continue
        arg = aa[1] if t == "Alias" and len(aa) > 1 else aa[0]
        spelling = arg[0] if len(arg) == 1 else ""
        path = lexical_path(base, spelling)
        if path is None:
            unresolved.append({"kind": t, "name": spelling, "line": line, "table": table})
            if len(unresolved) > MAX_DECLARATIONS:
                raise ValueError("unresolved declaration bound")
            continue
        row = {
            "kind": t,
            "path": path,
            "spelling": spelling,
            "line": line,
            "table": table,
            "conditional": conditional,
            "inside_method": method,
            "path_scope": "rooted"
            if spelling.startswith("\\") or base == "\\"
            else "lexical_candidate",
        }
        if t == "External":
            row["object_type"] = " ".join(aa[1]) if len(aa) > 1 else None
            externals.append(row)
        elif t != "Scope":
            if t == "Name" and len(aa) > 1:
                row["literal_value"] = scalar(aa[1])
                named.append({"end": end, "path": path})
            if t == "Method" and len(aa) > 1:
                row["argument_count_literal"] = scalar(aa[1])
            definitions.append(row)
        if t in BLOCKS and block:
            events[next_i] = {"end": match[next_i], "path": path, "kind": t}
        if len(definitions) + len(externals) > MAX_DECLARATIONS:
            raise ValueError("namespace index bound")
    return {
        "definitions": definitions,
        "externals": externals,
        "resources": resources,
        "unresolved_declarations": unresolved,
        "assignment_candidates": assignments,
        "scope": "static lexical declaration candidates; not runtime ACPI evaluation",
    }


def collisions(indexes: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for i in indexes:
        for d in i["definitions"]:
            groups[d["path"]].append(d)
    return [
        {
            "path": path,
            "definitions": [
                {
                    k: x[k]
                    for k in ("kind", "table", "line", "conditional", "inside_method", "path_scope")
                }
                for x in rows
            ],
            "classification": "candidate_collision_not_runtime_proof",
        }
        for path, rows in sorted(groups.items())
        if len(rows) > 1
    ]


def context_sets(files: list[str], collision_rows: list[dict], dsdt: str, limit: int = 16) -> dict:
    """Enumerate bounded conflict-free lexical alternatives; never select an active table set."""
    if dsdt not in files or len(files) != len(set(files)) or not 1 <= limit <= 64:
        raise ValueError("invalid context inventory")
    edges = set()
    for c in collision_rows:
        names = sorted({x["table"] for x in c["definitions"]})
        for pair in combinations(names, 2):
            if set(pair) <= set(files):
                edges.add(pair)
    candidates = [frozenset(files)]
    truncated = False
    for a, b in sorted(edges):
        next_sets = set()
        for row in candidates:
            if a not in row or b not in row:
                next_sets.add(row)
            else:
                if a != dsdt:
                    next_sets.add(row - {a})
                if b != dsdt:
                    next_sets.add(row - {b})
        ordered = sorted(next_sets, key=lambda x: (-len(x), sorted(x)))
        maximal = []
        for row in ordered:
            if not any(row <= previous for previous in maximal):
                maximal.append(row)
        if len(maximal) > limit:
            truncated = True
        candidates = maximal[:limit]
    return {
        "sets": [sorted(x) for x in candidates],
        "truncated": truncated,
        "edges": [list(x) for x in sorted(edges)],
        "runtime_selection_proven": False,
    }


def contextual_dsdt(
    decoder: Path, source: Path, output: Path, inventory: list[dict], collision_rows: list[dict]
) -> dict:
    dsdt = next(x["file"] for x in inventory if x["signature"] == "DSDT")
    all_names = [x["file"] for x in inventory]
    options = context_sets(all_names, collision_rows, dsdt)
    root = output / "contexts"
    root.mkdir()
    rows = []
    for n, selected in enumerate(options["sets"], 1):
        folder = root / f"context-{n:02d}"
        folder.mkdir()
        for name in selected:
            shutil.copyfile(source / name, folder / name)
            expected = next(x["sha256"] for x in inventory if x["file"] == name)
            if sha256((folder / name).read_bytes()).hexdigest() != expected:
                raise ValueError("context input digest mismatch")
        others = [x for x in selected if x != dsdt]
        argv = [str(decoder), *(["-e", *others] if others else []), "-d", "-dl", dsdt]
        log = folder / "iasl.log"
        try:
            with log.open("xb") as f:
                r = subprocess.run(
                    argv,
                    cwd=folder,
                    stdout=f,
                    stderr=subprocess.STDOUT,
                    timeout=30,
                    check=False,
                    shell=False,
                )
            rc = r.returncode
        except subprocess.TimeoutExpired:
            rc = 124
        if log.stat().st_size > MAX_DSL:
            raise ValueError("context log bound")
        raw = log.read_bytes()
        dsl = folder / (Path(dsdt).stem + ".dsl")
        rows.append(
            {
                "context": folder.name,
                "included": selected,
                "omitted": sorted(set(all_names) - set(selected)),
                "exit_code": rc,
                "duplicate_definition_reported": b"AE_ALREADY_EXISTS" in raw,
                "unresolved_reference_warning": b"unresolved" in raw.lower(),
                "log_sha256": sha256(raw).hexdigest(),
                "dsl_sha256": sha256(dsl.read_bytes()).hexdigest()
                if dsl.is_file() and dsl.stat().st_size <= MAX_DSL
                else None,
                "runtime_selection_proven": False,
            }
        )
    return {
        "attempts": rows,
        "candidate_space_truncated": options["truncated"],
        "collision_edges": options["edges"],
        "active_context_selected": False,
    }


def run_decoder(decoder: Path, directory: Path, names: list[str], combined: bool) -> dict:
    argv = [str(decoder), "-da" if combined else "-d", "-dl", *names]
    log = directory / ("combined.log" if combined else names[0] + ".log")
    try:
        with log.open("xb") as stream:
            r = subprocess.run(
                argv,
                cwd=directory,
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=60 if combined else 25,
                check=False,
                shell=False,
            )
        code = r.returncode
    except subprocess.TimeoutExpired:
        code = 124
    if log.stat().st_size > MAX_DSL:
        raise ValueError("disassembler log exceeds bound")
    raw = log.read_bytes()
    return {
        "exit_code": code,
        "log": log.name,
        "log_sha256": sha256(raw).hexdigest(),
        "duplicate_definition_reported": b"AE_ALREADY_EXISTS" in raw,
        "unresolved_reference_warning": b"unresolved" in raw.lower(),
        "acpi_error_reported": b"ACPI Error" in raw,
    }


def analyze_archive(archive: Path, output: Path, decoder: Path, decoder_sha256: str) -> dict:
    if archive.is_symlink() or not archive.is_dir() or not decoder.is_file():
        raise ValueError("invalid archive or local decoder")
    decoder = decoder.resolve()
    if decoder.stat().st_size > 64 * 1024 * 1024 or not re.fullmatch(
        r"[0-9a-f]{64}", decoder_sha256
    ):
        raise ValueError("invalid decoder identity")
    if sha256(decoder.read_bytes()).hexdigest() != decoder_sha256:
        raise ValueError("decoder digest mismatch")
    files = sorted(archive.iterdir(), key=lambda p: (not p.name.startswith("DSDT"), p.name))
    if not files or len(files) > MAX_TABLES:
        raise ValueError("archive inventory outside bound")
    inventory = []
    for f in files:
        if (
            f.is_symlink()
            or not f.is_file()
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}-[0-9a-f]{64}\.aml", f.name)
        ):
            raise ValueError("unexpected archive file")
        with f.open("rb") as stream:
            raw = stream.read(4 * 1024 * 1024 + 1)
        meta = acpi_table(raw)
        if meta["signature"] not in {"DSDT", "SSDT"} or not f.name.endswith(
            meta["sha256"] + ".aml"
        ):
            raise ValueError("definition table identity mismatch")
        inventory.append({"file": f.name, **meta})
    if sum(x["signature"] == "DSDT" for x in inventory) != 1:
        raise ValueError("exactly one DSDT required")
    output.mkdir(exist_ok=False)
    combined = output / "combined"
    per = output / "per-table"
    combined.mkdir()
    per.mkdir()
    for f, meta in zip(files, inventory):
        for d in (combined, per):
            dest = d / f.name
            shutil.copyfile(f, dest)
            if sha256(dest.read_bytes()).hexdigest() != meta["sha256"]:
                raise ValueError("input changed during analysis")
    merge = run_decoder(decoder, combined, [f.name for f in files], True)
    rows = []
    indexes = []
    for f in files:
        info = run_decoder(decoder, per, [f.name], False)
        dsl = per / (f.stem + ".dsl")
        item = {"table": f.name, **info, "index_status": "unavailable"}
        if info["exit_code"] == 0 and dsl.is_file() and dsl.stat().st_size <= MAX_DSL:
            raw = dsl.read_bytes()
            item["dsl_sha256"] = sha256(raw).hexdigest()
            try:
                index = analyze_text(raw.decode("utf-8", "replace"), f.name)
                indexes.append(index)
                item["index_status"] = "observed"
                item["definitions"] = len(index["definitions"])
                item["resources"] = len(index["resources"])
            except ValueError as exc:
                item["index_error"] = str(exc)
        rows.append(item)
    collision_rows = collisions(indexes)
    contexts = contextual_dsdt(decoder, per, output, inventory, collision_rows)
    report = {
        "schema": "ttg.xray.acpi-static-index.v1",
        "decoder_sha256": decoder_sha256,
        "input_tables": inventory,
        "combined_namespace_attempt": merge,
        "source_generation": source_generation(),
        "table_results": rows,
        "definitions": [x for i in indexes for x in i["definitions"]],
        "external_references": [x for i in indexes for x in i["externals"]],
        "assignment_candidates": [x for i in indexes for x in i["assignment_candidates"]],
        "resources": [x for i in indexes for x in i["resources"]],
        "unresolved_declarations": [x for i in indexes for x in i["unresolved_declarations"]],
        "collision_candidates": collision_rows,
        "contextual_dsdt": contexts,
        "runtime_namespace_proven": False,
        "firmware_executed": False,
        "write_allowed": False,
        "authority_granted": False,
        "scope": "per-table static ASL declaration and resource index; relative resolution, dynamic tables, FieldUnit and AML runtime semantics not fully qualified",
    }
    report["evidence_sha256"] = hash_value(report)
    with (output / "namespace.json").open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True)
    return report
