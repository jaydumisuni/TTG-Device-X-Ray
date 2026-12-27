# TTG Device X-Ray

[![CI](https://github.com/jaydumisuni/TTG-Device-X-Ray/actions/workflows/ci.yml/badge.svg)](https://github.com/jaydumisuni/TTG-Device-X-Ray/actions/workflows/ci.yml)

TTG Device X-Ray is the read-first device intelligence layer for THETECHGUY DIGITAL SOLUTIONS.
It identifies Android and Apple devices, records transport evidence, maps accessible storage,
challenges conflicting identity signals, resolves reviewed device profiles, and produces an auditable
repair, flash, or unbrick recommendation.

## Core rule

> X-Ray may observe, identify, correlate, challenge, certify, match profiles, and recommend. It does
> not perform destructive writes. Reviewed repair adapters consume its sealed evidence package.

## Active transports

- Universal USB/PnP inventory across Windows and Linux, independent of model
  profiles, device labels and fixed VID/PID allowlists
- Android Debug Bridge (ADB)
- Fastboot / Fastbootd
- MTK Preloader and Kernel META (`0E8D:2000` / `0E8D:2007`)
- Qualcomm Emergency Download / EDL candidate detection
- Spreadtrum / Unisoc download-mode candidate detection
- Samsung Odin / Download Mode candidate detection
- Apple normal mode through `libimobiledevice`
- Apple Recovery / DFU through `irecovery`

Every emergency/download probe supports an optional read-only JSON helper and offline evidence
fixture. No probe uploads a programmer, sends an FDL, writes PIT, flashes, formats, resets, or writes
a device partition.

### Android regional/customization evidence

ADB scans also emit a separate read-only regional observation. It records allow-listed regional
properties, user-uninstalled system packages, Google-stack presence, runtime overlays and
region-relevant customization filenames without changing the device. This makes CN/Global/EEA and
other regional firmware comparisons explicit while preserving X-Ray's read-only boundary.

See [`docs/android-regional-evidence.md`](docs/android-regional-evidence.md).

## Pipeline

```text
PROBE
-> NORMALIZE
-> GROUP PHYSICAL DEVICES
-> CORRELATE IDENTITY
-> BUILD FIRMWARE FINGERPRINT
-> BUILD STORAGE SUMMARY
-> CHALLENGE
-> CERTIFY BY DIMENSION
-> RESOLVE REVIEWED PROFILE
-> PLAN
-> SEAL EVIDENCE BUNDLE
```

When multiple physical-device candidates are connected, the workstation-level result is `UNSAFE`.
Each candidate still receives separate evidence, but no repair profile is selected until a
single-device scan is produced.

Certification verdicts:

- `CERTIFIED`: identity evidence is coherent and sufficiently strong.
- `INVESTIGATE`: useful evidence exists, but a technician or Code Agent must resolve ambiguity.
- `UNSAFE`: identity is unknown, contradictory, or mixed across devices.

Certification records independent confidence dimensions for identity, transport, firmware, storage,
partition mapping, profile matching, and freshness. A profile never authorizes writing;
`write_allowed` remains `false` throughout X-Ray.

## Install for development

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Linux or macOS:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Local quality gate

Run the same deterministic checks used by CI:

```powershell
python scripts/run_local_checks.py
```

The gate validates the profile registry, validates offline service-mode fixtures, scans command
literals for forbidden device-write operations, runs Ruff, executes the test suite, builds the wheel
and source distribution, and verifies package metadata with Twine.

Individual validators are also available:

```powershell
python scripts/validate_profiles.py
python scripts/validate_fixtures.py
python scripts/check_read_only.py
```

## Universal hardware discovery

Enumerate connected USB endpoints even when X-Ray has no model-specific profile:

    ttg-xray discover
    ttg-xray discover --output evidence/usb-inventory.json

The discovery result contains VID:PID, a 16-hex non-raw inventory ID, OS
interface class and separately represented candidate/protocol status. It does
not open a serial port or send any USB diagnostic, reset or firmware command.

Choose a specific unknown interface using its inventory ID (this also
distinguishes two physical devices sharing the same VID:PID):

    ttg-xray discover --target-device INVENTORY_ID
    ttg-xray scan --target-device INVENTORY_ID --output scans

Alternatively investigate every present interface with a matching VID:PID:

    ttg-xray scan --target-usb 1234:5678 --output scans

The selected endpoint is a read-only candidate, NOT a confirmed servicing
protocol. The specialized ADB, Fastboot, EDL, SPD and DFU probes still
independently verify those capabilities. Keyboard, camera, hub and other
host peripherals appear in the inventory without automatic promotion.

Windows uses present PnP or the WMI fallback; Linux uses lsusb. Scans are
bounded to 256 interfaces and disclose truncation. The discover command
returns unsigned OS evidence. Signed scan bundles remain separate, as do
G0–G6 admission and effect authority.

## Run

```powershell
ttg-xray doctor
ttg-xray scan --output scans
ttg-xray inspect-ipsw .\firmware\device.ipsw --output .\reports\device-ipsw.json
```

Extra profile directories may be supplied without changing the engine:

```powershell
ttg-xray scan --profile-dir D:\TTG\profiles --output scans
```

## Read-only service helpers

```powershell
$env:TTG_MTK_META_HELPER='python D:\TTG\helpers\mtk_meta_probe.py'
$env:TTG_QUALCOMM_EDL_HELPER='python D:\TTG\helpers\qualcomm_edl_probe.py'
$env:TTG_SPD_HELPER='python D:\TTG\helpers\spd_probe.py'
$env:TTG_SAMSUNG_DOWNLOAD_HELPER='python D:\TTG\helpers\samsung_download_probe.py'
```

Each helper receives `--probe-json`, `--read-only`, transport, and USB endpoint arguments, then
returns identity, capabilities, and optional partition evidence as JSON. Captured evidence can be
replayed with the matching `*_EVIDENCE_FILE` environment variable.

Canonical synthetic fixtures live in `tests/fixtures/` for MTK META, Qualcomm EDL, Unisoc/SPD, and
Samsung Download Mode. They contain no customer identifiers and require no connected hardware.

See `docs/mtk-meta-helper-contract.md`, `docs/service-mode-helper-contract.md`, and
`docs/candidate-bundle-v2.md`.

## Evidence bundle

```text
scans/<scan-id>/
├─ mission.json
├─ transport_evidence.json
├─ candidates.json
├─ candidates/<candidate-id>/
│  ├─ device_identity.json
│  ├─ firmware_fingerprint.json
│  ├─ storage_summary.json
│  ├─ partition_map.json
│  ├─ challenger_findings.json
│  ├─ certification.json
│  └─ profile_match.json
├─ device_identity.json
├─ storage_summary.json
├─ partition_map.json
├─ firmware_fingerprint.json
├─ challenger_findings.json
├─ certification.json
├─ profile_match.json
├─ recommended_plan.json
├─ audit.jsonl
├─ bundle_manifest.json
└─ bundle_manifest.sig
```

The manifest records SHA-256 for every completed evidence file, schema and scanner versions, the
selected candidate ID, creation and expiry times, signer key ID, and the fixed read-only boundary.
Set `TTG_XRAY_SIGNING_KEY` and `TTG_XRAY_SIGNING_KEY_ID` on an approved workstation to emit a signed
HMAC manifest. Without a key, the bundle is explicitly marked `UNSIGNED`.

Public X-Ray builds produce local evidence only. Private distribution, diagnostics, approvals, and
internal service integrations belong in separately access-controlled repositories.

## CI and releases

Pull requests and pushes to `main` run:

- deterministic profile, fixture, and read-only boundary validation
- Ruff checks
- package build and Twine metadata validation
- Linux tests on Python 3.10 through 3.14
- Windows smoke tests and `ttg-xray doctor`
- one aggregate `CI Gate` result for branch protection

A release is created only from a version tag such as `v0.4.0`. The release workflow reruns the full
quality gate, verifies that the tag, `pyproject.toml`, and package `__version__` agree, builds wheel and
source archives, generates SHA-256 checksums, creates provenance attestations, and publishes the
GitHub Release.

## Safety boundary

No partition write, FRP clear, MDM removal, activation bypass, programmer upload, FDL upload, PIT
write, or firmware flashing operation belongs in this repository. Those actions must live in
separately reviewed deterministic adapters that require a certified X-Ray report and their own
authorization controls.

## License

TTG Device X-Ray is open source under the MIT License. See `LICENSE`.


## Optional host-owned COG evidence attestation

For the opt-in native X-Ray HMAC verification, host-only Ed25519 observation signing, one-time host key enrollment and explicit revocation, see [Host-owned COG evidence authority](docs/COG_HOST_ATTESTATION.md). This facility is not automatically enrolled or activated and does not grant COG repair/write access.

### Deep read-only diagnostics

Use `ttg-xray scan --deep --mission diagnose-boot-failure --output scans` to
collect manufacturer-aware Fastboot identity, transport alternatives, supported
ADB/recovery sysfs storage health, kernel error evidence, partition offsets,
bounded boot-chain hashes and header checks. Results are candidate-scoped in
`deep_diagnostics.json` and sealed with the scan. No mode switching or device
writes are performed. Missing or denied evidence remains unknown.

Use `ttg-xray inspect-partition boot.img --kind boot --reference stock-boot.img`
for local raw-image inspection and SHA-256 comparison. Use `--kind filesystem`
for ext superblock geometry/F2FS magic, or `--kind raw` for hashing. Header
checks are not full filesystem, signature, or firmware authentication. A
different hash does not by itself prove corruption or a firmware mismatch.
Qualcomm EDL requires an independently reviewed compatible helper and a
connected EDL endpoint; the scanner does not load a programmer or enter EDL.

For a live deep scan, optional `--reference-manifest exact-build.json` accepts
an operator-supplied JSON object containing `model`, `build` and a
`partitions` mapping (partition name to `size_bytes` and `sha256`). Only
same-model, same-build, same-size readbacks are compared. It records byte
differences without calling them corruption, and does not establish vendor
signature authenticity.

Fastboot deep scans also attempt bounded readback of sized boot/recovery
partitions when the endpoint advertises a nonzero fetch capability. Temporary
images are kept under the chosen evidence root during inspection, then
discarded; hashes, header findings and command results remain in the report.
An unsupported, denied or incomplete readback is not a corruption finding.

### Read-only security intelligence

Use `ttg-xray inspect-artifact` to identify bounded local ELF files and compare SHA-256 fingerprints without execution. Deep normal-mode Android scans capture normalized security observations, including SELinux and OS-reported management presence. `ttg-xray security-compare` compares historical digest-checked reports without claiming authenticated state. See [Security intelligence](docs/security-intelligence.md) for scope and limitations.
