"""OS-reported defensive security evidence, never an attestation or effect authority."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..models import CommandEvidence
from .artifact_identity import read_bounded

SCHEMA = 'ttg.xray.android-security.v1'
FIELDS = {
    'selinux': {'Enforcing', 'Permissive', 'Disabled'},
    'build_type': {'user', 'userdebug', 'eng'},
    'debuggable': {'0', '1'},
    'secure': {'0', '1'},
    'verified_boot': {'green', 'yellow', 'orange', 'red'},
    'flash_locked': {'0', '1'},
    'vbmeta_state': {'locked', 'unlocked'},
    'shell_privilege': {'root', 'nonroot'},
    'management': {'present', 'none_reported'},
}


def token(evidence: CommandEvidence, allowed: set[str]) -> str | None:
    value = evidence.stdout.strip()
    return value if not evidence.timed_out and evidence.return_code == 0 and value in allowed else None


def management_state(evidence: CommandEvidence) -> str | None:
    if evidence.return_code != 0 or evidence.timed_out or len(evidence.stdout) > 16384:
        return None
    lines = evidence.stdout.strip().splitlines()
    if not lines:
        return None
    if len(lines) == 1 and lines[0].strip().lower() == 'no owners':
        return 'none_reported'
    match = re.fullmatch(r'(\d{1,3}) owners?:', lines[0].strip())
    if not match:
        return None
    count = int(match.group(1))
    if count == 0 and len(lines) == 1:
        return 'none_reported'
    if 0 < count <= 100 and len(lines) == count + 1:
        return 'present'
    return None


def state_report(ids: dict[str, str], shell: CommandEvidence, readings: dict[str, CommandEvidence]) -> dict[str, Any]:
    values: dict[str, Any] = {k: None for k in FIELDS}
    for key in ('selinux', 'build_type', 'debuggable', 'secure'):
        if key in readings:
            values[key] = token(readings[key], FIELDS[key])
    for key, source in (('verified_boot', 'verified_boot_state'), ('flash_locked', 'flash_locked'), ('vbmeta_state', 'vbmeta_state')):
        value = ids.get(source)
        values[key] = value if value in FIELDS[key] else None
    if not shell.timed_out and shell.return_code == 0:
        match = re.match(r'^uid=(\d{1,10})(?:\([^\r\n)]*\))?(?:\s|$)', shell.stdout)
        if match:
            values['shell_privilege'] = 'root' if int(match.group(1)) == 0 else 'nonroot'
    if 'management' in readings:
        values['management'] = management_state(readings['management'])
    findings = []
    if values['flash_locked'] is not None and values['vbmeta_state'] is not None and (values['flash_locked'] == '1') != (values['vbmeta_state'] == 'locked'):
        findings.append('BOOT_LOCK_REPORTS_DISAGREE')
    if values['build_type'] == 'user' and values['selinux'] in {'Permissive', 'Disabled'}:
        findings.append('USER_BUILD_ENFORCEMENT_REVIEW')
    if values['build_type'] == 'user' and values['shell_privilege'] == 'root':
        findings.append('USER_BUILD_ROOT_SHELL_REVIEW')
    if values['build_type'] == 'user' and values['debuggable'] == '1':
        findings.append('USER_BUILD_DEBUG_STATE_REVIEW')
    return {'schema': SCHEMA, 'values': values, 'findings': findings,
            'unknown_fields': sorted(k for k,v in values.items() if v is None),
            'trust': 'OS_REPORTED_UNATTESTED', 'compromise_proven': False, 'write_allowed': False}


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _load_bounded(path: Path, limit: int) -> tuple[bytes, Any]:
    raw = read_bounded(path, limit)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON key')
            result[key] = value
        return result
    return raw, json.loads(raw, object_pairs_hook=unique)



def _snapshot(root: Path) -> tuple[str, str, datetime, dict[str, Any]]:
    _, manifest = _load_bounded(root / 'bundle_manifest.json', 2 * 1024 * 1024)
    if not isinstance(manifest, dict) or manifest.get('write_allowed') is not False or type(manifest.get('candidate_count')) is not int or manifest.get('candidate_count') != 1:
        raise ValueError('Single-candidate read-only manifest required')
    manifest = dict(manifest)
    expected = manifest.pop('manifest_sha256', None)
    if expected != _digest(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()):
        raise ValueError('Manifest digest mismatch')
    raw, body = _load_bounded(root / 'device_candidates.json', 16 * 1024 * 1024)
    entries = [x for x in manifest['files'] if x.get('path') == 'device_candidates.json']
    if len(entries) != 1 or entries[0].get('sha256') != _digest(raw) or entries[0].get('size_bytes') != len(raw):
        raise ValueError('Candidate evidence digest mismatch')
    selected = manifest.get('device_candidate_id')
    if not selected or body.get('selected_candidate_id') != selected or body.get('candidate_count') != 1 or len(body['candidates']) != 1:
        raise ValueError('Ambiguous selected candidate')
    candidate = body['candidates'][0]
    if candidate.get('candidate_id') != selected:
        raise ValueError('Candidate mismatch')
    adb = [o for o in candidate['observations'] if o.get('transport') == 'adb' and o.get('connected') is True and o.get('mode') == 'device']
    if len(adb) != 1:
        raise ValueError('Single normal-mode ADB observation required')
    ids = adb[0]['identifiers']
    serial, model, board = (ids.get(k) for k in ('serial', 'model', 'board'))
    build = ids.get('fingerprint')
    if not all(isinstance(v, str) and v.strip() and len(v) <= 512 for v in (serial, model, board, build)):
        raise ValueError('Exact identity and build evidence required')
    state = adb[0]['capabilities']['security_state']
    if state.get('schema') != SCHEMA or state.get('write_allowed') is not False or state.get('trust') != 'OS_REPORTED_UNATTESTED':
        raise ValueError('Invalid security evidence')
    values = state['values']
    if set(values) != set(FIELDS) or any(v is not None and (not isinstance(v,str) or v not in FIELDS[k]) for k,v in values.items()):
        raise ValueError('Invalid security observation values')
    created = datetime.fromisoformat(manifest['created_at'])
    if created.tzinfo is None or created > datetime.now(timezone.utc):
        raise ValueError('Invalid observation time')
    return json.dumps([serial, model, board]), build, created, values


def compare_security(before: Path, after: Path) -> dict[str, Any]:
    left, old_build, old_time, old = _snapshot(before)
    right, new_build, new_time, new = _snapshot(after)
    if left != right or old_time >= new_time:
        raise ValueError('Different reported device or non-increasing observation time')
    return {'schema': 'ttg.xray.security-compare.v1', 'same_reported_identity': True,
            'same_reported_firmware': old_build == new_build,
            'before_time': old_time.isoformat(), 'after_time': new_time.isoformat(),
            'changes': [{'field': k, 'before': old[k], 'after': new[k]} for k in FIELDS if old[k] is not None and new[k] is not None and old[k] != new[k]],
            'unknown_fields': sorted(k for k in FIELDS if old[k] is None or new[k] is None),
            'trust': 'LOCAL_DIGEST_CHECKED_OS_REPORTS_NOT_AUTHENTICATED', 'compromise_proven': False, 'write_allowed': False}
