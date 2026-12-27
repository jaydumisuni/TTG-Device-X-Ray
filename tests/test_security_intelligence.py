import hashlib
import json
import struct
from datetime import datetime, timezone

import pytest

from ttg_device_xray.analyzers.artifact_identity import elf_metadata, inspect_artifact
from ttg_device_xray.analyzers.security_state import compare_security, state_report
from ttg_device_xray.models import CommandEvidence
from ttg_device_xray.transports.adb import AdbProbe


def elf(bits=64, order='<', machine=183):
    wide = bits == 64
    ident = b'\x7fELF' + bytes((2 if wide else 1, 1 if order == '<' else 2, 1)) + bytes(9)
    h = 64 if wide else 52
    p = 56 if wide else 32
    interp = b'/system/bin/linker64\0' if wide else b'/system/bin/linker\0'
    header = struct.pack(order + ('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH'), 3, machine, 1, 0, h, 0, 0, h, p, 1, 0, 0, 0)
    vals = (3, 0, h+p, 0, 0, len(interp), len(interp), 1) if wide else (3, h+p, 0, 0, len(interp), len(interp), 0, 1)
    return ident + header + struct.pack(order + ('IIQQQQQQ' if wide else 'IIIIIIII'), *vals) + interp


@pytest.mark.parametrize('bits,order,machine', [(64,'<',183),(32,'<',40),(32,'>',40),(64,'>',62)])
def test_elf_header_variants(bits, order, machine):
    r = elf_metadata(elf(bits, order, machine))
    assert r['status'] == 'HEADER_VALID' and r['bits'] == bits and r['machine_id'] == machine
    assert r['android_interpreter_declared'] is True
    assert r['symbol_table_present'] is None


def test_malformed_elf_is_not_accepted():
    raw = elf()
    for n in (4, 16, 64, len(raw)-1):
        assert elf_metadata(raw[:n])['status'] == 'INVALID_HEADER'
    assert elf_metadata(b'plain')['status'] == 'UNRECOGNIZED'
    damaged = bytearray(raw)
    struct.pack_into('<Q', damaged, 32, 2**63)
    assert elf_metadata(damaged)['status'] == 'INVALID_HEADER'


def test_hash_rename_and_different_bytes(tmp_path):
    p = tmp_path/'renamed'
    p.write_bytes(elf())
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    r = inspect_artifact(p, digest)
    assert r['known_digest_match'] is True and not r['executed'] and not r['write_allowed']
    p.write_bytes(b'something different')
    assert inspect_artifact(p, digest)['known_digest_match'] is False
    with pytest.raises(ValueError):
        inspect_artifact(p,'not a digest')
    with pytest.raises(ValueError):
        inspect_artifact(tmp_path)
    link = tmp_path/'link'
    try:
        link.symlink_to(p)
    except OSError:
        return
    with pytest.raises(ValueError):
        inspect_artifact(link)


def test_bounded_artifact(tmp_path):
    from ttg_device_xray.analyzers.artifact_identity import MAX_BYTES
    path = tmp_path/'oversized'
    with path.open('wb') as stream:
        stream.truncate(MAX_BYTES+1)
    with pytest.raises(ValueError):
        inspect_artifact(path)


def ev(text='', code=0, timed_out=False):
    return CommandEvidence([], code, stdout=text, timed_out=timed_out)


def state(selinux='Enforcing', build='user', owner='no owners', uid='uid=2000(shell) gid=2000(shell)'):
    return state_report({'flash_locked':'1','vbmeta_state':'locked','verified_boot_state':'green'}, ev(uid), {'selinux':ev(selinux),'build_type':ev(build),'debuggable':ev('0'),'secure':ev('1'),'management':ev(owner)})


def test_security_state_privacy_and_context():
    managed = state(owner='1 owner:\nUser 0: synthetic-private-owner')
    assert managed['values']['management'] == 'present'
    assert 'synthetic-private-owner' not in json.dumps(managed)
    assert not managed['findings'] and not managed['compromise_proven']
    assert state('Permissive')['findings'] == ['USER_BUILD_ENFORCEMENT_REVIEW']
    assert not state('Permissive','userdebug')['findings']
    assert state(uid='uid=0(root) gid=0(root)')['findings'] == ['USER_BUILD_ROOT_SHELL_REVIEW']
    assert state(owner='unknown command')['values']['management'] is None
    assert state(owner='0 owners:\nextra')['values']['management'] is None


def test_missing_denied_and_disagreement():
    r = state_report({'flash_locked':'1','vbmeta_state':'unlocked'}, ev('uid=0(root)',1), {'selinux':ev('Enforcing',timed_out=True),'management':ev('no owners',1)})
    assert r['findings'] == ['BOOT_LOCK_REPORTS_DISAGREE']
    assert set(('selinux','management','shell_privilege')) <= set(r['unknown_fields'])
    assert not r['write_allowed']


def bundle(path, seconds, report, serial='fixture-1', build='build1', count=1):
    path.mkdir()
    body = {'candidate_count':count,'selected_candidate_id':'candidate','candidates':[{'candidate_id':'candidate','observations':[{'transport':'adb','connected':True,'mode':'device','identifiers':{'serial':serial,'model':'fixture','board':'board','fingerprint':build},'capabilities':{'security_state':report}}]}]}
    raw = json.dumps(body).encode()
    (path/'device_candidates.json').write_bytes(raw)
    manifest = {'candidate_count':count,'device_candidate_id':'candidate','created_at':datetime.fromtimestamp(seconds,timezone.utc).isoformat(),'write_allowed':False,'files':[{'path':'device_candidates.json','size_bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}]}
    manifest['manifest_sha256'] = hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    (path/'bundle_manifest.json').write_text(json.dumps(manifest))
    return path


def test_comparison_integrity_and_scope(tmp_path):
    a = bundle(tmp_path/'a',100,state())
    b = bundle(tmp_path/'b',200,state('Permissive'),build='build2')
    r = compare_security(a,b)
    assert r['changes'] == [{'field':'selinux','before':'Enforcing','after':'Permissive'}]
    assert not r['same_reported_firmware'] and not r['compromise_proven']
    assert 'fixture-1' not in json.dumps(r)
    with pytest.raises(ValueError):
        compare_security(b,a)
    with pytest.raises(ValueError):
        compare_security(a,bundle(tmp_path/'c',300,state(),serial='fixture-2'))
    with pytest.raises(ValueError):
        compare_security(a,bundle(tmp_path/'d',300,state(),count=2))
    (b/'device_candidates.json').write_text('{}')
    with pytest.raises(ValueError):
        compare_security(a,b)


def test_unknown_transition_is_not_a_change(tmp_path):
    a = bundle(tmp_path/'a',100,state())
    b = bundle(tmp_path/'b',200,state('unknown'))
    r = compare_security(a,b)
    assert not r['changes'] and 'selinux' in r['unknown_fields']


def test_adb_deep_integration_never_retains_owner_name():
    class Runner:
        def exists(self, executable):
            return executable == 'adb'
        def run(self, command, timeout=20):
            if command[1:] == ['devices','-l']:
                return CommandEvidence(command,0,stdout='List of devices attached\nfixture device')
            values = {'getenforce':'Enforcing','ro.build.type':'user','ro.debuggable':'0','ro.secure':'1','list-owners':'1 owner:\nUser 0: synthetic-private-owner','id':'uid=2000(shell) gid=2000(shell)'}
            return CommandEvidence(command,0,stdout=values.get(command[-1],''))
    deep = AdbProbe(Runner(),deep=True).probe()[0]
    assert deep.capabilities['security_state']['values']['management'] == 'present'
    assert 'synthetic-private-owner' not in json.dumps(deep.to_dict())
    shallow = AdbProbe(Runner()).probe()[0]
    assert 'security_state' not in shallow.capabilities
