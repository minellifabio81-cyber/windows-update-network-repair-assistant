#!/usr/bin/env python3
"""Offline dev18 DNS/DHCP journal format review. No execution/repair/unlock authority."""
import argparse
import hashlib
import json
import re
import stat
import uuid
from datetime import datetime
from pathlib import Path

HEX = r'[0-9a-f]{64}'
ID = r'[0-9a-f]{32}'
GUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
P = ('PREPARED',)
A = P + ('AUTHORIZED',)
I = A + ('INTENT',)
O = I + ('COMMAND_OK',)
COMMON = {
    P + ('BLOCKED',): 'BLOCKED_RECORDED', P + ('CANCELLED',): 'CANCELLED_RECORDED',
    A + ('BLOCKED',): 'BLOCKED_RECORDED', A + ('CANCELLED',): 'CANCELLED_RECORDED',
    I + ('COMMAND_FAILED', 'STOP_PARTIAL'): 'PARTIAL_REVIEW',
    O + ('POST_UNCONFIRMED', 'STOP_PARTIAL'): 'PARTIAL_REVIEW',
}
TERMINALS = {
    'DNS': {**COMMON, O + ('POST_VERIFIED', 'COMMIT'): 'DNS_COMMIT_RECORDED_REVIEW'},
    'DHCP': {**COMMON, O + ('POST_PROFILE_CAPTURED',): 'DHCP_PROFILE_RECORDED_REVIEW',
             I + ('COMMAND_REBOOT', 'PENDING_REBOOT'): 'PENDING_REBOOT_REVIEW'},
}

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def no_duplicate_pairs(pairs):
    result, seen = {}, set()
    for key, value in pairs:
        folded = key.casefold()
        require(folded not in seen, 'Duplicate JSON key')
        seen.add(folded)
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError('Non-JSON constant: ' + value)

def read_file(path, limit):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and not getattr(s, 'st_file_attributes', 0) & 0x400,
            'Not a regular non-reparse file: ' + path.name)
    require(0 < s.st_size <= limit, 'Invalid file size: ' + path.name)
    with path.open('rb') as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit and len(data) == s.st_size, 'Unexpected file size')
    return data

def parse_json(raw, bom=False):
    require(raw.startswith(b'\xef\xbb\xbf') == bom, 'Invalid UTF-8 BOM')
    if bom:
        raw = raw[3:]
        require(raw.endswith(b'\r\n') and not re.search(rb'(?<!\r)\n|\r(?!\n)', raw), 'Invalid profile line endings')
    text = raw.decode('utf-8', errors='strict')
    require(not any(c in text for c in ('\x00', '\ufffd', '\ufeff')), 'Invalid evidence text')
    value = json.loads(text, object_pairs_hook=no_duplicate_pairs, parse_constant=reject_constant)
    require(type(value) is dict, 'JSON object required')
    return value

def utc(value):
    require(type(value) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z', value), 'Invalid UTC timestamp')
    # Compare .NET seven-digit fractional timestamps without losing the seventh digit.
    base, _, fraction = value[:-1].partition('.')
    return datetime.fromisoformat(base), int(fraction.ljust(7, '0') or '0')

def canonical_guid(value):
    require(type(value) is str and re.fullmatch(r'(?:'+GUID+r'|\{'+GUID+r'\})', value.lower()), 'Invalid target GUID')
    normalized = uuid.UUID(value).hex
    require(normalized != '0'*32, 'Empty target GUID')
    return str(uuid.UUID(value))


def profile_identity(obj):
    for key in ('RegistryCaptured', 'PersistentRoutesCaptured', 'WmiCaptured'):
        require(obj.get(key) is True, 'Incomplete profile: '+key)
    require(type(obj.get('DnsPolicyObserved')) is bool, 'Invalid DNS policy flag')
    target = canonical_guid(obj.get('TargetGuid'))
    configs = obj.get('WmiConfigurations')
    require(type(configs) is list and len(configs)==1 and type(configs[0]) is dict, 'WMI identity not unique')
    c = configs[0]
    require(canonical_guid(c.get('SettingID')) == target and c.get('IPEnabled') is True, 'WMI identity mismatch')
    for key in ('Index','InterfaceIndex'):
        require(type(c.get(key)) is int and 0 <= c[key] <= 4294967295, 'Invalid WMI index')
    require(type(c.get('DHCPEnabled')) is bool, 'Invalid DHCP flag')
    return target, c['Index'], c['InterfaceIndex']


def match_detail(record, pattern):
    m = re.fullmatch(pattern, record['Detail'])
    require(m is not None, 'Invalid detail: ' + record['Event'])
    return m.groupdict()

def digest_file(folder, name, expected, profile=False):
    raw = read_file(folder / name, 4 * 1024 * 1024)
    require(hashlib.sha256(raw).hexdigest() == expected, 'SHA-256 mismatch: ' + name)
    obj = parse_json(raw, bom=profile)
    if profile:
        require(obj.get('Schema') == 'network-configuration-evidence/1' and obj.get('Restorable') is False
                and obj.get('RepairAuthorized') is False and type(obj.get('MutationCommands')) is int
                and obj['MutationCommands'] == 0, 'Invalid profile scope')
        require(type(obj.get('MachineBinding')) is str and re.fullmatch(HEX, obj['MachineBinding']), 'Invalid machine binding')
        profile_identity(obj)
        require(utc(obj.get('BootUTC')) <= utc(obj.get('StartedUTC')) <= utc(obj.get('FinishedUTC')), 'Invalid profile chronology')
    else:
        a = obj.get('Assessment')
        require(type(a) is dict and a.get('RepairAuthorized') is False and type(a.get('MutationCommands')) is int
                and a['MutationCommands'] == 0, 'Invalid DNS observation scope')
        require(utc(obj.get('StartedUTC')) <= utc(obj.get('FinishedUTC')), 'Invalid observation chronology')
    return obj

def inspect(folder, mode, expected_script):
    require(mode in TERMINALS, 'Invalid mode')
    require(type(expected_script) is str and re.fullmatch(HEX, expected_script), 'Expected trusted script SHA-256 required')
    folder = Path(folder).absolute()
    # Only use a stable, offline copy. These checks are not a live ACL/TOCTOU guarantee.
    for p in (folder, *folder.parents):
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and not getattr(s, 'st_file_attributes', 0) & 0x400, 'Unsafe directory path')
    m = re.fullmatch('Session_(' + ID + ')', folder.name)
    require(m is not None, 'Invalid session folder name')
    sid = m.group(1)
    names = set()
    for p in folder.iterdir():
        names.add(p.name)
        require(len(names) <= 16, 'Unexpected number of session members')
    records, used = {}, set()
    for name in names:
        m = re.fullmatch(r'(\d{3})_([A-Z_]+)\.json', name)
        if m is None:
            continue
        seq, event = int(m.group(1)), m.group(2)
        require(seq not in records, 'Duplicate sequence number')
        r = parse_json(read_file(folder / name, 65536))
        require(set(r) == {'Sequence','UTC','Session','Event','Detail'}, 'Invalid journal fields')
        require(type(r['Sequence']) is int and r['Sequence'] == seq and r['Event'] == event
                and r['Session'] == sid and type(r['Detail']) is str, 'Journal filename/identity mismatch')
        utc(r['UTC']); records[seq] = r; used.add(name)
    require(bool(records) and sorted(records) == list(range(1, len(records)+1)), 'Missing/invalid sequence')
    ordered = [records[i] for i in sorted(records)]
    require(all(utc(a['UTC']) <= utc(b['UTC']) for a,b in zip(ordered, ordered[1:])), 'Nonmonotonic journal timestamps')
    events = tuple(r['Event'] for r in ordered)
    valid = TERMINALS[mode]
    require(events in valid or any(t[:len(events)] == events for t in valid), 'Unexpected event sequence')
    by_event = {r['Event']:r for r in ordered}
    require(ordered[0]['Detail'] == mode + ' laboratory only; no automatic recovery', 'Mode mismatch')
    if 'AUTHORIZED' in by_event:
        match_detail(by_event['AUTHORIZED'], rf'RestoreId=[1-9][0-9]*; Description=NRA_{mode}_LAB_{ID}')
    before = None
    if 'INTENT' in by_event:
        pattern = rf'BeforeSHA256=(?P<before>{HEX}); '
        if mode == 'DNS':
            pattern += rf'BeforeDnsSHA256=(?P<dns>{HEX}); DNS=(?P<status>HEALTHY_OBSERVED|CANDIDATE_REVIEW); '
        else:
            pattern += rf'TargetGuid=(?P<target>{GUID}); WmiIndex=(?P<idx>0|[1-9][0-9]*); '
        pattern += r'ScriptSHA256=(?P<script>[A-Fa-f0-9]{64})'
        d = match_detail(by_event['INTENT'], pattern)
        require(d['script'].lower() == expected_script, 'Script digest differs from trusted reference')
        before = digest_file(folder, 'Before.json', d['before'], True); used.add('Before.json')
        require(utc(by_event['AUTHORIZED']['UTC']) <= utc(before['StartedUTC']) <= utc(before['FinishedUTC']) <= utc(by_event['INTENT']['UTC']), 'Before profile chronology mismatch')
        if mode == 'DNS':
            ob = digest_file(folder, 'BeforeDns.json', d['dns']); used.add('BeforeDns.json')
            require(ob['Assessment'].get('Status') == d['status'] and utc(ob['FinishedUTC']) <= utc(before['StartedUTC']) and utc(by_event['AUTHORIZED']['UTC']) <= utc(ob['StartedUTC']), 'Before DNS status/time mismatch')
        else:
            require(canonical_guid(before['TargetGuid']) == d['target'] and int(d['idx']) <= 4294967295, 'DHCP target mismatch')
            configs = before.get('WmiConfigurations')
            require(type(configs) is list and len(configs) == 1 and type(configs[0]) is dict
                    and type(configs[0].get('Index')) is int and configs[0]['Index'] == int(d['idx']), 'DHCP WMI index mismatch')
    for event in ('CANCELLED', 'PENDING_REBOOT', 'STOP_PARTIAL'):
        if event in by_event:
            require(by_event[event]['Detail'] == '', 'Unexpected detail: '+event)
    if 'COMMAND_OK' in by_event:
        require(by_event['COMMAND_OK']['Detail'] == ('ReturnValue=0' if mode == 'DHCP' else ''), 'Unexpected command result detail')
    if 'COMMAND_REBOOT' in by_event:
        require(by_event['COMMAND_REBOOT']['Detail'] == 'ReturnValue=1', 'Unexpected reboot return value')
    if 'POST_VERIFIED' in by_event or 'POST_PROFILE_CAPTURED' in by_event:
        post = by_event['POST_VERIFIED' if mode == 'DNS' else 'POST_PROFILE_CAPTURED']
        pattern = rf'AfterSHA256=(?P<after>{HEX}); '
        pattern += rf'AfterDnsSHA256=(?P<dns>{HEX})' if mode == 'DNS' else r'Comparison=(RECORDED_SETTINGS_UNCHANGED|LEASE_DIFFERENCE_REVIEW|PERSISTENT_DIFFERENCE_REVIEW)'
        d = match_detail(post, pattern)
        after = digest_file(folder, 'After.json', d['after'], True); used.add('After.json')
        require(before['MachineBinding'] == after['MachineBinding'] and utc(before['BootUTC']) == utc(after['BootUTC']) and profile_identity(before) == profile_identity(after), 'Post profile binding changed')
        require(utc(before['FinishedUTC']) < utc(after['StartedUTC']), 'Profile order invalid')
        require(utc(by_event['COMMAND_OK']['UTC']) <= utc(after['StartedUTC']) <= utc(after['FinishedUTC']) <= utc(post['UTC']), 'After profile chronology mismatch')
        if mode == 'DNS':
            ob = digest_file(folder, 'AfterDns.json', d['dns']); used.add('AfterDns.json')
            require(ob['Assessment'].get('Status') == 'HEALTHY_OBSERVED' and utc(by_event['COMMAND_OK']['UTC']) <= utc(ob['StartedUTC']) <= utc(ob['FinishedUTC']) <= utc(after['StartedUTC']) <= utc(post['UTC']), 'After DNS status/time mismatch')
    if 'COMMIT' in by_event:
        require(by_event['COMMIT']['Detail'] == 'Laboratory observation only; independent native verification pending', 'Unexpected commit detail')
    # Unbound partial files can be legitimate after interruption; never label them verified.
    require(names == used, 'Unbound or unexpected files: ' + ', '.join(sorted(names - used)))
    return valid.get(events, 'INCOMPLETE_REVIEW'), len(ordered)

def verify(folder, mode, expected_script):
    result = {'Status':'INVALID_OR_UNVERIFIED', 'Events':0, 'RepairCertified':False,
              'UnlockAuthorized':False, 'RetryAuthorized':False, 'NativeCertified':False,
              'Scope':'OFFLINE_FORMAT_AND_HASH_REVIEW_ONLY', 'ActiveLockVerified':False,
              'AclVerified':False, 'ProviderResultsIndependentlyVerified':False}
    try:
        result['Status'], result['Events'] = inspect(folder, mode, expected_script)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as e:
        result['Reason'] = str(e)
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('session', type=Path); p.add_argument('--mode', choices=['DNS','DHCP'], required=True)
    p.add_argument('--script-sha256', required=True, help='lowercase SHA-256 from independently trusted package')
    a = p.parse_args(); r = verify(a.session, a.mode, a.script_sha256)
    print(json.dumps(r, indent=2)); return 2 if r['Status'] == 'INVALID_OR_UNVERIFIED' else 21

if __name__ == '__main__':
    raise SystemExit(main())
