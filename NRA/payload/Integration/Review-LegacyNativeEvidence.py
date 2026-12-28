#!/usr/bin/env python3
"""Independent read-only review of a stable OFFLINE dev16-style session copy.
No native repair, lock release, ACL certification, reboot verification or retry.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('standalone_journal', Path(__file__).with_name('Verify-StandaloneJournal.py'))
journal = importlib.util.module_from_spec(spec); spec.loader.exec_module(journal)
SID = r'[0-9]{1,5}(?:_[0-9]{1,5}){3}'
STAMP = r'[0-9]{8}_[0-9]{6}_[0-9]{1,5}'
HEX = journal.HEX
LIMIT = 16 * 1024 * 1024
require = journal.require
EVENTS = ['PREPARED', 'INTENT', 'COMMAND_OK', 'PENDING_REBOOT']


def directory(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and not getattr(s, 'st_file_attributes', 0) & 0x400, 'Unsafe directory: ' + path.name)


def raw(path, limit, allow_empty=False):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and not getattr(s, 'st_file_attributes', 0) & 0x400, 'Unsafe file: ' + path.name)
    require((0 if allow_empty else 1) <= s.st_size <= limit, 'Invalid size: ' + path.name)
    with path.open('rb') as f:
        data = f.read(limit + 1)
    require(len(data) == s.st_size, 'Unexpected file size: ' + path.name)
    return data


def rows(path):
    b = raw(path, 8192)
    require(b.endswith(b'\r\n'), 'Incomplete evidence line')
    lines = b[:-2].split(b'\r\n')
    require(all(line and all(32 <= c <= 126 for c in line) for line in lines), 'Invalid ASCII/CRLF evidence')
    return [line.decode('ascii') for line in lines]


def field(row, key, pattern):
    m = re.fullmatch(re.escape(key) + '=' + '(' + pattern + ')', row)
    require(m is not None, 'Invalid ' + key)
    return m.group(1)


def digest(path, expected, empty=False):
    b = raw(path, LIMIT, empty)
    require(hashlib.sha256(b).hexdigest() == expected, 'SHA-256 mismatch: ' + path.name)
    return len(b)


def journal_time(s):
    m = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d{7})([+-]\d{2}:\d{2})', s)
    require(m is not None, 'Invalid journal timestamp')
    # Retain seventh decimal; datetime stores six. Normalize offset before comparison.
    offset = m[3]
    require(int(offset[1:3]) <= 14 and int(offset[4:6]) < 60 and (int(offset[1:3]) < 14 or offset[4:6] == '00'), 'Invalid offset')
    dt = datetime.fromisoformat(m[1] + '.' + m[2][:6] + offset).astimezone(timezone.utc)
    return dt, int(m[2][6])


def dotnet_ticks(s):
    dt, fraction = journal.utc(s)
    delta = dt - datetime(1, 1, 1)
    return (delta.days*86400 + delta.seconds)*10000000 + fraction


def inspect(folder, mode, stamp, script_sha256):
    require(mode in ('WINSOCK', 'TCPIP') and isinstance(stamp, str) and re.fullmatch(STAMP, stamp) and isinstance(script_sha256, str) and re.fullmatch(HEX, script_sha256), 'Invalid independent reference')
    folder = Path(folder).absolute()
    for p in (folder, *folder.parents): directory(p)
    m = re.fullmatch('Session_(' + SID + ')', folder.name)
    require(m is not None, 'Invalid session folder')
    sid = m[1]
    logs, backups = folder/'Logs', folder/'Backups'
    for p in (logs, backups): directory(p)
    owner = rows(folder/'Owner.txt')
    require(len(owner) == 3, 'Unexpected owner rows')
    field(owner[0], 'PID', r'[1-9][0-9]{0,9}')
    created = int(field(owner[1], 'CREATED_UTC_TICKS', r'[1-9][0-9]{0,18}'))
    boot = int(field(owner[2], 'BOOT_UTC_TICKS', r'[1-9][0-9]{0,18}'))
    require(0 < boot <= created <= 3155378975999999999, 'Invalid owner chronology')
    prefix = 'Winsock' if mode == 'WINSOCK' else 'Tcpip'
    record_name = 'Network' + prefix + 'Probe_' + stamp + '.txt'
    # Reject another trial record in this session. Do not silently mix evidence from two attempts.
    candidates = []; count=0
    for p in backups.iterdir():
        count += 1; require(count <= 512, 'Too many backup members')
        if re.fullmatch(r'Network(?:Winsock|Tcpip|Dns|Dhcp|Metric)Probe_.*', p.name, re.IGNORECASE): candidates.append(p.name)
    require(candidates == [record_name], 'Missing, duplicate or mismatched trial record')
    r = rows(backups/record_name)
    require(8 <= len(r) <= 11 and r[:3] == ['WURA_NETWORK_'+mode+'_PROBE_V1','SESSION='+sid,'STAMP='+stamp], 'Invalid record identity')
    field(r[3], 'RESTORE_ID', r'[1-9][0-9]{0,9}')
    require(r[4] == 'SOURCE_SHA256='+script_sha256, 'Source digest mismatch')
    events = r[7:]; require(events == EVENTS[:len(events)], 'Invalid event sequence')
    before = field(r[5], 'CATALOG_SHA256' if mode == 'WINSOCK' else 'BEFORE_SHA256', HEX)
    dump = field(r[6], 'DUMP_SHA256', HEX)
    j = rows(logs/'MutationJournal.txt'); require(len(j) == 2, 'Unexpected session journal length')
    times=[]
    for line, event, st in zip(j, ('OPEN','MENU_BUSY'), ('', stamp)):
        tail = ' SESSION '+event+' Stamp='+st+' InitialBITS=UNKNOWN InitialWU=UNKNOWN InitialCrypt=UNKNOWN CacheBITS=UNKNOWN CacheWU=UNKNOWN'
        require(line.endswith(tail), 'Invalid session journal')
        times.append(journal_time(line[:-len(tail)]))
    require(times[0] <= times[1], 'Journal timestamps reversed')
    base = prefix+'_'+stamp+'_'
    counts = {}
    def capture(operation, expected):
        counts[operation+'StdoutBytes'] = digest(backups/(base+operation+'.stdout.raw'), expected)
        counts[operation+'StderrBytes'] = len(raw(backups/(base+operation+'.stderr.raw'), LIMIT, True))
        require(counts[operation+'StderrBytes'] == 0, 'Preflight stderr not empty')
    capture('DUMP', dump)
    if mode == 'WINSOCK': capture('CATALOG', before)
    else:
        profile = journal.digest_file(backups, 'TcpipBefore_'+stamp+'.json', before, profile=True)
        require(dotnet_ticks(profile['BootUTC']) == boot, 'Profile boot differs from owner record')
    result_path = backups/(prefix+'Result_'+stamp+'.txt')
    if not result_path.exists() and not result_path.is_symlink():
        require(len(events) <= 2, 'Result missing after command reported')
        return {'Status':'PREPARED_REVIEW' if len(events)==1 else 'INTENT_UNCERTAIN_REVIEW','NativeExitCode':None,'CaptureSizes':counts,'RecordEvents':events,'ResultRecordVerified':False}
    require(len(events)>=2, 'Native result before intent')
    result = rows(result_path)
    require(len(result)==(6 if mode=='WINSOCK' else 7) and result[:3]==['WURA_'+mode+'_RESULT_V1','SESSION='+sid,'STAMP='+stamp], 'Invalid result identity')
    rc=int(field(result[3], 'EXIT_CODE', r'(?:0|-?[1-9][0-9]{0,9})'))
    require(-2147483648 <= rc <= 2147483647, 'Native exit code out of range')
    counts['RESETStdoutBytes']=digest(backups/(base+'RESET.stdout.raw'), field(result[4],'STDOUT_SHA256',HEX), True)
    counts['RESETStderrBytes']=digest(backups/(base+'RESET.stderr.raw'), field(result[5],'STDERR_SHA256',HEX), True)
    if mode == 'TCPIP': counts['ResetLogBytes']=digest(backups/('TcpipReset_'+stamp+'.log'), field(result[6],'RESET_LOG_SHA256',HEX), True)
    # Do not parse localized output as proof of success. Even rc=0 is only a command report.
    acceptable = rc==0 and counts['RESETStdoutBytes']>0 and counts['RESETStderrBytes']==0
    require(len(events)<=2 or acceptable, 'Command report inconsistent with native output')
    if rc!=0: status='NATIVE_NONZERO_REVIEW'
    elif not acceptable: status='NATIVE_OUTPUT_UNCERTAIN_REVIEW'
    else: status='COMMAND_REPORTED_REVIEW' if len(events)>=3 else 'INTENT_RESULT_REVIEW'
    return {'Status':status,'NativeExitCode':rc,'CaptureSizes':counts,'RecordEvents':events,'ResultRecordVerified':True}


def review(folder, mode, stamp, script_sha256):
    result=dict(Status='INVALID_OR_UNVERIFIED',Scope='STABLE_OFFLINE_COPY_ONLY',RepairCertified=False,UnlockAuthorized=False,RetryAuthorized=False,AclVerified=False,LiveLockVerified=False,RebootVerified=False,Restorable=False,ResultRecordVerified=False)
    try: result.update(inspect(folder, mode, stamp, script_sha256))
    except (OSError,ValueError,TypeError,KeyError,OverflowError,RecursionError) as e: result['Reason']=str(e)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('folder',type=Path);p.add_argument('--mode',choices=['WINSOCK','TCPIP'],required=True);p.add_argument('--stamp',required=True);p.add_argument('--script-sha256',required=True)
    a=p.parse_args();r=review(a.folder,a.mode,a.stamp,a.script_sha256);print(json.dumps(r,indent=2));sys.exit(2 if r['Status']=='INVALID_OR_UNVERIFIED' else 21)
