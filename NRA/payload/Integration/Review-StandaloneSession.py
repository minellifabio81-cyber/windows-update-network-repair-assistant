#!/usr/bin/env python3
"""Review a stable offline copy of lab storage. Never release a lock or authorize retry."""
import argparse, importlib.util, json, re, stat, sys
from pathlib import Path
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('journal', Path(__file__).with_name('Verify-StandaloneJournal.py'))
journal = importlib.util.module_from_spec(spec); spec.loader.exec_module(journal)


def archive_review(root, sid, digest):
    """Closed lock must pair with a terminal, no-intent journal. No live authority."""
    raw = journal.read_file(root/('Closed.'+sid+'.session'), 32)
    journal.require(raw == sid.encode('ascii'), 'Archived lock identity mismatch')
    folder = root/('Session_'+sid)
    prepared = journal.parse_json(journal.read_file(folder/'001_PREPARED.json', 65536))
    detail = prepared.get('Detail')
    modes = [m for m in journal.TERMINALS if detail == m+' laboratory only; no automatic recovery']
    journal.require(len(modes)==1, 'Archived session mode invalid')
    # No INTENT is permitted; the script hash is not used as a claim about a command.
    checked = journal.verify(folder, modes[0], digest)
    journal.require(checked['Status'] in ('BLOCKED_RECORDED','CANCELLED_RECORDED'),
                    'Archived session is not a verified no-intent terminal: '+checked['Status'])
    return dict(Session=sid, Mode=modes[0], Status=checked['Status'], Journal=checked)


def review(root, mode, digest):
    r = dict(Status='UNVERIFIED_COPY', LockCopyStatus='UNKNOWN', Journal=None,
             Scope='STABLE_OFFLINE_COPY_ONLY', RepairCertified=False, RetryAuthorized=False,
             UnlockAuthorized=False, ActiveLockVerified=False, AclVerified=False,
             NativeCertified=False, RecommendedAction='PRESERVE_COPY_AND_REVIEW_SNAPSHOT',
             ArchivedSessions=[], RecoveryDisposition='UNVERIFIED_RETAIN_EVIDENCE')
    try:
        root = Path(root).absolute()
        for p in (root, *root.parents):
            s = p.lstat()
            journal.require(stat.S_ISDIR(s.st_mode) and not getattr(s, 'st_file_attributes', 0) & 0x400, 'Unsafe root or ancestor')
        journal.require(mode in journal.TERMINALS and isinstance(digest,str) and re.fullmatch(journal.HEX,digest), 'Invalid review parameters')
        names = set()
        for p in root.iterdir():
            names.add(p.name)
            journal.require(len(names) <= 64, 'Too many copied members')
        sessions = {n[8:] for n in names if re.fullmatch('Session_'+journal.ID,n)}
        archived = {n[7:-8] for n in names if re.fullmatch(r'Closed\.'+journal.ID+r'\.session',n)}
        journal.require(names <= {'Session_'+sid for sid in sessions} | {'Closed.'+sid+'.session' for sid in archived} | {'Active.session'}, 'Unexpected copied member')
        for sid in sessions:
            s = (root/('Session_'+sid)).lstat()
            journal.require(stat.S_ISDIR(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400, 'Unsafe copied session')
        journal.require(archived <= sessions, 'Orphan archived lock')
        active = None
        if 'Active.session' in names:
            raw = journal.read_file(root/'Active.session',32)
            journal.require(re.fullmatch(rb'[0-9a-f]{32}',raw) is not None, 'Invalid lock identity')
            active = raw.decode('ascii')
            journal.require(active not in archived, 'Active and archived lock refer to same session')
        reviews = [archive_review(root, sid, digest) for sid in sorted(archived)]
        r['ArchivedSessions'] = reviews
        outstanding = sessions - archived
        if active is None:
            r['LockCopyStatus']='ABSENT_IN_COPY'
            if outstanding:
                r['Status']='NO_LOCK_COPY_REVIEW';r['RecoveryDisposition']='UNPAIRED_SESSION_REVIEW'
            elif archived:
                r['Status']='ARCHIVED_NO_INTENT_COPY_REVIEW';r['RecoveryDisposition']='ARCHIVES_ONLY_REVIEW'
            else:
                r['Status']='NO_LOCK_COPY_REVIEW';r['RecoveryDisposition']='EMPTY_COPY_REVIEW'
            return r
        r['LockCopyStatus']='PRESENT_IN_COPY'
        if active not in sessions:
            r['Status']='ORPHAN_LOCK_COPY_REVIEW';r['RecoveryDisposition']='ORPHAN_LOCK_RETAIN';return r
        if outstanding != {active}:
            r['Status']='MULTIPLE_SESSIONS_REVIEW';r['RecoveryDisposition']='UNPAIRED_SESSION_REVIEW';return r
        r['Journal']=journal.verify(root/('Session_'+active),mode,digest)
        status=r['Journal']['Status']
        r['Status']='MATCHED_LOCK_COPY_REVIEW' if status!='INVALID_OR_UNVERIFIED' else 'JOURNAL_UNVERIFIED_REVIEW'
        r['RecoveryDisposition']={
            'BLOCKED_RECORDED':'NO_INTENT_TERMINAL_REVIEW', 'CANCELLED_RECORDED':'NO_INTENT_TERMINAL_REVIEW',
            'INCOMPLETE_REVIEW':'INCOMPLETE_RETAIN_LOCK', 'PARTIAL_REVIEW':'PARTIAL_RETAIN_LOCK',
            'PENDING_REBOOT_REVIEW':'PENDING_REBOOT_RETAIN_LOCK',
            'DNS_COMMIT_RECORDED_REVIEW':'POST_COMMAND_RETAIN_LOCK',
            'DHCP_PROFILE_RECORDED_REVIEW':'POST_COMMAND_RETAIN_LOCK',
        }.get(status,'UNVERIFIED_RETAIN_EVIDENCE')
        return r
    except (OSError,ValueError,TypeError,KeyError,OverflowError,RecursionError) as e:
        r['Reason']=str(e);return r

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('root',type=Path);p.add_argument('--mode',choices=['DNS','DHCP'],required=True);p.add_argument('--script-sha256',required=True)
    a=p.parse_args();r=review(a.root,a.mode,a.script_sha256);print(json.dumps(r,indent=2));sys.exit(2 if r['Status'] in ('UNVERIFIED_COPY','JOURNAL_UNVERIFIED_REVIEW') else 21)
