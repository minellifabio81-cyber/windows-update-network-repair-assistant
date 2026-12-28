#!/usr/bin/env python3
import importlib.util, json, os, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('review',Path(__file__).resolve().parents[1]/'Integration/Review-StandaloneSession.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ID='a'*32;SHA='b'*64
passed=0
flags=('RepairCertified','RetryAuthorized','UnlockAuthorized','ActiveLockVerified','AclVerified','NativeCertified')
def make(root):
    d=root/('Session_'+ID);d.mkdir();(root/'Active.session').write_text(ID,encoding='ascii')
    (d/'001_PREPARED.json').write_text(json.dumps(dict(Sequence=1,UTC='2026-01-01T10:00:00Z',Session=ID,Event='PREPARED',Detail='DNS laboratory only; no automatic recovery')),encoding='utf-8')
    return d

def check(name,expected,edit=lambda r,d:None,digest=SHA):
    global passed
    with tempfile.TemporaryDirectory() as tmp:
        r=Path(tmp);d=make(r);edit(r,d)
        before={str(p.relative_to(r)):p.read_bytes() for p in r.rglob('*') if p.is_file() and not p.is_symlink()}
        out=m.review(r,'DNS',digest)
        after={str(p.relative_to(r)):p.read_bytes() for p in r.rglob('*') if p.is_file() and not p.is_symlink()}
        assert out['Status']==expected,(name,out)
        assert all(out[k] is False for k in flags) and before==after,(name,out)
        passed+=1;print('PASS '+name)
check('matched_incomplete','MATCHED_LOCK_COPY_REVIEW')
check('missing_lock','NO_LOCK_COPY_REVIEW',lambda r,d:(r/'Active.session').unlink())
check('orphan_lock','ORPHAN_LOCK_COPY_REVIEW',lambda r,d:(r/'Active.session').write_text('c'*32))
check('bad_lock','UNVERIFIED_COPY',lambda r,d:(r/'Active.session').write_text('x'*32))
check('empty_lock','UNVERIFIED_COPY',lambda r,d:(r/'Active.session').write_bytes(b''))
check('oversized_lock','UNVERIFIED_COPY',lambda r,d:(r/'Active.session').write_text(ID+'\n'))
check('multiple_sessions','MULTIPLE_SESSIONS_REVIEW',lambda r,d:(r/('Session_'+'c'*32)).mkdir())
check('unexpected_file','UNVERIFIED_COPY',lambda r,d:(r/'other').touch())
check('bad_journal','JOURNAL_UNVERIFIED_REVIEW',lambda r,d:(d/'001_PREPARED.json').write_text('{}'))
check('invalid_digest','UNVERIFIED_COPY',digest='bad')
if sys.platform!='win32':
    def symlink_lock(r,d):
        (r/'Active.session').unlink();(r/'Active.session').symlink_to(d/'001_PREPARED.json')
    check('symlink_lock','UNVERIFIED_COPY',symlink_lock)
    def symlink_session(r,d):
        d.rename(r/('Session_'+'c'*32));d.symlink_to(r/('Session_'+'c'*32),target_is_directory=True)
    check('symlink_session','UNVERIFIED_COPY',symlink_session)
def overfull(r,d):
    for i in range(65): (r/('Session_'+format(i,'032x'))).mkdir()
check('overfull_copy','UNVERIFIED_COPY',overfull)
def linked_lock(r,d):
    os.link(r/'Active.session',d/'alias')
check('hardlink_lock','UNVERIFIED_COPY',linked_lock)
# Dev32 created Closed.<id>.session; a copy may contain archived histories and one active session.
def record(d, sid, seq, event, detail, mode='DNS'):
    (d/f'{seq:03}_{event}.json').write_text(json.dumps(dict(Sequence=seq,UTC=f'2026-01-01T10:00:{seq:02}Z',Session=sid,Event=event,Detail=detail)),encoding='utf-8')
def archive(r,d,sid=ID,mode='DNS',event='CANCELLED',detail=''):
    record(d,sid,1,'PREPARED',mode+' laboratory only; no automatic recovery')
    record(d,sid,2,event,detail)
    (r/('Closed.'+sid+'.session')).write_text(sid,encoding='ascii')
    if sid==ID: (r/'Active.session').unlink()
def archive_and_active(r,d):
    other='c'*32;folder=r/('Session_'+other);folder.mkdir();archive(r,folder,other,'DHCP','BLOCKED','Prerequisite')
def archive_conflict(r,d):
    archive(r,d);(r/'Active.session').write_text(ID)
def archive_orphan(r,d):
    (r/('Closed.'+'c'*32+'.session')).write_text('c'*32)
def archive_bad_id(r,d):
    archive(r,d);(r/('Closed.'+ID+'.session')).write_text('c'*32)
def archive_incomplete(r,d):
    archive(r,d);(d/'002_CANCELLED.json').unlink()
def archive_unbound(r,d):
    archive(r,d);(d/'Before.json').write_text('{}')
def archive_synthetic_detail(r,d):
    archive(r,d,detail='synthetic only')
def archive_after_intent(r,d):
    archive(r,d);(d/'002_CANCELLED.json').unlink()
    record(d,ID,2,'AUTHORIZED','RestoreId=1; Description=NRA_DNS_LAB_'+'a'*32)
    record(d,ID,3,'INTENT','unverified');record(d,ID,4,'CANCELLED','')
def archive_other_session(r,d):
    archive(r,d);(r/('Session_'+'c'*32)).mkdir()
def archive_two(r,d):
    archive_and_active(r,d);archive(r,d)
check('archive_only','ARCHIVED_NO_INTENT_COPY_REVIEW',archive)
check('archive_blocked','ARCHIVED_NO_INTENT_COPY_REVIEW',lambda r,d:archive(r,d,event='BLOCKED',detail='Prerequisite'))
check('archive_and_active','MATCHED_LOCK_COPY_REVIEW',archive_and_active)
check('archive_two_modes','ARCHIVED_NO_INTENT_COPY_REVIEW',archive_two)
check('archive_conflicting_active','UNVERIFIED_COPY',archive_conflict)
check('archive_orphan','UNVERIFIED_COPY',archive_orphan)
check('archive_bad_identity','UNVERIFIED_COPY',archive_bad_id)
check('archive_incomplete','UNVERIFIED_COPY',archive_incomplete)
check('archive_unbound','UNVERIFIED_COPY',archive_unbound)
check('archive_synthetic_not_operational','UNVERIFIED_COPY',archive_synthetic_detail)
check('archive_after_intent','UNVERIFIED_COPY',archive_after_intent)
check('archive_unpaired_session','NO_LOCK_COPY_REVIEW',archive_other_session)
check('archive_hardlink','UNVERIFIED_COPY',lambda r,d:(archive(r,d),os.link(r/('Closed.'+ID+'.session'),d/'alias')))
if sys.platform!='win32':
    def symlink_archive(r,d):
        archive(r,d);p=r/('Closed.'+ID+'.session');p.unlink();p.symlink_to(d/'001_PREPARED.json')
    check('archive_symlink','UNVERIFIED_COPY',symlink_archive)
with tempfile.TemporaryDirectory() as tmp:
    r=Path(tmp);d=make(r);archive_and_active(r,d)
    out=m.review(r,'DNS',SHA)
    assert out['RecoveryDisposition']=='INCOMPLETE_RETAIN_LOCK' and out['ArchivedSessions'][0]['Mode']=='DHCP' and out['ArchivedSessions'][0]['Session']=='c'*32
    assert all(out[k] is False for k in flags)
    passed+=1;print('PASS archive_disposition_and_mode')
print(f'SESSION_TOTAL={passed} PASS={passed} FAIL=0')
