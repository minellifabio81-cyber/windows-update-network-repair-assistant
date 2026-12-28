#!/usr/bin/env python3
"""Independent offline journal fixture tests; no native calls."""
import argparse, hashlib, importlib.util, json, os, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('journal', root/'Integration/Verify-StandaloneJournal.py')
j = importlib.util.module_from_spec(spec); spec.loader.exec_module(j)
ID='a'*32; GUID='0f123456-1234-4321-9876-123456789abc'; SHA='b'*64
INVALID='INVALID_OR_UNVERIFIED'; flags=('RepairCertified','UnlockAuthorized','RetryAuthorized','NativeCertified','AclVerified','ActiveLockVerified','ProviderResultsIndependentlyVerified')
passed=0

def ts(n): return f'2026-01-01T10:00:{n:02d}.1234567Z'
def write(p,obj,bom=False):
    data=json.dumps(obj,ensure_ascii=False).encode('utf-8')
    if bom: data=b'\xef\xbb\xbf'+data+b'\r\n'
    p.write_bytes(data); return hashlib.sha256(data).hexdigest()
def profile(start,end):
    return dict(Schema='network-configuration-evidence/1',Restorable=False,RepairAuthorized=False,MutationCommands=0,MachineBinding='c'*64,TargetGuid='{'+GUID.upper()+'}',BootUTC='2026-01-01T08:00:00Z',StartedUTC=ts(start),FinishedUTC=ts(end),RegistryCaptured=True,PersistentRoutesCaptured=True,WmiCaptured=True,DnsPolicyObserved=False,WmiConfigurations=[dict(SettingID=GUID,Index=123,InterfaceIndex=14,IPEnabled=True,DHCPEnabled=True)])
def observation(start,end,status='HEALTHY_OBSERVED'):
    return dict(StartedUTC=ts(start),FinishedUTC=ts(end),Assessment=dict(Status=status,RepairAuthorized=False,MutationCommands=0))
def rec(p,n,event,detail='',stamp=None):
    write(p/f'{n:03}_{event}.json',dict(Sequence=n,UTC=ts(stamp if stamp is not None else n*5),Session=ID,Event=event,Detail=detail))
def edit(p,fn,bom=False):
    obj=json.loads(p.read_bytes().decode('utf-8-sig'));fn(obj);return write(p,obj,bom)
def detail(p,old,new):
    edit(p,lambda r:r.update(Detail=r['Detail'].replace(old,new)))
def make(p,mode,terminal='success',before_edit=None,after_edit=None,obs_edit=None,post_obs_edit=None):
    p.mkdir();rec(p,1,'PREPARED',mode+' laboratory only; no automatic recovery')
    if terminal in ('blocked','cancelled'):
        rec(p,2,terminal.upper());return
    rec(p,2,'AUTHORIZED',f'RestoreId=12; Description=NRA_{mode}_LAB_'+ID)
    if terminal=='authorized': return
    if terminal in ('cancelled_after','blocked_after'):
        rec(p,3,terminal.split('_')[0].upper());return
    b=profile(13,14);a=profile(23,24)
    if before_edit: before_edit(b)
    if after_edit: after_edit(a)
    bh=write(p/'Before.json',b,True)
    d=f'BeforeSHA256={bh}; '
    if mode=='DNS':
        ob=observation(11,12)
        if obs_edit: obs_edit(ob)
        h=write(p/'BeforeDns.json',ob);d+=f'BeforeDnsSHA256={h}; DNS=HEALTHY_OBSERVED; '
    else: d+=f'TargetGuid={GUID}; WmiIndex=123; '
    rec(p,3,'INTENT',d+'ScriptSHA256='+SHA.upper())
    if terminal=='intent': return
    if terminal=='reboot': rec(p,4,'COMMAND_REBOOT','ReturnValue=1');rec(p,5,'PENDING_REBOOT');return
    if terminal=='failed': rec(p,4,'COMMAND_FAILED','ReturnValue=82');rec(p,5,'STOP_PARTIAL');return
    rec(p,4,'COMMAND_OK','' if mode=='DNS' else 'ReturnValue=0')
    if terminal=='ok': return
    if terminal=='partial':rec(p,5,'POST_UNCONFIRMED','provider exception');rec(p,6,'STOP_PARTIAL');return
    ah=write(p/'After.json',a,True);d=f'AfterSHA256={ah}; '
    if mode=='DNS':
        ob=observation(21,22)
        if post_obs_edit:post_obs_edit(ob)
        h=write(p/'AfterDns.json',ob);rec(p,5,'POST_VERIFIED',d+'AfterDnsSHA256='+h)
        if terminal!='post':rec(p,6,'COMMIT','Laboratory observation only; independent native verification pending')
    else:rec(p,5,'POST_PROFILE_CAPTURED',d+'Comparison=LEASE_DIFFERENCE_REVIEW')

def check(name,mode='DNS',terminal='success',expected=INVALID,mutate=None,sha=SHA,**kwargs):
    global passed
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/('Session_'+ID);make(p,mode,terminal,**kwargs)
        if mutate: mutate(p)
        before={x.name:x.read_bytes() for x in p.iterdir() if x.is_file() and not x.is_symlink()}
        r=j.verify(p,mode,sha)
        after={x.name:x.read_bytes() for x in p.iterdir() if x.is_file() and not x.is_symlink()}
        assert r['Status']==expected,(name,r)
        assert all(r[k] is False for k in flags), (name,r)
        assert before==after, name
        passed+=1; print('PASS '+name)

for mode in ('DNS','DHCP'):
    for terminal,status in [('success',mode+'_COMMIT_RECORDED_REVIEW' if mode=='DNS' else 'DHCP_PROFILE_RECORDED_REVIEW'),('blocked','BLOCKED_RECORDED'),('cancelled','CANCELLED_RECORDED'),('authorized','INCOMPLETE_REVIEW'),('cancelled_after','CANCELLED_RECORDED'),('blocked_after','BLOCKED_RECORDED'),('intent','INCOMPLETE_REVIEW'),('ok','INCOMPLETE_REVIEW'),('partial','PARTIAL_REVIEW'),('failed','PARTIAL_REVIEW')]:
        check(mode+'_'+terminal,mode,terminal,status)
check('dns_post_without_commit',terminal='post',expected='INCOMPLETE_REVIEW')
check('dhcp_reboot','DHCP','reboot','PENDING_REBOOT_REVIEW')
check('dns_reboot_forbidden',terminal='reboot')
check('script_digest_mismatch',sha='d'*64)
check('script_digest_invalid',sha='bad')
check('missing_record',mutate=lambda p:(p/'002_AUTHORIZED.json').unlink())
check('duplicate_sequence',mutate=lambda p:rec(p,2,'BLOCKED'))
check('journal_session_mismatch',mutate=lambda p:edit(p/'003_INTENT.json',lambda r:r.update(Session='b'*32)))
check('journal_event_mismatch',mutate=lambda p:edit(p/'003_INTENT.json',lambda r:r.update(Event='COMMAND_OK')))
check('bool_sequence',mutate=lambda p:edit(p/'001_PREPARED.json',lambda r:r.update(Sequence=True)))
check('time_reversal',mutate=lambda p:edit(p/'003_INTENT.json',lambda r:r.update(UTC=ts(1))))
check('wrong_event_order',mutate=lambda p:rec(p,7,'STOP_PARTIAL'))
check('tamper_profile',mutate=lambda p:(p/'Before.json').write_bytes(b'{}'))
check('tamper_observation',mutate=lambda p:(p/'AfterDns.json').write_bytes(b'{}'))
check('unbound_profile',terminal='blocked',mutate=lambda p:write(p/'Before.json',profile(13,14),True))
check('unexpected_file',mutate=lambda p:(p/'extra.txt').write_text('x'))
check('symlink',mutate=lambda p:((p/'Before.json').rename(p/'backup'),(p/'Before.json').symlink_to(p/'backup')))
check('directory_instead_of_file',mutate=lambda p:((p/'Before.json').unlink(),(p/'Before.json').mkdir()))
check('duplicate_json_key',mutate=lambda p:(p/'001_PREPARED.json').write_text('{"Sequence":1,"sequence":1}'))
check('bom_journal',mutate=lambda p:(p/'001_PREPARED.json').write_bytes(b'\xef\xbb\xbf'+(p/'001_PREPARED.json').read_bytes()))
check('malformed_json',mutate=lambda p:(p/'001_PREPARED.json').write_bytes(b'\xff'))
check('false_authority',before_edit=lambda x:x.update(RepairAuthorized=True))
check('bool_mutation_count',before_edit=lambda x:x.update(MutationCommands=False))
check('profile_before_authorization',before_edit=lambda x:x.update(StartedUTC=ts(9)))
check('profile_after_intent',before_edit=lambda x:x.update(FinishedUTC=ts(16)))
check('after_profile_before_command',after_edit=lambda x:x.update(StartedUTC=ts(19)))
check('after_profile_after_post',after_edit=lambda x:x.update(FinishedUTC=ts(26)))
check('machine_changed',after_edit=lambda x:x.update(MachineBinding='d'*64))
check('boot_changed',after_edit=lambda x:x.update(BootUTC='2026-01-01T09:00:00Z'))
check('empty_guid',before_edit=lambda x:x.update(TargetGuid='0'*8+'-0000-0000-0000-'+'0'*12))
check('wmi_index_changed',after_edit=lambda x:x['WmiConfigurations'][0].update(Index=124))
check('wmi_guid_wrong',before_edit=lambda x:x['WmiConfigurations'][0].update(SettingID='11111111-1111-1111-1111-111111111111'))
check('wmi_missing',before_edit=lambda x:x.update(WmiConfigurations=[]))
check('wmi_duplicate',before_edit=lambda x:x['WmiConfigurations'].append(x['WmiConfigurations'][0]))
check('missing_capture',before_edit=lambda x:x.update(RegistryCaptured=False))
check('dhcp_target_wrong','DHCP',mutate=lambda p:detail(p/'003_INTENT.json',GUID,'11111111-1111-1111-1111-111111111111'))
check('dhcp_index_wrong','DHCP',mutate=lambda p:detail(p/'003_INTENT.json','WmiIndex=123','WmiIndex=124'))
check('dns_observation_after_profile',obs_edit=lambda x:x.update(FinishedUTC=ts(14)))
check('dns_post_not_healthy',post_obs_edit=lambda x:x['Assessment'].update(Status='BLOCKED'))
check('dns_observation_authorized',obs_edit=lambda x:x['Assessment'].update(RepairAuthorized=True))
check('dns_result_wrong',mutate=lambda p:edit(p/'004_COMMAND_OK.json',lambda r:r.update(Detail='ReturnValue=1')))
check('dhcp_result_wrong','DHCP',mutate=lambda p:edit(p/'004_COMMAND_OK.json',lambda r:r.update(Detail='ReturnValue=1')))
check('commit_wrong',mutate=lambda p:edit(p/'006_COMMIT.json',lambda r:r.update(Detail='RepairCertified=True')))
check('bad_reboot_detail','DHCP','reboot',mutate=lambda p:edit(p/'005_PENDING_REBOOT.json',lambda r:r.update(Detail='unlock')))
def hardlink_record(p):
    os.link(p/'001_PREPARED.json', p.parent/'external-record.json')
check('hardlink_record',mutate=hardlink_record)
def hardlink_profile(p):
    os.link(p/'Before.json', p.parent/'external-profile.json')
check('hardlink_profile',mutate=hardlink_profile)
def overfull(p):
    for i in range(17): (p/f'extra{i}').touch()
check('overfull_directory',mutate=overfull)
print(f'JOURNAL_TOTAL={passed} PASS={passed} FAIL=0')
