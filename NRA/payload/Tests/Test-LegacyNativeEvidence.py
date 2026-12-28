#!/usr/bin/env python3
import hashlib, importlib.util, json, os, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('review',Path(__file__).resolve().parents[1]/'Integration/Review-LegacyNativeEvidence.py');v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
SID='1_2_3_4';STAMP='20261213_170000_1';H='a'*64
BOOT='2026-12-13T16:00:00.0000000Z';TICKS=v.dotnet_ticks(BOOT)
passed=0

def sha(x): return hashlib.sha256(x).hexdigest()
def write_rows(path,lines):path.write_bytes(('\r\n'.join(lines)+'\r\n').encode('ascii'))

def fixture(base,mode,rc=0,events=None,empty_log=True):
    folder=base/('Session_'+SID);folder.mkdir();b=folder/'Backups';b.mkdir();l=folder/'Logs';l.mkdir()
    prefix='Winsock' if mode=='WINSOCK' else 'Tcpip';record=b/('Network'+prefix+'Probe_'+STAMP+'.txt');result=b/(prefix+'Result_'+STAMP+'.txt');base_name=prefix+'_'+STAMP+'_'
    write_rows(folder/'Owner.txt',['PID=123','CREATED_UTC_TICKS='+str(TICKS+600000000),'BOOT_UTC_TICKS='+str(TICKS)])
    tail=' InitialBITS=UNKNOWN InitialWU=UNKNOWN InitialCrypt=UNKNOWN CacheBITS=UNKNOWN CacheWU=UNKNOWN'
    write_rows(l/'MutationJournal.txt',['2026-12-13T17:00:00.0000000+00:00 SESSION OPEN Stamp='+tail,'2026-12-13T17:00:01.0000000+00:00 SESSION MENU_BUSY Stamp='+STAMP+tail])
    (b/(base_name+'DUMP.stdout.raw')).write_bytes(b'dump');(b/(base_name+'DUMP.stderr.raw')).write_bytes(b'')
    if mode=='WINSOCK':
        (b/(base_name+'CATALOG.stdout.raw')).write_bytes(b'catalog');(b/(base_name+'CATALOG.stderr.raw')).write_bytes(b'');before='CATALOG_SHA256='+sha(b'catalog')
    else:
        g='12345678-1234-1234-1234-123456789012'
        obj=dict(Schema='network-configuration-evidence/1',Restorable=False,RepairAuthorized=False,MutationCommands=0,MachineBinding='b'*64,RegistryCaptured=True,PersistentRoutesCaptured=True,WmiCaptured=True,DnsPolicyObserved=False,TargetGuid=g,WmiConfigurations=[dict(SettingID=g,IPEnabled=True,DHCPEnabled=True,Index=1,InterfaceIndex=2)],BootUTC=BOOT,StartedUTC='2026-12-13T16:59:00Z',FinishedUTC='2026-12-13T16:59:30Z')
        p=b'\xef\xbb\xbf'+json.dumps(obj).encode()+b'\r\n';(b/('TcpipBefore_'+STAMP+'.json')).write_bytes(p);before='BEFORE_SHA256='+sha(p)
    if events is None:events=['PREPARED','INTENT'] if rc!=0 else v.EVENTS
    write_rows(record,['WURA_NETWORK_'+mode+'_PROBE_V1','SESSION='+SID,'STAMP='+STAMP,'RESTORE_ID=3','SOURCE_SHA256='+H,before,'DUMP_SHA256='+sha(b'dump')]+events)
    if len(events)>=2:
        out=b'native';err=b'failure' if rc else b''; (b/(base_name+'RESET.stdout.raw')).write_bytes(out);(b/(base_name+'RESET.stderr.raw')).write_bytes(err)
        rr=['WURA_'+mode+'_RESULT_V1','SESSION='+SID,'STAMP='+STAMP,'EXIT_CODE='+str(rc),'STDOUT_SHA256='+sha(out),'STDERR_SHA256='+sha(err)]
        if mode=='TCPIP':
            log=b'' if empty_log else b'log';(b/('TcpipReset_'+STAMP+'.log')).write_bytes(log);rr+=['RESET_LOG_SHA256='+sha(log)]
        write_rows(result,rr)
    return folder,record,result,b/(base_name+'RESET.stdout.raw'),b/(base_name+'DUMP.stderr.raw')

def check(name,mode='WINSOCK',expected='INVALID_OR_UNVERIFIED',rc=0,events=None,edit=None,script=H):
    global passed
    with tempfile.TemporaryDirectory() as temp:
        f,r,x,o,e=fixture(Path(temp),mode,rc,events)
        if edit:edit(f,r,x,o,e)
        result=v.review(f,mode,STAMP,script)
        assert result['Status']==expected,(name,result)
        assert all(result[key] is False for key in ('RepairCertified','UnlockAuthorized','RetryAuthorized','AclVerified','LiveLockVerified','RebootVerified','Restorable')),result
        passed+=1;print('PASS '+name)

def replace(p,a,b):p.write_bytes(p.read_bytes().replace(a,b))
check('winsock_reported',expected='COMMAND_REPORTED_REVIEW')
check('tcpip_reported_empty_log','TCPIP','COMMAND_REPORTED_REVIEW')
check('winsock_nonzero',expected='NATIVE_NONZERO_REVIEW',rc=5)
check('tcpip_nonzero_empty_log','TCPIP','NATIVE_NONZERO_REVIEW',rc=1)
check('negative_native_code',expected='NATIVE_NONZERO_REVIEW',rc=-2147483648)
check('prepared',expected='PREPARED_REVIEW',events=['PREPARED'])
check('intent_missing_result',expected='INTENT_UNCERTAIN_REVIEW',events=['PREPARED','INTENT'],edit=lambda f,r,x,o,e:x.unlink())
check('intent_result',expected='INTENT_RESULT_REVIEW',events=['PREPARED','INTENT'])
check('missing_reported_result',edit=lambda f,r,x,o,e:x.unlink())
check('source_mismatch',script='b'*64)
check('tampered_native_output',edit=lambda f,r,x,o,e:o.write_bytes(b'altered'))
check('preflight_stderr',edit=lambda f,r,x,o,e:e.write_bytes(b'noise'))
check('native_nonzero_cannot_commit',rc=5,events=v.EVENTS)
check('reordered_events',edit=lambda f,r,x,o,e:replace(r,b'PREPARED\r\nINTENT',b'INTENT\r\nPREPARED'))
check('wrong_session',edit=lambda f,r,x,o,e:replace(x,b'SESSION=1_2_3_4',b'SESSION=5_6_7_8'))
check('rc_overflow',edit=lambda f,r,x,o,e:replace(x,b'EXIT_CODE=0',b'EXIT_CODE=2147483648'))
check('duplicate_trial',edit=lambda f,r,x,o,e:r.with_name('NetworkTcpipProbe_'+STAMP+'.txt').write_bytes(r.read_bytes()))
check('bad_ascii',edit=lambda f,r,x,o,e:r.write_bytes(r.read_bytes()+b'\xff\r\n'))
check('bad_boot','TCPIP',edit=lambda f,r,x,o,e:replace(f/'Owner.txt',str(TICKS).encode(),str(TICKS-1).encode()))
check('reverse_journal',edit=lambda f,r,x,o,e:replace(f/'Logs/MutationJournal.txt',b'T17:00:01',b'T16:59:59'))
check('oversize',edit=lambda f,r,x,o,e:o.write_bytes(b'x'*(v.LIMIT+1)))
if os.name!='nt':
    def hardlink(f,r,x,o,e): os.link(o,o.with_suffix('.copy'))
    check('hardlink_denied',edit=hardlink)
    def symlink(f,r,x,o,e): p=o.with_suffix('.copy');o.rename(p);o.symlink_to(p)
    check('symlink_denied',edit=symlink)
print(f'LEGACY_REVIEW_TOTAL={passed} PASS={passed} FAIL=0')
