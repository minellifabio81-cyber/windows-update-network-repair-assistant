#!/usr/bin/env python3
"""Read-only structured transport catalog review; never attests full Winsock equivalence."""
import argparse, hashlib, json, re, sys, uuid
from datetime import datetime
from pathlib import Path
MAX=8*1024*1024
HEX=re.compile(r'[0-9a-f]{64}\Z')
FLAGS={'NativeRepairCertified':False,'BackupCertified':False,'RetryAuthorized':False,'UnlockAuthorized':False,'MutationCommands':0}
FIELDS={'Architecture','CatalogEntryId','ProviderId','ProviderPath','Name','ServiceFlags','ProviderFlags','ChainLength','ChainEntries','ProtocolFields','MessageSize','ProviderReserved'}
TOP={'Schema','Scope','MachineBinding','Build','CollectedUtc','SourceSHA256','TwoObservationsEqual','Rows',*FLAGS}
def require(ok,reason):
    if not ok: raise ValueError(reason)
def integer(x,lo=0,hi=2**32-1):return type(x) is int and lo<=x<=hi
def sha(b):return hashlib.sha256(b).hexdigest()
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,'duplicate JSON field');d[k]=v
    return d
def parse(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=MAX,'input size')
    # Windows PowerShell may redirect stdout as UTF-16LE. Require BOM for UTF-16.
    text=raw.decode('utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig',errors='strict')
    obj=json.loads(text,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
    require(type(obj) is dict and set(obj)==TOP,'report schema')
    require(obj['Schema']=='nra-winsock-transport/1' and obj['Scope']=='TRANSPORT_ONLY_READ_ONLY','report scope')
    require(all(type(obj[k]) is type(v) and obj[k]==v for k,v in FLAGS.items()) and obj['TwoObservationsEqual'] is True,'authority or unstable capture')
    require(all(isinstance(obj[k],str) and HEX.fullmatch(obj[k]) for k in ('MachineBinding','SourceSHA256')),'binding')
    require(isinstance(obj['Build'],str) and re.fullmatch(r'[1-9][0-9]{4}',obj['Build']),'build')
    require(isinstance(obj['CollectedUtc'],str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z',obj['CollectedUtc']),'UTC')
    stamp=obj['CollectedUtc']; fraction=(stamp.partition('.')[2].rstrip('Z') if '.' in stamp else '').ljust(7,'0');timestamp=(datetime.fromisoformat(stamp.replace('Z','+00:00')),int(fraction[6]))
    rows=obj['Rows'];require(type(rows) is list and 2<=len(rows)<=4096,'row count')
    ids={32:set(),64:set()}; groups=[];seen=set()
    for r in rows:
        require(type(r) is dict and set(r)==FIELDS,'row schema')
        a=r['Architecture'];cid=r['CatalogEntryId'];require(integer(a) and a in ids and integer(cid,1),'entry id')
        require(cid not in ids[a],'duplicate entry id');ids[a].add(cid);groups.append(a)
        require(isinstance(r['ProviderId'],str) and str(uuid.UUID(r['ProviderId']))==r['ProviderId'] and uuid.UUID(r['ProviderId']).int!=0,'provider guid')
        for k,n in [('ProviderPath',32767),('Name',255)]:
            require(isinstance(r[k],str) and 0<len(r[k])<=n and all(ord(c)>=32 and ord(c)!=127 and not 0xD800<=ord(c)<=0xDFFF for c in r[k]),'invalid string')
        require(all(integer(r[k]) for k in ('ProviderFlags','MessageSize','ProviderReserved')),'flags')
        require(integer(r['ChainLength'],0,7),'chain length')
        for k,n,lo,hi in [('ServiceFlags',4,0,2**32-1),('ChainEntries',7,0,2**32-1),('ProtocolFields',9,-2**31,2**31-1)]:
            require(type(r[k]) is list and len(r[k])==n and all(integer(v,lo,hi) for v in r[k]),'numeric vector')
        # Only exact ordered base-provider comparisons can identify renumbering.
        # Retain ALL chain slots (even unused ones) as conservative evidence.
        ident=json.dumps({k:v for k,v in r.items() if k not in ('CatalogEntryId','ChainEntries')},sort_keys=True,ensure_ascii=True)
        require(ident not in seen,'ambiguous duplicate identity');seen.add(ident)
    require(list(dict.fromkeys(groups))==[64,32] and groups==sorted(groups,reverse=True),'missing or reordered architecture group')
    for r in rows:
        n=r['ChainLength'];chain=r['ChainEntries'];a=r['Architecture']
        if n>1: require(all(c in ids[a] for c in chain[:n]),'dangling chain reference')
        # Some base providers have zero in unused/implicit chain slots; do not infer a mapping.
        if n==1: require(chain[0] in (0,r['CatalogEntryId']),'unexpected base chain')
    return obj,timestamp

def compare(a,b):
    result=dict(Status='TRANSPORT_UNVERIFIED_REVIEW',BeforeSHA256=sha(a),AfterSHA256=sha(b),Scope='TRANSPORT_ONLY_NOT_FULL_WINSOCK',Changes=[],**FLAGS)
    try:
        x,xt=parse(a);y,yt=parse(b)
        require(all(x[k]==y[k] for k in ('MachineBinding','Build','SourceSHA256')),'capture binding differs')
        require(xt<=yt,'capture chronology reversed')
        u,v=x['Rows'],y['Rows'];result.update(BeforeEntries=len(u),AfterEntries=len(v))
        if u==v:result['Status']='TRANSPORT_FIELDS_EQUAL_OBSERVED_REVIEW';return result
        if len(u)!=len(v) or any(r['ChainLength']!=1 for r in u+v):result['Status']='TRANSPORT_STRUCTURAL_DIFFERENCE_REVIEW';return result
        changes=[]
        for old,new in zip(u,v):
            if any(old[k]!=new[k] for k in FIELDS-{'CatalogEntryId','ChainEntries'}) or old['ChainEntries'][1:]!=new['ChainEntries'][1:]:
                result['Status']='TRANSPORT_STRUCTURAL_DIFFERENCE_REVIEW';return result
            # Only explicit self-ID may be remapped; zero must remain zero.
            if (old['ChainEntries'][0]==0)!=(new['ChainEntries'][0]==0):result['Status']='TRANSPORT_STRUCTURAL_DIFFERENCE_REVIEW';return result
            if old['CatalogEntryId']!=new['CatalogEntryId']:changes.append({'Architecture':old['Architecture'],'BeforeId':old['CatalogEntryId'],'AfterId':new['CatalogEntryId'],'Name':old['Name']})
        result['Changes']=changes
        result['Status']='TRANSPORT_ID_RENUMBERING_OBSERVED_REVIEW' if changes else 'TRANSPORT_STRUCTURAL_DIFFERENCE_REVIEW';return result
    except (ValueError,TypeError,KeyError,UnicodeError,OverflowError,RecursionError) as e:result['Reason']=str(e);return result

def bounded(path):
    with Path(path).open('rb') as f: b=f.read(MAX+1)
    require(len(b)<=MAX,'input too large');return b
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('before');p.add_argument('after');args=p.parse_args()
    try:r=compare(bounded(args.before),bounded(args.after));print(json.dumps(r,indent=2,ensure_ascii=True));sys.exit(2 if r['Status']=='TRANSPORT_UNVERIFIED_REVIEW' else 21)
    except (ValueError,OSError) as e:print('REFUSED: '+str(e),file=sys.stderr);sys.exit(2)
