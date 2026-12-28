#!/usr/bin/env python3
"""Offline release checks. No execution of Windows code."""
from pathlib import Path
import hashlib, re, base64, sys
root=Path(__file__).resolve().parents[1]
sha=lambda b:hashlib.sha256(b).hexdigest()
bat=(root/'WURA_Standalone_RC15.bat').read_bytes()
assert b'\n' not in bat.replace(b'\r\n',b''), 'BAT must be CRLF'
s=bat.decode('ascii')
def require(condition, name):
    if not condition: raise RuntimeError(name)
    print('PASS '+name)
for name, end in [('CACHE_PAYLOAD','CACHE_PAYLOAD_END'),('WORKSPACE_PAYLOAD','PS_PAYLOAD')]:
    marker='\r\n:WURA_'+name+'\r\n'; finish='\r\n:WURA_'+end+'\r\n'
    assert s.count(marker)==s.count(finish)==1
    start=s.index(marker)+len(marker); stop=s.index(finish)
    payload=s[start:stop+2].encode('ascii')
    word=name.split('_')[0].title()
    hashes=re.findall(r"if\(\$actual -cne '([0-9a-f]{64})'\)\{throw '"+word+r" payload SHA256 mismatch'\}",s)
    require(len(hashes)==1 and sha(payload)==hashes[0],name+' embedded SHA256')
    require(sha(payload+b' ')!=hashes[0],name+' tamper rejection digest')
for first,last,hash_label in [('EnsureRestoreHelper','EnsureRestoreHelper_FAILED','VerifyRestoreHelperHash'),('EnsureCleanupHelper','VerifyCleanupHelperHash','VerifyCleanupHelperHash')]:
    section=s.split('\r\n:'+first+'\r\n',1)[1].split('\r\n:'+last+'\r\n',1)[0]
    content=base64.b64decode(''.join(re.findall(r'^    echo ([A-Za-z0-9+/=]+)\r?$',section,re.M)),validate=True)
    hash_section=s.split('\r\n:'+hash_label+'\r\n',1)[1].split('\r\n:',1)[0]
    matches=re.findall(r'[0-9a-f]{64}',hash_section)
    require(len(matches)==1 and sha(content)==matches[0],first+' embedded SHA256')
cert=(root/'Collaudo_Certificazione.ps1').read_text(encoding='utf-8-sig')
entries=re.findall(r"'([^']+)'\s*=\s*'([0-9a-f]{64})'",cert)
require(len(entries)==17,'certification manifest count')
for file,digest in entries: require(sha((root/file).read_bytes())==digest,'certification manifest '+file)
loader=(root/'Collaudo_Interruzioni.ps1').read_text(encoding='utf-8-sig')
require(sha((root/'Collaudo_Transazioni.ps1').read_bytes()).upper() in loader,'interruption fixture loader hash')
