#!/usr/bin/env python3
"""Independent diagnostic core regression. Not Windows native certification."""
import argparse, hashlib, subprocess, sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser();ap.add_argument('--pwsh',required=True);ap.add_argument('--out',required=True);a=ap.parse_args()
ps=Path(a.pwsh).resolve();out=Path(a.out).resolve()
if out==root or root in out.parents: raise SystemExit('Output must be outside source')
out.mkdir(parents=True,exist_ok=True)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
manifest=root/'SHA256SUMS.txt'; rows=manifest.read_text(encoding='ascii').splitlines(); paths=set()
for row in rows:
    h,rel=row.split('  ',1);p=root/rel
    assert p.resolve().is_relative_to(root) and not p.is_symlink() and p.is_file() and rel not in paths and sha(p)==h,rel
    paths.add(rel)
assert paths=={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p!=manifest}
assert not any(p.suffix.lower() in ('.bat','.zip','.exe','.dll','.vbs') for p in root.rglob('*') if p.is_file())
assert {p.name for p in root.iterdir()}=={'AVVIA_DIAGNOSTICA_RETE.cmd','Integration','Network','README.txt','Tests','SHA256SUMS.txt'}
assert not any(p.name.startswith('WURA') or p.name=='Baseline' for p in root.rglob('*'))
print(f'PACKAGE_INTEGRITY_OK Files={len(rows)}',flush=True)
def run(args,name,marker):
    p=subprocess.run([str(ps),'-NoLogo','-NoProfile',*map(str,args)],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=240)
    (out/(name+'.log')).write_bytes(p.stdout);(out/(name+'.rc')).write_text(str(p.returncode)+'\n')
    assert p.returncode==0 and marker in p.stdout.decode('utf-8-sig').splitlines(), (name,p.returncode,p.stdout[-1000:])
    print(name+' '+marker,flush=True)
suites=[('Test-NetworkDecision',81,[]),('Test-NetworkTopology',49,['-InventoryPath',root/'Tests/fixture.json']),('Test-NetworkEvidence',73,['-TopologyModule',root/'Network/NetworkTopology.ReadOnly.psm1','-InventoryPath',root/'Tests/fixture.json']),('Test-NetworkOutput',20,[]),('Test-NetworkContracts',62,[]),('Test-NetworkFlow',67,[]),('Test-NetworkSnapshot',25,[]),('Test-NetworkRepairLifecycle',132,[]),('Test-NetworkDhcpPlan',130,[]),('Test-NetworkConfigurationEvidence',200,[]),('Test-NativePersistentStore',10,[]),('Test-PackageIntegrity',24,[]),('Test-PendingRenameStatus',28,[]),('Test-StandaloneDns',230,[]),('Test-BoundedReadProvider',39,[]),('Test-WindowsReadOnlyRunner',21,[]),('Test-BoundedNativeCapture',44,[]),('Test-VerifiedDeployment',39,[]),('Test-CumulativeLab',16,[])]
for name,count,args in suites:run(['-File',root/'Tests'/f'{name}.ps1',*args],name,f'TOTAL={count} PASS={count} FAIL=0')
syntax=r'''$ErrorActionPreference='Stop';$files=@(Get-ChildItem -LiteralPath . -Recurse -File | Where-Object Extension -in '.ps1','.psm1');foreach($f in $files){$err=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$err);if($err.Count){throw ($f.FullName+': '+($err -join ';'))}};Write-Output ('SYNTAX_OK '+$files.Count)'''
count=sum(p.suffix in ('.ps1','.psm1') for p in root.rglob('*') if p.is_file())
run(['-Command',syntax],'Syntax',f'SYNTAX_OK {count}')
run(['-Command',"$ErrorActionPreference='Stop';Import-Module ./Integration/PackageIntegrity.psm1 -Force;$r=Confirm-PackageIntegrity -Root (Get-Location).Path;Write-Output ($r.Status+' Files='+$r.VerifiedFiles)"],'PackageNativeModule',f'PACKAGE_INTEGRITY_OK Files={len(rows)}')
j=subprocess.run([sys.executable,'-B',str(root/'Tests/Test-StandaloneJournal.py')],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
(out/'Test-StandaloneJournal.log').write_bytes(j.stdout);(out/'Test-StandaloneJournal.rc').write_text(str(j.returncode)+'\n')
lines=j.stdout.decode('utf-8').splitlines(); journal_count=sum(line.startswith('PASS ') for line in lines)
assert j.returncode==0 and journal_count==67 and f'JOURNAL_TOTAL={journal_count} PASS={journal_count} FAIL=0' in lines,(j.returncode,lines[-10:])
print(f'JOURNAL_TOTAL={journal_count} PASS={journal_count} FAIL=0',flush=True)
k=subprocess.run([sys.executable,'-B',str(root/'Tests/Test-StandaloneSessionReview.py')],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
(out/'Test-StandaloneSessionReview.log').write_bytes(k.stdout);(out/'Test-StandaloneSessionReview.rc').write_text(str(k.returncode)+'\n')
lines=k.stdout.decode('utf-8').splitlines();session_count=sum(line.startswith('PASS ') for line in lines)
assert k.returncode==0 and session_count==(26 if sys.platform=='win32' else 29) and f'SESSION_TOTAL={session_count} PASS={session_count} FAIL=0' in lines,(k.returncode,lines[-10:])
print(f'SESSION_TOTAL={session_count} PASS={session_count} FAIL=0',flush=True)
legacy=subprocess.run([sys.executable,'-B',str(root/'Tests/Test-LegacyNativeEvidence.py')],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
(out/'Test-LegacyNativeEvidence.log').write_bytes(legacy.stdout);(out/'Test-LegacyNativeEvidence.rc').write_text(str(legacy.returncode)+'\n')
lines=legacy.stdout.decode('utf-8').splitlines();legacy_count=sum(line.startswith('PASS ') for line in lines)
assert legacy.returncode==0 and legacy_count==(21 if sys.platform=='win32' else 23) and f'LEGACY_REVIEW_TOTAL={legacy_count} PASS={legacy_count} FAIL=0' in lines,(legacy.returncode,lines[-10:])
print(f'LEGACY_REVIEW_TOTAL={legacy_count} PASS={legacy_count} FAIL=0',flush=True)
print('TOTAL_STANDALONE='+str(sum(n for _,n,_ in suites)+journal_count+session_count+legacy_count)+'; Windows runtime not tested; no mutation.',flush=True)
