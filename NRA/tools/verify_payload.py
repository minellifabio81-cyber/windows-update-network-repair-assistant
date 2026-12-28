#!/usr/bin/env python3
"""Read-only package consistency check, not signature authentication."""
from pathlib import Path
import hashlib, re, sys
root=Path(__file__).resolve().parents[1]; payload=root/'payload'
def check():
    if payload.is_symlink() or not payload.is_dir(): raise ValueError('Unsafe payload')
    expected={}
    for row in (root/'PAYLOAD-SHA256.txt').read_text(encoding='ascii').splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)',row)
        if not m: raise ValueError('Invalid manifest row')
        h,p=m.groups()
        if any(s in ('.','..') for s in p.split('/')) or p.casefold() in {k.casefold() for k in expected}: raise ValueError('Unsafe manifest path')
        expected[p]=h
    if not expected: raise ValueError('Empty manifest')
    dirs={parent.as_posix() for p in expected for parent in Path(p).parents}; actual=set()
    for p in payload.rglob('*'):
        rel=p.relative_to(payload).as_posix()
        if p.is_symlink() or (hasattr(p,'is_junction') and p.is_junction()): raise ValueError('Link: '+rel)
        if p.is_dir():
            if rel not in dirs: raise ValueError('Unexpected directory: '+rel)
            continue
        if not p.is_file() or rel not in expected: raise ValueError('Unexpected member: '+rel)
        if hashlib.sha256(p.read_bytes()).hexdigest()!=expected[rel]: raise ValueError('Hash mismatch: '+rel)
        actual.add(rel)
    if actual!=set(expected): raise ValueError('Missing files')
    print(f'PAYLOAD_INTEGRITY_OK Files={len(actual)}')
if __name__=='__main__':
    try: check()
    except (OSError,ValueError) as e: print('REFUSED: '+str(e),file=sys.stderr);sys.exit(2)
