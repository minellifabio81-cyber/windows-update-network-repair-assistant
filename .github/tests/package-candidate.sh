#!/usr/bin/env bash
set -euo pipefail

commit=$(git rev-parse --verify HEAD)
output=$(realpath -m "$1")
mkdir -p "$output"
archive="$output/WURA_NRA_${commit:0:12}_MIT.zip"
git archive --format=zip --prefix=WURA-NRA/ --output="$archive" "$commit"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

python3 - "$archive" "$work" <<'PY'
from pathlib import Path, PurePosixPath
import hashlib
import stat
import sys
import zipfile

archive, work = map(Path, sys.argv[1:])
with zipfile.ZipFile(archive) as source:
    names = set()
    for entry in source.infolist():
        path = PurePosixPath(entry.filename)
        if (path.is_absolute() or path.parts[:1] != ('WURA-NRA',) or '..' in path.parts
                or '\\' in entry.filename or ':' in entry.filename
                or stat.S_ISLNK(entry.external_attr >> 16)
                or entry.filename.casefold() in names):
            raise SystemExit(f'Unsafe archive entry: {entry.filename}')
        names.add(entry.filename.casefold())
    if source.testzip() is not None:
        raise SystemExit('ZIP integrity failure')
    source.extractall(work)

root = work / 'WURA-NRA'
manifest = root / 'SHA256SUMS.txt'
expected = {}
for row in manifest.read_text(encoding='ascii').splitlines():
    digest, name = row.split('  ', 1)
    if name in expected:
        raise SystemExit(f'Duplicate manifest entry: {name}')
    expected[name] = digest
actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
if actual != set(expected) | {'SHA256SUMS.txt'}:
    raise SystemExit('Manifest does not describe the complete ZIP')
for name, digest in expected.items():
    path = root / name
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f'Hash mismatch: {name}')
    if path.suffix.lower() in ('.bat', '.cmd') and b'\n' in data.replace(b'\r\n', b''):
        raise SystemExit(f'Non-CRLF launcher: {name}')
    if path.suffix.lower() in ('.log', '.pml', '.pcap', '.pcapng', '.evtx', '.bundle', '.zip'):
        raise SystemExit(f'Unexpected evidence or nested archive: {name}')
if 'MIT License' not in (root / 'LICENSE').read_text(encoding='utf-8-sig'):
    raise SystemExit('Missing MIT license')
print(f'Extracted archive verified: {len(expected)} manifest entries')
PY
(
    cd "$work/WURA-NRA"
    python3 WURA/tools/verify_payload.py
    python3 NRA/tools/verify_payload.py
    python3 WURA/payload/Sorgenti/verifica_integrita.py
)
(
    cd "$output"
    sha256sum "$(basename "$archive")" > "$(basename "$archive").sha256"
    cat "$(basename "$archive").sha256"
)
printf 'Source commit: %s\n' "$commit"
