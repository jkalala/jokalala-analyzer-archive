#!/usr/bin/env python3
import argparse, hashlib, json, sys
from pathlib import Path

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest().upper()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='.')
    ap.add_argument('--sums', default='SHA256SUMS')
    args = ap.parse_args()
    root = Path(args.root)
    sums = root / args.sums
    if not sums.exists():
        print('MISSING', sums)
        return 2
    errors = []
    checked = 0
    for line in sums.read_text(encoding='utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith('#'):
            continue
        digest, rel = line.split(None, 1)
        rel = rel[2:] if rel.startswith('*') else rel
        path = root / rel
        if not path.is_file():
            errors.append(f'MISSING {rel}')
            continue
        got = sha256(path)
        checked += 1
        if got.lower() != digest.lower():
            errors.append(f'MISMATCH {rel}')
    print(f'checked={checked} errors={len(errors)}')
    for e in errors:
        print(e)
    return 1 if errors else 0

if __name__ == '__main__':
    sys.exit(main())
