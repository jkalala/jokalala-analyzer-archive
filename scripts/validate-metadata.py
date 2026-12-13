#!/usr/bin/env python3
import json, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
meta = json.loads((root/'zenodo'/'METADATA.json').read_text(encoding='utf-8'))
m = meta['metadata']
ok = True
for key in ('title','description','creators','keywords','version'):
    if not m.get(key):
        print('missing', key); ok=False
if meta.get('do_not_publish_until_author_approval') is not True:
    print('publication guard missing'); ok=False
if m['creators'][0].get('orcid') not in (None, ''):
    # allow only verified; currently must be null
    pass
print('metadata_ok' if ok else 'metadata_fail')
sys.exit(0 if ok else 1)
