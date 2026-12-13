#!/usr/bin/env python3
from pathlib import Path
import re, sys
root = Path(__file__).resolve().parents[1]
ok = True
cff = (root/'CITATION.cff').read_text(encoding='utf-8')
if '10.5281/zenodo.24644980' not in cff:
    print('CITATION.cff missing concept DOI'); ok=False
bib = (root/'CITATION.bib').read_text(encoding='utf-8')
if '@misc' not in bib:
    print('CITATION.bib parse marker missing'); ok=False
ris = (root/'CITATION.ris').read_text(encoding='utf-8')
if not ris.startswith('TY  -'):
    print('CITATION.ris malformed'); ok=False
print('citations_ok' if ok else 'citations_fail')
sys.exit(0 if ok else 1)
