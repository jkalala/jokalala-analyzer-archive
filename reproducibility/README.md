# Reproducibility suite

Three modes:

1. **offline** — recalculate archived measurements without network/credentials.
2. **local** — optional deterministic checks using local fixtures.
3. **online** — documents external services only; does not silently fetch secrets.

Commands:

```bash
./reproduce.sh --verify
./reproduce.sh --mode offline --paper 1
./reproduce.sh --mode offline --paper 2
./reproduce.sh --mode offline --paper 3
./reproduce.sh --mode offline --all
```

PowerShell: `./reproduce.ps1 ...`
