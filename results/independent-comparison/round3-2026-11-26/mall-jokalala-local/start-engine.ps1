$ErrorActionPreference = 'Continue'
$env:PORT = '3847'
$env:HOST = '127.0.0.1'
$env:JOKALALA_REPO_ROOT = 'c:\Users\joaqu\jokalala\sprint-p2-wt'
Set-Location 'c:\Users\joaqu\jokalala\sprint-p2-wt\cli-rust\analyzer-service'
& npx.cmd tsx src/server.ts
