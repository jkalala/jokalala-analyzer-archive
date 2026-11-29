# Juice Shop — AI-assisted adjudication

Checkout HEAD: `c9f99228d9d56afb5f5ca7925376292f7fa44b13`. All 50 reported paths and lines inspected. No runtime tests; worktree cleanliness not verified.

Row counts: {'Info': 6, 'FP': 13, 'TP': 20, 'Noise': 11}. Unique path/line/CWE counts: {'Info': 6, 'FP': 13, 'TP': 19, 'Noise': 10}. Row precision: 60.61%; unique-key precision: 59.38%. Neither is an engine-specific estimate without SARIF join. Recall/F1 not established by alert sample.

## Rubric
TP: supported weakness including mutable CI action references and challenge-gated live code. FP: reported weakness unsupported. Info: hardening or mismatched CWE without demonstrated vulnerability. Noise: nonexecuted educational snippets or test fixtures. Windows-specific path risks are conditional; manual dispatch assumed trusted. Review medium-confidence rows independently. Duplicate rows preserved; two rows share the eval join key and two share the XSS fixture join key.

## Findings

| Row | Location | CWE | Label | Confidence | Rationale |
|---|---|---|---|---|---|---|
| 1 | `.github/workflows/ci.yml:353` | CWE-78 | Info | high | Remote installer piped to shell without integrity pin; supply-chain hardening, not demonstrated command injection. |
| 2 | `infrastructure/terraform/networking.tf:160` | CWE-326 | FP | high | HTTP listener has no TLS version; HTTPS listener at 183–193 uses TLS 1.2/1.3. Cleartext HTTP is a separate weakness. |
| 3 | `routes/userProfile.ts:65` | CWE-95 | TP | high | Stored username is evaluated at 65 when challenge enabled; updateUserProfile.ts:38 persists request username. |
| 4 | `data/static/users.yml:151` | CWE-798 | TP | high | Static admin TOTP seed is imported into live user records (data/datacreator.ts:185–201) and used by routes/2fa.ts:31. |
| 5 | `.github/workflows/codeql-analysis.yml:36` | CWE-1357 | TP | high | CodeQL analyze action uses mutable v3 tag rather than immutable commit; supply-chain rule matches. |
| 6 | `routes/fileServer.ts:32` | CWE-73 | TP | high | Request filename reaches sendFile; extension check precedes poison-null-byte truncation (25–32), allowing restricted file selection. |
| 7 | `data/static/codefixes/iacLeakedKeyChallenge_2.tf:159` | CWE-326 | Noise | high | Educational codefix fixture, not deployed listener; HTTP is not a TLS version. |
| 8 | `server.ts:273` | CWE-548 | TP | medium | Public infrastructure directory index exposes deployment files; server.ts:273–290. |
| 9 | `routes/captcha.ts:22` | CWE-95 | FP | high | Expression built exclusively from generated numbers and fixed arithmetic operators; no external code input. |
| 10 | `.github/workflows/image_actions.yml:42` | CWE-1357 | TP | high | Third-party create-pull-request action uses mutable v8 tag. |
| 11 | `data/static/codefixes/iacLeakedKeyChallenge_1.tf:121` | CWE-326 | Noise | high | Educational Terraform fixture; missing access logs is also not CWE-326. |
| 12 | `infrastructure/terraform/networking.tf:122` | CWE-326 | Info | high | ALB resource 122–133 lacks access_logs; valid audit hardening issue but not insufficient encryption strength. |
| 13 | `data/static/codefixes/restfulXssChallenge_2.ts:48` | CWE-79 | Noise | high | Educational alternative snippet; angle-bracket encoding is not evidence of exploitable XSS in a live sink. |
| 14 | `routes/login.ts:34` | CWE-89 | TP | high | Request email interpolated directly into SQL query without parameterization. |
| 15 | `server.ts:294` | CWE-548 | TP | high | Public FTP index exposes filenames including confidential acquisitions document; explicit challenge annotation. |
| 16 | `.github/workflows/codeql-analysis.yml:34` | CWE-1357 | TP | high | CodeQL autobuild uses mutable v3 tag. |
| 17 | `routes/videoHandler.ts:71` | CWE-79 | TP | medium | Subtitle file content inserted unescaped into script element and sent as HTML; fileUpload.ts:27–46 provides challenge-gated file-write path. |
| 18 | `terraform/networking.tf:160` | CWE-326 | FP | high | HTTP listener has no TLS version; HTTPS listener uses TLS 1.2/1.3. Separate cleartext issue. |
| 19 | `routes/search.ts:23` | CWE-89 | TP | high | Request query q is length-limited but interpolated into SQL without parameterization. |
| 20 | `server.ts:159` | CWE-134 | FP | high | Format string derives from fixed startup task names at server.ts:168–170,801–802, not external input. |
| 21 | `terraform/networking.tf:122` | CWE-326 | Info | high | ALB lacks access_logs; logging hardening rather than CWE-326. |
| 22 | `lib/utils.ts:142` | CWE-1333 | FP | high | replaceInFile regex callers use fixed strings or literals (datacreator.ts:812; startup/customizeApplication.ts; startup/customizeEasterEgg.ts). |
| 23 | `.github/workflows/codeql-analysis.yml:23` | CWE-1357 | TP | high | CodeQL init action uses mutable v3 tag. |
| 24 | `views/promotionVideo.pug:75` | CWE-79 | FP | high | Reported line is a fixed JavaScript length comparison in Pug script block, not explicit template unescape; actual subtitle injection is elsewhere. |
| 25 | `routes/quarantineServer.ts:14` | CWE-73 | TP | medium | Request filename only rejects forward slash before path.resolve; Windows backslash paths are not contained. Platform-dependent; arbitrary selection within quarantine also possible. |
| 26 | `data/static/codefixes/iacLeakedKeyChallenge_1.tf:17` | CWE-1220 | Noise | high | Educational Terraform fixture, not live subnet. |
| 27 | `lib/antiCheat.ts:202` | CWE-22 | FP | high | Path comes from fixed challengeSourceFiles mapping (53 onward,210–217), not directly from submitted text. |
| 28 | `frontend/src/hacking-instructor/helpers/helpers.ts:49` | CWE-915 | FP | high | Loop reads nested properties and assigns local variable; no write to object/prototype. |
| 29 | `.github/workflows/update-challenges-www-legacy.yml:36` | CWE-78 | FP | medium | Workflow restricted to master/develop pushes or authorized manual dispatch in canonical repository; no demonstrated untrusted ref reaching shell. Manual dispatch trust assumption. |
| 30 | `lib/insecurity.ts:150` | CWE-798 | TP | high | HMAC uses source-embedded privateKey (lib/insecurity.ts:21); deluxe token generated and checked in same module. |
| 31 | `.github/workflows/image_actions.yml:30` | CWE-1357 | TP | high | Checkout action uses mutable v6 tag. |
| 32 | `.npmrc:1` | CWE-829 | Info | high | No minimum release age configured; dependency hardening recommendation, not proof of untrusted package inclusion. |
| 33 | `data/static/codefixes/dbSchemaChallenge_3.ts:11` | CWE-89 | Noise | high | Educational SQL codefix alternative, not executed route; no claim that blacklist is sufficient. |
| 34 | `data/static/codefixes/restfulXssChallenge_2.ts:48` | CWE-79 | Noise | high | Exact duplicate of row 13, same educational fixture; retained for schema fidelity. |
| 35 | `data/static/codefixes/iacLeakedKeyChallenge_1.tf:159` | CWE-326 | Noise | high | Educational Terraform fixture; HTTP listener is not a TLS version. |
| 36 | `lib/insecurity.ts:42` | CWE-798 | TP | high | Literal HMAC key used for security-answer storage and reset verification (models/securityAnswer.ts:45; routes/resetPassword.ts:41). |
| 37 | `server.ts:302` | CWE-548 | TP | medium | Public encryptionkeys directory index exposes key filenames; paired file serving at 303. |
| 38 | `frontend/src/app/last-login-ip/last-login-ip.component.spec.ts:72` | CWE-321 | Noise | high | Unit-test JWT fixture, not a live credential or cryptographic key. |
| 39 | `infrastructure/terraform/networking.tf:18` | CWE-1220 | Info | medium | Public subnet explicitly assigns public IPs; intended network tier, no demonstrated unintended exposure at this declaration. |
| 40 | `lib/codingChallenges.ts:79` | CWE-1333 | FP | high | Regex challenge key extracted from repository source annotations (codingChallenges.ts:51–56); no external regex input shown. |
| 41 | `.github/workflows/ci.yml:198` | CWE-1357 | TP | high | Coveralls action uses mutable v2 tag with GitHub token. |
| 42 | `data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:121` | CWE-326 | Noise | high | Educational Terraform codefix fixture; no deployed logging resource. |
| 43 | `data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:17` | CWE-1220 | Noise | high | Educational Terraform codefix fixture; no deployed subnet. |
| 44 | `routes/userProfile.ts:65` | CWE-95 | TP | high | Same vulnerable eval sink as row 3 under distinct rule; preserve identical label for same join key. |
| 45 | `.github/workflows/update-challenges-www-legacy.yml:27` | CWE-78 | FP | medium | Canonical repository workflow restricted to master/develop pushes or authorized manual dispatch; no demonstrated untrusted ref. |
| 46 | `terraform/networking.tf:18` | CWE-1220 | Info | medium | Public subnet explicitly assigns public IPs; intended tier, no demonstrated unintended exposure. |
| 47 | `routes/keyServer.ts:14` | CWE-73 | TP | medium | Request filename only rejects forward slash before path.resolve; Windows backslash paths not contained. Platform-dependent; arbitrary selection within key directory also possible. |
| 48 | `frontend/src/app/app.guard.spec.ts:46` | CWE-321 | Noise | high | Unit-test JWT fixture, not a live credential or cryptographic key. |
| 49 | `.github/workflows/update-challenges-www.yml:46` | CWE-78 | FP | medium | Canonical repository workflow restricted to master/develop pushes or authorized manual dispatch; no demonstrated untrusted ref. |
| 50 | `.github/workflows/update-challenges-www.yml:28` | CWE-78 | FP | medium | Canonical repository workflow restricted to master/develop pushes or authorized manual dispatch; no demonstrated untrusted ref. |

## Provenance

- input_sha256: `ed1d472db67d3145be74a9248a4a40aa6cca6b0e210ddff76ac5715aa51952c1`
- archive_sha256: `af40510993e7e88099704b8a75bbe42d9e62de4db41d613b05d261694e62f110`
- labeled_sha256: `d0754f33d713d0f5d44a9b8f1fce4ef0ccc06ddbb33114ad9b33b57c59ea91e2`
