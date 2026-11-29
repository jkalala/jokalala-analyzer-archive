# Jokalala analyzer archive

This repository is the public archive for the Jokalala analyzer papers. It is not the VS Code extension.

The extension is a separate repository: https://github.com/jkalala/jokalala-code-analyzer-vscode

The deposit of this index is [10.5281/zenodo.24644981](https://doi.org/10.5281/zenodo.24644981), release `v1.0.0-index`. It is the index. It is not a source for a Paper 1 or Paper 2 number. The missing rows below were missing at publication.

| Category | Status | Record |
| --- | --- | --- |
| Source code | Missing | The Rust CLI and the TypeScript analyzer service are not in this repository. The extension source is in the other repository and is not the measured CLI. The commits compiled into the measured release files were not recorded, except one later file whose work tree was dirty. |
| Exact binaries | Missing | The measured files are not here. 26 November release file: 5,559,296 bytes, SHA-256 `A44C310636CF8923E250F3924AA93A47B423F1EAA3B2A36A3E4E4B90331FD350`. Offline bag: `e99e9d89553503a6c217a3ad1e0d484c83a9405e69ab282f5cafc26aab01a674`. Gate fixture: `AA6DB2C9D6178980568897146F872535BC186C8FCC96A0E36A372075D186D220`. Debug binary for the volume table: `0B31D3F3F81F461BBDB2C326EB9F08711B7E6E0D8FFC92FD1FBFCF6CD875523B`. The only release file still on the measurement machine is 5,603,328 bytes, written 27 November 2026 15:02:17, SHA-256 `5D6F77D895BB2DE8629743F936A60E30F9536A2F7357ACA6B5A0A9497BAD1B8B`, compiled from `02d25ce31da5c016198ca801de9c90ff8cc47aa5` with a dirty work tree. It was not the headline binary, and it is not uploaded here. |
| Build and run instructions | Partial | The 26 November repeats ran on Windows 11 Pro 10.0.26200, Intel i7-1255U, 15.65 GB RAM. The file cache was not flushed. CLI build instructions are not in this repository. The extension build is documented in the extension repository. |
| Corpora and manifests | Recorded, not bundled | PetClinic `500158f732419217507c7656904b8e6aa1bcc0d6`. WebGoat `4e98f1cbbf896fdd06edcc9930515ebe0ade7c69`. Juice Shop `c9f99228d9d56afb5f5ca7925376292f7fa44b13`. Immich `eb97880e569b7f614261efa62e2512a0bac50d71`. Mall `dcaa93b3150352e5044708d7211b5bed0af4509f`. Juliet and the Vul4J trees are not in this repository. |
| Raw results | Withheld | SARIF, stage logs, and timing logs remain on the measurement machine. They are not published here, because some SARIF snippets contain private-key material from the scanned projects. |
| Labels and adjudication | Missing | The 158-row templates have an empty label on every row. `matthew_label` and `frederico_label` are empty. Draft notes are not labels. |
| Scripts | Missing | The benchmark harness, the PetClinic repeat script, and `draft_kappa.py` are not in this repository. `draft_kappa.py` scores draft words only. It does not compute precision, recall, or F1. |
| Protocol deviations | Recorded | The headline ratio and the latency pilot used different binaries. The measured default did not implement Paper 1's completeness requirement. The gate fixture is one secret-pattern case and was not run on Semgrep or CodeQL. Parent and patch counts that match were not joined into introduced findings. `jfp3` was emitted and was not the suppression key. The 2,319 s mall stop was an operator stop. DeepSeek returned HTTP 402. No noninferiority margin was set. |
| Documentation | This file | No paper table or figure can be regenerated from this repository alone. |
