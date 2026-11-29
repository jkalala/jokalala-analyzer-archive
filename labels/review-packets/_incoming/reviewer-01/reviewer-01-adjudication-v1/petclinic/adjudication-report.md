# PetClinic adjudication

Static review of uploaded archive; recorded HEAD `500158f732419217507c7656904b8e6aa1bcc0d6`. Worktree cleanliness and runtime behavior not verified. AI-assisted; independent review required.

16 rows: 8 TP, 0 FP, 5 Info, 0 Noise, 3 unresolved. Coverage 81.25%. Conditional precision 100% (8/8), not representative of engine performance. Mutable CI tags counted as TP consistently with earlier rubric; Kubernetes omissions treated as hardening. Actuator exposure is a configuration TP, not proof of sensitive data disclosure. CSRF remains unresolved. No recall or F1 established.

- .devcontainer/Dockerfile:10 — Info: Build-time sudo creates and changes ownership of development cache directories; no runtime privilege escalation established.
- .github/workflows/deploy-and-test-cluster.yml:18 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- .github/workflows/deploy-and-test-cluster.yml:21 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- .github/workflows/gradle-build.yml:21 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- .github/workflows/gradle-build.yml:23 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- .github/workflows/gradle-build.yml:29 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- .github/workflows/maven-build.yml:21 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- .github/workflows/maven-build.yml:23 — TP: Workflow uses a mutable version tag rather than an immutable commit SHA; confirmed supply-chain configuration weakness under prior benchmark rubric.
- k8s/db.yml:42 — Info: No explicit runAsNonRoot constraint at pod or container level; actual runtime UID depends on image and admission policy. Hardening finding.
- k8s/db.yml:45 — Info: No explicit allowPrivilegeEscalation: false; actual escalation path not established. Hardening finding.
- k8s/petclinic.yml:30 — Info: No explicit runAsNonRoot constraint at pod or container level; actual runtime UID depends on image and admission policy. Hardening finding.
- k8s/petclinic.yml:32 — Info: No explicit allowPrivilegeEscalation: false; actual escalation path not established. Hardening finding.
- src/main/resources/application.properties:21 — TP: Actuator starter is present and wildcard web exposure is explicitly configured; no Spring Security starter in Maven or Gradle. Confirmed broad management exposure under default configuration; actual sensitive endpoint availability depends on runtime defaults.
- src/main/resources/templates/owners/createOrUpdateOwnerForm.html:8 — Unresolved: Thymeleaf POST form and corresponding state-changing Spring MVC handler exist; no Spring Security starter found. Django-specific rule is mismatched, but absence of token alone does not establish CSRF impact without ambient credentials or a defined trust boundary. Leave unresolved.
- src/main/resources/templates/pets/createOrUpdatePetForm.html:11 — Unresolved: Thymeleaf POST form and corresponding state-changing Spring MVC handler exist; no Spring Security starter found. Django-specific rule is mismatched, but absence of token alone does not establish CSRF impact without ambient credentials or a defined trust boundary. Leave unresolved.
- src/main/resources/templates/pets/createOrUpdateVisitForm.html:30 — Unresolved: Thymeleaf POST form and corresponding state-changing Spring MVC handler exist; no Spring Security starter found. Django-specific rule is mismatched, but absence of token alone does not establish CSRF impact without ambient credentials or a defined trust boundary. Leave unresolved.
