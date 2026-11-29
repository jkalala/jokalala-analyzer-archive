# petclinic review guide

Checkout 500158f732419217507c7656904b8e6aa1bcc0d6. These notes are not labels. matthew_label and rederico_label are empty.
The study protocol records the first reviewer as Mathhew Collins.

## Priority: 0 disagreements

None.


## Agreement: 16 rows

- [ ] petclinic-001 .devcontainer/Dockerfile:10 CWE-250
  - A: Noise (high). The devcontainer Dockerfile line 10 runs sudo mkdir and sudo chown for the vscode user's Maven and Gradle cache directories during image build. The header says the file is for gitpod rather than the application runtime image. This is non-production developer boilerplate.
  - B: Noise (high). The Dockerfile header says the image is for Gitpod rather than the devcontainer runtime, and line 10 uses sudo only to mkdir the Maven and Gradle cache directories and chown them to the vscode user. The command runs at image build. This is non-production development boilerplate, not the Petclinic application image.
- [ ] petclinic-002 .github/workflows/deploy-and-test-cluster.yml:18 CWE-1357
  - A: Info (high). deploy-and-test-cluster.yml line 18 uses actions/checkout@v2, a mutable major tag rather than a commit SHA, before the job applies the k8s manifests. A moved tag would execute in this workflow without a commit change in the repository. That is a supply-chain hardening note, not a demonstrated compromise.
  - B: Info (high). deploy-and-test-cluster.yml line 18 uses actions/checkout@v2, a floating major tag, for pushes and pull requests that change k8s/**. A retargeted v2 tag would run in this job with the workflow token. The file does not pin a commit SHA, which is supply-chain hygiene rather than a bug with a current exploit in the workflow.
- [ ] petclinic-003 .github/workflows/deploy-and-test-cluster.yml:21 CWE-1357
  - A: Info (high). Line 21 uses helm/kind-action@v1, also a mutable major tag, to create the Kind cluster before kubectl apply. The tag can move without a change to this file. This is an unpinned third-party action, not an application taint path.
  - B: Info (high). The same workflow at line 21 uses helm/kind-action@v1, a third-party action on a floating major tag, to create the Kind cluster. The ref is not a commit SHA. A moved tag would execute in CI, but this file does not show a malicious revision of that action.
- [ ] petclinic-004 .github/workflows/gradle-build.yml:21 CWE-1357
  - A: Info (high). gradle-build.yml line 21 uses actions/checkout@v4. The major tag is mutable even though v4 is a current major, and the job then runs ./gradlew build on that checkout. Pinning to a SHA is best practice; the line is not itself an exploit.
  - B: Info (high). gradle-build.yml line 21 uses actions/checkout@v4, a floating major tag, on pushes and pull requests to main. The step is not pinned to a commit SHA. Retagging v4 would change what CI runs, and nothing in this workflow demonstrates that the current tag is malicious.
- [ ] petclinic-005 .github/workflows/gradle-build.yml:23 CWE-1357
  - A: Info (high). gradle-build.yml line 23 uses actions/setup-java@v4 and passes the matrix Java version into it. The action ref is a mutable major tag, with no commit SHA. This is the same unpinned-action note as the checkout step in this workflow.
  - B: Info (high). gradle-build.yml line 23 uses actions/setup-java@v4 with the matrix Java version and Maven cache settings. The action ref is a mutable major tag rather than a commit SHA. That is a pinning best practice; the step only sets up a JDK and does not pass untrusted input into the action.
- [ ] petclinic-006 .github/workflows/gradle-build.yml:29 CWE-1357
  - A: Info (high). gradle-build.yml line 29 uses gradle/actions/setup-gradle@v4 immediately before ./gradlew build. The @v4 ref is mutable, so a moved tag would run in CI under this workflow. There is no separate application vulnerability at this line.
  - B: Info (high). gradle-build.yml line 29 uses gradle/actions/setup-gradle@v4, again on a floating major tag. The following step runs ./gradlew build with no extra arguments from the event payload. The unpinned tag is supply-chain hygiene, not an exploit present in this file.
- [ ] petclinic-007 .github/workflows/maven-build.yml:21 CWE-1357
  - A: Info (high). maven-build.yml line 21 uses actions/checkout@v4 for the Maven CI job. The ref is a floating major tag, and the next steps run ./mvnw -B verify on the checkout. This is an unpinned action, not a flaw in the Maven command.
  - B: Info (high). maven-build.yml line 21 uses actions/checkout@v4 on a floating major tag for the Maven CI job. The workflow does not pin the action to a commit. A moved tag would change the checkout implementation, and this file shows no compromised revision.
- [ ] petclinic-008 .github/workflows/maven-build.yml:23 CWE-1357
  - A: Info (high). maven-build.yml line 23 uses actions/setup-java@v4 with the adopt distribution and Maven cache. The action is not pinned to a commit SHA. The risk is a mutable CI dependency, not injection in the workflow script.
  - B: Info (high). maven-build.yml line 23 uses actions/setup-java@v4 with distribution adopt and cache maven. The ref is a mutable major tag. The step configures the JDK for ./mvnw -B verify and does not introduce an application vulnerability by itself.
- [ ] petclinic-009 k8s/db.yml:42 CWE-250
  - A: Info (high). k8s/db.yml line 42 is the pod spec for the demo-db Postgres deployment, and the container at line 44 uses postgres:18.4 with no securityContext. runAsNonRoot is not set, so the manifest does not force a non-root uid. That is pod hardening for a demo database, not an input-to-sink bug.
  - B: Info (high). The demo-db pod template at k8s/db.yml line 42 does not set spec.securityContext.runAsNonRoot, and the postgresql container below it has no securityContext either. The manifest therefore does not force a non-root uid. That is workload hardening, not an application input reaching a dangerous API.
- [ ] petclinic-010 k8s/db.yml:45 CWE-732
  - A: Info (high). The postgresql container that starts at db.yml line 45 has no container securityContext, so allowPrivilegeEscalation is left at the Kubernetes default. The manifest also does not drop capabilities. This is a missing hardening control on the demo database pod.
  - B: Info (high). The postgresql container at k8s/db.yml line 45 names the container and image and sets no securityContext, so allowPrivilegeEscalation stays at the runtime default. The container spec that follows only adds env, a port, and TCP probes. Omitting the flag is a Pod Security best practice, not a demonstrated escalation bug.
- [ ] petclinic-011 k8s/petclinic.yml:30 CWE-250
  - A: Info (high). k8s/petclinic.yml line 30 is the pod spec for the petclinic Deployment. The workload container uses image dsyer/petclinic and sets no securityContext.runAsNonRoot. The manifest therefore does not require a non-root user, which is configuration hardening for a demo deployment.
  - B: Info (high). The petclinic Deployment pod spec at k8s/petclinic.yml line 30 does not set runAsNonRoot, and the workload container using image dsyer/petclinic also has no securityContext. The cluster will not reject the pod for running as root. This is hardening guidance without a source-to-sink exploit in the application.
- [ ] petclinic-012 k8s/petclinic.yml:32 CWE-732
  - A: Info (high). The workload container at petclinic.yml line 32 has no securityContext and does not set allowPrivilegeEscalation to false. Privilege escalation stays at the platform default for that container. The gap is defensive configuration, not a reachable application sink.
  - B: Info (high). The workload container at k8s/petclinic.yml line 32 has no securityContext and therefore does not set allowPrivilegeEscalation: false. It declares an HTTP port, probes, environment, and a read-only secret volume mount. The missing flag is configuration hygiene, not an open privilege boundary on its own.
- [ ] petclinic-013 src/main/resources/application.properties:21 CWE-200
  - A: TP (high). application.properties line 21 sets management.endpoints.web.exposure.include=*, and pom.xml depends on spring-boot-starter-actuator and spring-boot-starter-webmvc without spring-boot-starter-security or a SecurityFilterChain. An unauthenticated client can request the exposed actuator HTTP endpoints, including environment and configuration data. The comment says not to use this in production, but the property is the active configuration.
  - B: TP (high). application.properties line 21 sets management.endpoints.web.exposure.include=*, and pom.xml depends on spring-boot-starter-actuator. The tree has no Spring Security dependency or security filter chain, so every actuator endpoint, including env and heapdump, is reachable on the application port without authentication. The comment above the line says not to do this in production, but this is the main properties file used by the deployed sample, including the NodePort Service in k8s/petclinic.yml.
- [ ] petclinic-014 src/main/resources/templates/owners/createOrUpdateOwnerForm.html:8 CWE-352
  - A: FP (high). createOrUpdateOwnerForm.html line 8 is a Thymeleaf form with th:object and method=post, not a Django template, so a search for csrf_token does not apply. The project has no spring-boot-starter-security and no CSRF filter, and the sample has no login session a cross-site request could ride. The missing Django tag is a syntactic false alarm.
  - B: FP (high). createOrUpdateOwnerForm.html line 8 is a Thymeleaf form with method=post and th:object, not a Django template, so a missing csrf_token tag is the wrong framework pattern. The project has no Spring Security dependency and no login session. A cross-site POST cannot ride a credential the attacker lacks, because creating an owner requires no authentication.
- [ ] petclinic-015 src/main/resources/templates/pets/createOrUpdatePetForm.html:11 CWE-352
  - A: FP (high). createOrUpdatePetForm.html line 11 is a Thymeleaf post form for a pet and does not contain a Django csrf_token. Spring Security is not on the classpath, so there is no authenticated session cookie. The form is open because the demo has no authentication boundary, not because a CSRF token was removed from a protected session.
  - B: FP (high). createOrUpdatePetForm.html line 11 is a Thymeleaf post form bound to the pet object, and the Django csrf_token check does not apply to it. PetController accepts the post with no security filter in this repository. There is no authenticated session for a cross-site request to forge.
- [ ] petclinic-016 src/main/resources/templates/pets/createOrUpdateVisitForm.html:30 CWE-352
  - A: FP (high). createOrUpdateVisitForm.html line 30 posts the visit form through Thymeleaf field fragments and has no Django csrf_token. There is no Spring Security filter chain in this repository to enforce or insert a token. Without an authenticated browser session, the missing Django tag is not an exploitable CSRF path.
  - B: FP (high). createOrUpdateVisitForm.html line 30 posts the visit form with Thymeleaf, again without a Django csrf_token because this is not Django. Visit creation in this sample is unauthenticated, and no CSRF filter is configured. The missing token is a syntactic match of the wrong framework rule, not a session-riding bug.
