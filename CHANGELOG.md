# Changelog

All notable public changes to this project are summarized here.

This changelog follows the same public-facing format used by the GitHub release notes. It intentionally focuses on release outcomes, user-facing changes, and adoption impact instead of internal implementation logs.

---

## [11.0.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.49...v11.0.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* the `cra-eu-ready-2-1` profile alias is removed (use `cra-eu-conformance-evidence-1`); the legacy evaluation-report v1/v2/v3 schema files no longer ship in the wheel or the reports/schema mirror; the `migrate-1.0-to-2.0.py` helper script is removed; `export-evidence` no longer accepts pre-2.0 report shapes (reports/2.0 fields are required). This release also introduces the normalized finding surface (ADR-030): the `correlate-findings` command, the findings/1.0 artifact contract, and the opt-in `evaluate --with-findings-summary` embed.
* **reports:** the legacy report contracts reports/0.1, reports/0.2, reports/0.3, and reports/1.0 are removed. `--report-json-contract` (and the oss-policy-kit.yaml report_json_contract key) accept only `2.0`; pinning a removed contract now exits 2 with guidance instead of falling back. Consumers that parsed the legacy JSON shape must move to reports/2.0 (controls/id/state under `controls`, profile under `profile`). See docs/v9.0.0-migration-guide.md. Ships in v9.0.0.
* **profiles:** the profile id `cra-eu-ready-2-1` is renamed to `cra-eu-conformance-evidence-1`. The old id still resolves as a deprecated alias (with a warning) through the v9.x line and is removed in v10.0.0; update your `--profile` / config references. Ships in v9.0.0.
* **profiles:** the `cra-eu-ready-2-1` profile now requires additional obligation-evidence controls to pass; a repository that passed the previous readiness bundle may resolve to manual-review-required for the new controls until the corresponding evidence (VDP, SBOM, retention policy, audit streaming, provenance verification) is present. Recommended `--fail-on degraded` for this advisory profile. Ships in v9.0.0.

### Highlights

* **action:** emit a GitHub Actions job summary + per-finding annotations ([6a99765](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6a99765928b72464f5ed986771374ffd9e04bb0f))
* **cli:** add diff-catalogs subcommand for control/profile delta (T1.4) ([93f4661](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/93f466161fbb29c754448b8b7266e444a22d2420))
* **cli:** add ingest-scorecard to corroborate controls from a Scorecard result (T2.3) ([2d2f892](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2d2f8926371000061d5c2b39eccb1586bc0b2768))
* **cli:** correlate-findings command — first user-visible finding surface (ADR-030 A-S6) ([2de2e58](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2de2e587f1d2d9a1325df64de859727480e5b59f))
* **cli:** emit-insights --merge — idempotent Security Insights fragment ([1df1ba4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1df1ba4ab93139186e60b7ec4080d1b16f53d30c))
* **controls:** add CRA-ART13-SUPPORT-003 security-update support-period signal (T2.4) ([c78ccb8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c78ccb8a24ab3caf0c0d132a825b63d887732da3))
* **controls:** add OSPS-DO-07 build-instructions signal (GOV-BUILD-072) ([a74b346](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a74b34615a24710699d7a41057349b4ff9996c34))
* **export:** add Gemara Layer 5 Evaluation Log export format (T2.1, ADR-042) ([83fc924](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/83fc92480d46bedfe3fca6103cef3e197d2ccde1))
* **export:** enrich OSCAL assessment-results export with assurance grade, repo subject + assessment-log (T2.2) ([325ebca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/325ebcabf3a8185fb37fada9dbb4335ca4d3f29a))
* **findings:** cross-scanner correlation engine (ADR-030 A-S4) ([e638f0c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e638f0cd88d8be4af6935f2d59383e942a6b9aff))
* **findings:** domain finding model + kit-evidence normalizers (ADR-030 A-S2) ([dde11f0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dde11f069896f2f0aedad91464d898dfd182f2a4))
* **findings:** external-SARIF normalizers (ADR-030 A-S3) ([c577599](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c577599503ec75716bc6a8f4ad406b45174c25eb))
* **findings:** findings/1.0 contract + artifact assembler (ADR-030 A-S5) ([9da8a3d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9da8a3df47e43b4f94b784628f5edf5ff69d3af8))
* **findings:** waiver linkage, offline enrichment, SARIF export, evaluate embed (ADR-030 A-S6b/S7/S8/S9) ([5025455](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/50254559ce8057879786710bdf15cc241fc99c95))
* **profiles:** rename cra-eu-ready-2-1 to cra-eu-conformance-evidence-1 + deprecated alias (ADR-029, v9.0.0 Track B slice 2) ([97ddd37](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/97ddd37f13fd0701561d98d8b93d0b44b1411340))
* **profiles:** tighten cra-eu-ready-2-1 to CRA conformance-evidence (ADR-029, v9.0.0 Track B slice 1) ([b1ae1f8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b1ae1f873a41ebe09c00ce5872389dd0190016c8))
* **reports:** remove legacy pre-2.0 report contracts; reports/2.0 is the only contract (ADR-043, v9.0.0 Track A) ([ddc6f43](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ddc6f4336b744ad3856b34c6fa3340c91802ca08))
* v10.0.0 breaking cleanups — CRA alias removal, legacy schema deletion, export-evidence pure reports/2.0 (ADR-029/ADR-030 Track B) ([471f959](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/471f959eabbcea57284e5d01079b9eb1db6f66f4))


### Fixes

* **action:** a tripped gate left the outputs and the job summary empty ([#338](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/338)) ([78955bc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/78955bc41876d312cd96cce81ed6fa95cba1f8f5))
* **action:** an absolute output-dir made three outputs point at nothing ([#272](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/272)) ([4212421](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4212421bb8884dcaa1e5bba4bf935b270b0a49a5))
* **aws:** report a buildspec once per finding, not once per risky variable ([cec6c70](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cec6c7019a299a23222e1fe536d3a1e2b27374ab))
* **batch:** a failed write is reported as a write, not as unreadable input ([c5dafd9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c5dafd9fd62801f2b0b3b252d39774c8f9198139))
* **batch:** a profile reference must not decide where reports land ([a7f58d6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a7f58d6458f2b2966543210a2d04c7c0cb3f9586))
* **batch:** the batch report admits which repositories it could not evaluate ([8e781b0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8e781b0598cdfac24e81263c3084deea7c4c032b))
* **catalog:** retitle SAST-OSV-068 — the kit ingests OSV verdicts, it is not reachability-aware ([becb213](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/becb2130a08b74b7a42267bec027f611196f08ab))
* **ci:** allow api.deps.dev so dependency review can run when a PR adds dependencies ([3eef5b3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3eef5b35cc016033af0ec51f5280cbd141386b8d))
* **cicd:** an unreadable workflow ended the run under nine profiles ([#326](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/326)) ([a0c83df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a0c83dfc09e9427122c638c26520249c37b8db7d))
* **ci:** eleven expansions the shell would have run as code ([#281](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/281)) ([6a897ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6a897ad370253bf37483f7e4dc0943f1af3250a7))
* **ci:** harden the workflows the kit's own scanner flags, and run it in CI ([f2bf0cd](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f2bf0cd09cf8feea2daaa1866c3ae5959dce8f7c))
* **ci:** pin the last three pip installs, and drop a remedy the base-image scan never had ([72ffda1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/72ffda19a960947a7bf1962802643b8975a891de))
* **ci:** record the mcp advisories as a reasoned exception, not a silenced one ([497f6b7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/497f6b78e98d3b8331742a982c4a68f31f89be49))
* **ci:** take the build machine's paths out of the locks, and pin the two pip installs the last commit missed ([9a32ede](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9a32ede696923237f227f2cda4d91b8e78a01bc5))
* **ci:** the CHANGELOG guard crashed on the tag it was waiting for ([#280](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/280)) ([ffb3b8d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ffb3b8df58a7e027714c98a24ba883c12d2557bb))
* **ci:** the one test that talks to GitHub has never run anywhere ([#260](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/260)) ([a68b400](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a68b400224026caf730ead88fa8f59b5594375d6))
* **ci:** the secret-history scan breaks tomorrow, and two gates nothing held in place ([#256](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/256)) ([946111b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/946111b251c11ba92ed537039d307aa224dadc0b))
* **ci:** the self-check and the landing page still taught the old invocation ([#302](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/302)) ([48e5bee](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/48e5beeaceab7fdc6957fe1763bf8459150df765))
* **ci:** two checks that produced output nobody ever saw ([#255](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/255)) ([bc1dd3d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/bc1dd3d66b573840759c65d1b2afdd871c1a9d2e))
* **ci:** unbreak the test suite and the SAST gate — pinned clock in tests, SHA-pinned starter templates ([b270893](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b270893974f6c6964351328c0eb226a87e3af7ec))
* **ci:** watch the hashed locks, pin the CI pip, and say which findings stay open ([352adc3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/352adc35fad77d9d8e5e35f05893c51e68f675b2))
* **cli:** a deferred format that answered as if it had never been considered ([#264](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/264)) ([9c48ed5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c48ed57a6e6c5840d8e7b48859e6f007b2ed460))
* **cli:** a stream that is gone made the kit report a defect in itself ([#245](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/245)) ([2670da8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2670da86ed7a55dd51e4f3415f1e17bbe710abea))
* **cli:** a write refused for its length was reported as a missing directory ([#307](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/307)) ([299ce10](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/299ce10d96cd97494a52c9112b9194d0fb599baa))
* **cli:** an empty --output-dir wrote the reports into the working directory ([#292](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/292)) ([f8d58d2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f8d58d2f3c44215a4529cf35a5e27471e345026d))
* **cli:** closing stdout is not a kit defect ([9bacab7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9bacab7a7b155529e1817ee7e1b4dbcf75e12d54))
* **cli:** create a missing --output folder in export-evidence, export-policy and emit-insights ([#458](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/458)) ([71aa633](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/71aa633e89ce75e34fcc46c03f9adfe73951ec5d))
* **cli:** fail-closed on blank report contract + sanitize errors + honest init (9.0.1) ([8554cf3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8554cf3c28f970687a0dd35758572e89b8377e0a))
* **cli:** four messages that said something other than what the tool does ([#270](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/270)) ([99bbf7a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/99bbf7ad1c67670592980502e83a65cdf54cf7d0))
* **cli:** keep machine output machine-readable and fail closed on unusable inputs ([0cf15ca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0cf15ca56be2b6d580b809b64f08ae70aa9b7858))
* **cli:** make an empty enum value fail closed instead of disabling the feature ([dede348](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dede348221694c1db8f56936c324981f06bb0790))
* **cli:** make exit 3 mean a defect in the kit, and stop guessing which reads are guarded ([b8e688d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b8e688d47cc3280be0cefbed780e2fa4f95d7b07))
* **cli:** naming two targets is refused instead of one being dropped ([2ad629c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2ad629c811e611d680187581451e2a6b00f22648))
* **cli:** redact the home directory at the output boundary, not command by command ([30c05d1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/30c05d189227f59a5841bbdea969ec46ef21b143))
* **cli:** six handlers printed the whole OSError, absolute path included ([#308](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/308)) ([d7d936d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d7d936db89ddeebcbd656cf6eca8b63ed3331484))
* **cli:** stop Rich deleting the part of a message the adopter has to act on ([336e3a4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/336e3a4220f8457c1f5f35378605f17b3e2fed09))
* **cli:** support typer 0.29 and drop the &lt;0.29 ceiling ([#444](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/444)) ([3b1c1bf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3b1c1bfd5817e5c75a8a70ab23aadc029092fa4f))
* **cli:** the audited repository must not quietly steer the operator ([c30d7e7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c30d7e762f3092a1db1c228b1d29c8aad93da6b9))
* **cli:** two error messages printed Python's words, not the kit's ([#333](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/333)) ([1f2f76a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1f2f76a6eb3d1e9834580d3b2462bfe14ebec544))
* **cli:** two more write failures could not name a refused length ([#323](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/323)) ([bbceed8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/bbceed83c6114744fa00991942bf068c7e556916))
* **clock:** honor SOURCE_DATE_EPOCH for every outcome-affecting clock read; freeze the suite clock ([431c29b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/431c29b2096592f167f34a20564f53a877a35c7e))
* close the 26 findings left from the pre-publish clean-room ([bdbd900](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/bdbd9007856f870a125dd28f8d8feacf88f73b86))
* **collectors:** a repository slug must not be able to steer the API path ([cdb0913](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdb0913a1082b478cd84c8361e97907e504cd95d))
* **config:** a profile in a scanned repository's config must stay inside it ([#374](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/374)) ([a9c94b0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a9c94b0b5724f2e913bbec05943f73a103ed0aa4))
* **config:** an output_dir in a scanned repository's config must stay inside it ([#368](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/368)) ([de0b860](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/de0b86027a3ba27cc79188e928782c61015bfa59))
* **container:** pin the rebuilt base image that carries the glibc, zlib and libzstd fixes ([#482](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/482)) ([af8e220](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/af8e2208d37355c8c5ffba0dc6a6281da2c62a9c)), refs [#481](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/481)
* **container:** pin the rebuilt base image that carries the openssl fixes ([#350](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/350)) ([3843db5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3843db5cb41ff823830b758ca491c1201085fc5b))
* **container:** pin the rebuilt base image that carries the perl-base and libpcre2 fixes ([#365](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/365)) ([d89371c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d89371cf63888ca5e02a78cb41c32f8ee98076ee))
* **container:** refresh pinned python:3.15-slim-bookworm digest ([#496](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/496)) ([3384353](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3384353c2362b9e550fc97237e971d0be1fce506))
* **container:** remove a build argument the Dockerfile never read ([#273](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/273)) ([1fdf01b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1fdf01bf4cfd10dd6dfe726705673e4e28c1b662))
* **containers:** a Containerfile was never discovered, and two discovery functions had drifted ([#244](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/244)) ([cdca6c6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdca6c6b489583d95ff424c745b008ad066da08b))
* **containers:** a stage name is not an image, and a cap is not an absence ([#251](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/251)) ([319b0c1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/319b0c12e2b0fdeb792188f67f012036cb30bde7))
* **container:** ship a runtime image with no package installer and hashed installs ([6964a78](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6964a787bdf5a971f70adb6f29543bea5538a8b8))
* **containers:** one stage called AS build is one stage, not a multi-stage build ([#247](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/247)) ([9c492d4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c492d4e3bed26fdd677c6008e50da1a6693205e))
* **containers:** three Dockerfile controls answered PASS about files they had not read ([#231](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/231)) ([08f14d2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/08f14d21163e440339d7b501b9976442516f2fa2))
* **controls:** four controls stated an absence they had not established ([#288](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/288)) ([410b6a5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/410b6a55bd13ca5cf52ceb243c1e71b1ebd6206e))
* **deps:** refresh hashed locks for certifi, filelock and msgpack advisories and cap typer below 0.29 ([#422](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/422)) ([f5ca865](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f5ca86574d4b41984fe58689d8738666ae0d2c69))
* **deps:** the declared python-hcl2 floor was never run, and it does not work ([#301](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/301)) ([b82ea6e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b82ea6e22cccdad520b13ccda456f722fcb45c2f))
* **deps:** two declared floors that promised an environment the CLI dies in ([#276](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/276)) ([3df2e0b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3df2e0b41be128c74afadf26705cc9b2035ebc78))
* **docs:** SHA-pin the documented codeql-action reference and guard the class ([eae8db7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/eae8db77bff1ee2967884f7ccf411b55e2b17744))
* **docs:** six pages that describe a product the code stopped being ([#274](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/274)) ([8c2eafa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8c2eafa5c8f1a4d5f54ecb60c50c6130d1bb753e))
* **docs:** stop the new waivers table shadowing the quick-reference rows ([1097841](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/109784156a280a208615f69839f29cc832c76490))
* **docs:** the invocation the docs recommend imports the repository being scanned ([#300](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/300)) ([235f09f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/235f09f82c1cbbc65e8dea8268a7ddb642a014d6))
* **docs:** the rebuild promise named the backend and not the platform ([#320](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/320)) ([9caca03](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9caca033a96b9153e595e8e809c602dfac70068d))
* **domain:** a whitespace-only confidence is "none", not "low" ([3b11a84](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3b11a84a3018a2d45f39afcd3612ca8203753f0b))
* **drift:** read reports/2.0 so the diff-reports regression gate can fire ([f41f3b6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f41f3b6393768f7d9551b3c7d79a1a33880c4290))
* eighteen defects from a six-phase engineering campaign against v10.0.20 ([#221](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/221)) ([b95e777](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b95e77735139e961d779e26fc2101b1cd901c0ef))
* **engine:** a plugin that returns a malformed outcome no longer ends the run ([f8de4b8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f8de4b83f9049f02369f1863b439452d93552d0d))
* **engine:** a third-party evaluator that raises no longer ends the run ([09e77b9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/09e77b908dde8ef3e3f5ed3661d9709553e3b27e))
* **evaluate:** nine controls that spoke about evidence they never read ([#254](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/254)) ([f4b5a6e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f4b5a6ec1f245b5d13b302ffe1b255dbc1768d96))
* **evaluate:** SEC-DEPREV-011 denied a dependency review it could not read ([#250](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/250)) ([19891ee](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/19891eeff9122cd0f1d648b834c2ea0dade147f8))
* **evaluators:** a CODEOWNERS that assigns ownership to nobody earned a PASS ([632bc1e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/632bc1ea35912902d4b40269fde083e7d48c1b6d))
* **evaluators:** a commented-out CodeQL step earned a security PASS at high confidence ([c3f2db4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c3f2db422f4f1a4b96d31a5091975c1b8383c869))
* **evaluators:** a config file that exists but configures nothing earned a PASS ([db69738](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/db69738e6e19abf144b778eb0cbd05cad1c75b4c))
* **evaluators:** a control must not claim knowledge it does not have ([4db8d04](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4db8d0436770a704f032da2ce2d0faa382803515))
* **evaluators:** a truncated scan claimed the repository had no webhook receiver ([e9169b1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e9169b1d98833e60342fc0357da7c7da2d75858e))
* **evaluators:** breaking a file must not earn a control a pass ([#185](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/185)) ([14a70eb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/14a70eb0bcff0c48c44f028473c12736edc3d927))
* **evaluators:** controls and readers that claimed more than they established ([c3919e8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c3919e866b61170adf6a3243d34e196b735b1140))
* **evaluators:** stop SAST-SEMGREP-064 reading an uncountable tally as a clean scan ([ef364c9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ef364c92a2786b94af3fee68ce6711d7532f8b0f))
* **evaluators:** sweep the comment-decides-the-verdict class instead of listing its sites ([#183](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/183)) ([576dc85](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/576dc8539f0c6642112539bbb8fc26d70505ec28))
* **evaluators:** the heading title cannot trade characters with the whitespace before it ([8aed407](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8aed40794f2635af9d35b8237b5f0a0e16693100))
* **evaluators:** the scope clause named a file the evidence did not ([#304](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/304)) ([921e883](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/921e883ae32bcebe168282da96fbaac9491d41b0))
* **evaluators:** two regular expressions over target text were quadratic in the whitespace on a line ([c3169ea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c3169eaaa11b6ef730393241cc05589838a374c4))
* **evaluators:** unreadable GitHub evidence asked the gate to assert a failure it never established ([09e6297](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/09e62970b309ce6a8c4fb5a3904857ed0b5295c8))
* **evaluators:** which files a large repository gets scanned was decided by the filesystem ([e18534e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e18534eb003c2042091e626527d49149ca1add43))
* **evidence:** ask for review when a scanner SARIF holds no scan results ([#507](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/507)) ([417d5e1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/417d5e1f01e68c85706757fa49ff74ac1707964b))
* **evidence:** ask for review when the gitleaks file holds no scan results ([#506](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/506)) ([4937ba7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4937ba72b2936302042c070a75ec9013215aa315))
* **evidence:** fail on OSV-Scanner vulnerabilities scored 7.0 or more ([#509](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/509)) ([41c0dd3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/41c0dd36719fcd1cfe49c8530e0cd3cbc73e4057))
* **evidence:** read SARIF up to the documented 20 MiB in three controls ([#505](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/505)) ([973d63c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/973d63cf2fc06ef66cb83136c7fa00f325438f9c))
* **evidence:** report oversized branch-protection evidence as too large; fix three guide steps ([#485](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/485)) ([cdaf67d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdaf67d7474c220f39ada8917c7eb3cf88a4ff5f))
* **evidence:** say an evidence file is too large instead of broken or missing ([#504](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/504)) ([e725738](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e7257385e808e62e947504d98e3dd2594ee8d64b))
* **evidence:** stop correlate-findings from reading a report without results as clean ([#517](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/517)) ([d1efd12](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d1efd12e2d166f5cc5c0767272d85374343d3ed3))
* **evidence:** the exit-3 class, third round, and a verification step that verified nothing ([#179](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/179)) ([9457942](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/945794241235a23491f5ce876e396949aeae884a))
* **evidence:** use the CVSS score and hide file URIs in correlate-findings ([#519](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/519)) ([dbd47ee](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dbd47eedac2b527fe5897bda4419632408002171))
* exit-code, determinism and privacy hardening from second extreme end-user raio-x (v10.0.2) ([44b9421](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/44b9421417c8ac92f1c26853b465cfa1397b326e))
* **export-policy:** a control id reached the generated policy as syntax, not as a string ([#230](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/230)) ([20593f3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/20593f3c3e6009924963829bbaa9da3633b86697))
* **export:** stop a passing repository becoming a page of code-scanning alerts ([6658a60](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6658a60ed032f55597438a9b20b04a1816b5bdf3))
* **findings:** a result naming three files must not be published as naming one ([b44134c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b44134c07bda7ed252154604f93ac216a302987a))
* **findings:** a SARIF run is credited to the scanner it names ([91f8848](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/91f88482a0f30b6e9e5a8afe0140f18b6bde5889))
* **findings:** attribute SARIF drops honestly and stop waivers applying by accident ([ede288a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ede288aeb3a47dd478dc3fe5d965fc778d531b3c))
* **findings:** one advisory against three packages is three findings ([324f100](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/324f1004b96c7a6084883ce240deb6f893ab47f2))
* **findings:** one file written five ways is one finding ([a3b5ef1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a3b5ef1ca282c21924205ee55ad4110bfad7b49d))
* **findings:** the artifact stops repeating the operator's directory chain ([584653f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/584653f6a5b61cb8e808af6f1056eaf32304cf63))
* **findings:** the merge key printed the operator's directory chain ([#262](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/262)) ([3d86e14](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3d86e1424e08fc25bb5d55a795b218270fcb3fab))
* five defects a new user hits on the documented path ([4f25472](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4f254721cbdb70418796f6dfcdcf9d11e583f85a))
* **gitlab:** a control that said "no evidence" about a file it had just read ([#180](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/180)) ([15c6e6c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/15c6e6c22eb054cef1c22f3553ada7c3fbe27fb6))
* **gitlab:** GL-PIPE-011 now validates against the schema the kit has always shipped ([#181](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/181)) ([f70c8fb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f70c8fbb736fd4e412c5af8ffcf75768fbf20888))
* **gitpage:** correct the counts and the contract claim the landing page states ([e49211d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e49211deb66171c19a484f812a307fd4b8a9b065))
* **governance:** the waiver remediation named files the control never reads ([#329](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/329)) ([9c974f7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c974f70fc304ebdc5abd47067d9c9091a2b77bf))
* **iac:** an explicit encrypted=false was reported as encryption never configured ([61424d7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/61424d736f68ef28450028716a252e5b692f4d40))
* **iac:** the optional hcl2 import type-checks on every version the floor allows ([5de9a49](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5de9a4988b2443cd16aff988683bad24bdcd8574))
* **iac:** where a repository is checked out is not a property of its contents ([c5da22c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c5da22c736f611aa147c96027a91aeb80e68e4f7))
* ignore the parallel coverage data files, which carry the machine name ([040556b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/040556b1fa89bf37a1af05333a21fa8509d1237a))
* **infrastructure:** recognise a wide encoding that carries no byte order mark ([9967651](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9967651d9bd9bf505ed7d5c69eae9c42d007571a))
* **init:** the dry run named the evidence directory, not the files it replaces ([#324](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/324)) ([b95aa31](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b95aa3144f6c9b5b41b2752a61b581e78fbf8bac))
* **init:** the generator label is the version of the code that ran ([502731b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/502731b9f8b4f41b89371cef638611352131c2e2))
* **init:** the scaffolded workflow enforced a gate the adopter did not choose ([#277](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/277)) ([0d11da8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0d11da828f033b2ff112602d0f0750b4e48aa289))
* **init:** the scaffolded workflow ignored the output directory you chose ([#293](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/293)) ([d4336f7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d4336f7ac22184478f7020caec52790c1848850b))
* **init:** the waivers stub promised what only --waivers delivers ([#337](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/337)) ([71fe68e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/71fe68e9cda180683547950462212c5aa7127c64))
* **init:** the workflow it just wrote said to copy it where it already was ([#284](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/284)) ([06089f9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/06089f9eb957239f5844b8e32e4308db41efe8b4))
* **input:** apply the depth budget to every reader, not the two it reached first ([1f59d5d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1f59d5dcdae32a36a9b724f8f46d0a23635c5f65))
* **input:** make every hostile document a usage error, and stop swallowing write failures ([1eb13ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1eb13ad187d1e60ece6ddf6604a4bd5fdb9b29a7))
* **input:** refuse an over-nested document by an explicit budget, not by stack exhaustion ([6c6c542](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6c6c5427976b15c6060155a003c5f326a803615c))
* **input:** three operator-supplied documents were read whole before any check ([#303](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/303)) ([5bbfaea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5bbfaeabe48116480e7b53fb1e7f7f09f92bb9e8))
* keep text from the scanned repository out of helm flags, workflow commands, and the job summary ([158bc72](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/158bc72ddfd2961b456350daa484d07fd98c1cb2))
* keep text from the scanned repository out of helm flags, workflow commands, and the job summary ([0363345](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/03633454f4b11b50f17dd67a5daa8b417b8e575b))
* **limits:** the depth budget counted brackets, and block-style YAML has none ([#242](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/242)) ([7325910](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7325910c1a915d0089ac40381f2fe5a0b7e39e0c))
* **loader:** a missing profile must not be reported with the host path ([3f72a62](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f72a629291d16dc1e69e3e5da522e0d98ca6fea))
* **loader:** three kit documents were read whole before their size was checked ([#309](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/309)) ([fab6731](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fab6731157373c0d21db309c2bd2c70587036e51))
* **messages:** tell adopters something true and actionable when a scan cannot run ([3a81329](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3a813297a4955aa114bee5111a241b2b6412428b))
* **packaging:** ship py.typed and stop the documented Action references going stale ([11aec53](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/11aec538d1c47823a6421eb55d1ea0ff410209e5))
* **packaging:** ship the workflow templates, so the documented quickstart works ([cc17b08](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cc17b088694c2c1de951838944f06d92b28499d6))
* **packaging:** the sdist shipped eight test files and none of them could run ([#290](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/290)) ([27bb7df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/27bb7df08fcb23d2586513981637ebbf5fae811c))
* **pages:** keep the local-only preview out of the published site ([98d0b07](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/98d0b0784b7b123764d7667ebd5163ffbb842b75))
* **parser:** a merge queue declared in the ordinary way was reported as absent ([37d5cde](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/37d5cdeea0b94a3ff47665be61819d5e4d59726e))
* **parsers:** a CI file in the scanned repository decided how long the scan ran ([#222](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/222)) ([ca45489](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ca4548938e2aca9091bc147602d7faac3de714f6))
* **parsers:** a UTF-16 buildspec hid a hardcoded key, and nothing withdrew ([#265](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/265)) ([d778457](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d77845725fc01dbf6733ec5491171d2154073d43))
* **parsers:** one unreadable file ended the whole audit, and the guard that watches for that class was flaky ([#229](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/229)) ([339a50e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/339a50e059b19b0aa8e57a6abdc9ac71b4aaa3f0))
* **plugins:** a plugin that lost an ID to a plugin is told that, not "built-in" ([a9bcb60](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a9bcb602c761906a0a7c162db50440242e746b8c))
* privacy, contract-honesty and UX hardening from extreme end-user raio-x (v10.0.1) ([fdc692b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fdc692b8d06f26f5eff74b8e3b5705b21b18accf))
* **privacy:** an unreadable file put its absolute path into the report ([#336](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/336)) ([8ba8dc3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8ba8dc36b4e9259f055cb8bc39f26f3ae1b44d4a))
* **profiles:** four shipped profiles began with a byte-order mark ([#291](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/291)) ([c90e40e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c90e40e4f2531c7a4e92f338e57848c58032ed67))
* **quality:** clear the Sonar findings that were real, keep the ones that were not ([c30a46f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c30a46f7068b1ddb22ec76c7d2e1f6f9d8b31983))
* **release:** a smoke step could disappear without the summary saying so ([#298](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/298)) ([7ce77e4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7ce77e4c142941b368d3d0bf2ca42618d65c8459))
* **release:** sign the sample-reports commit through the API ([#268](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/268)) ([ecf0bd7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ecf0bd7a52f04b92385847e9dc2f0527dfba9177))
* **release:** stop dropping the oldest commit from every release's notes ([0aae5cf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0aae5cf9796572221db6a9497ce6df95400b042b))
* **release:** the commit release-please reads and does not write ([#263](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/263)) ([25c11a7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/25c11a76b3ea9e726bc576d24b6390a86fe2d407))
* **release:** the consumer smoke checked exit codes and little else ([#296](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/296)) ([e0456bc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e0456bc2987e9a5e978ac7da84cb9898602a2db1))
* **release:** the consumer smoke could exercise the working tree, not the wheel ([#294](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/294)) ([4601624](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/46016240528f763c8caa268593a3558b7204258c))
* **release:** the SBOM reported six CVEs that belong to its own scaffolding ([#282](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/282)) ([0f7bfca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0f7bfcaa1ab95106a39294ea13637797c6129b22))
* **release:** the smoke that proves the wheel left the cwd on sys.path ([#305](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/305)) ([e48711a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e48711ae17c85b32a292365f160e5fc7b8ce8028))
* **release:** twelve dependency bumps the changelog never mentioned ([#259](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/259)) ([423a55c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/423a55c7efa7d6718a37ad626f8e4108f9efdb87))
* **reporting:** a repository cannot write control bytes into its own report ([babafaf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/babafaf59c3f280e4e6b034ebcd4af5b162f5bf8))
* **reporting:** a space in the path no longer defeats the redaction ([be1a4da](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/be1a4dabb493e85e1577fdf2a5b88c8822ca5e20))
* **reporting:** an unpaired backtick reopened the markup escape ([#330](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/330)) ([6668dd8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6668dd838d197447815e57874d2c44af99eed0e7))
* **reporting:** brackets inside a label let a link past the escaper ([#335](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/335)) ([42d650d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/42d650d2c1ad8ef5857af34cc555ea8eb6553c4c))
* **reporting:** every artifact of one run reports the same confidence ([a7c52e5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a7c52e5dff0b964d1cd748828eb88c37f5678396))
* **reporting:** raw HTML crossed the Markdown escaper ([#322](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/322)) ([6e961aa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6e961aac8a5377509484ffb1fe569d2017423758))
* **reporting:** stop a held file handle failing the run, and a failed batch reporting PASSED ([e54fb9f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e54fb9fd2a3d872a8a75cd523cd478b459941fc2))
* **reporting:** stop advising deletion of evidence the kit wrote, and lose no report to a race ([4c1be41](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4c1be419e2c815b2666bb5663a0d94814bc9d1b6))
* **reporting:** stop shareable artifacts from leaking paths or corrupting tables ([3f43873](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f438739345eb0e8a31ae640475c5c943ad7cc17))
* **reporting:** the path redaction reads both separator styles ([9c8e2c2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c8e2c262594e9769b3e8eb409dac9d86cc38299))
* **reports:** a directory name closed the code span the report opened around it ([#287](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/287)) ([8556d75](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8556d754adc8fcdc467a467ee185610ccfc906ab))
* **reports:** a scanned repository could put a beacon in the report ([#295](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/295)) ([d838760](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d83876005951a0a1dc1a102ce95fbde545e927e3))
* **reports:** formalize SELF_ATTESTED in the published reports/2.0 schema (9.0.3) ([eec4930](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/eec4930a4ab8f00687b44b7634461481234bdb21))
* **reports:** map the two ControlStatus members that reached adopters as unmapped ([7d3172d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7d3172d784d2c410515603653a9ec6b781bfbce9))
* **reports:** nothing ever read the digest the report carries ([#297](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/297)) ([d56cdde](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d56cddeebe0f17de70b55586dbcd9597175401df))
* **reports:** the Markdown report could forge its own conclusion, and the batch named the host ([#246](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/246)) ([1c79307](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1c793073634e821580625351d655227b68d0b930))
* **reports:** two reports that looked complete and were not ([#248](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/248)) ([af31526](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/af31526a19a849b2a15fa31ecb420d8e338c8015))
* **reports:** two reports that looked complete and were not is on master at ([88b73b3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/88b73b398d5187d0d82f2b3c4ff0c8183dddc932))
* **review:** close what the adversarial pass over this release found ([81c3c53](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/81c3c53062fbd514c102b3bcc827b10ff6676d7e))
* **scan-k8s:** a GitHub Actions workflow counted as a scanned Kubernetes manifest ([#243](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/243)) ([e41a9a2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e41a9a2a0c7c25873346d97f46d27d29de8857c9))
* **scan-k8s:** fifteen controls scored 95% over a pod the parser refused ([#249](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/249)) ([7ac92a8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7ac92a803580b88fa73d758377f0f5e7dbc1f45d))
* **scan-sast:** say what failed when Semgrep never started ([#269](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/269)) ([b867579](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b86757927282cc63a973a8cd05453c4dd6b7d18d))
* **scanners:** --timeout bounds the scan instead of being discarded ([b83601f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b83601f156bf684471a4f30eef0f7bd985529c95))
* **scanners:** order the remaining filesystem walks, and hold the invariant with a guard ([00ebdf5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/00ebdf5d16d1ee7a86d693185036b19daa93e17e))
* **scanners:** three ways the kit answered about a file it had not read ([#225](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/225)) ([2db0ff4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2db0ff4808f6e6aff0796bae65e236e348151d56))
* **sca:** stop asserting "no KEV" over a SARIF that carries no KEV data ([f4684ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f4684ad08ed83441fc6dd9cbfe348a77c9bc5a94))
* **scripts:** the consumer smoke venv must not inherit the repository path ([3c54249](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3c54249801f23fbc6174233d39ff6e46c431b397))
* **scripts:** withdraw the --venv-dir override from the consumer smoke run ([a526178](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a52617853428ac11be57671ae6506a28bc996a87))
* **security:** a token in an evidence file decided where the kit connected ([#224](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/224)) ([346718a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/346718aa82adfe95e39ce020337d7c3b3007e5de))
* **security:** eleven shipped commands ran the repository they were scanning ([#275](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/275)) ([2192bac](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2192bac02a158a68b79b2e6822a26459c456b3c7))
* **supply-chain:** the SBOM and the image describe the release, not the runner ([3c735de](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3c735de3a433192a50b72293673cd59d9fe06083))
* **templates:** refresh the action pins adopters copy and label every one ([3665bd5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3665bd5ed3084f29607eeeb2eeb911e3b3067c63))
* **tests:** the quadratic guard read the runner's noise as a defect ([#240](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/240)) ([2e64853](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2e64853ee5339f01b9d69dd583c781e7de8d3ef5))
* the X-ray's remaining items, and a bug I introduced fixing one of them ([#187](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/187)) ([d62b924](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d62b924ac39747b59172289e675bb631fb8ecbaa))
* three defects the kit inflicted on its own adopters ([#175](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/175)) ([a5bfbcb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a5bfbcbf130f136ecaab6fffad0fbd4ea3dc5d2a))
* turn the secret scanner back on, and correct the claims a six-phase campaign found stale ([#223](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/223)) ([191fe03](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/191fe0314b05f0350efbbdb8958866bc4c15afa7))
* two guards that checked a shape instead of the thing they guarded ([#226](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/226)) ([a4cae1c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a4cae1c1d5c3f7ec8e0e6185f357edba81bb2e17))
* v9.0.2 hotfix — 12 raio-x defects (crashes, exit-3, path leaks, dishonest gates, silent waivers) ([8fb353a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8fb353a446002f7853cdda90391403046954f678))
* **waivers:** a waiver that matched no control said nothing at all ([#252](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/252)) ([fa12208](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fa12208b4fd4367eb41932e33e10c3882c0c4585))
* **waivers:** honour expires_on on the surface the documentation sends people to ([84bd38e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/84bd38efa1bf13fb76008dda9df5bc70b6e647a7))
* **workflows:** a composite action is executed too, and one unreadable file is not the end of the run ([aefe325](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/aefe3254fca5748b9d922bd3a9f00bde18e4ea98))
* **workflows:** the last two controls that judged a comment instead of a step ([#178](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/178)) ([46a0917](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/46a0917315ae5e0fa49fa70fe5e8b3f5fabd41b9))
* **workflows:** the release detector I just rewrote could miss the release ([#176](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/176)) ([c53dd09](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c53dd097adad376b9c6393e1b6037bba8c899cb7))
* **workflows:** two controls granted a PASS for security that existed only in a comment ([#177](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/177)) ([f7d505d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f7d505d36ebbe46f629f9f26db118e85d468f5c2))
* **yaml:** refuse long YAML base-60 numbers and record the Snyk exceptions ([#468](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/468)) ([59a7f0f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/59a7f0f727f2edbc4d8dd5b2de8c5c717252de91))


### Improvements

* clear the 33 Sonar findings the coverage push introduced ([e17c7b2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e17c7b29f8390d8fe44e9f36b6b1c0925189494f))
* **evaluators:** one digest gate behind the four attestation controls ([75bcd39](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/75bcd395d9c57c6cc934e7b82cf75a3147704eb0))
* **export-evidence:** build Gemara state maps from pairs to clear a Snyk Code false positive ([91f4e5c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/91f4e5cac34e133935ee4f6e876d0588a3a44f01))
* **init:** read stack labels from profile_hints instead of a second copy ([209813d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/209813d44f475aef92115e83a40da2fd6a2a5a3c))
* name the poetry.lock literal, flatten two nested conditionals, split composite assertions ([45900a4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/45900a4db72c6144bdeefb1273008f8ba8448a53))
* **quality:** split the densest functions, make asserts name their failure ([fa84240](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fa84240aa99df61b4bbd1837166f97540912485f))
* **recommend:** drop the release-hardening fallback that cannot run ([04e6f1d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/04e6f1db0ed8f1eea1526ba1055fdcdfdb21cbb8))


### Notes

* **action:** the pinning comment described a tag that does not exist ([#325](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/325)) ([6079968](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6079968ddc9afb576b395d25ff7b7e440f0ebf54))
* add source-linked OpenWiki repository guide ([#394](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/394)) ([8008e8a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8008e8ab0060ab411a1627e1c69c6dcd8fa9f8f6))
* **adr:** ADR-030 amendment re-grounding the v10.0.0 surface; flip ADR-021 to accepted ([513a74c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/513a74c7e9f3306c005d569aa24b113d9158088e))
* **adr:** ratify the v9-&gt;v10 breaking sequence (ADR-029, ADR-043, ADR-030) ([07418e3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/07418e322f65df36389c04bf4efea2f390bd7ee3))
* align living docs with real v10.0.1 behavior (docs-vs-reality audit) ([1ea37ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1ea37ad4092780560815374e863f5533c446b1ae))
* align the action pin, waivers, SECURITY.md and version stamps with 10.0.27 ([#341](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/341)) ([2990ea7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2990ea7f6bef2667e37c6481c93b9863f777f1bf))
* **appsec-review:** pin AppSec Rules Pack 1.1.1 and baseline 0.10.0 ([#466](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/466)) ([4066a99](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4066a992efef29851a9af650d03f3add23240b1b))
* bump pip to 26.3, zizmor to 1.32.0 and python-hcl2 to 8.2.0, locks regenerated with uv ([#441](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/441)) ([3898bb5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3898bb5a485cedb8665e870f66ed3c00142855c0))
* bump pyyaml to 6.0.4 and typer to 0.29.2 in the hashed locks, regenerated with uv ([#449](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/449)) ([9bfe070](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9bfe070f00e2616ba8d71e17cbdf656efe25c832))
* bump typer, boto3, botocore, semgrep and ruff, locks regenerated with uv ([#391](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/391)) ([444a570](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/444a57056c2d46a1d9115eb58375202d678daa9c))
* check the AppSec review record against a verified baseline release ([#361](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/361)) ([6378e88](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6378e881568874fc7e44d6a88a2d82a1f8807dd8))
* check the review record against AppSec Rules Pack 0.7.0 ([#372](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/372)) ([b5bb8a7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b5bb8a7ace4acd31a4fbf05d660b7623dade713a))
* check the review record against AppSec Rules Pack 0.9.0 ([#378](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/378)) ([2cb4e00](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2cb4e00d7acc439a4ed1d113fb4b1d752da88f54))
* **ci:** the canary inherited a rationale whose premise is false there ([#279](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/279)) ([81b941a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/81b941a6d7377773e966b948e817e709585021a1))
* clear the red Security CI/CD run and the PyJWT and urllib3 advisories ([#349](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/349)) ([6af3f7c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6af3f7ccd476e75feb8ea1a05074afd07f9d69a0))
* complete the repository layout and say what must never be committed ([14e6d9f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/14e6d9fd6899ee64e05810f58169c35514595ef3))
* correct what the documentation claims, and lock each claim to the code ([5ce7026](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5ce7026ac53d47ddc8c0b060660ff8c76cb6b649))
* **coverage:** the floor note argued against the floor it now sets ([8e45e15](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8e45e1594109ac856b12d2e3a057e7d9e5e0b558))
* **cra:** finish ADR-029 rename ripple + document conformance-evidence sequencing (v9.0.0 Track B slice 3) ([898b3d0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/898b3d0712f6e9847d1d0c1fc95173ccdc26bc4e))
* declare the Python 3.13 support the suite now proves ([482d2aa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/482d2aa67cb65925418a9bae185eed858dea9455))
* **deps-dev:** bump esbuild from 0.28.1 to 0.28.2 in /gitpage ([#189](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/189)) ([56eba68](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/56eba6831f1cacbaaeb9ac963de92336255804d0))
* **deps-dev:** bump ruff from 0.15.16 to 0.15.21 ([#124](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/124)) ([9318cca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9318ccaabdbba0912ba46d0e7ef2d5e903bdab0a))
* **deps-dev:** bump ruff from 0.16.0 to 0.16.1 ([#158](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/158)) ([7f435df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7f435df6b4465339d42a4bbcd8461ee5e957dea0))
* **deps-dev:** bump ruff from 0.16.1 to 0.16.4 ([#195](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/195)) ([45087d4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/45087d483e433391c11b0135495e66da592448b5))
* **deps-dev:** bump ruff from 0.16.4 to 0.16.5 ([#200](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/200)) ([dae3784](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dae3784d065934dec94a7aa95e41a71ca7eaf198))
* **deps-dev:** bump ruff from 0.16.5 to 0.16.6 ([#213](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/213)) ([a360d63](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a360d632ea1014e0e6e55360feb70c6b27bef40b))
* **deps-dev:** bump ruff from 0.16.6 to 0.16.7 ([#233](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/233)) ([58993cf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/58993cfe6b3b86955a968f4d30d57e6dc41d4829))
* **deps-dev:** bump ruff from 0.16.7 to 0.16.8 ([#311](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/311)) ([c52b97f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c52b97f8701eb9bf05b55b5f86bb4b4dae77a024))
* **deps-dev:** bump ruff from 0.16.8 to 0.16.9 ([#343](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/343)) ([95adb8b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/95adb8bcf53bcabd12bb397dc2d915f515fe4905))
* **deps-dev:** bump ruff from 0.16.9 to 0.16.10 ([#358](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/358)) ([5726c5c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5726c5c49a7c69723483bf9c60a4ccdef7991e95))
* **deps-dev:** bump ruff from 0.17.0 to 0.17.6 ([#421](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/421)) ([9edc33b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9edc33b3fef11b4432bbcdcac100dc39c338f471))
* **deps-dev:** bump ruff from 0.17.6 to 0.17.7 ([#475](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/475)) ([53dc420](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/53dc420198a10a44f00051b7fa744d545d68e53e))
* **deps-dev:** bump ruff from 0.17.7 to 0.17.8 ([#489](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/489)) ([47038c7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/47038c77c18e2998939e4c00edd6c436a4a29c5e))
* **deps-dev:** bump ruff to 0.16.0 and apply its formatter output ([e34b224](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e34b224993fb6a39642f7fbb725360a4220c1ee9))
* **deps-dev:** bump source-map-js from 1.2.1 to 1.2.2 in /gitpage ([#363](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/363)) ([c6aad06](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c6aad06b54db98f2d908a3d491e92da6c3514886))
* **deps:** bump actions/checkout from 6.0.3 to 6.1.0 ([#160](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/160)) ([24e725c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/24e725cac5f10b13e2c7c1d312611679a243a4c7))
* **deps:** bump actions/create-github-app-token from 3.2.0 to 3.4.0 ([#405](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/405)) ([9e88567](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9e88567654fba110410e350658445fee7d071a95))
* **deps:** bump actions/create-github-app-token from 3.4.0 to 3.5.0 ([#515](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/515)) ([005c9d1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/005c9d10801c99a955855d3791f8d9a4cf278b29))
* **deps:** bump actions/deploy-pages from 5.0.0 to 5.0.1 ([#218](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/218)) ([4c72b8b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4c72b8beda160ba572c4f510ea4d162b970e1af3))
* **deps:** bump actions/setup-python from 6.2.0 to 6.3.0 ([#107](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/107)) ([b9a0234](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b9a0234fd8a4f46cf546104e4a9347b73afac054))
* **deps:** bump appsec-rules-pack from 1.1.1 to 1.3.0 ([#479](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/479)) ([41da4c7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/41da4c73a0f2aebbddfee45bb812393c40350d7e))
* **deps:** bump Checkmarx/kics-github-action from 2.2.1 to 2.2.3 ([#465](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/465)) ([7532c06](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7532c06c63ef6d11f300f4924cdc4f40883d37a2))
* **deps:** bump codeql-action to v4.37.1, setup-node to v6.5.0, pypi-publish to v1.14.1 ([6a8bfa0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6a8bfa03b67e18d87596d49b9e964a77eba743a4))
* **deps:** bump codeql-action to v4.37.7 and harden-runner to v2.21.0 ([e644ad4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e644ad48335b876ad76caa6604c0ac7607b0dad4))
* **deps:** bump codeql-action, download-artifact, upload-artifact and harden-runner ([#389](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/389)) ([d90bc9b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d90bc9b35bf0e1dee5bcc5d36874910189c695f0))
* **deps:** bump cyclonedx-bom from 7.4.0 to 7.5.0 in the build-tools lock ([#369](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/369)) ([ab098e5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ab098e56919ff5b7b9eba44dbe9d6f2089cc0e31))
* **deps:** bump devops-actions/actionlint from 0.1.12 to 0.1.13 ([#205](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/205)) ([5bd929c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5bd929cb404297971e2b4a5e08aeb7453942cec4))
* **deps:** bump docker/build-push-action from 7.2.0 to 7.3.0 ([#116](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/116)) ([709f601](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/709f601ac61af0efbdaf7e2f7942b006afe32246))
* **deps:** bump docker/build-push-action from 7.3.0 to 7.4.0 ([#318](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/318)) ([cae96c2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cae96c29dd24b92f13d4e48489bfd926f207faec))
* **deps:** bump docker/login-action from 4.2.0 to 4.4.0 ([#120](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/120)) ([9ba4db1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9ba4db15c47cc9974aea8f6f195f4615202e9d16))
* **deps:** bump docker/setup-buildx-action from 4.1.0 to 4.2.0 ([#125](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/125)) ([0e06d85](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0e06d85d98cfeac87d6dc15604cb8fd432262231))
* **deps:** bump docker/setup-buildx-action from 4.2.0 to 4.3.0 ([#204](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/204)) ([3e2cf03](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3e2cf039e890dbd77328bbc57969592fb12b7bf8))
* **deps:** bump docker/setup-buildx-action from 4.3.0 to 4.4.1 ([#319](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/319)) ([5aeae9a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5aeae9a754232da15839f486992b0ceacc5d485c))
* **deps:** bump docker/setup-qemu-action from 4.1.0 to 4.2.0 ([#117](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/117)) ([186904d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/186904da9ce7f5bb0d887f2330f6c2ab927b1c09))
* **deps:** bump docker/setup-qemu-action from 4.2.0 to 4.3.0 ([#217](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/217)) ([0cbd166](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0cbd166ba37e240790195cf8e2664016769b02f2))
* **deps:** bump docker/setup-qemu-action from 4.3.0 to 4.4.0 ([#317](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/317)) ([cd5eca8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cd5eca81f7edce02412c010e446a3f0cfd2f89c7))
* **deps:** bump docutils from 0.23 to 0.23.2 in /.github/requirements ([#500](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/500)) ([70c3b5d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/70c3b5d35960563abaf27e639904c9508eceb363))
* **deps:** bump github/codeql-action from 4.36.2 to 4.36.3 (all sub-actions) ([feaaf1b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/feaaf1b0375ded41293c8440bf5c76cd7f5b97f4))
* **deps:** bump github/codeql-action from 4.36.3 to 4.37.0 (all sub-actions) ([4c85a4d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4c85a4d075b5a22bcefa046cf6f96123ed2faa78))
* **deps:** bump googleapis/release-please-action from 5.0.0 to 5.0.2 ([#477](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/477)) ([9eb6ce6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9eb6ce6432d20cc811c503daa35170dcde7043c0))
* **deps:** bump googleapis/release-please-action from 5.0.2 to 5.0.3 ([#494](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/494)) ([01e59da](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/01e59da0bc375e456cd8b840e1ed24d9df168d3e))
* **deps:** bump googleapis/release-please-action from 5.0.3 to 5.0.4 ([#514](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/514)) ([9d6dff2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9d6dff2b7055ca40f38bb180c86370ec0fc25808))
* **deps:** bump harden-runner to 2.22.2 and docker/login-action to 4.7.0 ([#424](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/424)) ([db4de5a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/db4de5ac0d7ea2c588959b6d459f1fd23201cd66))
* **deps:** bump harden-runner, docker/login, kics, dependency-review and pypi-publish actions ([#440](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/440)) ([94ed96b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94ed96be0b309d7c04ab0edc84bee6bba9b6cd94))
* **deps:** bump ossf/scorecard-action from 2.4.3 to 2.4.4 ([#161](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/161)) ([3938e97](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3938e97554f31ef99bc0fda819b69d7defcdf528))
* **deps:** bump ossf/scorecard-action from 2.4.4 to 2.6.0 ([#404](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/404)) ([ce719a3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ce719a3f4c7f4ef1fd0c51740b02109b29bff60d))
* **deps:** bump pypa/gh-action-pypi-publish from 1.14.1 to 1.14.2 ([#159](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/159)) ([4138362](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4138362036ae6e226b74938697b2dc686c076275))
* **deps:** bump python-hcl2 in /.github/requirements ([#492](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/492)) ([b54862a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b54862a0eeab2f6cf81c6c24bae860a3e9731f24))
* **deps:** bump pyyaml from 6.0.4 to 6.0.5 in /.github/requirements ([#490](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/490)) ([160ced6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/160ced6b710ddbe8182db6abcd627cb1d632dd4f))
* **deps:** bump semgrep from 1.187.0 to 1.190.0 in /.github/requirements ([#503](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/503)) ([c05c34e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c05c34e475fa27d26d90ecc647e8b038b1574453))
* **deps:** bump semgrep in /.github/requirements ([#471](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/471)) ([d892bc3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d892bc316c757fedd90a64a8fbb391a3b9a3fdf3))
* **deps:** bump snyk from 1.1306.3 to 1.1309.0 in /tools/snyk-cli ([#446](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/446)) ([8d37583](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8d37583fd692d7ac1b223245c850e26770444572))
* **deps:** bump snyk from 1.1309.0 to 1.1309.1 in /tools/snyk-cli ([#470](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/470)) ([787d55f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/787d55fb17a0e47414793485d3a30ae9ae0761a9))
* **deps:** bump snyk from 1.1309.1 to 1.1310.0 in /tools/snyk-cli ([#512](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/512)) ([16139ef](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/16139eff7079d6e8090e8d205ca8832fd22f422f))
* **deps:** bump step-security/harden-runner from 2.19.4 to 2.20.0 (all pins) ([5e7c5d3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5e7c5d3ac97a923151c871939fcda169cae1f97e))
* **deps:** bump step-security/harden-runner from 2.20.0 to 2.20.1 ([#162](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/162)) ([33b1f09](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/33b1f09c9637238928a79d7dd715cc2cf2b38365))
* **deps:** bump step-security/harden-runner from 2.21.0 to 2.21.1 ([#208](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/208)) ([efec278](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/efec2786b64239315c89a1e3ec12c7cf810aee5f))
* **deps:** bump step-security/harden-runner from 2.23.0 to 2.24.0 ([#464](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/464)) ([e9ea384](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e9ea384bc4faca2fa854dceee2dac714929020a5))
* **deps:** bump step-security/harden-runner from 2.24.0 to 2.24.1 ([#513](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/513)) ([f693091](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f69309132d388a40bb90691ab9ea7d21a0feecfb))
* **deps:** bump the codeql-action group across 1 directory with 4 updates ([#207](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/207)) ([918144e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/918144e8b20f161c31684609ae9d84ba5f742262))
* **deps:** bump the codeql-action group across 1 directory with 4 updates ([#403](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/403)) ([4fa3eae](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4fa3eaea595bb20c74cc2e7f6c342404ab722b18))
* **deps:** bump the codeql-action group with 4 updates ([#239](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/239)) ([9461581](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94615818e1fabc34c36535a3519398150bd73a90))
* **deps:** bump the codeql-action group with 4 updates ([#316](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/316)) ([3f3e290](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f3e2905dd2c93ea7c6bb12649652d1e7adf5e42))
* **deps:** bump the codeql-action group with 4 updates ([#347](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/347)) ([affd594](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/affd5947cac1ac0a225ad9a42ac127892e964cd7))
* **deps:** bump the codeql-action group with 4 updates ([#476](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/476)) ([f4ea4d8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f4ea4d866514ba43785769fa6467042905bc2cca))
* **deps:** bump the codeql-action group with 4 updates ([#493](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/493)) ([c0a3306](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c0a330635d20b781850197f435c18a4a7a954d55))
* **deps:** bump typer from 0.29.3 to 0.29.5 in /.github/requirements ([#491](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/491)) ([977a12c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/977a12c2cba666c07a8d80d99199ba98d4223cf7))
* **deps:** bump zizmor from 1.29.0 to 1.30.0 in /.github/requirements ([#214](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/214)) ([903b11d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/903b11df053d8d71e264b702dca46f41a23493c3))
* **deps:** bump zizmor from 1.30.0 to 1.30.1 in /.github/requirements ([#238](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/238)) ([11fd102](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/11fd102447a8fd86c7605263351cf5da909aaf72))
* **deps:** carry the action bumps into the templates, example and docs ([1a9bd12](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1a9bd12cf5ed1852bd5b34be3ea57b87ff11dbee))
* **deps:** consolidate the codeql-action and login-action bumps ([33024e6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/33024e6fb45d743238c0aeda2195a93a7df84430))
* **deps:** group the codeql-action bumps and let click 8.5 in ([3d01816](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3d018162e9593e42e677f1acb79af1a6d0aa9464))
* **deps:** keep Dependabot to the hashed locks and apply the pending boto3, botocore and httpx bumps ([#469](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/469)) ([3e0c403](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3e0c403628b3c0c0a058304aadde7b8aedc7ecb6))
* **deps:** pin scorecard-action to v2.5.0 while the v2.6.0 image cannot be pulled ([#425](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/425)) ([5d243f3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5d243f366eb61f5dfaee93b9b457248c7f16c5a5))
* **deps:** regenerate the hashed locks Dependabot could not edit ([#321](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/321)) ([2d02e58](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2d02e58167aeee5c67c342d0d462e95bdf7c7451))
* **deps:** take the two lock bumps by regenerating, because Dependabot cannot edit these files ([e8cf163](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e8cf1639a72db354fa595edc07aa14cf25ee0481))
* describe the real release flow, map the 41 controls the framework tables missed, state the Scorecard posture ([2aff2b2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2aff2b2da1977676350776f6a165cd7bc65e0b5f))
* **docker:** move the base image to python 3.15-slim-bookworm ([#423](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/423)) ([259c827](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/259c827cc64c72c1e8f52f72a5036df29b6a833a))
* every documented bootstrap names its platform, and a guard runs them all ([#355](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/355)) ([6b50aa0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6b50aa0d876f6d80c8f4516dea6fa3beeee2f8b4))
* **evidence-export:** guidance written for a release line that ended four majors ago ([#266](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/266)) ([1f0b90d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1f0b90d9f45e2aede324ba4cf2163c71c269d591))
* findings-correlation guide, v10.0.0 migration guide, 23-command surface (ADR-030 A-S10) ([b91d052](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b91d052451441315a4f460987eee370efdee8523))
* **gitpage:** bump tailwindcss and @tailwindcss/cli to 4.3.2 ([474d073](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/474d07333e5e0e3c31a1926a0cedd1bc15019a94))
* **gitpage:** bump tailwindcss and the tailwind CLI to 4.3.3 and rebuild the served assets ([2fc8bcd](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2fc8bcdeb965546692d6cff3a91a081cbd4fee83))
* **gitpage:** override @parcel/watcher to 2.6.0 to drop braces (GHSA-vfj7-8cjw-p6xm) ([#375](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/375)) ([9d9be75](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9d9be75bc1db9925d8b3b6631f8a8f19dcbcf8ce))
* install the Snyk CLI from a hash-pinned lockfile and drop the CodeQL JS leg ([#437](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/437)) ([2ea5312](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2ea531222cd015b9afd4bfc91baab8e1573feee6))
* keep OpenWiki update baseline reachable ([#396](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/396)) ([263130c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/263130c4ea1f07497192af79093dc04e74d57774))
* open an issue when a rebuilt base image tag would clear findings ([#370](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/370)) ([731e459](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/731e459840fdaf98832c92b0a6fae6812857648d))
* **package:** run the built wheel on 3.13, and say what the sdist is ([#299](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/299)) ([3a8924b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3a8924bc8ee3e7e9396e19e19f8368ce0ad547a9))
* **package:** the bytecode exclusion had no guard and nothing to exclude ([#328](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/328)) ([e3aadc8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e3aadc89f46c3df97e63435ee36e729afe5ce790))
* **quality:** run the suite on Windows and Python 3.13, and validate Rego against a real OPA ([6ce002a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6ce002aead55ddbaeee10171905ea85c93d5bf68))
* **readme:** give assurance grading its own section and state the status ([75e2fcc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/75e2fcc8dd76ef037c04bd808f272e95f6c67d2f))
* **readme:** use canonical CRA profile id in the profiles table ([8355aa2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8355aa293825eace8646ccf6969dfb9b677ba745))
* reflect reports/2.0 as the only contract (ADR-043) across current docs ([2fac8d3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2fac8d342d0ecbcc83993dabb06ca92ed926c559))
* refresh OpenWiki page provenance from master ([#397](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/397)) ([c050a76](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c050a76cbff99ffd9d59547b58e1adea3cf29c4a))
* refresh the sample reports even when release-please reports no change ([#353](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/353)) ([b2a10eb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b2a10eb1793694a686128e91c8baf7c18bdd1049))
* refresh typer, boto3, zizmor, codeql-action and scorecard-action ([#455](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/455)) ([057f091](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/057f091228b17ff2b5e81ab0baad151b2312991d))
* regenerate the hashed locks for boto3, botocore, python-hcl2 and semgrep ([#241](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/241)) ([9136a9c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9136a9caa4e2d3c438a2e3c30f535d4f126313fd))
* regenerate the shipped sample reports, and add the guard that should have caught them ([0187fe5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0187fe5822351c02a1e9cf58fd44a16a535be7db))
* **release:** close the transient major-bump PR, file fixes under Fixes, install the bumped tree by hash ([e7bbd7a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e7bbd7a03b16f6939a00e29abbd433515bd4afee))
* **release:** regenerate the sample reports on the release branch ([878813e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/878813ee5941783915e3aee70b245eb61e077c7a))
* **release:** what the transient release PR costs, and why CI is not gated ([#261](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/261)) ([2ea564b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2ea564b037d5d146bbd53fb08feb1fa69febe004))
* **reports:** the reading guide described the contract the kit replaced ([#286](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/286)) ([35ab4b2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/35ab4b25e8dd7d3e17085e6ca73aa54e5fd7462e))
* **reproducibility:** the promise named the epoch and not the other inputs ([#306](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/306)) ([a1f9dce](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a1f9dcee353d01960a5ac9e3154c48a39d40e057))
* **samples:** the README describes the redaction the samples actually carry ([5979c13](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5979c13b4d515bbd50795c08a59b8d022afbcb1b))
* **security:** make Snyk Code + Snyk Open Source advisory (continue-on-error) ([4e3055c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4e3055c897e03698eb22b8e900813bf7d90096bd))
* **security:** record the wcmatch CVE-2026-141598 dismissal in the Semgrep lock note ([#502](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/502)) ([d16e156](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d16e15666863d5484ffbfba576fdcfb203727f3c))
* **security:** suppress reviewed Snyk Code false positive via .snyk; keep the gate strict ([47c5cf0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/47c5cf0164d939348dd9a507cc3869e691539fba))
* **security:** the libpcre2 advisories went from five to six and three files still said five ([#232](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/232)) ([98827f1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/98827f1a8cef75677be914982c75df9ef193f1c1))
* **security:** two settings the API accepts and discards, written down ([#267](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/267)) ([b0d6bfc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b0d6bfc7b83684b0be7bb08613b319f7bcd70ace))
* **snyk:** move the Snyk CLI lockfile out of .github so Dependabot can update it ([#443](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/443)) ([67eb2c9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/67eb2c95587f9b2bf43f02e7a5b2c0ebe7975309))
* stop two version examples from claiming to be current ([9f914ea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9f914ea88157d374ef2de96eadbe4b5c21c25961))
* two claims about the report contract that the code does not back ([#285](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/285)) ([995c94f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/995c94fedfd32a4a2a1e6907722581e05d067132))
* verify the image by digest, against its own release identity ([#332](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/332)) ([94559df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94559dfd6372e9f0d62e81bcd19d777b20b8e289))
* **waivers:** name expires_at as canonical and expires_on as the accepted legacy spelling ([8aab34f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8aab34f42878e60fa5bb3e476b2849dc8a605755))
* **waivers:** record why a gate fails and a document warns ([dff217b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dff217b8dcfcf408e52642dcd0b19dec33723156))

## [10.0.49](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.48...v10.0.49) (2026-12-28)


### Fixes

* **evidence:** use the CVSS score and hide file URIs in correlate-findings ([#519](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/519)) ([dbd47ee](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dbd47eedac2b527fe5897bda4419632408002171))

## [10.0.48](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.47...v10.0.48) (2026-12-28)


### Fixes

* **evidence:** stop correlate-findings from reading a report without results as clean ([#517](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/517)) ([d1efd12](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d1efd12e2d166f5cc5c0767272d85374343d3ed3))


### Notes

* **deps:** bump actions/create-github-app-token from 3.4.0 to 3.5.0 ([#515](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/515)) ([005c9d1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/005c9d10801c99a955855d3791f8d9a4cf278b29))
* **deps:** bump googleapis/release-please-action from 5.0.3 to 5.0.4 ([#514](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/514)) ([9d6dff2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9d6dff2b7055ca40f38bb180c86370ec0fc25808))
* **deps:** bump snyk from 1.1309.1 to 1.1310.0 in /tools/snyk-cli ([#512](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/512)) ([16139ef](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/16139eff7079d6e8090e8d205ca8832fd22f422f))
* **deps:** bump step-security/harden-runner from 2.24.0 to 2.24.1 ([#513](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/513)) ([f693091](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f69309132d388a40bb90691ab9ea7d21a0feecfb))

## [10.0.47](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.46...v10.0.47) (2026-12-23)


### Fixes

* **evidence:** fail on OSV-Scanner vulnerabilities scored 7.0 or more ([#509](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/509)) ([41c0dd3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/41c0dd36719fcd1cfe49c8530e0cd3cbc73e4057))

## [10.0.46](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.45...v10.0.46) (2026-12-23)


### Fixes

* **evidence:** ask for review when a scanner SARIF holds no scan results ([#507](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/507)) ([417d5e1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/417d5e1f01e68c85706757fa49ff74ac1707964b))
* **evidence:** ask for review when the gitleaks file holds no scan results ([#506](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/506)) ([4937ba7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4937ba72b2936302042c070a75ec9013215aa315))
* **evidence:** read SARIF up to the documented 20 MiB in three controls ([#505](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/505)) ([973d63c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/973d63cf2fc06ef66cb83136c7fa00f325438f9c))
* **evidence:** say an evidence file is too large instead of broken or missing ([#504](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/504)) ([e725738](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e7257385e808e62e947504d98e3dd2594ee8d64b))


### Notes

* **deps:** bump docutils from 0.23 to 0.23.2 in /.github/requirements ([#500](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/500)) ([70c3b5d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/70c3b5d35960563abaf27e639904c9508eceb363))
* **deps:** bump semgrep from 1.187.0 to 1.190.0 in /.github/requirements ([#503](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/503)) ([c05c34e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c05c34e475fa27d26d90ecc647e8b038b1574453))
* **security:** record the wcmatch CVE-2026-141598 dismissal in the Semgrep lock note ([#502](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/502)) ([d16e156](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d16e15666863d5484ffbfba576fdcfb203727f3c))

## [10.0.45](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.44...v10.0.45) (2026-12-21)


### Fixes

* **container:** refresh pinned python:3.15-slim-bookworm digest ([#496](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/496)) ([3384353](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3384353c2362b9e550fc97237e971d0be1fce506))


### Notes

* **deps-dev:** bump ruff from 0.17.7 to 0.17.8 ([#489](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/489)) ([47038c7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/47038c77c18e2998939e4c00edd6c436a4a29c5e))
* **deps:** bump googleapis/release-please-action from 5.0.2 to 5.0.3 ([#494](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/494)) ([01e59da](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/01e59da0bc375e456cd8b840e1ed24d9df168d3e))
* **deps:** bump python-hcl2 in /.github/requirements ([#492](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/492)) ([b54862a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b54862a0eeab2f6cf81c6c24bae860a3e9731f24))
* **deps:** bump pyyaml from 6.0.4 to 6.0.5 in /.github/requirements ([#490](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/490)) ([160ced6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/160ced6b710ddbe8182db6abcd627cb1d632dd4f))
* **deps:** bump the codeql-action group with 4 updates ([#493](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/493)) ([c0a3306](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c0a330635d20b781850197f435c18a4a7a954d55))
* **deps:** bump typer from 0.29.3 to 0.29.5 in /.github/requirements ([#491](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/491)) ([977a12c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/977a12c2cba666c07a8d80d99199ba98d4223cf7))

## [10.0.44](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.43...v10.0.44) (2026-12-16)


### Fixes

* **evidence:** report oversized branch-protection evidence as too large; fix three guide steps ([#485](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/485)) ([cdaf67d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdaf67d7474c220f39ada8917c7eb3cf88a4ff5f))

## [10.0.43](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.42...v10.0.43) (2026-12-15)


### Fixes

* **container:** pin the rebuilt base image that carries the glibc, zlib and libzstd fixes ([#482](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/482)) ([af8e220](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/af8e2208d37355c8c5ffba0dc6a6281da2c62a9c)), closes [#481](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/481)

## [10.0.42](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.41...v10.0.42) (2026-12-14)


### Notes

* **deps-dev:** bump ruff from 0.17.6 to 0.17.7 ([#475](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/475)) ([53dc420](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/53dc420198a10a44f00051b7fa744d545d68e53e))
* **deps:** bump appsec-rules-pack from 1.1.1 to 1.3.0 ([#479](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/479)) ([41da4c7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/41da4c73a0f2aebbddfee45bb812393c40350d7e))
* **deps:** bump googleapis/release-please-action from 5.0.0 to 5.0.2 ([#477](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/477)) ([9eb6ce6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9eb6ce6432d20cc811c503daa35170dcde7043c0))
* **deps:** bump the codeql-action group with 4 updates ([#476](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/476)) ([f4ea4d8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f4ea4d866514ba43785769fa6467042905bc2cca))

## [10.0.41](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.40...v10.0.41) (2026-12-11)


### Notes

* **deps:** bump semgrep in /.github/requirements ([#471](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/471)) ([d892bc3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d892bc316c757fedd90a64a8fbb391a3b9a3fdf3))
* **deps:** bump snyk from 1.1309.0 to 1.1309.1 in /tools/snyk-cli ([#470](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/470)) ([787d55f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/787d55fb17a0e47414793485d3a30ae9ae0761a9))

## [10.0.40](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.39...v10.0.40) (2026-12-11)


### Fixes

* **yaml:** refuse long YAML base-60 numbers and record the Snyk exceptions ([#468](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/468)) ([59a7f0f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/59a7f0f727f2edbc4d8dd5b2de8c5c717252de91))


### Notes

* **appsec-review:** pin AppSec Rules Pack 1.1.1 and baseline 0.10.0 ([#466](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/466)) ([4066a99](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4066a992efef29851a9af650d03f3add23240b1b))
* **deps:** bump Checkmarx/kics-github-action from 2.2.1 to 2.2.3 ([#465](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/465)) ([7532c06](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7532c06c63ef6d11f300f4924cdc4f40883d37a2))
* **deps:** bump step-security/harden-runner from 2.23.0 to 2.24.0 ([#464](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/464)) ([e9ea384](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e9ea384bc4faca2fa854dceee2dac714929020a5))
* **deps:** keep Dependabot to the hashed locks and apply the pending boto3, botocore and httpx bumps ([#469](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/469)) ([3e0c403](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3e0c403628b3c0c0a058304aadde7b8aedc7ecb6))

## [10.0.39](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.38...v10.0.39) (2026-11-30)


### Fixes

* **cli:** create a missing --output folder in export-evidence, export-policy and emit-insights ([#458](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/458)) ([71aa633](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/71aa633e89ce75e34fcc46c03f9adfe73951ec5d))

## [10.0.38](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.37...v10.0.38) (2026-11-30)


### Notes

* refresh typer, boto3, zizmor, codeql-action and scorecard-action ([#455](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/455)) ([057f091](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/057f091228b17ff2b5e81ab0baad151b2312991d))

## [10.0.37](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.36...v10.0.37) (2026-11-24)


### Fixes

* **cli:** support typer 0.29 and drop the &lt;0.29 ceiling ([#444](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/444)) ([3b1c1bf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3b1c1bfd5817e5c75a8a70ab23aadc029092fa4f))


### Notes

* bump pyyaml to 6.0.4 and typer to 0.29.2 in the hashed locks, regenerated with uv ([#449](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/449)) ([9bfe070](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9bfe070f00e2616ba8d71e17cbdf656efe25c832))
* **deps:** bump snyk from 1.1306.3 to 1.1309.0 in /tools/snyk-cli ([#446](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/446)) ([8d37583](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8d37583fd692d7ac1b223245c850e26770444572))
* **snyk:** move the Snyk CLI lockfile out of .github so Dependabot can update it ([#443](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/443)) ([67eb2c9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/67eb2c95587f9b2bf43f02e7a5b2c0ebe7975309))

## [10.0.36](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.35...v10.0.36) (2026-11-24)


### Notes

* bump pip to 26.3, zizmor to 1.32.0 and python-hcl2 to 8.2.0, locks regenerated with uv ([#441](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/441)) ([3898bb5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3898bb5a485cedb8665e870f66ed3c00142855c0))
* **deps:** bump harden-runner, docker/login, kics, dependency-review and pypi-publish actions ([#440](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/440)) ([94ed96b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94ed96be0b309d7c04ab0edc84bee6bba9b6cd94))
* install the Snyk CLI from a hash-pinned lockfile and drop the CodeQL JS leg ([#437](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/437)) ([2ea5312](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2ea531222cd015b9afd4bfc91baab8e1573feee6))

## [10.0.35](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.34...v10.0.35) (2026-11-24)


### Fixes

* **deps:** refresh hashed locks for certifi, filelock and msgpack advisories and cap typer below 0.29 ([#422](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/422)) ([f5ca865](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f5ca86574d4b41984fe58689d8738666ae0d2c69))


### Notes

* add source-linked OpenWiki repository guide ([#394](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/394)) ([8008e8a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8008e8ab0060ab411a1627e1c69c6dcd8fa9f8f6))
* **deps-dev:** bump ruff from 0.17.0 to 0.17.6 ([#421](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/421)) ([9edc33b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9edc33b3fef11b4432bbcdcac100dc39c338f471))
* **deps:** bump actions/create-github-app-token from 3.2.0 to 3.4.0 ([#405](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/405)) ([9e88567](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9e88567654fba110410e350658445fee7d071a95))
* **deps:** bump harden-runner to 2.22.2 and docker/login-action to 4.7.0 ([#424](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/424)) ([db4de5a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/db4de5ac0d7ea2c588959b6d459f1fd23201cd66))
* **deps:** bump ossf/scorecard-action from 2.4.4 to 2.6.0 ([#404](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/404)) ([ce719a3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ce719a3f4c7f4ef1fd0c51740b02109b29bff60d))
* **deps:** bump the codeql-action group across 1 directory with 4 updates ([#403](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/403)) ([4fa3eae](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4fa3eaea595bb20c74cc2e7f6c342404ab722b18))
* **deps:** pin scorecard-action to v2.5.0 while the v2.6.0 image cannot be pulled ([#425](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/425)) ([5d243f3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5d243f366eb61f5dfaee93b9b457248c7f16c5a5))
* **docker:** move the base image to python 3.15-slim-bookworm ([#423](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/423)) ([259c827](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/259c827cc64c72c1e8f52f72a5036df29b6a833a))
* keep OpenWiki update baseline reachable ([#396](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/396)) ([263130c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/263130c4ea1f07497192af79093dc04e74d57774))
* refresh OpenWiki page provenance from master ([#397](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/397)) ([c050a76](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c050a76cbff99ffd9d59547b58e1adea3cf29c4a))

## [10.0.34](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.33...v10.0.34) (2026-10-14)


### Notes

* bump typer, boto3, botocore, semgrep and ruff, locks regenerated with uv ([#391](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/391)) ([444a570](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/444a57056c2d46a1d9115eb58375202d678daa9c))
* **deps:** bump codeql-action, download-artifact, upload-artifact and harden-runner ([#389](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/389)) ([d90bc9b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d90bc9b35bf0e1dee5bcc5d36874910189c695f0))

## [10.0.33](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.32...v10.0.33) (2026-10-07)


### Fixes

* **config:** a profile in a scanned repository's config must stay inside it ([#374](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/374)) ([a9c94b0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a9c94b0b5724f2e913bbec05943f73a103ed0aa4))


### Notes

* check the review record against AppSec Rules Pack 0.7.0 ([#372](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/372)) ([b5bb8a7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b5bb8a7ace4acd31a4fbf05d660b7623dade713a))
* check the review record against AppSec Rules Pack 0.9.0 ([#378](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/378)) ([2cb4e00](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2cb4e00d7acc439a4ed1d113fb4b1d752da88f54))
* **gitpage:** override @parcel/watcher to 2.6.0 to drop braces (GHSA-vfj7-8cjw-p6xm) ([#375](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/375)) ([9d9be75](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9d9be75bc1db9925d8b3b6631f8a8f19dcbcf8ce))

## [10.0.32](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.31...v10.0.32) (2026-10-06)


### Fixes

* **config:** an output_dir in a scanned repository's config must stay inside it ([#368](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/368)) ([de0b860](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/de0b86027a3ba27cc79188e928782c61015bfa59))


### Notes

* **deps-dev:** bump ruff from 0.16.9 to 0.16.10 ([#358](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/358)) ([5726c5c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5726c5c49a7c69723483bf9c60a4ccdef7991e95))
* **deps-dev:** bump source-map-js from 1.2.1 to 1.2.2 in /gitpage ([#363](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/363)) ([c6aad06](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c6aad06b54db98f2d908a3d491e92da6c3514886))
* **deps:** bump cyclonedx-bom from 7.4.0 to 7.5.0 in the build-tools lock ([#369](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/369)) ([ab098e5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ab098e56919ff5b7b9eba44dbe9d6f2089cc0e31))
* open an issue when a rebuilt base image tag would clear findings ([#370](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/370)) ([731e459](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/731e459840fdaf98832c92b0a6fae6812857648d))

## [10.0.31](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.30...v10.0.31) (2026-10-06)


### Fixes

* **container:** pin the rebuilt base image that carries the perl-base and libpcre2 fixes ([#365](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/365)) ([d89371c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d89371cf63888ca5e02a78cb41c32f8ee98076ee))

## [10.0.30](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.29...v10.0.30) (2026-10-06)


### Fixes

* keep text from the scanned repository out of helm flags, workflow commands, and the job summary ([0363345](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/03633454f4b11b50f17dd67a5daa8b417b8e575b))


### Notes

* check the AppSec review record against a verified baseline release ([#361](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/361)) ([6378e88](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6378e881568874fc7e44d6a88a2d82a1f8807dd8))

## [10.0.29](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.28...v10.0.29) (2026-10-02)


### Notes

* every documented bootstrap names its platform, and a guard runs them all ([#355](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/355)) ([6b50aa0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6b50aa0d876f6d80c8f4516dea6fa3beeee2f8b4))

## [10.0.28](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.27...v10.0.28) (2026-10-02)


### Fixes

* **container:** pin the rebuilt base image that carries the openssl fixes ([#350](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/350)) ([3843db5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3843db5cb41ff823830b758ca491c1201085fc5b))


### Notes

* align the action pin, waivers, SECURITY.md and version stamps with 10.0.27 ([#341](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/341)) ([2990ea7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2990ea7f6bef2667e37c6481c93b9863f777f1bf))
* clear the red Security CI/CD run and the PyJWT and urllib3 advisories ([#349](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/349)) ([6af3f7c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6af3f7ccd476e75feb8ea1a05074afd07f9d69a0))
* **deps-dev:** bump ruff from 0.16.8 to 0.16.9 ([#343](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/343)) ([95adb8b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/95adb8bcf53bcabd12bb397dc2d915f515fe4905))
* **deps:** bump the codeql-action group with 4 updates ([#347](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/347)) ([affd594](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/affd5947cac1ac0a225ad9a42ac127892e964cd7))
* refresh the sample reports even when release-please reports no change ([#353](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/353)) ([b2a10eb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b2a10eb1793694a686128e91c8baf7c18bdd1049))

## [10.0.27](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.26...v10.0.27) (2026-09-24)


### Fixes

* **action:** a tripped gate left the outputs and the job summary empty ([#338](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/338)) ([78955bc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/78955bc41876d312cd96cce81ed6fa95cba1f8f5))
* **init:** the waivers stub promised what only --waivers delivers ([#337](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/337)) ([71fe68e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/71fe68e9cda180683547950462212c5aa7127c64))
* **privacy:** an unreadable file put its absolute path into the report ([#336](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/336)) ([8ba8dc3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8ba8dc36b4e9259f055cb8bc39f26f3ae1b44d4a))

## [10.0.26](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.25...v10.0.26) (2026-09-24)


### Fixes

* **cli:** two error messages printed Python's words, not the kit's ([#333](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/333)) ([1f2f76a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1f2f76a6eb3d1e9834580d3b2462bfe14ebec544))
* **reporting:** brackets inside a label let a link past the escaper ([#335](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/335)) ([42d650d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/42d650d2c1ad8ef5857af34cc555ea8eb6553c4c))


### Notes

* verify the image by digest, against its own release identity ([#332](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/332)) ([94559df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94559dfd6372e9f0d62e81bcd19d777b20b8e289))

## [10.0.25](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.24...v10.0.25) (2026-09-23)


### Fixes

* **cicd:** an unreadable workflow ended the run under nine profiles ([#326](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/326)) ([a0c83df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a0c83dfc09e9427122c638c26520249c37b8db7d))
* **ci:** eleven expansions the shell would have run as code ([#281](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/281)) ([6a897ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6a897ad370253bf37483f7e4dc0943f1af3250a7))
* **ci:** the CHANGELOG guard crashed on the tag it was waiting for ([#280](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/280)) ([ffb3b8d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ffb3b8df58a7e027714c98a24ba883c12d2557bb))
* **ci:** the self-check and the landing page still taught the old invocation ([#302](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/302)) ([48e5bee](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/48e5beeaceab7fdc6957fe1763bf8459150df765))
* **cli:** a write refused for its length was reported as a missing directory ([#307](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/307)) ([299ce10](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/299ce10d96cd97494a52c9112b9194d0fb599baa))
* **cli:** an empty --output-dir wrote the reports into the working directory ([#292](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/292)) ([f8d58d2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f8d58d2f3c44215a4529cf35a5e27471e345026d))
* **cli:** six handlers printed the whole OSError, absolute path included ([#308](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/308)) ([d7d936d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d7d936db89ddeebcbd656cf6eca8b63ed3331484))
* **cli:** two more write failures could not name a refused length ([#323](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/323)) ([bbceed8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/bbceed83c6114744fa00991942bf068c7e556916))
* **controls:** four controls stated an absence they had not established ([#288](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/288)) ([410b6a5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/410b6a55bd13ca5cf52ceb243c1e71b1ebd6206e))
* **deps:** the declared python-hcl2 floor was never run, and it does not work ([#301](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/301)) ([b82ea6e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b82ea6e22cccdad520b13ccda456f722fcb45c2f))
* **docs:** six pages that describe a product the code stopped being ([#274](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/274)) ([8c2eafa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8c2eafa5c8f1a4d5f54ecb60c50c6130d1bb753e))
* **docs:** the invocation the docs recommend imports the repository being scanned ([#300](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/300)) ([235f09f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/235f09f82c1cbbc65e8dea8268a7ddb642a014d6))
* **docs:** the rebuild promise named the backend and not the platform ([#320](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/320)) ([9caca03](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9caca033a96b9153e595e8e809c602dfac70068d))
* **evaluators:** the scope clause named a file the evidence did not ([#304](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/304)) ([921e883](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/921e883ae32bcebe168282da96fbaac9491d41b0))
* **governance:** the waiver remediation named files the control never reads ([#329](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/329)) ([9c974f7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c974f70fc304ebdc5abd47067d9c9091a2b77bf))
* **init:** the dry run named the evidence directory, not the files it replaces ([#324](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/324)) ([b95aa31](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b95aa3144f6c9b5b41b2752a61b581e78fbf8bac))
* **init:** the scaffolded workflow ignored the output directory you chose ([#293](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/293)) ([d4336f7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d4336f7ac22184478f7020caec52790c1848850b))
* **init:** the workflow it just wrote said to copy it where it already was ([#284](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/284)) ([06089f9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/06089f9eb957239f5844b8e32e4308db41efe8b4))
* **input:** three operator-supplied documents were read whole before any check ([#303](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/303)) ([5bbfaea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5bbfaeabe48116480e7b53fb1e7f7f09f92bb9e8))
* **loader:** three kit documents were read whole before their size was checked ([#309](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/309)) ([fab6731](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fab6731157373c0d21db309c2bd2c70587036e51))
* **packaging:** the sdist shipped eight test files and none of them could run ([#290](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/290)) ([27bb7df](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/27bb7df08fcb23d2586513981637ebbf5fae811c))
* **profiles:** four shipped profiles began with a byte-order mark ([#291](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/291)) ([c90e40e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c90e40e4f2531c7a4e92f338e57848c58032ed67))
* **release:** a smoke step could disappear without the summary saying so ([#298](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/298)) ([7ce77e4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7ce77e4c142941b368d3d0bf2ca42618d65c8459))
* **release:** the consumer smoke checked exit codes and little else ([#296](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/296)) ([e0456bc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e0456bc2987e9a5e978ac7da84cb9898602a2db1))
* **release:** the consumer smoke could exercise the working tree, not the wheel ([#294](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/294)) ([4601624](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/46016240528f763c8caa268593a3558b7204258c))
* **release:** the SBOM reported six CVEs that belong to its own scaffolding ([#282](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/282)) ([0f7bfca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0f7bfcaa1ab95106a39294ea13637797c6129b22))
* **release:** the smoke that proves the wheel left the cwd on sys.path ([#305](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/305)) ([e48711a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e48711ae17c85b32a292365f160e5fc7b8ce8028))
* **reporting:** an unpaired backtick reopened the markup escape ([#330](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/330)) ([6668dd8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6668dd838d197447815e57874d2c44af99eed0e7))
* **reporting:** raw HTML crossed the Markdown escaper ([#322](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/322)) ([6e961aa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6e961aac8a5377509484ffb1fe569d2017423758))
* **reports:** a directory name closed the code span the report opened around it ([#287](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/287)) ([8556d75](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8556d754adc8fcdc467a467ee185610ccfc906ab))
* **reports:** a scanned repository could put a beacon in the report ([#295](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/295)) ([d838760](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d83876005951a0a1dc1a102ce95fbde545e927e3))
* **reports:** nothing ever read the digest the report carries ([#297](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/297)) ([d56cdde](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d56cddeebe0f17de70b55586dbcd9597175401df))


### Notes

* **action:** the pinning comment described a tag that does not exist ([#325](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/325)) ([6079968](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6079968ddc9afb576b395d25ff7b7e440f0ebf54))
* **ci:** the canary inherited a rationale whose premise is false there ([#279](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/279)) ([81b941a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/81b941a6d7377773e966b948e817e709585021a1))
* **deps-dev:** bump ruff from 0.16.7 to 0.16.8 ([#311](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/311)) ([c52b97f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c52b97f8701eb9bf05b55b5f86bb4b4dae77a024))
* **deps:** bump docker/build-push-action from 7.3.0 to 7.4.0 ([#318](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/318)) ([cae96c2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cae96c29dd24b92f13d4e48489bfd926f207faec))
* **deps:** bump docker/setup-buildx-action from 4.3.0 to 4.4.1 ([#319](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/319)) ([5aeae9a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5aeae9a754232da15839f486992b0ceacc5d485c))
* **deps:** bump docker/setup-qemu-action from 4.3.0 to 4.4.0 ([#317](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/317)) ([cd5eca8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cd5eca81f7edce02412c010e446a3f0cfd2f89c7))
* **deps:** bump the codeql-action group with 4 updates ([#316](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/316)) ([3f3e290](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f3e2905dd2c93ea7c6bb12649652d1e7adf5e42))
* **deps:** regenerate the hashed locks Dependabot could not edit ([#321](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/321)) ([2d02e58](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2d02e58167aeee5c67c342d0d462e95bdf7c7451))
* **package:** run the built wheel on 3.13, and say what the sdist is ([#299](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/299)) ([3a8924b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3a8924bc8ee3e7e9396e19e19f8368ce0ad547a9))
* **package:** the bytecode exclusion had no guard and nothing to exclude ([#328](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/328)) ([e3aadc8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e3aadc89f46c3df97e63435ee36e729afe5ce790))
* **reports:** the reading guide described the contract the kit replaced ([#286](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/286)) ([35ab4b2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/35ab4b25e8dd7d3e17085e6ca73aa54e5fd7462e))
* **reproducibility:** the promise named the epoch and not the other inputs ([#306](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/306)) ([a1f9dce](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a1f9dcee353d01960a5ac9e3154c48a39d40e057))
* two claims about the report contract that the code does not back ([#285](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/285)) ([995c94f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/995c94fedfd32a4a2a1e6907722581e05d067132))

## [10.0.24](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.23...v10.0.24) (2026-09-19)


### Fixes

* **action:** an absolute output-dir made three outputs point at nothing ([#272](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/272)) ([4212421](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4212421bb8884dcaa1e5bba4bf935b270b0a49a5))
* **cli:** four messages that said something other than what the tool does ([#270](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/270)) ([99bbf7a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/99bbf7ad1c67670592980502e83a65cdf54cf7d0))
* **container:** remove a build argument the Dockerfile never read ([#273](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/273)) ([1fdf01b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1fdf01bf4cfd10dd6dfe726705673e4e28c1b662))
* **deps:** two declared floors that promised an environment the CLI dies in ([#276](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/276)) ([3df2e0b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3df2e0b41be128c74afadf26705cc9b2035ebc78))
* **init:** the scaffolded workflow enforced a gate the adopter did not choose ([#277](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/277)) ([0d11da8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0d11da828f033b2ff112602d0f0750b4e48aa289))
* **release:** sign the sample-reports commit through the API ([#268](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/268)) ([ecf0bd7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ecf0bd7a52f04b92385847e9dc2f0527dfba9177))
* **scan-sast:** say what failed when Semgrep never started ([#269](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/269)) ([b867579](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b86757927282cc63a973a8cd05453c4dd6b7d18d))
* **security:** eleven shipped commands ran the repository they were scanning ([#275](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/275)) ([2192bac](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2192bac02a158a68b79b2e6822a26459c456b3c7))

## [10.0.23](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.22...v10.0.23) (2026-09-16)


### Fixes

* **ci:** the one test that talks to GitHub has never run anywhere ([#260](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/260)) ([a68b400](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a68b400224026caf730ead88fa8f59b5594375d6))
* **ci:** the secret-history scan breaks tomorrow, and two gates nothing held in place ([#256](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/256)) ([946111b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/946111b251c11ba92ed537039d307aa224dadc0b))
* **ci:** two checks that produced output nobody ever saw ([#255](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/255)) ([bc1dd3d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/bc1dd3d66b573840759c65d1b2afdd871c1a9d2e))
* **cli:** a deferred format that answered as if it had never been considered ([#264](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/264)) ([9c48ed5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c48ed57a6e6c5840d8e7b48859e6f007b2ed460))
* **evaluate:** nine controls that spoke about evidence they never read ([#254](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/254)) ([f4b5a6e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f4b5a6ec1f245b5d13b302ffe1b255dbc1768d96))
* **findings:** the merge key printed the operator's directory chain ([#262](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/262)) ([3d86e14](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3d86e1424e08fc25bb5d55a795b218270fcb3fab))
* **parsers:** a UTF-16 buildspec hid a hardcoded key, and nothing withdrew ([#265](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/265)) ([d778457](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d77845725fc01dbf6733ec5491171d2154073d43))
* **release:** the commit release-please reads and does not write ([#263](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/263)) ([25c11a7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/25c11a76b3ea9e726bc576d24b6390a86fe2d407))
* **release:** twelve dependency bumps the changelog never mentioned ([#259](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/259)) ([423a55c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/423a55c7efa7d6718a37ad626f8e4108f9efdb87))


### Notes

* **evidence-export:** guidance written for a release line that ended four majors ago ([#266](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/266)) ([1f0b90d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1f0b90d9f45e2aede324ba4cf2163c71c269d591))
* **release:** what the transient release PR costs, and why CI is not gated ([#261](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/261)) ([2ea564b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2ea564b037d5d146bbd53fb08feb1fa69febe004))
* **security:** two settings the API accepts and discards, written down ([#267](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/267)) ([b0d6bfc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b0d6bfc7b83684b0be7bb08613b319f7bcd70ace))

## [10.0.22](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.21...v10.0.22) (2026-09-15)


### Fixes

* **cli:** a stream that is gone made the kit report a defect in itself ([#245](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/245)) ([2670da8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2670da86ed7a55dd51e4f3415f1e17bbe710abea))
* **containers:** a Containerfile was never discovered, and two discovery functions had drifted ([#244](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/244)) ([cdca6c6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdca6c6b489583d95ff424c745b008ad066da08b))
* **containers:** a stage name is not an image, and a cap is not an absence ([#251](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/251)) ([319b0c1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/319b0c12e2b0fdeb792188f67f012036cb30bde7))
* **containers:** one stage called AS build is one stage, not a multi-stage build ([#247](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/247)) ([9c492d4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c492d4e3bed26fdd677c6008e50da1a6693205e))
* **containers:** three Dockerfile controls answered PASS about files they had not read ([#231](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/231)) ([08f14d2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/08f14d21163e440339d7b501b9976442516f2fa2))
* **evaluate:** SEC-DEPREV-011 denied a dependency review it could not read ([#250](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/250)) ([19891ee](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/19891eeff9122cd0f1d648b834c2ea0dade147f8))
* **export-policy:** a control id reached the generated policy as syntax, not as a string ([#230](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/230)) ([20593f3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/20593f3c3e6009924963829bbaa9da3633b86697))
* **limits:** the depth budget counted brackets, and block-style YAML has none ([#242](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/242)) ([7325910](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7325910c1a915d0089ac40381f2fe5a0b7e39e0c))
* **parsers:** one unreadable file ended the whole audit, and the guard that watches for that class was flaky ([#229](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/229)) ([339a50e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/339a50e059b19b0aa8e57a6abdc9ac71b4aaa3f0))
* **reports:** two reports that looked complete and were not ([#248](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/248)) ([af31526](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/af31526a19a849b2a15fa31ecb420d8e338c8015))
* **reports:** the Markdown report could forge its own conclusion, and the batch named the host ([#246](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/246)) ([1c79307](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1c793073634e821580625351d655227b68d0b930))
* **scan-k8s:** a GitHub Actions workflow counted as a scanned Kubernetes manifest ([#243](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/243)) ([e41a9a2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e41a9a2a0c7c25873346d97f46d27d29de8857c9))
* **scan-k8s:** fifteen controls scored 95% over a pod the parser refused ([#249](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/249)) ([7ac92a8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7ac92a803580b88fa73d758377f0f5e7dbc1f45d))
* **tests:** the quadratic guard read the runner's noise as a defect ([#240](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/240)) ([2e64853](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2e64853ee5339f01b9d69dd583c781e7de8d3ef5))
* **waivers:** a waiver that matched no control said nothing at all ([#252](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/252)) ([fa12208](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fa12208b4fd4367eb41932e33e10c3882c0c4585))


### Notes

* **deps:** bump actions/deploy-pages from 5.0.0 to 5.0.1 ([#218](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/218)) ([4c72b8b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4c72b8beda160ba572c4f510ea4d162b970e1af3))
* **deps:** bump docker/setup-qemu-action from 4.2.0 to 4.3.0 ([#217](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/217)) ([0cbd166](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0cbd166ba37e240790195cf8e2664016769b02f2))
* **deps:** bump the codeql-action group with 4 updates ([#239](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/239)) ([9461581](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94615818e1fabc34c36535a3519398150bd73a90))
* **security:** the libpcre2 advisories went from five to six and three files still said five ([#232](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/232)) ([98827f1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/98827f1a8cef75677be914982c75df9ef193f1c1))

## [10.0.21](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.20...v10.0.21) (2026-09-11)


### Fixes

* eighteen defects from a six-phase engineering campaign against v10.0.20 ([#221](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/221)) ([b95e777](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b95e77735139e961d779e26fc2101b1cd901c0ef))
* **parsers:** a CI file in the scanned repository decided how long the scan ran ([#222](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/222)) ([ca45489](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ca4548938e2aca9091bc147602d7faac3de714f6))
* **scanners:** three ways the kit answered about a file it had not read ([#225](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/225)) ([2db0ff4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2db0ff4808f6e6aff0796bae65e236e348151d56))
* **security:** a token in an evidence file decided where the kit connected ([#224](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/224)) ([346718a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/346718aa82adfe95e39ce020337d7c3b3007e5de))
* turn the secret scanner back on, and correct the claims a six-phase campaign found stale ([#223](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/223)) ([191fe03](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/191fe0314b05f0350efbbdb8958866bc4c15afa7))
* two guards that checked a shape instead of the thing they guarded ([#226](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/226)) ([a4cae1c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a4cae1c1d5c3f7ec8e0e6185f357edba81bb2e17))

## [10.0.20](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.19...v10.0.20) (2026-09-09)


### Fixes

* **evaluators:** a CODEOWNERS that assigns ownership to nobody earned a PASS ([632bc1e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/632bc1ea35912902d4b40269fde083e7d48c1b6d))
* **evaluators:** a commented-out CodeQL step earned a security PASS at high confidence ([c3f2db4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c3f2db422f4f1a4b96d31a5091975c1b8383c869))
* **evaluators:** a config file that exists but configures nothing earned a PASS ([db69738](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/db69738e6e19abf144b778eb0cbd05cad1c75b4c))
* **evaluators:** a truncated scan claimed the repository had no webhook receiver ([e9169b1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e9169b1d98833e60342fc0357da7c7da2d75858e))
* five defects a new user hits on the documented path ([4f25472](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4f254721cbdb70418796f6dfcdcf9d11e583f85a))
* **parser:** a merge queue declared in the ordinary way was reported as absent ([37d5cde](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/37d5cdeea0b94a3ff47665be61819d5e4d59726e))

## [10.0.19](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.18...v10.0.19) (2026-09-02)


### Fixes

* **ci:** pin the last three pip installs, and drop a remedy the base-image scan never had ([72ffda1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/72ffda19a960947a7bf1962802643b8975a891de))
* **ci:** take the build machine's paths out of the locks, and pin the two pip installs the last commit missed ([9a32ede](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9a32ede696923237f227f2cda4d91b8e78a01bc5))
* **ci:** watch the hashed locks, pin the CI pip, and say which findings stay open ([352adc3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/352adc35fad77d9d8e5e35f05893c51e68f675b2))
* **container:** ship a runtime image with no package installer and hashed installs ([6964a78](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6964a787bdf5a971f70adb6f29543bea5538a8b8))
* **domain:** a whitespace-only confidence is "none", not "low" ([3b11a84](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3b11a84a3018a2d45f39afcd3612ca8203753f0b))
* **engine:** a plugin that returns a malformed outcome no longer ends the run ([f8de4b8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f8de4b83f9049f02369f1863b439452d93552d0d))
* **evaluators:** the heading title cannot trade characters with the whitespace before it ([8aed407](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8aed40794f2635af9d35b8237b5f0a0e16693100))
* **evaluators:** two regular expressions over target text were quadratic in the whitespace on a line ([c3169ea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c3169eaaa11b6ef730393241cc05589838a374c4))
* **evaluators:** which files a large repository gets scanned was decided by the filesystem ([e18534e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e18534eb003c2042091e626527d49149ca1add43))
* ignore the parallel coverage data files, which carry the machine name ([040556b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/040556b1fa89bf37a1af05333a21fa8509d1237a))
* **scanners:** order the remaining filesystem walks, and hold the invariant with a guard ([00ebdf5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/00ebdf5d16d1ee7a86d693185036b19daa93e17e))


### Improvements

* name the poetry.lock literal, flatten two nested conditionals, split composite assertions ([45900a4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/45900a4db72c6144bdeefb1273008f8ba8448a53))


### Notes

* declare the Python 3.13 support the suite now proves ([482d2aa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/482d2aa67cb65925418a9bae185eed858dea9455))
* **deps:** bump devops-actions/actionlint from 0.1.12 to 0.1.13 ([#205](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/205)) ([5bd929c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5bd929cb404297971e2b4a5e08aeb7453942cec4))
* **deps:** bump docker/setup-buildx-action from 4.2.0 to 4.3.0 ([#204](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/204)) ([3e2cf03](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3e2cf039e890dbd77328bbc57969592fb12b7bf8))
* **deps:** bump step-security/harden-runner from 2.21.0 to 2.21.1 ([#208](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/208)) ([efec278](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/efec2786b64239315c89a1e3ec12c7cf810aee5f))
* **deps:** bump the codeql-action group across 1 directory with 4 updates ([#207](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/207)) ([918144e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/918144e8b20f161c31684609ae9d84ba5f742262))
* **deps:** group the codeql-action bumps and let click 8.5 in ([3d01816](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3d018162e9593e42e677f1acb79af1a6d0aa9464))
* **deps:** take the two lock bumps by regenerating, because Dependabot cannot edit these files ([e8cf163](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e8cf1639a72db354fa595edc07aa14cf25ee0481))
* describe the real release flow, map the 41 controls the framework tables missed, state the Scorecard posture ([2aff2b2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2aff2b2da1977676350776f6a165cd7bc65e0b5f))
* **quality:** run the suite on Windows and Python 3.13, and validate Rego against a real OPA ([6ce002a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6ce002aead55ddbaeee10171905ea85c93d5bf68))
* **release:** close the transient major-bump PR, file fixes under Fixes, install the bumped tree by hash ([e7bbd7a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e7bbd7a03b16f6939a00e29abbd433515bd4afee))

## [10.0.18](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.17...v10.0.18) (2026-08-26)


### Improvements

* **batch:** a failed write is reported as a write, not as unreadable input ([c5dafd9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c5dafd9fd62801f2b0b3b252d39774c8f9198139))
* **batch:** a profile reference must not decide where reports land ([a7f58d6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a7f58d6458f2b2966543210a2d04c7c0cb3f9586))
* **batch:** the batch report admits which repositories it could not evaluate ([8e781b0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8e781b0598cdfac24e81263c3084deea7c4c032b))
* **cli:** closing stdout is not a kit defect ([9bacab7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9bacab7a7b155529e1817ee7e1b4dbcf75e12d54))
* **cli:** naming two targets is refused instead of one being dropped ([2ad629c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2ad629c811e611d680187581451e2a6b00f22648))
* **engine:** a third-party evaluator that raises no longer ends the run ([09e77b9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/09e77b908dde8ef3e3f5ed3661d9709553e3b27e))
* **findings:** a SARIF run is credited to the scanner it names ([91f8848](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/91f88482a0f30b6e9e5a8afe0140f18b6bde5889))
* **findings:** one advisory against three packages is three findings ([324f100](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/324f1004b96c7a6084883ce240deb6f893ab47f2))
* **findings:** one file written five ways is one finding ([a3b5ef1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a3b5ef1ca282c21924205ee55ad4110bfad7b49d))
* **findings:** the artifact stops repeating the operator's directory chain ([584653f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/584653f6a5b61cb8e808af6f1056eaf32304cf63))
* **iac:** the optional hcl2 import type-checks on every version the floor allows ([5de9a49](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5de9a4988b2443cd16aff988683bad24bdcd8574))
* **init:** the generator label is the version of the code that ran ([502731b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/502731b9f8b4f41b89371cef638611352131c2e2))
* **plugins:** a plugin that lost an ID to a plugin is told that, not "built-in" ([a9bcb60](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a9bcb602c761906a0a7c162db50440242e746b8c))
* **release:** stop dropping the oldest commit from every release's notes ([0aae5cf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0aae5cf9796572221db6a9497ce6df95400b042b))
* **reporting:** a repository cannot write control bytes into its own report ([babafaf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/babafaf59c3f280e4e6b034ebcd4af5b162f5bf8))
* **reporting:** a space in the path no longer defeats the redaction ([be1a4da](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/be1a4dabb493e85e1577fdf2a5b88c8822ca5e20))
* **reporting:** every artifact of one run reports the same confidence ([a7c52e5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a7c52e5dff0b964d1cd748828eb88c37f5678396))
* **reporting:** the path redaction reads both separator styles ([9c8e2c2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c8e2c262594e9769b3e8eb409dac9d86cc38299))
* **review:** close what the adversarial pass over this release found ([81c3c53](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/81c3c53062fbd514c102b3bcc827b10ff6676d7e))
* **scanners:** --timeout bounds the scan instead of being discarded ([b83601f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b83601f156bf684471a4f30eef0f7bd985529c95))


### Notes

* **release:** regenerate the sample reports on the release branch ([878813e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/878813ee5941783915e3aee70b245eb61e077c7a))
* **samples:** the README describes the redaction the samples actually carry ([5979c13](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5979c13b4d515bbd50795c08a59b8d022afbcb1b))

## [10.0.17](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.16...v10.0.17) (2026-08-24)


### Notes

* **deps:** bump codeql-action to v4.37.7 and harden-runner to v2.21.0 ([e644ad4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e644ad48335b876ad76caa6604c0ac7607b0dad4))
* **deps:** carry the action bumps into the templates, example and docs ([1a9bd12](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1a9bd12cf5ed1852bd5b34be3ea57b87ff11dbee))

## [10.0.16](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.15...v10.0.16) (2026-08-24)


### Improvements

* **cli:** the audited repository must not quietly steer the operator ([c30d7e7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c30d7e762f3092a1db1c228b1d29c8aad93da6b9))
* **collectors:** a repository slug must not be able to steer the API path ([cdb0913](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdb0913a1082b478cd84c8361e97907e504cd95d))
* **evaluators:** a control must not claim knowledge it does not have ([4db8d04](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4db8d0436770a704f032da2ce2d0faa382803515))
* **evaluators:** breaking a file must not earn a control a pass ([#185](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/185)) ([14a70eb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/14a70eb0bcff0c48c44f028473c12736edc3d927))
* **evaluators:** sweep the comment-decides-the-verdict class instead of listing its sites ([#183](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/183)) ([576dc85](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/576dc8539f0c6642112539bbb8fc26d70505ec28))
* **findings:** a result naming three files must not be published as naming one ([b44134c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b44134c07bda7ed252154604f93ac216a302987a))
* **iac:** where a repository is checked out is not a property of its contents ([c5da22c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c5da22c736f611aa147c96027a91aeb80e68e4f7))
* **infrastructure:** recognise a wide encoding that carries no byte order mark ([9967651](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9967651d9bd9bf505ed7d5c69eae9c42d007571a))
* **loader:** a missing profile must not be reported with the host path ([3f72a62](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f72a629291d16dc1e69e3e5da522e0d98ca6fea))
* **pages:** keep the local-only preview out of the published site ([98d0b07](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/98d0b0784b7b123764d7667ebd5163ffbb842b75))
* **scripts:** the consumer smoke venv must not inherit the repository path ([3c54249](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3c54249801f23fbc6174233d39ff6e46c431b397))
* **scripts:** withdraw the --venv-dir override from the consumer smoke run ([a526178](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a52617853428ac11be57671ae6506a28bc996a87))
* **supply-chain:** the SBOM and the image describe the release, not the runner ([3c735de](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3c735de3a433192a50b72293673cd59d9fe06083))
* the X-ray's remaining items, and a bug I introduced fixing one of them ([#187](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/187)) ([d62b924](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d62b924ac39747b59172289e675bb631fb8ecbaa))
* **workflows:** a composite action is executed too, and one unreadable file is not the end of the run ([aefe325](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/aefe3254fca5748b9d922bd3a9f00bde18e4ea98))


### Notes

* correct what the documentation claims, and lock each claim to the code ([5ce7026](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5ce7026ac53d47ddc8c0b060660ff8c76cb6b649))

## [10.0.15](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.14...v10.0.15) (2026-08-14)


### Improvements

* **gitlab:** GL-PIPE-011 now validates against the schema the kit has always shipped ([#181](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/181)) ([f70c8fb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f70c8fbb736fd4e412c5af8ffcf75768fbf20888))

## [10.0.14](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.13...v10.0.14) (2026-08-14)


### Improvements

* **evaluators:** controls and readers that claimed more than they established ([c3919e8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c3919e866b61170adf6a3243d34e196b735b1140))
* **evidence:** the exit-3 class, third round, and a verification step that verified nothing ([#179](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/179)) ([9457942](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/945794241235a23491f5ce876e396949aeae884a))
* **gitlab:** a control that said "no evidence" about a file it had just read ([#180](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/180)) ([15c6e6c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/15c6e6c22eb054cef1c22f3553ada7c3fbe27fb6))
* three defects the kit inflicted on its own adopters ([#175](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/175)) ([a5bfbcb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a5bfbcbf130f136ecaab6fffad0fbd4ea3dc5d2a))
* **workflows:** the last two controls that judged a comment instead of a step ([#178](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/178)) ([46a0917](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/46a0917315ae5e0fa49fa70fe5e8b3f5fabd41b9))
* **workflows:** the release detector I just rewrote could miss the release ([#176](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/176)) ([c53dd09](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c53dd097adad376b9c6393e1b6037bba8c899cb7))
* **workflows:** two controls granted a PASS for security that existed only in a comment ([#177](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/177)) ([f7d505d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f7d505d36ebbe46f629f9f26db118e85d468f5c2))

## [10.0.13](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.12...v10.0.13) (2026-08-12)


### Improvements

* **evaluators:** unreadable GitHub evidence asked the gate to assert a failure it never established ([09e6297](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/09e62970b309ce6a8c4fb5a3904857ed0b5295c8))

## [10.0.12](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.11...v10.0.12) (2026-08-12)


### Improvements

* clear the 33 Sonar findings the coverage push introduced ([e17c7b2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e17c7b29f8390d8fe44e9f36b6b1c0925189494f))
* **evaluators:** one digest gate behind the four attestation controls ([75bcd39](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/75bcd395d9c57c6cc934e7b82cf75a3147704eb0))
* **evaluators:** stop SAST-SEMGREP-064 reading an uncountable tally as a clean scan ([ef364c9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ef364c92a2786b94af3fee68ce6711d7532f8b0f))

## [10.0.11](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.10...v10.0.11) (2026-08-11)


### Improvements

* **iac:** an explicit encrypted=false was reported as encryption never configured ([61424d7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/61424d736f68ef28450028716a252e5b692f4d40))

## [10.0.10](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.9...v10.0.10) (2026-08-10)


### Improvements

* **aws:** report a buildspec once per finding, not once per risky variable ([cec6c70](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cec6c7019a299a23222e1fe536d3a1e2b27374ab))

## [10.0.9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.8...v10.0.9) (2026-08-10)


### Improvements

* **ci:** harden the workflows the kit's own scanner flags, and run it in CI ([f2bf0cd](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f2bf0cd09cf8feea2daaa1866c3ae5959dce8f7c))
* **docs:** stop the new waivers table shadowing the quick-reference rows ([1097841](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/109784156a280a208615f69839f29cc832c76490))
* **quality:** clear the Sonar findings that were real, keep the ones that were not ([c30a46f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c30a46f7068b1ddb22ec76c7d2e1f6f9d8b31983))
* **quality:** split the densest functions, make asserts name their failure ([fa84240](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fa84240aa99df61b4bbd1837166f97540912485f))
* **recommend:** drop the release-hardening fallback that cannot run ([04e6f1d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/04e6f1db0ed8f1eea1526ba1055fdcdfdb21cbb8))


### Notes

* **deps:** bump actions/checkout from 6.0.3 to 6.1.0 ([#160](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/160)) ([24e725c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/24e725cac5f10b13e2c7c1d312611679a243a4c7))
* **deps:** bump ossf/scorecard-action from 2.4.3 to 2.4.4 ([#161](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/161)) ([3938e97](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3938e97554f31ef99bc0fda819b69d7defcdf528))
* **deps:** bump pypa/gh-action-pypi-publish from 1.14.1 to 1.14.2 ([#159](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/159)) ([4138362](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4138362036ae6e226b74938697b2dc686c076275))
* **deps:** bump step-security/harden-runner from 2.20.0 to 2.20.1 ([#162](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/162)) ([33b1f09](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/33b1f09c9637238928a79d7dd715cc2cf2b38365))
* stop two version examples from claiming to be current ([9f914ea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9f914ea88157d374ef2de96eadbe4b5c21c25961))
* **waivers:** record why a gate fails and a document warns ([dff217b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dff217b8dcfcf408e52642dcd0b19dec33723156))

## [10.0.8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.7...v10.0.8) (2026-08-07)


### Improvements

* **ci:** allow api.deps.dev so dependency review can run when a PR adds dependencies ([3eef5b3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3eef5b35cc016033af0ec51f5280cbd141386b8d))
* **ci:** record the mcp advisories as a reasoned exception, not a silenced one ([497f6b7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/497f6b78e98d3b8331742a982c4a68f31f89be49))
* **init:** read stack labels from profile_hints instead of a second copy ([209813d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/209813d44f475aef92115e83a40da2fd6a2a5a3c))
* **reports:** map the two ControlStatus members that reached adopters as unmapped ([7d3172d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7d3172d784d2c410515603653a9ec6b781bfbce9))


### Notes

* **waivers:** name expires_at as canonical and expires_on as the accepted legacy spelling ([8aab34f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8aab34f42878e60fa5bb3e476b2849dc8a605755))

## [10.0.7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.6...v10.0.7) (2026-08-07)


### Improvements

* **cli:** make exit 3 mean a defect in the kit, and stop guessing which reads are guarded ([b8e688d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b8e688d47cc3280be0cefbed780e2fa4f95d7b07))
* **cli:** redact the home directory at the output boundary, not command by command ([30c05d1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/30c05d189227f59a5841bbdea969ec46ef21b143))
* **cli:** stop Rich deleting the part of a message the adopter has to act on ([336e3a4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/336e3a4220f8457c1f5f35378605f17b3e2fed09))
* close the 26 findings left from the pre-publish clean-room ([bdbd900](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/bdbd9007856f870a125dd28f8d8feacf88f73b86))
* **export:** stop a passing repository becoming a page of code-scanning alerts ([6658a60](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6658a60ed032f55597438a9b20b04a1816b5bdf3))
* **input:** apply the depth budget to every reader, not the two it reached first ([1f59d5d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1f59d5dcdae32a36a9b724f8f46d0a23635c5f65))
* **packaging:** ship the workflow templates, so the documented quickstart works ([cc17b08](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cc17b088694c2c1de951838944f06d92b28499d6))
* **reporting:** stop a held file handle failing the run, and a failed batch reporting PASSED ([e54fb9f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e54fb9fd2a3d872a8a75cd523cd478b459941fc2))
* **reporting:** stop advising deletion of evidence the kit wrote, and lose no report to a race ([4c1be41](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4c1be419e2c815b2666bb5663a0d94814bc9d1b6))
* **sca:** stop asserting "no KEV" over a SARIF that carries no KEV data ([f4684ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f4684ad08ed83441fc6dd9cbfe348a77c9bc5a94))
* **waivers:** honour expires_on on the surface the documentation sends people to ([84bd38e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/84bd38efa1bf13fb76008dda9df5bc70b6e647a7))

## [10.0.6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.5...v10.0.6) (2026-08-06)


### Improvements

* **cli:** keep machine output machine-readable and fail closed on unusable inputs ([0cf15ca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0cf15ca56be2b6d580b809b64f08ae70aa9b7858))
* **cli:** make an empty enum value fail closed instead of disabling the feature ([dede348](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dede348221694c1db8f56936c324981f06bb0790))
* **drift:** read reports/2.0 so the diff-reports regression gate can fire ([f41f3b6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f41f3b6393768f7d9551b3c7d79a1a33880c4290))
* **findings:** attribute SARIF drops honestly and stop waivers applying by accident ([ede288a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ede288aeb3a47dd478dc3fe5d965fc778d531b3c))
* **gitpage:** correct the counts and the contract claim the landing page states ([e49211d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e49211deb66171c19a484f812a307fd4b8a9b065))
* **input:** make every hostile document a usage error, and stop swallowing write failures ([1eb13ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1eb13ad187d1e60ece6ddf6604a4bd5fdb9b29a7))
* **input:** refuse an over-nested document by an explicit budget, not by stack exhaustion ([6c6c542](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6c6c5427976b15c6060155a003c5f326a803615c))
* **messages:** tell adopters something true and actionable when a scan cannot run ([3a81329](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3a813297a4955aa114bee5111a241b2b6412428b))
* **reporting:** stop shareable artifacts from leaking paths or corrupting tables ([3f43873](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f438739345eb0e8a31ae640475c5c943ad7cc17))


### Notes

* complete the repository layout and say what must never be committed ([14e6d9f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/14e6d9fd6899ee64e05810f58169c35514595ef3))
* **readme:** give assurance grading its own section and state the status ([75e2fcc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/75e2fcc8dd76ef037c04bd808f272e95f6c67d2f))
* regenerate the shipped sample reports, and add the guard that should have caught them ([0187fe5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0187fe5822351c02a1e9cf58fd44a16a535be7db))

## [10.0.5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.4...v10.0.5) (2026-08-05)


### Improvements

* **templates:** refresh the action pins adopters copy and label every one ([3665bd5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3665bd5ed3084f29607eeeb2eeb911e3b3067c63))


### Notes

* **deps:** consolidate the codeql-action and login-action bumps ([33024e6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/33024e6fb45d743238c0aeda2195a93a7df84430))

## [10.0.4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.3...v10.0.4) (2026-07-31)


### Improvements

* **docs:** SHA-pin the documented codeql-action reference and guard the class ([eae8db7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/eae8db77bff1ee2967884f7ccf411b55e2b17744))

## [10.0.3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.2...v10.0.3) (2026-07-30)


### Improvements

* **ci:** unbreak the test suite and the SAST gate — pinned clock in tests, SHA-pinned starter templates ([b270893](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b270893974f6c6964351328c0eb226a87e3af7ec))
* **packaging:** ship py.typed and stop the documented Action references going stale ([11aec53](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/11aec538d1c47823a6421eb55d1ea0ff410209e5))


### Notes

* **deps-dev:** bump ruff to 0.16.0 and apply its formatter output ([e34b224](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e34b224993fb6a39642f7fbb725360a4220c1ee9))
* **deps:** bump codeql-action to v4.37.1, setup-node to v6.5.0, pypi-publish to v1.14.1 ([6a8bfa0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6a8bfa03b67e18d87596d49b9e964a77eba743a4))
* **deps:** bump docker/setup-buildx-action from 4.1.0 to 4.2.0 ([#125](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/125)) ([0e06d85](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0e06d85d98cfeac87d6dc15604cb8fd432262231))
* **deps:** bump step-security/harden-runner from 2.19.4 to 2.20.0 (all pins) ([5e7c5d3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5e7c5d3ac97a923151c871939fcda169cae1f97e))
* **gitpage:** bump tailwindcss and the tailwind CLI to 4.3.3 and rebuild the served assets ([2fc8bcd](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2fc8bcdeb965546692d6cff3a91a081cbd4fee83))

## [10.0.2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.1...v10.0.2) (2026-07-13)


### Improvements

* exit-code, determinism and privacy hardening from second extreme end-user raio-x (v10.0.2) ([44b9421](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/44b9421417c8ac92f1c26853b465cfa1397b326e))


### Notes

* align living docs with real v10.0.1 behavior (docs-vs-reality audit) ([1ea37ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1ea37ad4092780560815374e863f5533c446b1ae))
* **deps:** bump docker/build-push-action from 7.2.0 to 7.3.0 ([#116](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/116)) ([709f601](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/709f601ac61af0efbdaf7e2f7942b006afe32246))
* **deps:** bump docker/login-action from 4.2.0 to 4.4.0 ([#120](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/120)) ([9ba4db1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9ba4db15c47cc9974aea8f6f195f4615202e9d16))
* **deps:** bump docker/setup-qemu-action from 4.1.0 to 4.2.0 ([#117](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/117)) ([186904d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/186904da9ce7f5bb0d887f2330f6c2ab927b1c09))
* **deps:** bump github/codeql-action from 4.36.2 to 4.36.3 (all sub-actions) ([feaaf1b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/feaaf1b0375ded41293c8440bf5c76cd7f5b97f4))
* **deps:** bump github/codeql-action from 4.36.3 to 4.37.0 (all sub-actions) ([4c85a4d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4c85a4d075b5a22bcefa046cf6f96123ed2faa78))

## [10.0.1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v10.0.0...v10.0.1) (2026-07-09)


### Improvements

* privacy, contract-honesty and UX hardening from extreme end-user raio-x (v10.0.1) ([fdc692b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fdc692b8d06f26f5eff74b8e3b5705b21b18accf))

## [10.0.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v9.0.3...v10.0.0) (2026-07-03)


### ⚠ BREAKING CHANGES

* the `cra-eu-ready-2-1` profile alias is removed (use `cra-eu-conformance-evidence-1`); the legacy evaluation-report v1/v2/v3 schema files no longer ship in the wheel or the reports/schema mirror; the `migrate-1.0-to-2.0.py` helper script is removed; `export-evidence` no longer accepts pre-2.0 report shapes (reports/2.0 fields are required). This release also introduces the normalized finding surface (ADR-030): the `correlate-findings` command, the findings/1.0 artifact contract, and the opt-in `evaluate --with-findings-summary` embed.

### Highlights

* **cli:** correlate-findings command — first user-visible finding surface (ADR-030 A-S6) ([2de2e58](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2de2e587f1d2d9a1325df64de859727480e5b59f))
* **findings:** cross-scanner correlation engine (ADR-030 A-S4) ([e638f0c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e638f0cd88d8be4af6935f2d59383e942a6b9aff))
* **findings:** domain finding model + kit-evidence normalizers (ADR-030 A-S2) ([dde11f0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dde11f069896f2f0aedad91464d898dfd182f2a4))
* **findings:** external-SARIF normalizers (ADR-030 A-S3) ([c577599](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c577599503ec75716bc6a8f4ad406b45174c25eb))
* **findings:** findings/1.0 contract + artifact assembler (ADR-030 A-S5) ([9da8a3d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9da8a3df47e43b4f94b784628f5edf5ff69d3af8))
* **findings:** waiver linkage, offline enrichment, SARIF export, evaluate embed (ADR-030 A-S6b/S7/S8/S9) ([5025455](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/50254559ce8057879786710bdf15cc241fc99c95))
* v10.0.0 breaking cleanups — CRA alias removal, legacy schema deletion, export-evidence pure reports/2.0 (ADR-029/ADR-030 Track B) ([471f959](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/471f959eabbcea57284e5d01079b9eb1db6f66f4))


### Notes

* findings-correlation guide, v10.0.0 migration guide, 23-command surface (ADR-030 A-S10) ([b91d052](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b91d052451441315a4f460987eee370efdee8523))

## [9.0.3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v9.0.2...v9.0.3) (2026-07-02)


### Improvements

* **catalog:** retitle SAST-OSV-068 — the kit ingests OSV verdicts, it is not reachability-aware ([becb213](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/becb2130a08b74b7a42267bec027f611196f08ab))
* **clock:** honor SOURCE_DATE_EPOCH for every outcome-affecting clock read; freeze the suite clock ([431c29b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/431c29b2096592f167f34a20564f53a877a35c7e))
* **export-evidence:** build Gemara state maps from pairs to clear a Snyk Code false positive ([91f4e5c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/91f4e5cac34e133935ee4f6e876d0588a3a44f01))
* **reports:** formalize SELF_ATTESTED in the published reports/2.0 schema (9.0.3) ([eec4930](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/eec4930a4ab8f00687b44b7634461481234bdb21))


### Notes

* **adr:** ADR-030 amendment re-grounding the v10.0.0 surface; flip ADR-021 to accepted ([513a74c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/513a74c7e9f3306c005d569aa24b113d9158088e))
* **deps:** bump actions/setup-python from 6.2.0 to 6.3.0 ([#107](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/107)) ([b9a0234](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b9a0234fd8a4f46cf546104e4a9347b73afac054))
* **security:** make Snyk Code + Snyk Open Source advisory (continue-on-error) ([4e3055c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4e3055c897e03698eb22b8e900813bf7d90096bd))
* **security:** suppress reviewed Snyk Code false positive via .snyk; keep the gate strict ([47c5cf0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/47c5cf0164d939348dd9a507cc3869e691539fba))

## [9.0.2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v9.0.1...v9.0.2) (2026-06-29)


### Improvements

* v9.0.2 hotfix — 12 raio-x defects (crashes, exit-3, path leaks, dishonest gates, silent waivers) ([8fb353a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8fb353a446002f7853cdda90391403046954f678))


### Notes

* **readme:** use canonical CRA profile id in the profiles table ([8355aa2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8355aa293825eace8646ccf6969dfb9b677ba745))
* reflect reports/2.0 as the only contract (ADR-043) across current docs ([2fac8d3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2fac8d342d0ecbcc83993dabb06ca92ed926c559))

## [9.0.1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v9.0.0...v9.0.1) (2026-06-22)


### Improvements

* **cli:** fail-closed on blank report contract + sanitize errors + honest init (9.0.1) ([8554cf3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8554cf3c28f970687a0dd35758572e89b8377e0a))

## [9.0.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v8.1.0...v9.0.0) (2026-06-22)


### ⚠ BREAKING CHANGES

* **reports:** the legacy report contracts reports/0.1, reports/0.2, reports/0.3, and reports/1.0 are removed. `--report-json-contract` (and the oss-policy-kit.yaml report_json_contract key) accept only `2.0`; pinning a removed contract now exits 2 with guidance instead of falling back. Consumers that parsed the legacy JSON shape must move to reports/2.0 (controls/id/state under `controls`, profile under `profile`). See docs/v9.0.0-migration-guide.md. Ships in v9.0.0.
* **profiles:** the profile id `cra-eu-ready-2-1` is renamed to `cra-eu-conformance-evidence-1`. The old id still resolves as a deprecated alias (with a warning) through the v9.x line and is removed in v10.0.0; update your `--profile` / config references. Ships in v9.0.0.
* **profiles:** the `cra-eu-ready-2-1` profile now requires additional obligation-evidence controls to pass; a repository that passed the previous readiness bundle may resolve to manual-review-required for the new controls until the corresponding evidence (VDP, SBOM, retention policy, audit streaming, provenance verification) is present. Recommended `--fail-on degraded` for this advisory profile. Ships in v9.0.0.

### Highlights

* **profiles:** rename cra-eu-ready-2-1 to cra-eu-conformance-evidence-1 + deprecated alias (ADR-029, v9.0.0 Track B slice 2) ([97ddd37](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/97ddd37f13fd0701561d98d8b93d0b44b1411340))
* **profiles:** tighten cra-eu-ready-2-1 to CRA conformance-evidence (ADR-029, v9.0.0 Track B slice 1) ([b1ae1f8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b1ae1f873a41ebe09c00ce5872389dd0190016c8))
* **reports:** remove legacy pre-2.0 report contracts; reports/2.0 is the only contract (ADR-043, v9.0.0 Track A) ([ddc6f43](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ddc6f4336b744ad3856b34c6fa3340c91802ca08))


### Notes

* **adr:** ratify the v9-&gt;v10 breaking sequence (ADR-029, ADR-043, ADR-030) ([07418e3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/07418e322f65df36389c04bf4efea2f390bd7ee3))
* **cra:** finish ADR-029 rename ripple + document conformance-evidence sequencing (v9.0.0 Track B slice 3) ([898b3d0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/898b3d0712f6e9847d1d0c1fc95173ccdc26bc4e))

## [8.1.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v8.0.0...v8.1.0) (2026-06-19)


### Highlights

* **action:** emit a GitHub Actions job summary + per-finding annotations ([6a99765](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6a99765928b72464f5ed986771374ffd9e04bb0f))
* **cli:** add diff-catalogs subcommand for control/profile delta (T1.4) ([93f4661](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/93f466161fbb29c754448b8b7266e444a22d2420))
* **cli:** add ingest-scorecard to corroborate controls from a Scorecard result (T2.3) ([2d2f892](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2d2f8926371000061d5c2b39eccb1586bc0b2768))
* **cli:** emit-insights --merge — idempotent Security Insights fragment ([1df1ba4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1df1ba4ab93139186e60b7ec4080d1b16f53d30c))
* **controls:** add CRA-ART13-SUPPORT-003 security-update support-period signal (T2.4) ([c78ccb8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c78ccb8a24ab3caf0c0d132a825b63d887732da3))
* **controls:** add OSPS-DO-07 build-instructions signal (GOV-BUILD-072) ([a74b346](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a74b34615a24710699d7a41057349b4ff9996c34))
* **export:** add Gemara Layer 5 Evaluation Log export format (T2.1, ADR-042) ([83fc924](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/83fc92480d46bedfe3fca6103cef3e197d2ccde1))
* **export:** enrich OSCAL assessment-results export with assurance grade, repo subject + assessment-log (T2.2) ([325ebca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/325ebcabf3a8185fb37fada9dbb4335ca4d3f29a))

## [8.0.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v7.3.0...v8.0.0) (2026-06-18)


### ⚠ BREAKING CHANGES

* **controls:** evaluate/evaluate-many now default to the applicability engine and ATTESTED resolution ON. Controls for technology a repo does not use resolve to NOT_APPLICABLE by default (Terraform/Bicep that were UNKNOWN; GitLab/Azure/AWS pipeline-presence that were FAIL); verified build-provenance passes surface as ATTESTED. Opt out for one deprecation cycle with --no-applicability-engine / --no-enable-attested. No PASS is migrated and no FAIL is relaxed. The programmatic run_evaluation() default is unchanged (off) for backward compatibility. reports/2.0 already enumerates all five states, so no contract bump.

### Highlights

* **controls:** applicability engine + ATTESTED on by default (v8.0.0, ADR-041) ([1203df3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/1203df3a8a69eaaf7eadbe1f6eb51491ef6802d5))
* **controls:** declare applicability preconditions for IaC and platform-CI families ([9695fe7](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9695fe70505c15501fbcb5e9199eadcf12c817f0))

## [7.3.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v7.2.0...v7.3.0) (2026-06-17)


### Highlights

* **collector:** auto-collect immutable-release + org Actions-policy evidence ([8dd4bed](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8dd4bed74230922028d44fbd15f964889b2323ab))
* **controls:** add immutable-release + org Actions-policy evidence signals (ADR-038) ([4755817](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4755817c772ce392039b2297565a754ecf0f328e))
* **controls:** complete OWASP Agentic ASI + CISA Secure-by-Design signals (ADR-039, ADR-040) ([e9b501b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e9b501b35fb69f47b4f0b2b6eb049b10e06aa893))
* **controls:** opt-in ATTESTED for the verified release attestation (GH-IMMUTREL-070) ([6efc463](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6efc46362148e9381a96f1175a46928f746deba9))


### Notes

* sync README counts, CLI flags, and action pins with current state ([cdf8f7e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/cdf8f7e9efb1753c8dd0b8be216cff75f70810bd))

## [7.2.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v7.1.0...v7.2.0) (2026-06-09)


### Highlights

* **cli:** add osps-coverage command for advisory OSPS coverage (ADR-037) ([56528d8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/56528d8b85a46c56749d288fe9f0952e8c6d3b52))
* **frameworks:** generated OSPS Baseline v2026.02.19 coverage map (ADR-037) ([43cb8c0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/43cb8c046bbed04afb3c2c17f1b802f29fc85ff4))


### Notes

* **deps:** bump actions/checkout from 6.0.2 to 6.0.3 ([#84](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/84)) ([d9f435c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d9f435ca476a6bad15059d8e1416e193ae865d85))
* **deps:** bump github/codeql-action from 4.36.0 to 4.36.2 ([#85](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/85)) ([8f92752](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8f927521f025cd8e03768c634a8dd930ce35483f))
* **security:** upgrade pip to &gt;=26.1.2 in pip-audit job (PYSEC-2026-196) ([fdd1697](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fdd16974bc479d1e23444278a80497d4535c702b))

## [7.1.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v7.0.1...v7.1.0) (2026-06-09)


### Highlights

* **engine:** opt-in applicability engine for declared control preconditions (ADR-028 PR2) ([3f76886](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3f7688666375ac4556f00a8f032f8f548dbcb808))
* **governance:** emit ATTESTED for verified provenance, opt-in (ADR-028 PR3) ([78e515d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/78e515d2d6113519b4ddb2f350a09ecf816f443d))
* **reports:** add ATTESTED control state (ADR-028 PR1) ([22fc6f4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/22fc6f4c7ffa37625fbb967138339c06a971d594))


### Improvements

* **cli:** clean exit-2 errors for bad export-evidence reports and invalid diff-reports/collect-evidence options ([a90ef44](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a90ef4483bdd0f091fae918ddb8157eaa2491ca2))


### Notes

* **readme:** bump GitHub Action usage example to [@v7](https://github.com/v7).0.1 ([f33a8d5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f33a8d5cd5f1a5bb20de2beef6d56ce302c90b16))
* **readme:** bump GitHub Action usage example to [@v7](https://github.com/v7).0.1 ([49aae81](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/49aae81cc71137b2df4ffd2495eaf2498dbaeb6c))
* **v8:** add v8 migration guide + control-impact analysis script (ADR-028 PR4) ([e0234bc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e0234bc13ab0c2d39c8c7b6e8158d22a5c7f3272))

## [7.0.1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v7.0.0...v7.0.1) (2026-06-02)


### Improvements

* **cli:** clean error handling for export-policy/export-evidence invalid input ([3b5af9c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3b5af9c37cdb69b27fe98b01158aa3a343526ea2))
* **cli:** clean error handling for export-policy/export-evidence invalid input ([9a3f46c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9a3f46cc716b7f7085ac63ea9f33cd926527f5ab))


### Notes

* correct post-v7.0.0 drift (CLI count 19, reports/2.0 default label, action [@v7](https://github.com/v7).0.0) ([154d3aa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/154d3aa3f48c5050c13f9fa7b20431d1b0168175))
* correct post-v7.0.0 drift (CLI count, reports/2.0 default, action pin) ([8443a55](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/8443a55836f6e6a5b5f671fb8da757ffc3900461))
* **deps:** bump docker/setup-qemu-action from 4.0.0 to 4.1.0 ([c5afb6a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/c5afb6a688c05987d3b539268d8d6c7affdd339c))
* **deps:** bump docker/setup-qemu-action from 4.0.0 to 4.1.0 ([799d053](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/799d053e25fdafac354b93e3d90da7406b17b4f1))

## [7.0.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.7.0...v7.0.0) (2026-06-02)


### ⚠ BREAKING CHANGES

* **reports:** unpinned consumers of evaluation-report.json now receive reports/2.0 (five-state PASS/FAIL/UNKNOWN/NOT_APPLICABLE/ATTESTED with the controls key) instead of reports/1.0 (results key). Pin --report-json-contract=1.0 to defer, or migrate with scripts/migrate-1.0-to-2.0.py.

### Highlights

* **evaluate:** consume Security Insights as opt-in self-attested evidence (ADR-033) ([823a867](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/823a867b468cfe112f858277ef82def926698601))
* **export-evidence:** add SPDX, OSCAL, and in-toto-bundle GA exporters ([b83576d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b83576dba65529649c610162a1852af0a1caa4c3))
* **export-policy:** render profiles to OPA/Rego and CEL skeletons (ADR-035) ([10e9eda](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/10e9edae31cc786c6d0166a6595ada8a0a81e6d9))
* **reports:** make reports/2.0 the default report contract ([62ad07f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/62ad07f708f89f7f19a11b5b40fad820f4825490))


### Notes

* **decisions:** ratify ADR-027 and add ADR-033..036 for the v7.0.0 bundle ([93d67ad](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/93d67ad79ccae59f41b004646c646eb115e46a1b))
* **reports:** flip contract docs to reports/2.0 default + add v7.0.0 migration guide ([0b3e8fb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0b3e8fba2a990ed8a65bcde334b3580f7bad08c0))

## [6.7.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.6.0...v6.7.0) (2026-05-29)


### Highlights

* **ingest-insights:** consume a target's OpenSSF Security Insights file ([6698364](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/6698364476b28dcd610d07aeef1826aa5eea4c7b))

## [6.6.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.5.1...v6.6.0) (2026-05-27)


### Highlights

* **emit-vex:** add OpenVEX v0.2.0 export via --format openvex ([a516107](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a5161076758723fb738d4eca805b87ae87854b44))


### Improvements

* **cli:** restore typer 0.26 compatibility for root help override ([b8d54a0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b8d54a06f25302b1a3874d6a681db4c98bd0b77d))


### Notes

* **adr:** record v7-v10 horizon ADRs (027-030) ([44a71e5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/44a71e5ecd20067952bd17f2b7217a827a4a6b17))
* allow Docker Hub CloudFront blob CDN in actionlint egress policy ([fcd4cb0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fcd4cb0b74a731550904c8422a26f495379de128))
* auto-bump README and at-a-glance version via release-please extra-files ([a36b6ca](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a36b6ca13fb66d97f8420c885aa74b2fcc9b235a))
* bump advertised current release to v6.5.1 after publish ([2514925](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/25149254c04e4969368e0d06dbdfaf646e6ee432))
* single version token in at-a-glance current-release cell for clean auto-bump ([0fccc2e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0fccc2e3ebcc744d70e4cbf1e38cc26af9bef9f9))

## [6.5.1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.5.0...v6.5.1) (2026-05-25)


### Notes

* align advertised current release to v6.5.0 in README and at-a-glance ([b9d6572](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b9d6572fc9f7df438c22c2dc76b600a110a50ea6))
* **deps:** bump docker/build-push-action from 7.1.0 to 7.2.0 ([#58](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/58)) ([fd05e27](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fd05e2798faff0969661c701a07ad63097a8f6f6))
* **deps:** bump docker/login-action from 4.1.0 to 4.2.0 ([#55](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/55)) ([4f44076](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4f44076470b53079e8267a2f7c321f3ed32b3df4))
* **deps:** bump docker/setup-buildx-action from 4.0.0 to 4.1.0 ([#57](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/57)) ([0e42cb8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0e42cb800913ab347df8470a7741a07ebabf1bc4))
* **deps:** bump github/codeql-action from 4.35.5 to 4.36.0 ([#56](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/56)) ([f104d24](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f104d2418d59a71fbaaad2daf8ee4dd2d449c19e))
* **deps:** bump step-security/harden-runner from 2.19.3 to 2.19.4 ([#54](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/54)) ([e1423af](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e1423af2526d67ab8922796585aa40c7a26a80ad))
* document why publish workflows keep harden-runner in audit ([#61](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/61)) ([7a49d79](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7a49d794d0eb3ddd5dd1b5b054bf291b9b30d120))

## [6.5.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.4.0...v6.5.0) (2026-05-25)


### Highlights

* **cli:** brand the --help screen and group options/commands ([#59](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/59)) ([91d0ee3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/91d0ee346bdd8d265b1fee03ec69ac30ba7f0df0))


### Notes

* audit publish workflow egress ([66301a0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/66301a00165161c71c8a19ababe2a8d7592afce2))
* complete v6.x framework mapping for the 8 non-AI control families ([e56a704](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e56a704e6801f15902ccd2dc1eeec71bc867a705))
* fix two stale control IDs in framework-alignment (v6 renames) ([45c0644](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/45c064491e820bf911ca2a9030c37858f23293eb))
* **gitpage:** add interactive filterable control catalog ([3d96274](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3d962743fce51733e3891055549af23fe47bea36))
* refresh framework-alignment to v6.x reality and add policy-engine comparison ([15a58f2](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/15a58f2120d8b79fc739b55c1623823a52dedc82))
* refresh v6.4.0 docs and local controls ([94f2edc](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/94f2edc005c5034160ad52b9ec5306440d9c1a7b))

## [6.4.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.3.0...v6.4.0) (2026-05-23)


### Highlights

* **profiles:** bring GitLab to full first-class parity (release-hardening track + evidence collector) ([dea2bb5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dea2bb5c53590cc04de6a1d3d304fe1b4587ccbe))


### Improvements

* **gitpage:** stop clipping hero headline descenders and terminal report ([4993bdf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4993bdfe164eddd6871b6efc44f61d29bef3531c))


### Notes

* align docs/ with v6.3.0 reality ([b25322b](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b25322b006afb19774487bc45395488d9a2e038e))
* allow CodeQL bundle download under harden-runner egress block ([23b7aae](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/23b7aaead5788e62cffdd209602ac05614295ba8))
* **gitpage:** add standalone preview.html ([a2f478f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a2f478f71ab14450a78bd6c861e32d4e7cb89ea3))
* **gitpage:** rebuild bundle.js/site.css from updated jsx sources ([7e200aa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7e200aa7e8afba505f84063f2aab5020ffc267b8))
* **gitpage:** update landing page layout, hero, and section content ([16e3cea](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/16e3ceab600d6b6375ca43a02227c80952f504c0))
* sync changelog/README/docs to v6.3.0 reality ([4b26e3f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4b26e3fb10fc1c17c836965bc2eaee6ff6303988))

## [6.3.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.2.0...v6.3.0) (2026-05-22)


### Highlights

* add gitlab-level-3 profile and make GitLab a first-class profile family ([fd1a6b5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fd1a6b54c580d8ce4f11f33fee274a38183c3a9d))


### Improvements

* **container:** set pip --no-cache-dir explicitly in the image build ([55c40bd](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/55c40bdf48bc9a1e0a1d6f4a5c1a99d4fed12f70))


### Notes

* add apk.cgr.dev to KICS egress allowlist (M3 batch 2 fix) ([f18e2c8](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f18e2c8c946bb61da7f20067b39c9b56a7a93b2c))
* bump bundled profile count to 53 and note GitLab L3 / gitlab family ([dfcdffb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/dfcdffb1c83c173e0db8e7fe341ae220a8481e1a))
* harden-runner egress-policy block for github-ci-cd (M3 batch 3) ([665471e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/665471e3231cef2238c72d41bd6fa9a99b5a3190))
* harden-runner egress-policy block for scorecard/pages/release/release-please (M3 batch 1) ([e5625a9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e5625a9740021b5ecbf82fb90686f6c968ffbfce))
* harden-runner egress-policy block for security-ci-cd (M3 batch 2) ([ed41d04](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ed41d0433efd5a2f22b113bace99b21f3d9a248b))
* keep KICS job on harden-runner audit (Chainguard apk CDN not allowlist-pinnable) ([5be0bbb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5be0bbb2eddab0c8681babdb2ae97ff8963d6f4c))
* put KICS job on harden-runner block via *.r2.cloudflarestorage.com wildcard ([52cafa9](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/52cafa9da07efb0f6d3390a745d500e17f278665))

## [6.2.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.1.0...v6.2.0) (2026-05-22)


### Highlights

* enforce input size limits on user-controlled SARIF and evidence inputs ([5cbc9ab](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/5cbc9abdc2d7a404b5175c9c8ae1dba3e99c113b))
* surface third-party evaluator plugin load failures via evaluate --verbose ([a2d0f4f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a2d0f4f127fbdda8aaf6d1b4ad9a5f38bc231d2c))


### Improvements

* **ci:** stop pip-audit failing on the first-party package ([#43](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/43)) ([e8b2ffb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e8b2ffb564d89bafd2369976373bec2de4ac6811))
* populate SARIF tool.driver.semanticVersion ([a8702b4](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a8702b4aa42c1bcc614f9a7f3fabd9fcb4b228c2))


### Notes

* document input size limits and plugin load visibility (v6.2.0) ([3fc9c9a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/3fc9c9a61d3f5a886883c74da556777f60e4a4dc))
* run gitleaks-action on Node 24 (deprecation opt-in) ([#44](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/44)) ([de72903](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/de72903c8615a82cf9d17055a229d6176b3589f4))

## [6.1.0](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.0.1...v6.1.0) (2026-05-21)


### Highlights

* **cli:** add opt-in --debug diagnostics flag (M10) ([#38](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/38)) ([d57c583](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d57c583dae9ceb6669352c8396e65fe2816da7a9))


### Improvements

* extract evidence-schema loading helper (M7) ([#35](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/35)) ([915b6f3](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/915b6f354c5160732899d29f0af3b3cf00dd96f1))
* migrate-1.0-to-2.0.py reads results, emits schema-valid 2.0 ([#40](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/40)) ([2fd182e](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2fd182ea0aeb15369fabc2b26622e39d3327c0c3))
* split evaluators.py monolith into evaluators/ package (M8) ([#36](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/36)) ([a1a214d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a1a214dbd3dc2856e1c4db14b635bfb0bb4cc088))


### Notes

* add coverage floor + remove false-green test skips (M4-A, M6) ([#33](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/33)) ([12892fb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/12892fb44fa55c2c01ba141e1e4939d9fa886233))
* bump remaining GitHub Actions to Node 24 runtime (M1) ([#30](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/30)) ([e5b9563](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e5b956333cb6165714dae64cd1320fbf9c773b37))
* **deps:** bump aquasecurity/trivy-action from 0.35.0 to 0.36.0 ([#23](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/23)) ([f81c6ec](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/f81c6ec1763b3dccbc74536d3b4254e7bc7e5a1c))
* **deps:** bump devops-actions/actionlint from 0.1.3 to 0.1.12 ([#22](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/22)) ([483ff8c](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/483ff8c0940387cfb8ca2f39256d75a449ddb6e5))
* **deps:** bump docker/login-action from 3.4.0 to 3.7.0 ([#25](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/25)) ([7db23be](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/7db23be92bdaa1f9faf74321b7e988fc0353b1cd))
* **deps:** bump step-security/harden-runner from 2.19.0 to 2.19.3 ([#27](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/27)) ([4a54483](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4a5448369c077696e5679500c4c2405dca9e2b21))
* enable ruff C90 cyclomatic-complexity gate (M4-B) ([#39](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/39)) ([697babb](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/697babb06fb2476fcce8e3fe057712f837fd20d0))
* fix documentation index + cli-reference drift (M9) ([#37](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/37)) ([351157d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/351157d0190e19812ff0b66fe319b46fe5426174))
* **gitpage:** migrate Tailwind CSS v3 -&gt; v4 ([#29](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/29)) ([d67ec04](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d67ec044c864672f3a6fe0f47b9228ff1b83b56f))
* run pip-audit + bandit in Security CI/CD (M2) ([#32](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/32)) ([9e96c98](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9e96c98461f304b10089e75cf65174794539b7cb))
* run Quality on gitpage PRs (close paths-ignore gap) ([#41](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/41)) ([d2209a6](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/d2209a6ccde489f57d01048c9beeeac2e7c96894))

## [6.0.1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/compare/v6.0.0...v6.0.1) (2026-05-20)


### Improvements

* harden container image and clear IaC scanner gate findings ([2b132bf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/2b132bf8ccd26472bde4677ff7b59e8849761159))
* make SARIF deep-nesting guard portable (deterministic depth pre-scan) ([9c1a216](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/9c1a21616c9fb7d66e17ca134fc7deb69105be65))


### Notes

* add OpenSSF Scorecard workflow + automated release-notes workflow ([e6c4ffa](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e6c4ffa3767334edb08aea467ec37d56f1796c81))
* add releasing guide (release-please + release.yml flow) ([0207187](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0207187789e98a6cff2c9586ddd97c75ad64ae46))
* **changelog:** drop obsolete 'ADRs to be written before tagging' follow-up (PR-33 backfilled 009/010/013) ([386210d](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/386210d66b16adaeb54089eb2ce58d099f78ee03))
* **deps:** bump docker/build-push-action from 6.9.0 to 6.19.2 ([#15](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/15)) ([46b9bd5](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/46b9bd5558f1263e5511bbbbd4ecc20cf2a1205e))
* **deps:** bump docker/setup-buildx-action from 3.10.0 to 3.12.0 ([#16](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/16)) ([4b82b31](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/4b82b31e39c54dddedcec278b84ad960a6464504))
* **deps:** bump docker/setup-qemu-action from 3.6.0 to 3.7.0 ([#13](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/13)) ([337dc8f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/337dc8fc75bbde68f708ea871d57c54b2bbc87dc))
* **deps:** bump sigstore/cosign-installer from 3.9.2 to 3.10.1 ([#17](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/17)) ([0f35170](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0f35170578907c63e4d8cfcddd8d051f36fb9179))
* **deps:** bump step-security/harden-runner from 2.19.0 to 2.19.3 ([#14](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/14)) ([44125cf](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/44125cf518d228c2bd36538a2696b36841396045))
* harden v6.0.1 release maturity (release assets, image digest, CI fix) ([#21](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/issues/21)) ([92ffd2f](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/92ffd2f177ad9b4aafa7a5877c54317d70f9a982))
* keep release process notes local ([30391ab](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/30391abe55d17805528a589be38381ea130aa728))
* keep roadmap local only ([edf692a](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/edf692a838cdcc058060c596a01fa7d6aca56cfb))
* **kics:** accept apt-pin finding via exclude_queries (inline disable unreliable) ([fb82497](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/fb824970c045ae8dd82959003d992b969d29c9c1))
* pin ruff and move remaining actions off Node 20 ([73761fd](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/73761fd3986dd7007ffd593a05454ed27c97a6d2))
* **release:** add release-please (version-bump PR + tag) composing with release.yml ([b0daf36](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/b0daf36d520de4126ef2e82d9362e2144fa17ff0))
* **release:** bump release-please-action v4.1.3 -&gt; v5.0.0 (Node 24) ([a817689](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/a817689f6be72802999338fda13239daa34fb613))
* **release:** use create-github-app-token client-id input (app-id deprecated) ([0dcbe54](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/0dcbe5450fc4b926ef07d5dfc272b2b4b33f7877))
* **scorecard:** drop redundant top-level read-all permissions ([229e610](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/229e610c6d85c3d386122674a57f50cbfc88ac72))
* simplify README structure ([ba765f1](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/ba765f172761628ad57c454cb41773baf0a00c60))
* trim repository layout ([e1c8483](https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/commit/e1c84837ad6af08c3b20ce95badebdaeceb4dde6))

## [6.0.0] - 2026-05-20

The v6.0.0 release (Cycle 1 + Cycle 2). Version `6.0.0` in `pyproject.toml` and `src/oss_policy_kit/__init__.py`. Tagged from `master`. See `docs/v6.0.0-migration-guide.md` for the three breaking changes (M-003, B-001, B-002).

### Highlights — full v6.0.0 scope (14 base PRs + Cycle 2 PR-19..PR-33 + AI agent baseline landed locally)

**+14 profiles, +76 controls, +2 CLI subcommands, 3 breaking changes, 22 new ADRs, 12+ new docs.**

| | v5.9.x | v6.0.0 (this branch) |
|---|---|---|
| Profiles | 38 | **52** |
| Controls | 136 | **212** |
| CLI subcommands | 15 | **17** |
| Breaking changes | 0 | **3** (M-003, B-001, B-002) |
| ADRs | 3 | **25** (3 existing + 22 new) |

**New profiles**: `webhook-security-2`, `s2c2f-l2-1`, `s2c2f-l3-1`, `oss-publish-readiness-1`, `slsa-source-l1-1`, `gitlab-level-2`, `appsec-llm-ssdf-218a-1`, `cra-eu-ai-act-art11-1`, `ai-agent-baseline-1`, `osps-baseline-2026-1`, `cra-eu-ready-2-1`, `slsa-source-l2-1`, `appsec-mcp-server-1`, `appsec-agentic-asi-1`.

**New control families**: `SEC-WEBHOOK-HMAC..ROTATE-006` (6), `GH-EGRESS-HRN-001` (1), `PUBLISH-OIDC-001..003` (3), `SLSA-SRC-001..008` (8), `GL-PIPE-007..012` (6), `AIBOM-PRESENT-001` (1), `LLM-218A-PO..RV-001` (7), `LLM-AI-ACT-001..003` + `LLM-AI-ACT-{DEV,PERF,CYBER,CHANGE,STD,PMM}-*` (9), `WORM-*` (3), `AI-AGENT-001..010` (10), `OSPS-SCORECARD-V6-001` (1), `CRA-ART13/14/PRODUCT-*` (5), `SCA-EPSS/KEV-*` (2), `MCP-*` (5), `AGENT-ASI-*` (5), `GH-EGRESS-NATIVE-001`, `GH-WF-LOCKFILE-001`, `CONT-DISTROLESS-001`, `SCANNER-INTEGRITY-001`.

**New CLI subcommands**: `emit-insights` (OpenSSF Security Insights 1.0 YAML emission), `export-evidence --format chainloop|sarif` (experimental format registry).

**Breaking changes**:
- **M-003** — `recommend-profile/v2.schema_version` is now an absolute URL. Legacy shorthand accepted for one minor (removed in v6.1.0). See ADR-008, PR-15.
- **B-001** — `reports/2.0` contract registered with the Scorecard-v6-aligned 5-state vocabulary (`PASS / FAIL / UNKNOWN / NOT_APPLICABLE / ATTESTED`). Default REMAINS `1.0` in v6.0.0; default-switch deferred to a v6.x point release per ADR-013. Standalone `scripts/migrate-1.0-to-2.0.py` converts offline reports.
- **B-002** — `export-evidence --format chainloop` is **experimental**; output shape may change inside the v6.0.x line. See ADR-012, PR-17.

**Assurance-mix shift (A-001)**: `GH-PROV-023` promoted from `signal` to `evidence-backed` (catalog), with backward-compat runtime fallback (signal PASS when no evidence file is present). Affected profiles: `github-release-hardening-1/2/3`, `slsa-build-l2-1`. See ADR-007, PR-12.

**Window-blocking content (EU AI Act Article 11 + Annex IV — effective 2026-08-02)**: both `appsec-llm-ssdf-218a-1` (PR-10, NIST 800-218A) and `cra-eu-ai-act-art11-1` (PR-11, EU AI Act) are advisory profiles. The kit does NOT substitute for a conformity assessment — see `docs/eu-ai-act-readiness.md`.

### PR-by-PR delta

| Wave | PR | Title | Delta |
|---|---|---|---|
| 1 | PR-1 | docs: correct v6 positioning and public hygiene | docs only |
| 1 | PR-2 | docs(framework-alignment): +3 Roadmap sections | docs only |
| 1 | PR-3 | feat(adapters,emit-vex): zizmor severity properties + CISA VEX minimum tests | +24 tests |
| 1 | PR-4 | feat(sbom): SPDX 3.0.1 detection + BSI TR-03183-2 v2.1.0 validation | +19 tests |
| 2 | PR-5 | feat(webhook): webhook-security-2 + 6 SEC-WEBHOOK-* dimensions | +1 profile, +6 controls |
| 2 | PR-6 | feat(profiles): s2c2f-l2-1 + s2c2f-l3-1 (recomposition only) | +2 profiles |
| 2 | PR-7 | feat(evaluators,schemas): GH-EGRESS-HRN-001 + verification.source enum | +1 control |
| 2 | PR-8 | feat(cli): emit-insights subcommand | +1 subcommand |
| 2 | PR-9 | feat(profiles,evaluators): oss-publish-readiness-1 + PUBLISH-OIDC-* | +1 profile, +3 controls |
| 3 | PR-12 | feat(controls): GH-PROV-023 promotion signal→evidence-backed | assurance shift |
| 3 | PR-13 | feat(profiles,evaluators): slsa-source-l1-1 + SLSA-SRC-* | +1 profile, +5 controls |
| 3 | PR-14 | feat(profiles,evaluators): gitlab-level-2 + GL-PIPE-007..012 | +1 profile, +6 controls |
| 3 | PR-10 | feat(profiles,evaluators): appsec-llm-ssdf-218a-1 + LLM-218A-* + AIBOM | +1 profile, +8 controls |
| 3 | PR-11 | feat(profiles,evaluators): cra-eu-ai-act-art11-1 + LLM-AI-ACT-* | +1 profile, +3 controls |
| 4 | PR-15 | feat(recommend): recommend-profile/v2 schema_version → absolute URL | breaking M-003 |
| 4 | PR-17 | feat(cli): export-evidence --format chainloop (experimental) | +1 subcommand |
| 4 | PR-16 | feat(reports): reports/2.0 contract URL + status mapping + migration | breaking B-001 |
| 4 | PR-18 | release prep: version bump + counts refresh + CHANGELOG summary | this entry |
| C2 | PR-19 | feat(profiles,evaluators): WORM-* publish-defense controls | +3 controls, +1 ADR, +1 doc |
| C2 | AI agent baseline | feat(profiles,evaluators): ai-agent-baseline-1 source-side checks | +1 profile, +10 controls, +1 ADR, +1 doc |
| C2 | Supply-chain hardening | chore(release): PyPI dist attestations + source-built container image | closes PyPI/GHCR race |
| C2 | Public launch assets | docs: README rewrite, public ROADMAP, sample reports, first-PR tutorial | P0 product/DX |
| C2 | GitHub Pages hardening | docs(site): bundled Tailwind CSS + static JS bundle with pinned npm dependencies plus comparison/sample/roadmap sections | removes runtime Tailwind and Babel CDN dependencies |
| C2 | Property testing | test(property): Hypothesis coverage for waivers, profile/catalog loading, EvalOutcome roundtrip, and report contracts | adds edge-case coverage for v6.x hardening |
| C2 | PR-20 | feat(profiles,evaluators): osps-baseline-2026-1 + OSPS-SCORECARD-V6-001 | +1 profile, +1 control, ADR-018 |
| C2 | PR-21 | feat(evaluators,schema): EU AI Act Annex IV expansion (LLM-AI-ACT-{DEV,PERF,CYBER,CHANGE,STD,PMM}) | +6 controls, +1 schema, ADR-019 |
| C2 | PR-22 | feat(profiles,evaluators): cra-eu-ready-2-1 + CRA-ART13/14/PRODUCT-* | +1 profile, +5 controls, ADR-020 |
| C2 | PR-23 | feat(evaluators): SCA-KEV-001 + SCA-EPSS-001 (SARIF property triage) | +2 controls, ADR-021 |
| C2 | PR-24 | feat(schema): verification.source += rekor-v2-tile-inclusion | enum + doc, ADR-025 |
| C2 | PR-25 | feat(profiles,evaluators): slsa-source-l2-1 + SLSA-SRC-006..008 | +1 profile, +3 controls, ADR-022 |
| C2 | PR-26 | feat(evaluators): CycloneDX 1.7 + ML-BOM recognition in AIBOM-PRESENT-001 | additive, ADR-025 |
| C2 | PR-27 | feat(profiles,evaluators): appsec-mcp-server-1 + MCP-* | +1 profile, +5 controls, ADR-023 |
| C2 | PR-28 | feat(profiles,evaluators): appsec-agentic-asi-1 + AGENT-ASI-* | +1 profile, +5 controls, ADR-024 |
| C2 | PR-29..32 | feat(evaluators): GH-EGRESS-NATIVE-001, GH-WF-LOCKFILE-001, CONT-DISTROLESS-001, SCANNER-INTEGRITY-001 | +4 controls, ADR-025 |
| C2 | PR-33 | docs(adr,framework): ADR-009/010/013 backfill + 8 Cycle 2 ADRs + OSPS/CRA/MCP/EPSS/Rekor docs | docs + ADRs |

### Validation summary (end of this PR)

- `ruff check src/ tests/`                                       All checks passed
- `mypy src/`                                                    Success (93 source files)
- `scripts/check_public_hygiene.py`                              OK
- `scripts/validate-bundled-profiles.py`                         OK
- `yamllint` on publish/security workflows from prompt scope       OK
- `npm run build` in `gitpage/`                                   OK
- GitPage Lighthouse (local JSON report)                          87 perf / 100 accessibility / 100 best-practices / 100 SEO
- `pytest -q --tb=no -p no:cacheprovider`                        2994 passed, 1 skipped, 0 failed
                                                                 (+519 over v5.9.x baseline of 2191)

### Known follow-ups (not blocking v6.0.0 GA)

- `reports/2.0` default-switch (currently 1.0 remains default; snapshots will be regenerated when the switch lands).
- External launch content and community activation remain pending product/DX work before broad v6.0.0 promotion.

### Docs

- **`docs/positioning.md`** — rewritten to (a) describe only capabilities present in the v5.9.x build, (b) list v6.0.0 plans explicitly under a `Roadmap (v6.0.0 — in development)` section so adopters can see direction without confusing roadmap with shipped capability, (c) correct the SARIF-adapter inventory (`SAST-SEMGREP-064`, `SAST-ZIZMOR-066`, `SAST-POUTINE-067`, `SAST-OSV-068`, `SAST-GITLEAKS-069`; no Trivy adapter is shipped today), (d) describe the actual `PROV-VERIFY-061` `verification:` block schema (`method`, `verified_at`, `transparency_log_inclusion`, optional `issuer` / `subject_alternative_name` / `bundle_digest` / `tool_version`) and place the planned `verification.source` enum under Roadmap, (e) correct `--fail-on` to the implemented values `none / fail / degraded`, and (f) remove links to documents that do not exist yet.
- **`README.md`** — rewritten for the v6 launch surface: hero, concise value proposition, public badges, factual v6.0.0 counts (52 profiles, 212 controls, 17 CLI subcommands), inline comparison table, sample output embeds, supply-chain verification wording, and links to moved detail pages.
- **`docs/at-a-glance.md` / `docs/release-state.md`** — moved detailed snapshot and release-state material out of the root README.
- **`ROADMAP.md`** — new public Now / Next / Later roadmap with explicit non-goals and no shipped-capability overclaims.
- **`docs/sample-reports/`** — generated hardened and vulnerable `github-level-1` Markdown/JSON example reports with local paths sanitized for public viewing.
- **`docs/tutorial-first-pr-gate.md`** — new first-time adopter tutorial from install to pull-request gate, with text evidence references and troubleshooting.
- **`docs/supply-chain-verification.md`** — new verifier guide for PyPI artifacts, GHCR images, cosign, GitHub Artifact Attestations, and the current non-SLSA-L3 trust model.
- **`gitpage/`** — removed the runtime Tailwind CDN and Babel standalone dependencies. Tailwind and JSX are now built locally through pinned npm dependencies into committed `site.css` and `bundle.js`, with the build boundary documented in `gitpage/README.md`.
- **`docs/profiles/ai-agent.md`** — new adopter guide for `ai-agent-baseline-1`, with evidence paths and explicit runtime-enforcement caveats.
- **`docs/framework-alignment.md`** — refresh stale counts (now `136 controls` / `38 profiles`); add three `Roadmap` sections for v6.0.0 framework expansion: NIST SP 800-218A (Generative AI SSDF), EU AI Act Article 11 + Annex IV, and OpenSSF Security Insights 1.0 emit. Every planned control / profile / subcommand is explicitly tagged as not present in v5.9.x.
- **`docs/decisions/adr-001-sca-scanner-choice.md`** and **`docs/framework-alignment.md`** — removed references to the project-local planning directory name from public-facing prose. The local planning artifacts remain gitignored and are not part of the public repository; the prose now says so without naming the directory.
- **New ADRs** under `docs/decisions/`:
  - **`adr-004-webhook-security-baseline-expansion.md`** — design rationale for `webhook-security-2` profile + `SEC-WEBHOOK-*` family (six new signal-grade controls).
  - **`adr-005-s2c2f-l2-l3-recomposition.md`** — decision to ship `s2c2f-l2-1` and `s2c2f-l3-1` as recomposition of existing controls, zero new evaluators.
  - **`adr-006-slsa-source-l1-profile.md`** — design rationale for `slsa-source-l1-1` profile + `SLSA-SRC-*` family (5–6 controls).
  - **`adr-007-gh-prov-023-evidence-backed-promotion.md`** — `GH-PROV-023` promotion from `signal` to `evidence-backed`; assurance-mix shift documented (A-001).
  - **`adr-008-recommend-profile-v2-schema-url.md`** — `recommend-profile/v2.schema_version` becomes an absolute URL (breaking, M-003).
  - **`adr-011-emit-insights-subcommand.md`** — design rationale for `emit-insights` subcommand emitting OpenSSF Security Insights 1.0 YAML.
  - **`adr-012-export-evidence-chainloop-experimental.md`** — design rationale for `export-evidence --format chainloop` (experimental in v6.0.0).
  - **`adr-014-oss-publish-readiness.md`** — design rationale for `oss-publish-readiness-1` profile + `PUBLISH-OIDC-*` family (three signal-grade controls).
  - **`adr-015-worm-aware-publish-defense.md`** — design rationale for `WORM-*` publish-defense controls in `oss-publish-readiness-1`.
  - **`adr-016-ai-agent-baseline-source-side.md`** — design rationale for `ai-agent-baseline-1` and its source-side/runtime-boundary posture.
  - **`adr-017-source-built-container-release.md`** — decision to build GHCR images from the checked-out release source tree instead of waiting on PyPI propagation.
- **Six new doc stubs** under `docs/` describing v6.0.0 features marked clearly as in-development:
  - **`docs/eu-ai-act-readiness.md`** — adopter guide for the planned `cra-eu-ai-act-art11-1` profile; explicit caveat that the kit does not substitute for a conformity assessment.
  - **`docs/insights-emission.md`** — design and adopter guide for the planned `emit-insights` subcommand.
  - **`docs/evidence-export.md`** — design and adopter guide for the planned `export-evidence` subcommand, including Chainloop experimental-format details.
  - **`docs/reports-contract-v2.0.md`** — full spec for the planned `reports/2.0` contract (five-state vocabulary aligned with Scorecard v6).
  - **`docs/v6.0.0-migration-guide.md`** — consolidated migration guide for the three v6.0.0 breaking changes (M-003, B-001, B-002) plus the `GH-PROV-023` assurance-mix shift (A-001).
  - **`docs/shai-hulud-defense.md`** — adopter guide for the `WORM-*` controls added to `oss-publish-readiness-1`.

### Repository hygiene

- **`.gitignore`** — added `.tmp/` so local snapshots such as `.tmp/profiles-v5.9.0.json` are not surfaced as untracked. The earlier `.tmp-v6/` entry was replaced with the more general `.tmp/`, which subsumes the v6.0.0 execution-plan use case.
- **`.dockerignore` / `Dockerfile`** — container publication now installs from the checked-out release source tree instead of PyPI, eliminating the tag-push race where GHCR build could start before the PyPI artifact was visible.
- **`.github/workflows/publish-pypi.yml`** — distribution artifacts under `dist/*` now receive GitHub Artifact Attestations before the publish jobs upload them to TestPyPI/PyPI; PyPA Trusted Publishing attestations are explicitly enabled for both TestPyPI and PyPI publish jobs.
- **`.github/workflows/security-ci-cd.yml`** — refreshed `github/codeql-action/*` pins to the current `v3` peeled commit after API validation showed the previous SHA did not resolve.
- **`.yamllint`** — added a repository-level YAML lint profile so workflow validation accepts pinned-action SHA line lengths and existing mixed line endings while still enforcing YAML checks.
- **`src/oss_policy_kit/__init__.py`** — bumped `__version__` from `5.9.0` to `5.9.1` to match `pyproject.toml` and the published `v5.9.1` tag. This corrects a version-drift the public hygiene review surfaced; it is not a release in itself.
- **`scripts/check_public_hygiene.py`** — added narrow allowlist entries for `.dockerignore` (the exclusion rule for the project-local planning directory is protective, not a leaked path) and `Dockerfile` (the conventional non-root home under the standard POSIX system user tree is a generic container pattern, not a real maintainer home directory). Allowlist comments explain the justification so the scanner does not weaken its detection of real sensitive paths.
- **`README.md`** — corrected three stale references that still pointed at v5.9.0 after v5.9.1 shipped: the "Current release" table row, the "Package" / "GitHub Release" rows in *Current Release State*, the "Two-line bootstrap (v5.4.0+; available in current v5.9.x)" wording, and the CLI subcommand count (now 15, was 13). Added a one-line "In development" note at the top pointing to the positioning Roadmap.

### Notes

- This is still an unreleased development branch. Public release remains `v5.9.x` until maintainer review, remote push, release tagging, PyPI publish, and container publish complete.
- `reports/2.0` exists as an opt-in contract; `reports/1.0` remains the default during the `6.0.0` line.
- Test, lint, type-check, hygiene-scan, and bundled-profile-validation must remain green before tagging; the validation summary above captures the latest local full-suite signal for this branch.

---

## OSS Security Policy as Code Starter Kit v5.9.1 — 2026-05-18

A patch release that fixes two invalid action SHAs in `.github/workflows/publish-container.yml`. The v5.9.0 container publish workflow was discovered, after release, to pin two action SHAs that do not exist in the upstream repositories:

- `sigstore/cosign-installer@d7d6e4dc...` — not a valid commit.
- `actions/attest-build-provenance@2ce9eaf7...` — not a valid commit (the value used was a tag-object SHA, not the peeled commit SHA, and was inconsistent with the upstream).

As a result, the workflow never ran on the `v5.9.0` tag push, and a follow-up manual `workflow_dispatch` against the same ref failed at job setup with `Unable to resolve action`. No container image was published to GHCR for `v5.9.0`.

### Fixed

- **`.github/workflows/publish-container.yml`** — pin `sigstore/cosign-installer` to `d58896d6a1865668819e1d91763c7751a165e159` (`v3.9.2`, peeled commit) and `actions/attest-build-provenance` to `96278af6caaf10aea03fd8d33a09a777ca52d62f` (`v3.2.0`, peeled commit). Both SHAs were validated against the upstream `git/tags` API before pinning.

### Notes

- The workflow already pinned the other five actions to valid SHAs (`actions/checkout`, `docker/setup-qemu-action`, `docker/setup-buildx-action`, `docker/login-action`, `docker/build-push-action`); those are unchanged.
- The release pushes `ghcr.io/lucashgrifoni/oss-policy-kit:5.9.1` and `:latest`. The `:5.9.0` tag remains absent from GHCR; the source tree and PyPI artifact for `v5.9.0` are unchanged and remain valid.
- No code, profile, control, evaluator, evidence schema, report contract, or CLI surface changes.
- `pyproject.toml` version bumped to `5.9.1`.

---

## OSS Security Policy as Code Starter Kit v5.9.0 — 2026-05-16

A minor release that lands **Fase 4** of the v5 trajectory: new SARIF-ingest adapters for the de-facto OSS scanner ecosystem, a CRA-reporting-readiness profile aligned with the 2026-09-11 deadline, a new evidence-backed disclosure-SLA control, the first two ADRs, a public positioning page, and a pre-commit hook surface for downstream adopters.

**Development Status promoted to `Production/Stable`** (`pyproject.toml` classifier). The kit has been usable as a release gate for several minor versions; v5.9 makes that posture explicit.

### Highlights

- **Four new SARIF-ingest adapters** in the SAST family — `SAST-ZIZMOR-066`, `SAST-POUTINE-067`, `SAST-OSV-068`, `SAST-GITLEAKS-069`. They read raw SARIF 2.1.0 dropped at `.oss-policy-kit/evidence/sast/<tool>.sarif.json` and surface findings by severity. zizmor / poutine / OSV pass on warning-only output; Gitleaks treats any finding as a block (secrets are zero-tolerance). All four are bundled into `appsec-sast-sca-1` (which grows from 11 to 15 controls).
- **Native GitLab CI support** — new infrastructure parser (`gitlab_ci_parser.py`), six new controls (`GL-PIPE-001..006`), and the first bundled `gitlab-level-1` profile. The parser surfaces pipeline presence, `image:` pinning, `curl|sh` script patterns, broad `inherit: secrets: true`, unpinned remote `include:`, and trigger restrictions (`rules:` / `only:` / `except:` / `when:`). The initial 6-control subset closes the most common GitLab CI hardening gaps; the remaining 6 from the ADR-003 design (`GL-PIPE-007..012` — OIDC tokens, self-hosted-runner restrictions, audit-log streaming, etc.) ship in subsequent minors. `gitlab-level-2` and `-3` ladder profiles follow as the parser surface widens.
- **Official `Dockerfile` + GHCR publish workflow.** Multi-stage Dockerfile in the working tree (`Dockerfile`) builds a non-root, container-baseline-1-compliant image. The new `.github/workflows/publish-container.yml` workflow builds multi-arch (`linux/amd64`, `linux/arm64`), signs with cosign (keyless via Sigstore Public Good + GitHub OIDC), generates a CycloneDX SBOM via Buildx, and produces a GitHub Artifact Attestation pushed to the registry. Triggered by `v*` tags. Verify with `cosign verify` or `gh attestation verify`. See [`docs/container-image.md`](docs/container-image.md).
- **New bundled profile `cra-eu-reporting-1`** focused on the EU CRA's 2026-09-11 24-hour reporting deadline. Eleven controls covering disclosure channel + SLA, detection capability, audit trail, risk handling discipline, and affected-artifact identification. Advisory (`--fail-on degraded`). Distinct from `cra-eu-ready-1` (broader preparation) and `cra-eu-strict-1` (2027-12-11 full obligations).
- **New evidence-backed control `GOV-DISC-065`** — disclosure channel SLA documented. Reads `.oss-policy-kit/evidence/disclosure-policy.json` (schema `disclosure-policy/v1`) with required fields `schema_version`, `attested_at`, `attested_by`, `contact.method/value`, `acknowledgement_sla_hours`, `triage_sla_hours`, and `public_disclosure_policy.{default_window_days, negotiable}`. Signal fallback: looks for SLA keywords in `SECURITY.md` (root, `.github/`, `docs/`) when no evidence file is present.
- **First two ADRs (`docs/decisions/`)**:
  - `adr-001-sca-scanner-choice.md` — OSV-Scanner v2 selected as SCA primary (reachability-aware in JAR/Go), Trivy repositioned as future container-scanning candidate.
  - `adr-002-emit-vex-scope.md` — scope and design for the planned `emit-vex` subcommand (CycloneDX VEX 1.6 from OSV-Scanner findings + waivers). Implementation deferred to a v5.9.x point release after adopter SARIF fixtures are available.
- **`docs/positioning.md`** (new) — public positioning page answering "why use this kit if Scorecard v6 / zizmor / OSV-Scanner / Harden-Runner exist". Honest boundary-drawing: what the kit does (composable profiles, evidence trust grading, multi-platform gates, waiver registry) and what it deliberately does not (universal scanner, deep AST analysis, runtime egress enforcement, OSPS certification engine, SBOM generator, compliance guarantee).
- **`docs/cra-readiness.md`** (new) — walks both CRA deadlines (2026-09-11 24-hour reporting, 2027-12-11 full obligations), maps each of the three bundled CRA profiles, and is explicit about what the kit does **not** prove (the actual 24-hour clock, conformity assessment, CE-marking, severity-of-exploitation judgement).
- **New `emit-vex` subcommand** — emits a CycloneDX VEX 1.6 document from OSV-Scanner SARIF. Every distinct vulnerability ID (CVE / GHSA / OSV / RUSTSEC) appears in `analysis.state: in_triage`; the manufacturer fills in the analysis post-hoc. Conservative v0.1 surface — per-CVE waiver integration is tracked for v5.9.x (see ADR-002). Documented in [`docs/vex-emission.md`](docs/vex-emission.md).
- **Pre-commit hook surface (`.pre-commit-hooks.yaml`)**. Three hooks shipped: `oss-policy-kit-evaluate` (hard-gate ladders), `oss-policy-kit-evaluate-degraded` (advisory profiles), `oss-policy-kit-validate-profiles` (maintainers). Wiring documented in [`docs/pre-commit-integration.md`](docs/pre-commit-integration.md).

### Breaking — `cra-eu-strict-1` description rewrite

`cra-eu-strict-1` previously self-described as "hard-gate-capable when evidence files are filled" while its CLI maturity label was "framework-aligned advisory (regulatory)". The inconsistency was resolved in favor of advisory: the kit does not certify CRA conformity (which requires a competent authority / notified body), and "hard-gate-capable" overpromised what evidence alone can demonstrate. The profile is **functionally unchanged** (same 19 controls, same `--fail-on degraded` recommendation); only the description and the test carve-out were updated.

This may surface in adopter dashboards that parse the profile description string. The profile id, control list, and report contracts are unchanged.

### Added

- New control `GOV-DISC-065` — Disclosure channel SLA documented (evidence-backed, weight 2, category governance).
- New control `SAST-ZIZMOR-066` — zizmor SARIF findings on GitHub Actions workflows (evidence-backed, weight 2, experimental).
- New control `SAST-POUTINE-067` — poutine SARIF findings on GitHub Actions / GitLab CI pipelines (evidence-backed, weight 2, experimental).
- New control `SAST-OSV-068` — OSV-Scanner v2 SARIF findings (evidence-backed, weight 3, experimental).
- New control `SAST-GITLEAKS-069` — Gitleaks SARIF findings (evidence-backed, weight 3, experimental).
- New controls `GL-PIPE-001..006` — GitLab CI native checks: pipeline presence (deterministic, w1), image pinning (signal, w2 — includes mutable-tag detection for `:latest`, `:edge`, `:stable`, `:main`, `:master`, `:nightly`, `:lts`), `curl|sh` (signal, w3), broad `inherit: secrets: true` (deterministic, w2), unpinned remote `include:` (signal, w2), trigger restrictions (signal, w1). All experimental, category `ci_cd`.
- New profile `cra-eu-reporting-1` (advisory, regulatory, 11 controls).
- New profile `gitlab-level-1` (starter ladder, 16 controls, `--fail-on fail` recommended).
- New evidence schema `disclosure-policy/v1` packaged at `src/oss_policy_kit/data/schema/evidence-disclosure-policy.schema.json` with byte-identical mirror at `reports/schema/`.
- New infrastructure parser `gitlab_ci_parser.py` with `GitLabCiAnalysis` dataclass; integrated into `engine.evaluate_repository` and `EvalContext.gitlab_ci` (default empty for backward compatibility).
- New CLI subcommand **`emit-vex`** (CycloneDX VEX 1.6 from OSV-Scanner SARIF; per-CVE waivers, `--validate`, `--include-references`).
- New CLI flag **`init --interactive`** that prompts the operator to confirm or override the recommended profile before writing `oss-policy-kit.yaml`. Opt-in; non-interactive when stdin is not a TTY.
- New `Dockerfile` (multi-stage, non-root uid 10001) and `.github/workflows/publish-container.yml` (multi-arch + cosign + Artifact Attestation + SBOM).
- New public docs: `docs/positioning.md`, `docs/cra-readiness.md`, `docs/pre-commit-integration.md`, `docs/vex-emission.md`, `docs/container-image.md`, `docs/v5.9.0-migration-guide.md`.
- New ADRs: `docs/decisions/adr-001-sca-scanner-choice.md`, `docs/decisions/adr-002-emit-vex-scope.md`, `docs/decisions/adr-003-gitlab-ci-support.md`.
- `.pre-commit-hooks.yaml` with three published hooks.
- Example fixtures: `examples/hardened-repo/.oss-policy-kit/evidence/disclosure-policy.json` plus four empty-findings SARIF stubs under `evidence/sast/` (zizmor, poutine, osv-scanner, gitleaks).

### Changed

- `appsec-sast-sca-1` profile expanded from 11 to 15 controls (adds the four v5.9 SARIF adapters).
- `cra-eu-strict-1` profile description rewritten as advisory (no functional / control change).
- `GL-PIPE-002` now flags mutable / floating image tags (`:latest`, `:edge`, `:stable`, `:main`, `:master`, `:nightly`, `:lts`) as fail with `high` confidence instead of treating them as pinned. Specific tags (e.g. `python:3.12-slim`) and digests still pass. Closes the v0.1 limitation noted in ADR-003. (MELHORIA-005)
- `recommend-profile`: when GitHub/Azure/AWS evidence files exist but the matching CI signal (workflow / pipeline / buildspec) is missing AND no other platform's CI signal exists either, the recommender now emits the `*-level-1` starter profile with an explicit "evidence is currently unused" rationale instead of returning an empty `suggestions[]`. Prevents the silent-no-suggestion UX gap. (MELHORIA-001 / F-001)
- `recommend-profile`: the `evidence_json_non_bundled_filenames` signal was renamed to `evidence_json_unrecognized_filenames` and now correctly excludes platform-agnostic bundled filenames (`disclosure-policy.json`, `audit-log-streaming.json`, `release-archival-policy.json`, `iac-*.json`, `k8s-baseline.json`, `org-mfa-posture.json`, `github-provenance-artifact.json`, `runner-groups.json`). The detail message also states explicitly that unrecognized files are ignored by `evaluate`. (MELHORIA-006 / F-008)
- `evaluate-many --skip-non-repos` now also skips meta / output / cache directory names (`out`, `dist`, `build`, `_output`, `.tmp`, `node_modules`, `venv`, `.venv`, `target`, `site`, `coverage`, `htmlcov`, plus `out-*` / `out_*` / `build-*` / `dist-*` / `output-*` / `_output*` prefixes) even when they happen to contain a package manifest from a build artifact. Adopters can still force-evaluate via `evaluate --target <path>`. (MELHORIA-002 / F-007)
- `emit-vex --waivers` now emits a stderr warning when waiver `vulnerability_ids` do not match any SARIF finding, listing the unmatched IDs so adopters can spot typos or CVE↔GHSA alias mismatches. (MELHORIA-008)
- New adopter-facing docs `docs/profiles/gitlab.md`, `docs/profiles/cra-eu.md`, `docs/profiles/appsec-sast-sca.md` covering the v5.9.0 surface in depth.
- `init --dry-run` now accepts a target path that does not exist yet, so adopters can preview the plan before creating the directory. The plan is printed, nothing is written, and an explicit note ("Target directory does not exist yet: <path>. Running init without --dry-run will require you to create it first.") is appended to `notes` in both human and JSON output. Without `--dry-run`, the legacy guard remains: a missing target still exits 2 with the same actionable message. (OP-001 / MELHORIA-011)
- `docs/framework-alignment.md` header counts refreshed (65 → 125 controls, 20 → 36 profiles, v5.0.0 → v5.8.1), Decision 4 "future work" section refreshed to mark items shipped in v5.1.0 / v5.6.0 / v5.9.0 and to list the six new post-v5.0.0 candidates with regulatory-urgency ranking. CRA section now documents all three CRA-aligned profiles distinctly (reporting / ready / strict).
- `docs/profiles/overview.md` references to `cra-eu-strict-1` aligned with the advisory rewrite.
- `docs/profiles/deferred-followups.md` extended with GitHub native security platform features (GA-dependent), `emit-vex` subcommand (planned per ADR-002), and GitLab CI support (`gitlab-level-1`, planned — needs a `.gitlab-ci.yml` parser first).
- Test file `tests/application/test_profile_maturity_drift.py` lost its `cra-*` regulatory carve-out; the advisory rule applies uniformly now.

### Maintenance

- Test suite grew from 1958 to 2191 (+233 tests covering the new controls, the new profiles, the four SARIF adapters, the GitLab CI parser including a realistic ~120-line fixture, the GL-PIPE-* evaluators, the `emit-vex` v0.2 surface including unmatched-waiver warning, mutable-tag detection, evaluate-many meta-directory filter, recommend-profile fallback, the .pre-commit-hooks.yaml structural contract, init --dry-run accepting a missing target, and parametrized cross-profile invariants that auto-detected the new bundles).
- `Development Status :: 4 - Beta` → `5 - Production/Stable` in `pyproject.toml`.
- Version bump `5.8.1` → `5.9.0`.
- `GOV-EVIDFRESH-054` now skips `.oss-policy-kit/evidence/sast/*.sarif.json` files (scanner outputs have their own freshness contract via SARIF `invocations[].startTimeUtc`; the kit's `attested_at` / `collected_at` check applies only to attestation-style evidence).

### Deferred to v5.9.x

- `emit-vex` extensions: full CycloneDX 1.6 JSON Schema validation (today `--validate` is structural / required-field only), `response.type` mapping from waiver fields, multi-source ingest for zizmor / poutine / Gitleaks SARIF.
- `GL-PIPE-007..012` (the remaining 6 controls of the ADR-003 design) and `gitlab-level-2` / `gitlab-level-3` ladder profiles.
- `F4-05` interactive wizard for `init`.
- `F4-06` official container image distribution.
- GitHub 2026 native security platform features (egress firewall, scoped secrets, workflow dependency locking) — registered as GA-dependent; will be added when each feature reaches GitHub GA.

### Documentation references

- See `docs/cra-readiness.md` for the CRA deadline framing.
- See `docs/positioning.md` for the kit's position relative to Scorecard v6, zizmor, poutine, OSV-Scanner, Harden-Runner, and the broader OSS security ecosystem.
- See `docs/decisions/adr-001-sca-scanner-choice.md` for why OSV-Scanner v2 was chosen over Trivy / Grype / Snyk OSS as the SCA primary.

---

## OSS Security Policy as Code Starter Kit v5.8.1 — 2026-05-12

UX, contract, and privacy fixes following an internal audit. No new controls, profiles, flags (other than one privacy opt-in), schemas, or subcommands.

### ⚠️ Breaking default change — `target_path` (M-002)

`evaluation-report.json` and `evaluation-report.md` previously stored `target_path` as the resolved **absolute** path of the target on the operator's machine. When a report was attached to a PR artifact, GitHub Release, or vulnerability write-up, that value leaked the auditor's home directory and login name (the Windows and POSIX flavors of an operator's user directory both produce identifiable strings).

**New default (privacy-by-default):**

- `target_path` is the target's basename (e.g. `"hardened-repo"`)
- when the target is the current working directory, `target_path` is `"."`
- stdout / stderr operator messages still show the absolute path (local-only)
- SARIF already emitted `uri: "."` for repo-level findings and is unchanged

**Affected:** any pipeline / dashboard / database that parses `target_path` and expects an absolute path. Both contracts `reports/1.0` and `reports/0.3` (and `0.2`) are sanitized.

**Migration — opt back into the legacy behavior:**

```bash
python -m oss_policy_kit evaluate --target <repo> --profile <id> \
  --output-dir <dir> --include-absolute-path
```

Use `--include-absolute-path` only when downstream tooling specifically expects an absolute path; do not enable it for reports that will be published or shared.

### Fixed

- **Privacy: `target_path` no longer leaks the auditor's home directory.** See the breaking-default section above for details and the `--include-absolute-path` opt-in. (M-002)
- **`recommend-profile` no longer suggests `release-hardening-2` from a single workflow alone.** The heuristic now requires BOTH a CI signal (workflow / pipeline / buildspec) AND release-shaped evidence JSON to be present in the clone. Repositories with only one of the two signals fall back to `*-level-1`. The previous behavior over-recommended `release-hardening-2` for any repo carrying a single workflow file — including the intentionally-unsafe `examples/vulnerable-repo`. (M-005)
- **`collect-evidence --dry-run` no longer requires the target to exist.** Dry-run is preview-only; the existence check now only applies to the real collection path. (M-003)
- **`evaluate --output-dir` returns EXIT=2 (not EXIT=3) when the path is unwritable.** Permission errors, missing parents, or a non-directory at the path now surface as `Error: Cannot write to --output-dir '<path>': <reason>` instead of `Unexpected error: <OS message>`. (M-004)

### Added

- **`controls_total` in the `reports/1.0` file payload.** The compact stdout JSON summary already exposed this field; the file did not. The new top-level integer equals `sum(summary_by_status.values())`. Contracts `0.3` and `0.2` are not touched. Schema (`evaluation-report-v1.schema.json`) updated accordingly. (M-001)

### Deprecated

- **`--show-profiles` (root option).** Still works, but emits a deprecation warning on stderr. Use the `profiles` subcommand: `python -m oss_policy_kit profiles` (default compact), `--format detailed`, or `--format json`. (M-006)

### Docs

- `docs/cli-reference.md`: the "Quick reference" table now lists all 12 subcommands. The previous table omitted `scan-bicep`, `scan-cfn`, `scan-pulumi`, and `scan-k8s`. Notes for `evaluate`, `recommend-profile`, `collect-evidence`, and the root `--show-profiles` row updated to reflect the M-002 / M-005 / M-003 / M-006 fixes above.
- `docs/adoption-guide.md`, `docs/validation-walkthrough.md`, `docs/architecture.md`: switch examples and references to the `profiles` subcommand and document `--show-profiles` as a deprecated alias. The `recommend-profile` honesty callout is rewritten to reflect the AND requirement.
- `pipelines/README.md` (new): clarifies that `pipelines/azure/azure-pipelines.yml` is the project's own Azure DevOps self-config, not an example.
- `waivers/README.md` (new): clarifies the boundary between `waivers.example.yaml` (template for consumers) and `waivers.yaml` (the project's own, currently empty).

---

## OSS Security Policy as Code Starter Kit v5.8.0

This minor release continues the v5.7 catalog-quality and refactor trajectory. It is fully backwards-compatible: no profile id, control id, evaluator function object, report contract, or CLI surface changed. `EVALUATOR_REGISTRY` remains byte-equivalent across the v5.7 -> v5.8 transition (validated by dedicated invariant tests).

### Highlights

- **Catalog and profile invariant test suites.** Three new test modules pin properties that previously had to be checked by hand:
  - `tests/data/test_catalog_consistency.py` — every catalog control has a unique id, a known category, a recognized `lifecycle` / `assurance` value, and is either referenced by at least one bundled profile or marked deprecated.
  - `tests/data/test_evidence_schemas_versioned.py` — every packaged `evidence-*.schema.json` declares a `$schema` and an explicit `oss-policy-kit/evidence/.../v<n>` `schema_version`, and the packaged copy under `src/oss_policy_kit/data/schema/` matches the mirror under `reports/schema/` byte-for-byte.
  - `tests/application/test_profile_maturity_drift.py` — guards the `docs/profiles/overview.md` maturity matrix against silent drift (every bundled profile row reflects the profile's actual lifecycle composition).

- **`evaluators.py` decomposition steps 4-8 — five new public package boundaries.** Following the v5.7 introduction of `evaluators_governance.py` / `evaluators_supply_chain.py`, this release adds:
  - `evaluators_ci_cd.py` — workflow / pipeline / build CI controls (`CI-*`, platform-agnostic).
  - `evaluators_platform.py` — platform settings controls (`PLAT-*`, `GH-PLAT-*`, `AZ-PLAT-*`).
  - `evaluators_release.py` — release-process controls (`REL-*`, `GH-REL-*`, release-archive).
  - `evaluators_vuln_management.py` — vulnerability-management controls (`DEP-UPDATE-*`, dependency review, fuzzing aggregation).
  - `evaluators_sast.py` — dedicated SAST adapter boundary. `SAST-SEMGREP-064` moved here from `evaluators_supply_chain.py` so future v5.9 adapters (Trivy, Gitleaks, Grype) plug into a single surface.

  All five modules **re-export** the existing callables from `evaluators.py` — every shim returns `EVALUATOR_REGISTRY[cid] is fn`, so the registry is identity-equivalent to v5.7.0. A new test module (`tests/application/test_evaluators_v58_shims.py`) pins both the byte-equivalence guarantee and a disjointness guarantee across all eight pack boundaries (governance, supply-chain, ci_cd, platform, release, vuln_management, sast, containers).

- **Advisory profile banner expanded to the full bundled set.** Previously the `[advisory profile]` operator banner fired only for the IaC posture profiles. It now fires for every bundled advisory profile (`iac-terraform-baseline-1`, `iac-cfn-baseline-1`, `iac-pulumi-baseline-1`, `iac-bicep-baseline-1`, `kubernetes-baseline-1`, `container-baseline-1`, `webhook-security-1`, `appsec-sast-sca-1`, plus all `osps-*` / `slsa-*` / `ssdf-*` / `cis-*` / `owasp-*` / `s2c2f-*` / `cra-*` framework profiles). Operators now get consistent guidance to run `--fail-on degraded` (not `fail`) on every advisory profile.

- **Profile maturity matrix completed to all 36 bundled profiles.** `docs/profiles/overview.md` now lists every bundled profile with its `lifecycle` blend, `assurance` blend, recommended `--fail-on` setting, and adoption stage. The matrix is locked by `tests/application/test_profile_maturity_drift.py` so future profile additions or lifecycle promotions cannot silently desync from the docs.

- **15-minute quickstart guide.** New `docs/quickstart-15-min.md` walks a brand-new adopter from `pip install` to a passing gate against the hardened example in under 15 minutes (install -> `init` -> first `evaluate` -> read the report -> wire a CI gate -> add the first waiver). Cross-linked from the README and the documentation hub.

- **`scripts/validate-bundled-profiles.py`.** New maintainer-side validator that loads every bundled profile, checks each `control_ids` member against the catalog, surfaces unknown ids / removed ids / orphan controls, and emits a non-zero exit code on any drift. Wired into the maintainer self-check flow; the test suites covering the same invariants are the authoritative gate in CI.

### Documentation

- `docs/architecture.md` — new sections covering the eight v5.8 evaluator package boundaries (governance, supply-chain, ci_cd, platform, release, vuln_management, sast, containers) and the catalog / profile / evidence invariant test suites. The trust model and evidence semantics sections are unchanged.
- `docs/quickstart-15-min.md` — new (see above).
- `docs/profiles/overview.md` — maturity matrix now complete for all 36 bundled profiles.
- `waivers/waivers.example.yaml` — two new posture-control waiver examples (Kubernetes baseline + container baseline) to demonstrate the registry pattern for non-platform profiles.

### Fixes

- **Stripped UTF-8 BOM from three GitHub evidence schemas.** `evidence-github-environment-protection.schema.json`, `evidence-github-rulesets.schema.json`, and `evidence-github-secret-scanning.schema.json` carried a leading BOM that broke strict JSON Schema loaders on some toolchains. Both the packaged copies under `src/oss_policy_kit/data/schema/` and the public mirrors under `reports/schema/` are now plain UTF-8 without BOM.
- **README factual drift corrected.** "Current release" row, "Profiles" count (32 -> 36 bundled), "What's new" anchor, two-line bootstrap blurb, and pipeline exit codes (`0 / 1 / 2 / 3`) are now consistent with the published surface.
- **Helm pre-pass tmp directory leak.** `HelmRenderOutcome` now exposes the `tempfile.mkdtemp` directory created for `helm template --output-dir`; `scan-k8s` cleans it up in a `try/finally` after the K8s rule engine consumes the rendered manifests. Previous behavior left one `oss-policy-kit-helm-*` directory per `scan-k8s --helm-render` invocation under the system tmp dir.
- **`engine.evaluate_repository` default contract documented.** The signature still defaults `report_json_contract` to `"0.3"` (programmatic API stability for v4.x callers), but the parameter now carries an explicit comment pointing v5+ programmatic callers at `"1.0"`. The CLI, `oss-policy-kit.yaml` config loader, and `init` template continue to default to `"1.0"` as documented.
- **Bandit B506 suppressed with rationale on `cfn/scanner.py`.** The CloudFormation parser uses `yaml.load(..., Loader=_CfnSafeLoader)` where `_CfnSafeLoader` is a `SafeLoader` subclass that only adds CFN short-form intrinsic constructors. `yaml.safe_load` cannot accept a custom Loader, so the explicit `# nosec B506` keeps Bandit output clean without masking real findings.

### Breaking changes

None. v5.8.0 is fully backwards-compatible with v5.7.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes remain byte-stable.
- All v5.7.0 profile ids and control ids remain.
- `EVALUATOR_REGISTRY` is identity-equivalent across the v5.7 -> v5.8 transition (the five new shims re-export the same function objects).
- No new hard dependencies. The five new evaluator modules use only stdlib and existing internal imports.

### Notes

- Suite total: **1953 passed, 1 skipped** (full test run on Python 3.12 / Windows).
- `python -m ruff check src tests` clean. `python -m mypy --strict src` clean (88 source files).
- Bandit: 0 High, 0 Medium, 50 Low (informational; the previous Medium on the CFN parser is now an annotated false positive).

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.7.0

This minor release lands the four roadmap items declared in the v5.7 (Unreleased) section of the v5.6.0 changelog:

1. **Three new cloud-platform IaC parsers** — Pulumi (Python), CloudFormation (YAML + JSON), and Bicep — sharing the v5.5 Terraform evidence contract shape and the same honesty rules.
2. **Opt-in Helm template pre-pass for `scan-k8s`** — charts are now rendered through the system `helm` CLI instead of being silently skipped.
3. **Webhook receiver security pack** — `SEC-WEBHOOK-001` (signature validation) and `SEC-WEBHOOK-002` (replay defense) bundled into the new `webhook-security-1` profile.
4. **`evaluators.py` decomposition steps 2 & 3** — `evaluators_governance.py` and `evaluators_supply_chain.py` modules introduced as public package boundaries; `EVALUATOR_REGISTRY` is byte-equivalent across the v5.6 -> v5.7 transition (validated by a dedicated invariant test).

`reports/1.0`, `reports/0.3`, `reports/0.2` shapes remain byte-stable. No new hard dependencies were added; the new IaC scanners use stdlib (`ast`, `re`) or already-vendored deps (`PyYAML`).

---

### Highlights

- **New `scan-cfn` subcommand + 6 `IAC-CFN-*` controls.** `scan-cfn` walks `*.yaml` / `*.yml` / `*.json` / `*.template` files (skipping vendored / cache dirs), parses every CloudFormation template via PyYAML (with a tolerant loader that decodes short-form intrinsics like `!Ref`, `!Sub`, `!GetAtt` into the long-form dict shape), runs the bundled rule pack, and writes evidence under `.oss-policy-kit/evidence/iac-cfn.json` (schema `oss-policy-kit/evidence/iac-cfn/v1`). The 6 rules cover: public S3 (`IAC-CFN-001`), open management ports on `AWS::EC2::SecurityGroup` (`IAC-CFN-002`), IAM `AdministratorAccess` / wildcard Action+Resource (`IAC-CFN-003`), missing encryption-at-rest on S3 / RDS / EBS / DynamoDB / SNS / SQS (`IAC-CFN-004`), audit/logging gaps (`IAC-CFN-005`), and accidental public IPs (`IAC-CFN-006`). All 6 ship as `lifecycle: experimental`, `assurance: evidence-backed`. New advisory bundled profile `iac-cfn-baseline-1` (7 controls = 6 IAC-CFN-* + `GOV-EVIDFRESH-054`). No new dependency — PyYAML is already a hard dep.

- **New `scan-pulumi` subcommand + 6 `IAC-PUL-*` controls.** `scan-pulumi` walks `*.py` files, uses the stdlib `ast` module to extract Pulumi resource constructors (e.g. `aws.s3.Bucket(...)`, `pulumi_aws.iam.RolePolicyAttachment(...)`), and writes evidence under `.oss-policy-kit/evidence/iac-pulumi.json` (schema `oss-policy-kit/evidence/iac-pulumi/v1`). Best-effort by design: unresolved variable references and non-literal kwargs are treated as indeterminate (no false positives). The 6 rules cover: public storage (`IAC-PUL-001`), open management ports (`IAC-PUL-002`), IAM wildcards (`IAC-PUL-003`), missing encryption-at-rest (`IAC-PUL-004`), default network primitives (`IAC-PUL-005`), accidental public IPs (`IAC-PUL-006`). All 6 ship as `lifecycle: experimental`, `assurance: evidence-backed`. New profile `iac-pulumi-baseline-1`. **Scope:** Pulumi Python programs only; TypeScript / Go / .NET are out of scope for v5.7 and tracked for a future release.

- **New `scan-bicep` subcommand + 6 `IAC-BICEP-*` controls.** `scan-bicep` walks `*.bicep` files and uses a pure-Python regex tokenizer (no `bicep` CLI required, no extra deps) to extract `resource <symbolic> '<type>@<ver>' = { ... }` declarations with their literal property bodies, then runs the bundled rule pack. Evidence is written under `.oss-policy-kit/evidence/iac-bicep.json` (schema `oss-policy-kit/evidence/iac-bicep/v1`). The 6 rules cover: public storage accounts (`IAC-BICEP-001`), NSG security rules with management ports open to `*` (`IAC-BICEP-002`), high-privilege Azure role assignments (Owner / Contributor / User Access Administrator, by their built-in roleDefinition GUIDs) (`IAC-BICEP-003`), missing encryption on Storage / SQL / Disk (`IAC-BICEP-004`), sensitive resources without paired `diagnosticSettings` (`IAC-BICEP-005`), and direct `publicIPAddresses` declarations (`IAC-BICEP-006`). All 6 ship as `lifecycle: experimental`, `assurance: evidence-backed`. New profile `iac-bicep-baseline-1`.

- **Helm template pre-pass for `scan-k8s` (opt-in via `--helm-render`).** `scan-k8s --helm-render` discovers every `Chart.yaml` under the target, invokes the system `helm template` for each chart (no network access, no install — operates on the chart sources already in the clone), and merges the rendered manifests into the regular K8s scan. Charts that fail to render are recorded in `helm_render_errors` and the scan continues with what it could parse. When the `helm` CLI is not on `PATH`, the scanner records a diagnostic and continues without rendering (graceful degradation; never crashes). Six new fields are added to the `k8s-baseline.json` evidence shape: `helm_render_attempted`, `helm_available`, `helm_version`, `helm_charts_discovered`, `helm_charts_rendered`, `helm_render_errors`. Default behavior is unchanged (rendering is off unless `--helm-render` is passed).

- **Webhook receiver security pack** (`SEC-WEBHOOK-001`, `SEC-WEBHOOK-002`). Two new clone-visible signal controls covering the two most common webhook-receiver weaknesses: missing signature validation and missing replay defense. The kit walks up to 400 source files of recognized server-side languages (`.py`, `.js`, `.ts`, `.go`, `.rb`, `.java`, `.cs`, `.php`, `.rs`) and looks for the conjunction of (a) a webhook route declaration and (b) a recognized signature / replay primitive (e.g. `X-Hub-Signature-256`, `Stripe-Signature`, `X-Signature-Ed25519`, `hmac.compare_digest`, `X-GitHub-Delivery` dedupe, `idempotency-key`, …). Both controls return `not-applicable` when no webhook route is found in the clone (so non-receiver repositories are never penalized). Both ship as `lifecycle: experimental`, `assurance: signal`. New profile `webhook-security-1` (3 controls = `SEC-WEBHOOK-001` + `SEC-WEBHOOK-002` + `GOV-EVIDFRESH-054`).

- **`evaluators_governance.py` + `evaluators_supply_chain.py` package boundaries** (refactor steps 2 & 3). These modules are the new public surface for the governance and supply-chain control packs. They re-export the existing callables from `evaluators.py` via `build_governance_evaluators()` / `build_supply_chain_evaluators()` so that **`EVALUATOR_REGISTRY` stays byte-equivalent** across the v5.6 -> v5.7 transition. A dedicated invariant test (`test_governance_shim_returns_identical_callables` / `test_supply_chain_shim_returns_identical_callables`) pins the guarantee by asserting `EVALUATOR_REGISTRY[cid] is fn` for every shim-built entry. Future v5.8 work will move the function bodies into these modules incrementally so each move can be validated against the same guarantee in isolation.

---

### Catalog & profiles

- Bundled profiles: **32 -> 36** (added `iac-cfn-baseline-1`, `iac-pulumi-baseline-1`, `iac-bicep-baseline-1`, `webhook-security-1`).
- Catalog total: **+20 controls** (6 CFN + 6 PUL + 6 BICEP + 2 WEBHOOK). All 20 ship as `lifecycle: experimental`. CFN / Pulumi / Bicep are `assurance: evidence-backed`; SEC-WEBHOOK is `assurance: signal`.
- `recommend-profile` heuristic is unchanged for v5.7.0 — the four new profiles are deliberate operator choices, not auto-suggested. The `[advisory profile]` banner fires when one of the new IaC profiles is selected.

---

### CLI changes

- `evaluate` honors the v5.6 evidence-missing banner for the three new evidence files (`iac-cfn.json`, `iac-pulumi.json`, `iac-bicep.json`) — operators who run an evaluate against one of the four new profiles without first running the matching `scan-*` command get a prominent stderr note pointing them at the right command.
- `scan-k8s --helm-render` is the only behavioral switch on an existing CLI; default behavior is byte-stable.
- `scan-cfn`, `scan-pulumi`, `scan-bicep` are new positional-friendly subcommands (the leading-path dispatch in `prepare_cli_args` recognizes them so `python -m oss_policy_kit scan-cfn` works the same as `python -m oss_policy_kit scan-iac`).

---

### Breaking changes

None. v5.7.0 is fully backwards-compatible with v5.6.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes are byte-stable.
- All v5.6.0 profile IDs and control IDs remain.
- `EVALUATOR_REGISTRY` is byte-equivalent across the v5.6 -> v5.7 transition — the governance / supply-chain extraction is a re-export, not a move.
- All new controls are `experimental` and only fire when included in a profile (the four bundled `*-baseline-1` / `webhook-security-1` profiles are the only profiles that include them today).
- No new hard dependencies. CFN uses PyYAML (already a hard dep); Pulumi uses stdlib `ast`; Bicep is pure regex; the Helm pre-pass shells out to the system `helm` CLI only when `--helm-render` is explicitly requested.

---

### Notes

- New tests: 59 new cases across `tests/application/test_evaluators_iac_cfn.py`, `tests/application/test_evaluators_iac_pulumi.py`, `tests/application/test_evaluators_iac_bicep.py`, `tests/application/test_evaluators_webhook.py`, `tests/application/test_evaluators_governance_shim.py`, `tests/application/test_helm_renderer.py`, and `tests/cli/test_scan_cfn_pulumi_bicep.py`. Suite total: **870 -> 929 passed**, 1 skipped.
- Active runtime probes remain explicitly **out of scope**. The kit stays clone-visible by design.

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.6.0

### Added (already landed in this dev cycle)

- **Native Kubernetes manifest coverage + new `kubernetes-baseline-1` advisory profile.** New `scan-k8s` subcommand walks `*.yaml` / `*.yml` files under the target (skipping `.git`, `.terraform`, `node_modules`, `.venv`, `__pycache__`, `dist`, `build`, `.oss-policy-kit`), detects Helm templates by their `{{ ... }}` markers and skips them with a diagnostic, parses every multi-doc YAML via PyYAML's `safe_load_all`, runs the bundled rule pack, and writes evidence under `.oss-policy-kit/evidence/k8s-baseline.json` (schema `oss-policy-kit/evidence/k8s-baseline/v1`). Sixteen new `K8S-*` controls split as: ten Pod Security Standards rules (`K8S-PSS-001..010` covering privileged containers, hostPID/hostNetwork/hostPath usage, capability adds, runAsRoot, privilege escalation, read-only root filesystem, automountServiceAccountToken pinning, and floating image tags); five RBAC rules (`K8S-RBAC-001..005` covering wildcard verbs, cluster-admin bindings, default ServiceAccount in default namespace, ClusterRole wildcard resources, and broad secrets reads); and one NetworkPolicy presence rule (`K8S-NETPOL-001`). All sixteen ship as `lifecycle: experimental`, `assurance: evidence-backed`. New advisory bundled profile `kubernetes-baseline-1` (19 controls = 16 K8S-* + 3 sustaining governance). Bundled profiles: **31 → 32**. Lives in `application/evaluators_k8s.py` + `infrastructure/k8s/scanner.py` and is wired via `_load_k8s_evaluators()`. PyYAML is already a hard dependency, so no `not_available` path is needed (unlike `scan-iac`). Test surface: 44 new cases in `tests/application/test_evaluators_k8s.py` plus 4 CLI smoke cases in `tests/cli/test_scan_k8s.py`. Suite total after this commit: **820 passed**.

- **Container hardening pack + new `container-baseline-1` advisory profile.** Seven new experimental controls extending the existing `CONT-IMAGE-001/002/003` family with clone-visible Dockerfile / workflow signals: `CONT-RUNTIME-001` (multi-stage build), `CONT-RUNTIME-002` (HEALTHCHECK declared), `CONT-RUNTIME-003` (no `curl|bash` / `wget|sh` patterns in RUN), `CONT-RUNTIME-004` (`.dockerignore` present), `CONT-RUNTIME-005` (apt-get hygiene: `--no-install-recommends` or cache cleanup), `CONT-RUNTIME-006` (OS package versions pinned in apt/apk install), and `CONT-SIGN-001` (image signed via cosign or GitHub artifact attestations: `sigstore/cosign-installer`, `actions/attest-build-provenance`, `actions/attest-sbom`, `gh attestation`). Each rule degrades to `NOT_APPLICABLE` when there is no Dockerfile in the clone (so non-containerized repos do not penalty themselves). All seven ship as `lifecycle: experimental`, `assurance: signal`. Bundled into the new `container-baseline-1` advisory profile (13 controls total, including `CONT-IMAGE-001/002/003` and three sustaining governance controls). Bundled profiles: **30 → 31**. Lives in `application/evaluators_containers.py` and is wired via `_load_container_evaluators()`. Test surface: 33 new cases in `tests/application/test_evaluators_containers.py`.

- **Internal `evaluators_common.py` extraction (refactor step 1).** Extracted the small set of cross-module helpers (`evidence_is_api_backed`, `evidence_placeholder_outcome`, `validate_json_evidence`, `is_valid_sha256_digest`, `load_packaged_schema`) plus the placeholder/invalid-digest reason strings into `application/evaluators_common.py`. `evaluators.py` re-imports them under their underscore-prefixed legacy names so every existing call site keeps byte-equivalent semantics. Net effect: `evaluators.py` shrinks ~123 lines (4926 → 4803) and the new evaluator modules (`evaluators_iac`, `evaluators_fuzzing`, and the upcoming `evaluators_containers` / `evaluators_k8s`) can import shared utilities without going through the megafile. `EVALUATOR_REGISTRY` membership unchanged; suite passes 731/731.

- **`SEC-FUZZ-001` — fuzzing presence signal.** New experimental control under the `vulnerability_management` category that PASSes when any of the following clone-visible signals is detected: a populated `fuzz/` / `fuzzing/` / `fuzzers/` / `tests/fuzz/` directory; a fuzz-target filename (`fuzz_target*`, `_fuzz.py`, `_fuzz.go`, `fuzz.cc`, …); a known fuzzing-runner reference inside the first 4 KiB of code/config files (`atheris`, `libfuzzer`, `honggfuzz`, `cifuzz`, `go-fuzz`, `oss-fuzz`, `cargo-fuzz`, `clusterfuzzlite`); or an OpenSSF Scorecard `Fuzzing` check with `score >= 7` from the optional Scorecard JSON evidence already wired through `EvalContext.scorecard`. Without any of those, the control returns `manual-review-required` with remediation pointing to OSS-Fuzz / ClusterFuzzLite / cifuzz / atheris. Lifecycle `experimental`, assurance `signal`, weight `2`. Bundled into `github-level-3`, `azure-level-3`, `aws-level-3`, `github-release-hardening-3`, `azure-release-hardening-3`, and `aws-release-hardening-3`. Lives in its own module (`application/evaluators_fuzzing.py`) and is wired via `_load_fuzzing_evaluators()` so the import-time registry stays small.

### Removed (already landed in this dev cycle)

- **`AWS-CC-046` deleted (and the entire CodeCommit collector path that fed it).** Deprecated in v5.4.0; AWS CodeCommit upstream entered maintenance mode in 2024-07 and is closed to new customers. This release removes:
  - The `AWS-CC-046` catalog entry, its evaluator (`eval_aws_cc_046`), the schema-loader helper (`_aws_codecommit_review_schema`), and its `EVALUATOR_REGISTRY` slot.
  - The `evidence-aws-codecommit-review-posture.schema.json` schema (both the packaged copy and the `reports/schema/` mirror).
  - The CodeCommit branch of `AWSEvidenceCollector` (`_collect_codecommit`, `_normalize_codecommit_name`, the approval-rule template helpers, and the integration in `collect()`).
  - The CodeCommit entry in `evidence_scaffold.py` (`aws-codecommit-review-posture.json` template) and the matching member of `AWS_EVIDENCE_FILENAMES` in `profile_hints.py`.
  - The CodeCommit row in `collect-evidence --platform aws --dry-run` and the `--repo` requirement on the AWS path. `--repo` is still accepted on the CLI for GitHub / Azure DevOps; AWS now drives only off `AWS_CODEBUILD_PROJECT` and `AWS_CODEPIPELINE_NAME`.
  - All AWS-CC-046 references from `docs/controls-catalog.md`, `docs/architecture.md`, `docs/adoption-guide.md`, `docs/collector-parity.md`, `docs/osps-mapping.md`, `docs/profiles/overview.md`, `docs/profiles/release-hardening-3-howto.md`, `docs/profiles/aws.md`, `docs/azure-aws-collector-privacy.md`, and `docs/evidence-pack.md`, plus the descriptive prose in `aws-level-3` / `aws-release-hardening-3` profile YAMLs.
  - Suite total: **720 → 717** (3 CodeCommit-specific tests removed; no test failures introduced).

  External profiles still referencing `AWS-CC-046` should pin to v5.5.x or migrate to a different SCM signal. The other AWS controls (`AWS-CP-044`, `AWS-CB-045`, `AWS-PIPEIAM-056`, `AWS-CBIDENT-057`) continue to cover the dominant AWS CI/CD path.

`reports/1.0`, `reports/0.3`, `reports/0.2` shapes remain byte-stable. No new hard dependencies.

---

## OSS Security Policy as Code Starter Kit v5.5.0

This minor release adds **native Terraform / OpenTofu IaC posture coverage** as the headline feature. The kit now ships an in-process HCL parser, a 12-rule pack covering the highest-leverage clone-visible IaC risks, a new `scan-iac` subcommand, and an advisory bundled profile (`iac-terraform-baseline-1`). Mirrors the v5.4.0 SAST integration shape exactly: same evidence contract, same honesty when the parser library is missing.

---

### Highlights

- **New `scan-iac` subcommand + 12 `IAC-TF-*` controls.** `scan-iac` walks `*.tf` files (skipping `.terraform`, `node_modules`, `.git`, `.venv`, `__pycache__`, `dist`, `build`, `.oss-policy-kit`), parses HCL via `python-hcl2`, runs the bundled rule pack, and writes evidence under `.oss-policy-kit/evidence/iac-terraform.json` (schema `oss-policy-kit/evidence/iac-terraform/v1`). Each `IAC-TF-*` control is a thin reader of that evidence file. The 12 rules cover: object storage public access (`IAC-TF-001`), open management ports (`IAC-TF-002`), IAM AdministratorAccess / wildcard Action+Resource (`IAC-TF-003`), missing encryption-at-rest (`IAC-TF-004`), audit/logging gaps (`IAC-TF-005`), default-VPC reliance (`IAC-TF-006`), accidental public IPs (`IAC-TF-007`), missing owner/cost_center tags (`IAC-TF-008`), unpinned providers (`IAC-TF-009`), local backend state (`IAC-TF-010`), production data stores missing `lifecycle.prevent_destroy` (`IAC-TF-011`), and `data.aws_iam_policy_document` wildcard principals (`IAC-TF-012`). All 12 ship as `lifecycle: experimental`, `assurance: evidence-backed`. `python-hcl2` is **not** a hard dependency; install the iac extra (`pip install 'oss-policy-kit[iac]'`) when you want real findings, otherwise evidence is written with `status: not_available` and evaluators report `manual-review-required`.

- **New bundled profile `iac-terraform-baseline-1`** (15 controls = 12 IAC-TF-* + 3 sustaining governance). Multi-platform, advisory by design. Recommended `--fail-on degraded` only. The `[advisory profile]` banner fires when this profile is selected. Total bundled profiles: **29 → 30**.

- **Documentation:** new `docs/iac-terraform.md` with the full adoption playbook (rule reference, CLI flags, honesty contract, composition patterns with existing platform ladders, waiver guidance, roadmap).

---

### Improvements

- `pyproject.toml` adds the `iac` extra (`python-hcl2>=6.1`) and rolls it into `all` and `dev`.
- `EvalContext`-shaped evaluators are wired via a separate `_load_iac_evaluators()` loader so the existing import-time registry stays small and the package boundary is clean (preview of the v5.6 evaluators-package refactor).
- `oss-policy-kit/evidence/iac-terraform.schema.json` ships under `data/schema/` for downstream consumers that want to validate the evidence shape.

---

### Breaking changes

None. v5.5.0 is fully backwards-compatible with v5.4.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes are byte-stable.
- All v5.4.0 profile IDs and control IDs remain.
- `IAC-TF-*` controls are `experimental` and only fire when included in a profile (the bundled `iac-terraform-baseline-1` is the only profile that includes them today).
- `python-hcl2` is an optional extra. Existing installs continue to work without it; the IaC controls degrade to `manual-review-required`.

---

### Notes

- Removal of `AWS-CC-046` (deprecated in v5.4.0) is still scheduled for v5.6.0.
- The internal refactor of `application/evaluators.py` into a category-based package is staged for v5.6 alongside additional cloud-platform IaC parsers (Pulumi / CloudFormation / Bicep).
- New tests: 23 invariants in `tests/application/test_evaluators_iac.py` (including parametrized vulnerable+hardened pairs for every rule) and 4 CLI smoke cases in `tests/cli/test_scan_iac.py`. Suite total: **689 → 720 passed**.

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.4.0

This minor release moves the kit from "evaluator only" to "starter kit you can actually adopt": it adds the `init` wizard, makes `evaluate` config-aware, ships an official **GitHub Action** for the Marketplace, and introduces the first **real SAST integration** (Semgrep) with a stable evidence contract. Existing contracts (`reports/1.0`, profile IDs, control IDs, evidence schemas) are unchanged.

---

### Highlights

- **Seven new bundled framework-alignment profiles** (multi-platform, no platform prefix): `osps-baseline-1` (OpenSSF OSPS Baseline), `slsa-build-l2-1` (SLSA v1.1 Build L2), `ssdf-baseline-1` (NIST SP 800-218), `cis-supply-chain-1` (CIS Software Supply Chain Security Benchmark v1.0), `owasp-cicd-top10-1` (OWASP CI/CD Top 10 2022), `s2c2f-l1-1` (Microsoft S2C2F Level 1, OSS consumption baseline), and `cra-eu-strict-1` (EU CRA full-obligations track for 2027-12-11). All seven combine existing controls from the 70-control catalog into framework-specific bundles; **no new control IDs were added**. Two profiles are hard-gate-capable when evidence is present (`slsa-build-l2-1`, `cra-eu-strict-1`); the other five are advisory mappings (`--fail-on degraded` recommended). Detailed mapping per framework documented in `docs/framework-alignment.md`. The `recommend-profile` heuristic does not auto-suggest these profiles - they are deliberate operator choices, mirroring the existing pattern for `cra-eu-ready-1`.

- **`SAST-SEMGREP-064` promoted to `lifecycle: stable`** and new bundled profile **`appsec-sast-sca-1`** (11 controls) introduced as the first profile to consume it. The AppSec native bundle combines SAST (`SEC-CODEQL-010`, `SAST-SEMGREP-064`), SCA (`SEC-DEPREV-011`, `DEP-UPDATE-001`, `SEC-PINLOCK-052`), secret scanning (`SEC-SECRETS-050`, `SEC-GITIGNORE-051`, `GH-PLAT-026`), and dependency integrity controls (`CI-PIN-008`, `CI-WFCALLSHA-055`), plus governance sustaining (`GOV-WAIV-014`). It is **hard-gate-capable when paired with `oss-policy-kit scan-sast`**; without the SAST evidence file, `SAST-SEMGREP-064` returns `manual-review-required` (does not trip `--fail-on fail`). Total bundled profiles: **21 → 29**.

- **New `init` subcommand**: zero-friction project bootstrap.
  - Detects the CI platform (GitHub / Azure / AWS) and primary language stack from the repository layout, reusing the same heuristic that powers `recommend-profile`.
  - Writes a persisted `oss-policy-kit.yaml` config (schema `oss-policy-kit/config/v1`) capturing the chosen profile, fail-on policy, output directory, detected signals, and generator metadata.
  - Optional flags compose into a single run: `--with-waivers`, `--with-evidence`, `--with-workflow`.
  - Idempotent by default; `--dry-run` previews every action; `--format json` emits a stable JSON shape (`oss-policy-kit/init-result/v1`).

- **`evaluate` is now config-aware**. When `--profile` is omitted, `evaluate` looks for `oss-policy-kit.yaml` under `--target` and uses the recorded profile. The fallback is logged on stderr (`Using profile from oss-policy-kit.yaml: ...`) so operators always know which profile is being applied. Explicit `--profile` always wins.

- **GitHub Action published as a composite action** (`action.yml` at repository root). Inputs map 1:1 to CLI flags; outputs expose absolute paths to the generated reports and the captured exit code. SARIF is opt-in. Pinning by tag (`@v5.4.0`), branch (`@v5`), or commit SHA all work.

- **New `scan-sast` subcommand + `SAST-SEMGREP-064` control**. `scan-sast` runs Semgrep (when installed) against the target and writes a normalized evidence file (`.oss-policy-kit/evidence/sast-semgrep.json`, schema `oss-policy-kit/evidence/sast-semgrep/v1`). `SAST-SEMGREP-064` (lifecycle: `stable`, assurance: `evidence-backed`) consumes that evidence: HIGH/CRITICAL findings → `fail`; missing or `not_available` evidence → `manual-review-required` with explicit remediation. Semgrep is **not** a hard dependency: `pip install semgrep` is documented but optional.

- **`AWS-CC-046` deprecated; scheduled for removal in v5.6.0.** AWS CodeCommit entered maintenance mode upstream in 2024-07 and is closed to new customers. The control is not bundled into any profile, so default flows are unaffected. The catalog entry now carries `lifecycle: deprecated` and a `deprecation_note` pointing to v5.6.0 removal. External profiles that reference `AWS-CC-046` should pin to v5.5.x or migrate to a different SCM signal before v5.6.0. The other AWS controls (`AWS-CP-044`, `AWS-CB-045`, `AWS-PIPEIAM-056`, `AWS-CBIDENT-057`) remain stable and continue to cover the dominant AWS CI/CD path.

---

### Improvements

- `prepare_cli_args` allowlists `init` and `scan-sast` so positional invocations dispatch correctly.
- `docs/cli-reference.md` gains a "Project Initialization" section and updated quick-reference table.
- `docs/github-action.md` documents the Marketplace action with inputs, outputs, permissions, and SARIF forwarding.
- `templates/workflows/oss-policy-kit-marketplace-action.yml` is a copy/paste reusable workflow that consumes the published action.
- Plugin entry-point loader for external evaluators is preserved unchanged; built-in IDs cannot be overridden.

---

### Breaking changes

None. v5.4.0 is fully backwards-compatible with v5.3.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes are byte-stable.
- All v5.3.0 profile IDs and control IDs remain.
- The new `oss-policy-kit.yaml` config is **optional**: existing pipelines that pass `--profile` explicitly behave identically.
- `SAST-SEMGREP-064` is `stable` and is bundled into `appsec-sast-sca-1`. Profiles that omit the control retain v5.3.0 behavior; existing reports do not change shape.

---

### Notes

- This is a minor release in the `5.x` line.
- New tests:
  - `tests/cli/test_init.py` — 12 cases for `init`.
  - `tests/application/test_config_loader.py` — config parsing happy/sad paths.
  - `tests/cli/test_evaluate_with_config.py` — integration tests for `evaluate` reading `oss-policy-kit.yaml`.
  - `tests/application/test_profile_schemas.py` — 5 parametrized invariants validating every bundled profile (required fields, id matches directory, controls exist in catalog, no duplicates, floor of 21 profiles).
- `appsec-sast-sca-1` is shipped in this release alongside the promotion of `SAST-SEMGREP-064` to `stable`; both items are documented above under Highlights and `docs/profiles/overview.md` / `docs/framework-alignment.md`.
- New tests covering the AppSec native bundle: `tests/application/test_appsec_sast_sca_1.py` (profile invariants and honest-gap behavior when SAST evidence is absent).

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.3.0

This minor release is a **maturity / metadata** release: it promotes the four `experimental` controls introduced in v5.1.0 / v5.2.0 to `stable`, sharpens the **CRA boundary** of the two hybrid profiles, and documents the concrete plan for the next collector parity expansion.

---

### Highlights

- **Lifecycle promotion**: `AUDIT-STREAM-060`, `PROV-VERIFY-061`, `GH-RUNNER-062`, `RELEASE-ARCHIVE-063` move from `experimental` → `stable`. After a full minor cycle (v5.1.0 + v5.2.0) of maintainer validation against the bundled hardened fixture, the contracts are solid enough to commit to `5.x` wire stability.
- **Hybrid profile sharpening**: `github-aws-level-2` and `github-azure-level-2` `description:` fields gain an explicit **CRA caveat**: "this hybrid does not satisfy EU Cyber Resilience Act single-product evidence; CRA expects per-product SBOM and provenance bound to one shipping pipeline. Run `cra-eu-ready-1` or one of the platform-specific `*-release-hardening-3` profiles for CRA-aligned posture." This matches the existing `posture: multi_platform_advisory_hybrid` honesty contract.
- **Collector parity plan**: `docs/collector-parity.md` documents the next collector expansion targets (audit-log streaming on GitHub / Azure / AWS, runner-groups on GitHub, provenance verification via `gh attestation verify`).

---

### Improvements

- Catalog `lifecycle` for the four v5.1.0 / v5.2.0 controls is now `stable`. `profiles --format json` continues to expose `lifecycle` per control as before.
- `docs/collector-parity.md` "Planned collector additions (post-v5.2.0)" section makes the operator expectation explicit until the next collector implementation lands.

---

### Breaking changes

None. v5.3.0 is fully backwards-compatible with v5.2.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes are byte-stable.
- All v5.2.0 profile IDs and control IDs remain.
- Lifecycle change from `experimental` → `stable` is a tightening of the maintainer commitment, not a behavioral change.

---

### Notes

- This is a minor release in the `5.x` line.
- Collector implementations for the new endpoints are tracked for v5.3.x or v5.4.x (separate work; not in this release).
- No new tests were added for v5.3.0 — the existing 539 pass with the lifecycle metadata change.

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.2.0

This minor release introduces the **first non-platform-prefixed profile** (`cra-eu-ready-1`), adds two evidence-collectable controls, and matures the loader / `profiles --format json` to surface multi-platform regulatory profiles. EU CRA reporting deadline (2026-09-11) is the driver.

---

### Highlights

- New profile **`cra-eu-ready-1`** — multi-platform advisory profile mapping the kit's existing controls to **EU Cyber Resilience Act** preparation. 12 controls covering CycloneDX SBOM, vulnerability handling, branch-protection (history integrity), audit-log streaming, signed-provenance verification, and 10-year release archival. Posture: `advisory`. Recommended `--fail-on degraded` only. **First non-platform-prefixed profile in the catalog.**
- Added control **`GH-RUNNER-062`** (lifecycle: `experimental`, assurance: `signal`) — closes OWASP CICD-SEC-7 (Insecure System Configuration) on the GitHub side. Direct response to the 2026-03 trivy-action force-push incident: detects PR-triggered self-hosted workflows (FAIL), self-hosted without `ephemeral` label (manual-review-required), and uniform `[self-hosted, ephemeral]` posture (PASS at signal grade). Evidence-backed promotion via `.oss-policy-kit/evidence/runner-groups.json`.
- Added control **`RELEASE-ARCHIVE-063`** (lifecycle: `experimental`, assurance: `signal`) — closes NIST SSDF PS.3 (Archive & protect each release) GAP. Signal layer detects `RELEASE_ARCHIVAL.md`, `.github/release-archival.yml`, or "release archival" / "retention policy" sections in `docs/release-readiness.md`. Evidence-backed via `.oss-policy-kit/evidence/release-archival-policy.json` with `retention_years` (≥10 aligns with EU CRA), `archive_destination`, and `vulnerability_handling_doc`.

---

### Improvements

- **Loader** now accepts profile IDs without a platform prefix. `profile-list/v2` emits `family: "multi"` for those profiles; the existing 20 profiles continue to emit `family: github | azure | aws`.
- **`profiles --format json`** gains `posture: "framework_aligned_advisory"` and `live_signal_posture: "regulatory_mapping_no_release_gate"` for regulatory profiles.
- **`profiles --family multi`** filter is now valid (in addition to `github | azure | aws`).
- **`recommend-profile`** does not suggest non-platform profiles — they are regulatory mappings, not heuristic recommendations.
- **`docs/framework-alignment.md`** EU CRA section now references `cra-eu-ready-1` directly.
- New JSON Schema `evidence-runner-groups.schema.json` (v1) and `evidence-release-archival-policy.schema.json` (v1) (mirrored under `reports/schema/`).
- Bundled hardened fixture grew two synthetic evidence files (`runner-groups.json`, `release-archival-policy.json`) so `*-release-hardening-3` profiles continue to reach `summary_by_status.fail == 0`.

---

### Breaking changes

None. v5.2.0 is fully backwards-compatible with v5.1.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes are byte-stable.
- All v5.1.0 profile IDs and control IDs remain.
- v5.0.0 / v5.1.0 evidence files continue to validate.

The new control IDs (`GH-RUNNER-062`, `RELEASE-ARCHIVE-063`) only appear when a profile that includes them is selected.

---

### Notes

- This is a minor release in the `5.x` line.
- The two new controls and the new profile are marked `lifecycle: experimental`. They will be promoted to `stable` after one minor cycle of operator feedback.
- `cra-eu-ready-1` is **not** a CRA certification claim. Honesty contract is in the profile YAML `description:` and in `docs/framework-alignment.md` (EU Cyber Resilience Act section).
- Suite: 539 passed, 1 skipped (vs. 519 in v5.1.0).

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.1.0

This minor release closes two long-standing framework-alignment gaps in the bundled catalog without breaking any existing contract: **OWASP CICD-SEC-10 (logging/visibility)** and **SLSA Build L2 "Provenance signed"** both move from PARTIAL/GAP to YES via two new evidence-backed controls.

---

### Highlights

- Added control **`AUDIT-STREAM-060`** (lifecycle: `experimental`, assurance: `evidence-backed`) — verifies organization-level audit log streaming to a centralized SIEM / object store. Closes OWASP CICD-SEC-10, AWS Well-Architected "Enable Traceability" (PARTIAL), and Azure DevOps "Audit logs / SIEM" (GAP→YES). Signal-grade fallback when no evidence file is present.
- Added control **`PROV-VERIFY-061`** (lifecycle: `experimental`, assurance: `evidence-backed`) — verifies that the build provenance attestation is independently verifiable (sigstore / `gh attestation verify`). Closes SLSA Build L2 PARTIAL → YES. Reads a new optional `verification:` block on `*-provenance-artifact.json` files.
- Both new controls are wired into all 6 hard-gate profiles (`*-level-3`, `*-release-hardening-3`).
- Refreshed `docs/framework-alignment.md` with SLSA v1.2 Source Track section, EU CRA section (with honesty contract), and a "NIST SP 800-218A AI" out-of-scope acknowledgement.
- Added `docs/v5.1.0-migration-guide.md` documenting the additive changes.

---

### Improvements

- New JSON Schema `evidence-audit-log-streaming.schema.json` (v1) for the `audit-log-streaming.json` evidence file.
- New JSON Schema `evidence-github-provenance-artifact.schema.json` (v1), mirroring the Azure/AWS shape.
- Existing `evidence-azure-provenance-artifact.schema.json` and `evidence-aws-provenance-artifact.schema.json` gain an optional `verification:` block (additive; old files still validate).
- `docs/release-readiness.md` adds an explicit **EU CRA awareness — 2026-09-11 reporting deadline** block calling out SBOM, retention, and vulnerability-handling requirements that the kit's existing controls support technically (without claiming legal compliance).
- The bundled hardened fixture grew three synthetic evidence files (`audit-log-streaming.json`, `github-provenance-artifact.json`, plus `verification:` blocks added to the existing Azure/AWS provenance files) so the 6 hard-gate profiles still reach `summary_by_status.fail == 0` end-to-end.

---

### Breaking changes

None. v5.1.0 is fully backwards-compatible with v5.0.0:

- `reports/1.0`, `reports/0.3`, `reports/0.2` shapes are byte-stable.
- The 20 existing profile IDs and 65 v5.0.0 control IDs are unchanged.
- v5.0.0 evidence files continue to validate.

The two new control IDs (`AUDIT-STREAM-060`, `PROV-VERIFY-061`) appear as new rows in `results[]` only when a profile that includes them is selected (i.e. one of the 6 hard-gate profiles).

---

### Notes

- This is a minor release in the `5.x` line.
- The two new controls are marked `lifecycle: experimental` — they will be promoted to `stable` after one minor cycle of operator feedback.
- The kit does **not** claim CRA certification; the framework-alignment table is mapping documentation, not a compliance attestation.
- Review `docs/v5.1.0-migration-guide.md` for the verification recipe.

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v5.0.0

This major release graduates the evaluation report to a stable wire contract (`reports/1.0`), introduces the Evidence Model v2 with explicit trust semantics, adds SARIF 2.1.0 output for direct ingestion by code-scanning systems, removes the legacy profile alias `github-release-hardening`, and tightens the public-hygiene posture of the repository. Older report contracts remain selectable for the entire `5.x` line so downstream parsers can migrate at their own pace.

---

### Highlights

- Promoted the evaluation JSON report to the new default contract `reports/1.0`, decoupled from the package version
- Introduced the Evidence Model v2 with structured per-result `evidence` objects, explicit trust levels, freshness and attestation status, and limitation text
- Added SARIF 2.1.0 output via `--sarif-output PATH` on `evaluate`, with stable per-finding fingerprints and honest repository-level vs file-level location handling
- Removed the legacy bundled profile alias `github-release-hardening`, with an actionable migration error pointing to the canonical `github-release-hardening-1`
- Removed `reports/0.1` from the CLI selector, replaced by an explicit migration error
- Re-encoded the bundled v3 evaluation-report schema as UTF-8 without BOM for cleaner downstream validation
- Added a public-hygiene scanner (`scripts/check_public_hygiene.py`) used as a release gate
- Added a documented signal-control audit so a `pass` on a signal-grade control is never confused with end-to-end proof

---

### Improvements

- Better wire stability for downstream tooling through a strict (`additionalProperties: false`) report schema with explicit `extensions.x_*` growth surface
- Stronger trust semantics: keyword-only matches map to `heuristic_signal` evidence and cannot project to `verified` trust, even when status is `pass`, even on hard-gate profiles
- Clearer profile metadata in the v1 report (`profile.{id, title, family, level, posture, is_release_track, recommended_gate}`) and consolidated `scorecard.{path, supplemental}` block
- Deterministic `results_digest` (sha256 over canonical control-result fields) for drift comparison across runs
- Confidence enum normalization (`high|medium|low|none`) on emission for `1.0`; `0.3`/`0.2` payloads remain byte-for-byte unchanged
- Honest SARIF projection: repository-level findings emit `uri: "."` and omit `region` (no fake line ranges); file-backed findings emit paths relative to `%SRCROOT%`; `properties.security-severity` is derived from weight × status
- Stable SARIF deduplication via `partialFingerprints.controlAndProfile/v1`
- Hard-gate profiles continue to fire the runtime `_HARD_GATE_EVIDENCE_PROFILES` warning when evidence is missing or contains placeholders, and the `evidence.limitations` array now surfaces the signal-cap rule per result
- Migration guidance is first-class: the report payload includes a `migration` block when legacy artifacts are encountered during evaluation
- Public-facing documentation expanded with the v5.0.0 migration guide, the `reports/1.0` contract reference, the signal-control audit, and the Azure/AWS collector privacy boundary

---

### Onboarding, docs, and CI diagnostics

- Reorganized the public documentation surface so onboarding stays in `README.md` while reference material lives in `docs/`. The README is now ~190 lines and links to dedicated pages for the validation walkthrough, the full CLI reference, and how to interpret report statuses
- Added `docs/validation-walkthrough.md` with the step-by-step demo (CLI help, profile discovery, fixture comparison, controls table, CI gating) using reproducible command and report evidence
- Added `docs/cli-reference.md` consolidating the public CLI surface (subcommands, flags, exit codes, examples) in one place
- Added `docs/results-guide.md` covering result statuses, automation limits, applicability, and the v1.0 report top-level keys
- Updated `docs/README.md` so the documentation hub points at the new walkthrough/reference/results-guide trio without losing existing entries
- CI diagnostics: the `quality` job in `.github/workflows/github-ci-cd.yml` now uploads `./out/**` as an `oss-policy-kit-ci-out-${{ github.run_id }}` artifact with `if: always()`, `if-no-files-found: warn`, and 14-day retention. Reports remain available even when the self-check gate fails, using the same SHA-pinned `actions/upload-artifact@v4` already in use elsewhere

---

### Internal CLI maintenance

- Modularized `src/oss_policy_kit/cli/main.py` (formerly ~1,700 lines) into focused modules without changing the public CLI contract: `cli/help_text.py` (epilogs), `cli/common.py` (shared Typer app, console plumbing, `execute_evaluate`), `cli/profiles.py`, `cli/evaluate.py`, `cli/batch.py`, `cli/evidence.py`, `cli/reports.py`, and `cli/recommend.py`
- `cli/main.py` is now a slim entrypoint (≈40 lines) that re-exports `app` and `prepare_cli_args` so existing imports such as `from oss_policy_kit.cli.main import app, prepare_cli_args` keep working
- All seven subcommands (`profiles`, `evaluate`, `evaluate-many`, `scaffold-evidence`, `collect-evidence`, `diff-reports`, `recommend-profile`) plus the root-callback compatibility entry retain the same flags, exit codes, and report shapes
- No new flags, schemas, control IDs, profile IDs, or behaviors were introduced by the refactor; `ruff check`, `ruff format --check`, `mypy --strict`, and the full pytest suite (494 passed, 1 skipped) continue to pass

---

### Post-raio-x docs and CI uplift (no behavior change)

- Documented `evaluate-many --skip-non-repos` contract: the heuristic requires a primary signal **at the child root**; modern monorepos with manifests in subfolders are correctly skipped (`docs/cli-reference.md`)
- Added a defensive caveat to `recommend-profile` in `docs/cli-reference.md` and `docs/results-guide.md`: presence of `release-hardening-*` evidence templates can trigger a release-hardening suggestion even before the templates are filled. The same hint is now appended to the `release-hardening-2` rationale strings emitted by `application/profile_hints.py` so the warning travels with the recommendation
- Added `docs/controls-catalog.md`: single-page catalog of all 65 controls (category, assurance, weight, profile membership) with a per-control profile membership index. Linked from `docs/README.md`
- Cross-linked the v3.0.0 → v4.0.0 → v5.0.0 migration guides via "See also" sections; added a Migration guides block to `docs/README.md`
- Added a header docstring to `scripts/demo-video.ps1` clarifying it is a maintainer convenience script (not used by tests, CI, or packaging) and listed it explicitly in the README's Maintainer Self-Check section together with the other maintainer-only scripts
- Added a callout to `docs/profiles/overview.md` and reinforced the README At-A-Glance row stating that `github-aws-level-2` and `github-azure-level-2` are advisory-only and must not be wired as a release or PR gate
- Expanded `docs/profiles/deferred-followups.md` with a "Future considerations (post-v5.0.0, not in current scope)" section summarizing conceptual follow-ups identified during the 2026-05-06 audit
- CI: the `quality` job now also runs smoke steps for `evaluate-many`, `scaffold-evidence`, `collect-evidence --dry-run`, and `diff-reports`, exercising the four subcommands previously not exercised in public CI

---

### Profile maturity uplift (no behavior change)

- Added an explicit "Profile maturity tier" section to `docs/profiles/overview.md` classifying the 20 bundled profiles into six tiers (mature daily baseline, with-caveats baseline, advisory, GitHub L3 collector-mature, Azure/AWS L3 collector-partial, UX-bound `release-hardening-2`). The tiering is descriptive only — no profile, control, or assurance changed
- Added `docs/collector-parity.md` documenting the concrete endpoint coverage of `GitHubEvidenceCollector` (4 endpoints), `AzureDevOpsEvidenceCollector` (2 endpoints), and `AWSEvidenceCollector` (up to 3 endpoints), plus the artifact-bound files that are self-attested by design
- Locked the post-raio-x mitigations into the test suite: a new test asserts that every `release-hardening-2` rationale string in `recommend-profile` contains "verify evidence JSONs are filled, not templates"; three new tests in `test_hardened_repo_cloud_profiles.py` pin the invariants for `github/azure/aws-release-hardening-2` against the bundled hardened fixture; and a new `test_hardened_repo_evidence_purity.py` blocks regressions where the fixture evidence is silently re-templated (placeholder tokens / template digests / missing attested metadata)
- The hardened fixture's evidence files were not modified; the README under `examples/hardened-repo/.oss-policy-kit/evidence/` remains the source of truth for why those files are intentionally self-attested

---

### Framework alignment (no behavior change, no new profiles)

- Added `docs/framework-alignment.md`: a master cross-framework mapping covering OpenSSF Scorecard v4 (~19 checks), OpenSSF OSPS Baseline, OWASP CI/CD Top 10 (2022), SLSA v1.0 (Build track), NIST SSDF SP 800-218, Microsoft S2C2F, CIS Software Supply Chain Security Benchmark, AWS Well-Architected (Security Pillar / DevOps lens), and Azure DevOps Security Best Practices. Coverage is documented per requirement using YES / PARTIAL / OUT / GAP labels. The doc also lists frameworks intentionally out of scope (OWASP ASVS, NIST 800-53, PCI DSS 4.0, ISO 27001 / SOC 2, SAFECode, MITRE ATT&CK for CI/CD) and explains why
- Refreshed `docs/scorecard-mapping.md` and `docs/osps-mapping.md` from generic notes into concrete per-check / per-theme tables that reference exact catalog control IDs
- Each `*-level-3` and `*-release-hardening-2/3` profile description now ends with a one-line "Framework alignment:" pointer back to `docs/framework-alignment.md`. The control lists, assurance metadata, weights, and lifecycle of every profile / control are byte-equivalent before and after this change — only the description metadata changed
- Documented two explicit decisions in the alignment page: (a) **no new profiles** added (subsets of the catalog are documentation, not gates) and (b) **no new controls** added in v5.0.0 (gaps require org-scoped audit log access or runtime build-platform telemetry that is out of scope for this release line). Both rationales are recorded with concrete reasoning
- Future framework-driven work is ranked in the alignment page (audit-log evidence, sigstore/cosign signature verification, OpenSSF Best Practices badge ingestion, deeper self-hosted runner posture, container hardening extensions) and mirrored in `docs/profiles/deferred-followups.md`

---

### Breaking changes

- The default report contract is now `reports/1.0`. Downstream parsers pinned to the v4 wire shape must select `--report-json-contract 0.3` explicitly. The `0.3` and `0.2` shapes remain byte-equivalent to v4.0.4
- `--report-json-contract 0.1` is removed from the CLI selector. Passing `0.1` returns a usage error referencing the v5 migration guide
- The legacy bundled profile alias `github-release-hardening` is removed. Passing `--profile github-release-hardening` returns exit code `2` with a migration message pointing at the canonical `github-release-hardening-1`. The control set itself is unchanged
- Per-result `evidence` is now a structured object in `reports/1.0`. The flat `evidence_sources` and `evidence_collection_method` keys are not present in `1.0` payloads, but remain in `0.3`/`0.2` payloads exactly as before
- The bundled `evaluation-report-v3.schema.json` is re-encoded as UTF-8 without BOM. Validators that previously assumed UTF-8 should now succeed; validators that explicitly required UTF-16 will not

---

### Notes

- This is a major release and introduces the new default JSON wire contract `reports/1.0`
- Contract `1.0` describes wire stability for downstream tooling; the package classifier remains `Development Status :: 4 - Beta`. Those two stability promises are intentionally decoupled
- `reports/0.3` and `reports/0.2` remain selectable for the entire `5.x` line; `0.3` is the recommended pin for parsers that cannot adopt `1.0` yet
- The Evidence Model v2 projection runs on emission and does not require evaluator-plugin changes; richer `extra` keys (`collected_at`, `attested_by`, `digest`, `evidence_schema_id`, `source_platform`) are honored when present
- SARIF output is additive and only written when `--sarif-output PATH` is set; relative paths resolve under `--output-dir`
- Python minimum remains `>=3.12`. No SLSA L3 claim is made in this release; supply-chain expectations and what is in/out of scope are documented in `docs/release-readiness.md`
- Review `docs/v5.0.0-migration-guide.md` before upgrading from the 4.x line

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v4.0.4

This patch release aligns the current public repository state with the release line after the post-v4.0.3 documentation, site, CI, and public provenance hygiene updates. It does not change runtime behavior, bundled profiles, the control catalog, evaluator scoring, CLI flags, report schemas, or packaged policy data.

---

### Highlights

- Promoted the current default-branch documentation and CI hygiene state into a dedicated v4.0.4 release
- Improved public repository metadata hygiene before publication
- Kept the GitHub Pages site on the working Tailwind v3 build path
- Preserved the organized Azure Pipelines layout under `pipelines/azure/`

---

### Improvements

- Better alignment between the README, changelog, package metadata, and current public release state
- Cleaner public repository metadata hygiene without changing functional source code or policy data
- More consistent packaging maturity metadata by moving the package classifier from Alpha to Beta
- Continued validation of GitHub CI/CD, Security CI/CD, GitHub Pages, package build, and self-check workflows

---

### Notes

- This is a patch release in the 4.0.x line
- No runtime, schema, CLI, control, evaluator, or bundled profile behavior changes are introduced
- The v4.0.3 release remains available as the predecessor release
- This release exists to make the public repository, package metadata, documentation, and release line consistent before public publication

---

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v4.0.3

This patch release improves public repository hygiene for Azure Pipelines by moving the project pipeline into the supported `pipelines/azure/` layout, reducing unnecessary platform metadata exposure, and aligning detection, documentation, and CLI messaging with that organized structure.

---

### Highlights

- Moved the project Azure Pipelines definition from the repository root into `pipelines/azure/`
- Kept the public Azure YAML free of sensitive environment-specific metadata
- Updated repository discovery so `evaluate-many --skip-non-repos` recognizes supported nested Azure pipeline layouts
- Improved profile recommendation and terminal wording for Azure pipeline detection
- Normalized synthetic Azure fixture names so examples do not look like real production service connections

---

### Improvements

- Cleaner public repository structure for multi-platform CI evidence
- Better alignment between Azure documentation, parser support, profile recommendation, and batch repository detection
- Lower metadata noise in public fixtures and CI examples
- Added regression coverage for nested Azure pipeline repository detection
- Revalidated GitHub and Azure self-checks, targeted Azure tests, linting, typing, and secret/provenance hygiene scans

---

### Notes

- This is a patch release in the 4.0.x line
- Users running the provided Azure DevOps pipeline should update the pipeline YAML path to `pipelines/azure/azure-pipelines.yml`
- No report schema, bundled profile, control catalog, evaluator scoring, or packaged policy data changes are introduced
- Previous release tags remain unchanged

---

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v4.0.2

This patch release consolidates documentation, release hygiene, and CI hygiene improvements that landed after v4.0.1. It does not change runtime behavior, bundled profiles, the control catalog, evaluator logic, CLI flags, report schemas, or packaged policy data.

---

### Highlights

- Updated public launch documentation to reflect the current release state
- Added sanitized real CI text evidence for GitHub Actions and Azure Pipelines self-check flows
- Improved workflow self-check commands to use the supported `evaluate` subcommand
- Refined Azure Pipelines execution hygiene with pip caching and shallow checkout behavior
- Preserved the existing v4.0.1 release while promoting the current public repository state into v4.0.2

---

### Improvements

- Better public release traceability between README, text evidence, CI examples, and repository state
- Clearer documentation of what is included in the public repository and what remains outside the public repository
- Improved CI example accuracy through real sanitized pass/fail self-check evidence
- Cleaner repository hygiene through safer ignore patterns for maintainer-private working notes
- Improved cross-platform CLI test stability by avoiding Linux-specific path assumptions in test expectations

---

### Notes

- This is a patch release in the 4.0.x line
- No runtime, schema, CLI, control, evaluator, or bundled profile behavior changes are introduced relative to v4.0.1
- Previous release tags remain unchanged
- This release focuses on publication readiness, documentation accuracy, CI hygiene, and release traceability

---

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v4.0.1

This public-launch patch release promotes the validated launch candidate into the official 4.0.1 release without changing runtime behavior, bundled profiles, control catalog, evaluator logic, CLI flags, report schemas, or packaged policy data.

### Highlights

- First public-launch release package for the repository governance layer
- Added formal public release readiness, traceability, and launch checklist artifacts
- Included evidence packs covering pre-freeze and release candidate validation
- Added roadmap and post-publication governance assets
- Strengthened publication readiness with regression guardrails and false-positive issue intake support

### Improvements

- Better publication governance through formal release-readiness and launch checklist documentation
- Improved traceability with a dedicated publication traceability matrix
- Stronger release evidence with pre-freeze and RC1 candidate validation packs
- Better public maintenance posture through roadmap and post-publication governance documentation
- Improved operational readiness with a false-positive issue template for public feedback handling
- Continued workflow hygiene by keeping action references pinned to immutable SHAs
- Improved repository consistency through documentation refreshes and formatting normalization without semantic runtime changes

### Notes

- This is a public-launch patch release in the 4.0.x line
- No runtime, schema, CLI, control, evaluator, or bundled profile behavior changes are introduced relative to the validated 4.0.0 candidate
- Validation evidence is captured in the repository evidence packs and includes tests, linting, formatting, typing, packaging, smoke validation, self-check execution, and external validation reruns

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v4.0.0

This major release advances the kit with a new report contract, cleaner profile discovery, stronger collector hardening, and a more explicit migration path, while removing deprecated controls and tightening operational behavior across evaluation and evidence workflows.

### Highlights

- Introduced the new default evaluation JSON contract `reports/v0.3`
- Removed deprecated controls and aligned external profile migration behavior
- Improved profile discovery with richer derived metadata and new filtering options
- Strengthened Azure and AWS collector hardening and dry-run safety
- Expanded release-hardening and evidence-backed workflow documentation
- Improved cross-platform CLI reliability, including safer Windows output handling

### Improvements

- Better reporting clarity through gate-oriented metadata in the new `reports/v0.3` contract
- Stronger profile usability with additive metadata such as family, posture, and live-signal posture
- Improved profile discovery via family, advisory-only, and extreme-only filtering
- Better collector safety with clearer permission guidance, safer dry-run previews, and stronger handling of synthetic versus live evidence
- Improved batch evaluation usability with clearer skipped-directory summaries that preserve JSON contract stability
- Better recommendation behavior by restricting signal detection to the evaluated target and preferring safer starter guidance when governance evidence is missing
- Improved diff reporting and fail-on behavior with clearer ANSI and help semantics
- Better documentation alignment across migration guidance, profile docs, lifecycle guidance, evidence packs, adoption notes, and release-hardening usage
- Stronger packaging and publishing hygiene through immutable SHA pinning in the publish workflow
- Improved Windows reliability through UTF-8 stdio reconfiguration, safer ASCII status messages, and more robust smoke validation output handling

### Notes

- This is a major release and introduces the new default report contract `reports/v0.3`
- Users who need the previous JSON wire shape should continue using `--report-json-contract 0.2`
- Deprecated controls `SEC-AUDIT-016` and `CI-SBOM-017` are now removed from the catalog and evaluator registry
- External YAML profiles that still reference removed controls now fail fast with migration guidance
- This release focuses on contract clarity, collector hardening, migration readiness, and more predictable operational behavior across platforms

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v3.3.0

This release improves profile documentation clarity, strengthens bundled profile stability, and hardens packaging and validation workflows for more reliable release operations across platforms.

### Highlights

- Added regression coverage to lock bundled profile invariants and keep hybrid advisory metadata stable
- Expanded profile maturity documentation across profile guides and the release playbook
- Improved the public `profiles --format json` surface with richer additive metadata
- Hardened packaging validation so release checks resolve artifacts for the current project version
- Improved Windows compatibility for human-readable profile listing output

### Improvements

- Better bundled profile stability through invariant-focused regression testing
- Improved profile guidance with clearer operational usage classes and more honest `recommend-profile` messaging
- Better automation support through additive profile metadata such as maturity labels, assurance mix, legacy alias markers, and canonical profile identifiers
- Improved compact profile listing text for hybrid advisory profiles and legacy alias messaging
- Stronger release hygiene with explicit cleanup guidance for distribution and consumer smoke validation directories
- Better release documentation while intentionally keeping bundled profile controls unchanged
- Expanded follow-up documentation for work intentionally deferred from this release

### Notes

- This release focuses on profile maturity clarity, release hygiene, and packaging reliability
- Bundled profile controls remain unchanged in this version
- Packaging validation now resolves artifacts against the active `pyproject.toml` version instead of trusting stale files in `dist/`
- Includes Windows compatibility and documentation encoding fixes for a smoother cross-platform experience

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v3.2.0

This release improves evidence-backed evaluation, strengthens documentation and migration guidance, refines platform control behavior, and prepares the path for the planned v4.0.0 deprecations.

### Highlights

- Added a dedicated v4.0.0 migration guide covering deprecated controls, replacement paths, and custom profile migration
- Expanded API-backed evidence collection metadata for GitHub and AWS live collection flows
- Improved evaluator behavior across GitHub, Azure, and AWS with stronger structural validation and clearer evidence semantics
- Tightened control logic to reduce false positives and better distinguish deterministic proof from weaker signals
- Clarified the deprecation path for older audit and SBOM-related controls ahead of v4.0.0

### Improvements

- Better migration readiness through a dedicated upgrade guide and clearer deprecation messaging
- Improved documentation consistency across README, adoption guidance, evidence pack guidance, lifecycle notes, and hardened example references
- Stronger API-backed evidence handling with richer `collection` metadata, including collection method, timestamps, source URL, and attested model context
- Better PLAT and GH evaluator behavior by distinguishing live API-collected evidence from self-attested or scaffolded files
- Improved schema validation and evidence handling for branch protection, rulesets, environment protection, secret scanning, and AWS CodeCommit review posture
- Stronger GitHub workflow evaluation with more structural parsing and broader OIDC, provenance, least-privilege, SAST, and secret-scanning detection
- Improved Azure and AWS collectors with clearer credential expectations and manual-only hooks for artifact and provenance collection paths
- Better catalog assurance and parser behavior through more deterministic workflow and pipeline analysis
- Clearer control lifecycle handling as deprecated evaluators now return `NOT_EVALUATED` with migration guidance instead of misleading pass/fail results

### Notes

- This release prepares users for the planned v4.0.0 removal of `SEC-AUDIT-016` and `CI-SBOM-017`
- Deprecated controls now surface migration-oriented behavior and should be replaced with the recommended platform-specific alternatives
- Focused on evaluator accuracy, evidence trust boundaries, documentation clarity, and upgrade readiness
- Continues strengthening the distinction between live API-backed proof, manual evidence, and not-yet-evaluable placeholder inputs

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v3.1.0

This release improves evidence validation maturity, expands advisory profile coverage, and strengthens Azure and AWS posture evaluation with more reliable proof handling and clearer confidence boundaries.

### Highlights

- Added new evidence JSON schemas for AWS and Azure SBOM and provenance artifacts
- Introduced bundled multi-platform advisory profiles for GitHub + AWS and GitHub + Azure scenarios
- Expanded regression coverage for catalog assurance values and `reports/0.2` result projection
- Improved evaluator maturity by tightening the distinction between weak signals and stronger proof

### Improvements

- Better evidence quality by rejecting obvious placeholder or template digests in artifact-bound validation
- Improved Azure governance evaluation with stricter service connection and YAML evidence handling
- Stronger waiver and branch-protection behavior with clearer manual-review-required outcomes when proof is missing or incomplete
- Better Azure profile progression across starter, advisory, hard-gate, and release-hardening tracks
- Improved AWS profile structure with clearer hard-gate and release-hardening expectations
- Stronger AWS control evaluation through stricter CodePipeline export validation and better live evidence handling
- Better freshness handling through support for `collection.collected_at` on evidence objects
- Improved reliability for artifact-bound SBOM and provenance evaluators by reducing false confidence from template-style inputs

### Notes

- This release focuses on evaluator maturity, stronger proof expectations, and more reliable multi-platform posture assessment
- The trust model continues to distinguish observable signals from evidence-backed proof
- Azure and AWS evaluations are further refined to reduce inflated confidence and better surface cases that still require manual review
- Includes additional advisory profile options for combined GitHub + cloud pipeline scenarios

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v3.0.0

This major release evolves the kit from a clone-only baseline checker into a broader posture evaluation toolkit with report drift analysis, external profile loading, API-backed evidence collection, and a new report JSON contract.

### Highlights

- Expanded the kit beyond clone-only evaluation with API-backed evidence collection workflows
- Introduced report drift analysis to compare evaluation outputs across runs
- Added support for external YAML profile loading and richer profile extensibility
- Upgraded the report JSON contract with new evidence collection metadata
- Improved platform evidence support across GitHub, Azure DevOps, and AWS
- Strengthened human-readable output and diagnostics for operational use

### Improvements

- Better evidence handling through API-backed collection for GitHub, Azure, and AWS
- Improved report transparency with collection method metadata and live collection context
- Stronger extensibility through external profile loading and plugin-based evaluator registration
- Better regression analysis with report comparison and fail-on-regression support
- Improved CLI usability with richer human output, clearer diagnostics, and better profile help guidance
- Stronger validation through packaged report and profile schemas
- Better scaffolded evidence quality through placeholder detection and validation improvements
- Improved terminal behavior and Windows compatibility for human-readable output paths
- Clearer repository detection and stricter evaluation behavior for source inputs
- Promoted multiple controls from experimental to stable while formally deprecating older ones

### Notes

- This is a major release and introduces a new default report JSON contract: `reports/0.2`
- Users with strict downstream integrations depending on the previous JSON shape may need to keep using the older contract explicitly
- The release adds migration-oriented capabilities, including diff-based report comparison and external profile support
- API-backed evidence collection now complements the existing manual evidence model
- Review the migration guidance before upgrading from the 2.x line

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v2.0.1

This patch release stabilizes the 2.0 release path by fixing publication blockers, improving Azure profile recommendation accuracy, and strengthening release validation for package artifacts.

### Highlights

- Fixed the PyPI publish workflow to keep SBOM artifacts separate from distribution packages
- Improved `recommend-profile` detection for Azure repositories using nested pipeline layouts
- Added regression coverage to prevent package artifact mixing and Azure detection regressions
- Updated release-readiness documentation to reflect the corrected publication flow

### Improvements

- Better release reliability by ensuring SBOM output no longer interferes with wheel and sdist publishing
- Improved Azure platform detection for repositories using supported nested pipeline structures
- Stronger regression confidence through dedicated tests for nested Azure pipeline discovery
- Better packaging hygiene through validation that prevents SBOM artifacts from being bundled into distributions again
- Improved operational clarity with updated release-readiness guidance and corrected artifact paths

### Notes

- This is a maintenance-focused patch release in the 2.0.x line
- Focused on publication stability, packaging hygiene, and Azure recommendation accuracy
- No major breaking changes are expected
- Strengthens the release path established in v2.0.0 for safer publication and more predictable platform detection

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v2.0.0

This major release marks the next stage of the project's evolution: from a GitHub-focused local-first policy evaluation kit into a broader multi-platform governance and release-hardening framework for GitHub, Azure DevOps, and AWS.

Built on the foundations established across the 0.x and 1.x lines, v2.0.0 expands platform coverage, strengthens evidence-backed evaluation, improves CLI workflows, and delivers more actionable reporting while preserving the project's local-first trust model.

### Highlights

- Expanded the kit beyond GitHub with maturity and release-hardening ladders for Azure DevOps / Azure Pipelines and AWS CodeBuild / CodePipeline
- Added platform-specific parsers and schema-backed evidence handling for broader governance and pipeline posture evaluation
- Introduced new CLI workflows for profile discovery, batch evaluation, evidence scaffolding, and profile recommendation
- Improved reporting with action insights, prioritization guidance, stronger waiver semantics, and clearer explainability
- Continued the project's progression from initial local policy checks into a more mature operational assessment framework

### Improvements

- Better platform coverage through new GitHub, Azure, and AWS evaluation ladders
- Stronger evaluator maturity with stricter tracks while preserving the `github-level-1` baseline
- Improved CLI usability with `profiles`, `--show-profiles`, `evaluate-many`, `scaffold-evidence`, and `recommend-profile`
- Better automation support through JSON-friendly profile discovery and batch evaluation outputs
- Stronger report quality with root-cause grouping, recommended actions, prioritization sections, and clearer trust-boundary messaging
- Improved evaluator accuracy through tighter disclosure and CodeQL-equivalent heuristics
- Better waiver clarity by distinguishing in-repository versioned waivers from CLI-provided waiver inputs
- Refined documentation, operational guidance, and packaging hygiene for broader adoption and distribution reliability

### Notes

- This is a major release focused on platform expansion, evaluation maturity, and operational usability
- The trust model remains local-first: the kit evaluates what is observable from a repository clone, with optional evidence files for posture that cannot be proven from source alone
- Azure and AWS support in this release are intentionally clone-based and evidence-assisted, not live-tenant verification
- This version builds on the foundations introduced across earlier releases, including packaged policy data, lifecycle-aware controls, schema-backed evidence handling, release hardening, consumer validation flows, and stable 1.x CLI/report contracts
- Human summary output is now more action-oriented, while JSON-oriented automation remains supported

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v1.0.3

This patch release improves explainability, evidence validation, consumer-side validation workflows, and packaging hygiene, while preserving the stable 1.0.x contract.

### Highlights

- Improved scorecard explainability across JSON, Markdown, and optional stdout outputs
- Added runtime validation for branch protection evidence against the bundled schema
- Introduced a reproducible consumer smoke workflow for wheel and CLI validation
- Expanded test coverage for adoption paths, evidence handling, and scorecard behavior
- Improved packaging hygiene to avoid unintended bundled artifacts

### Improvements

- Better transparency around whether `--scorecard-json` was loaded and whether it influenced control evaluation
- Stronger evidence trust through schema-based validation of branch protection inputs
- Improved consumer validation with reproducible virtual environment, wheel, and CLI smoke checks
- Better regression confidence through added tests for recommended adoption paths, minimal gap handling, and local branch evidence
- Cleaner packaging behavior by removing recursive data glob side effects and preventing cache artifacts from being bundled
- Refined documentation for official install channels, Windows and PowerShell usage, and packaging operations

### Notes

- This is a maintenance-focused patch release in the 1.0.x line
- No breaking changes are expected for the CLI contract or public report schema
- Focused on explainability, packaging quality, evidence trust, and operational validation confidence
- Continues strengthening the stability and maintainability of the stable 1.0 line

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v1.0.2

This patch release improves adoption guidance, regression coverage, CLI summary behavior, and documentation consistency, while preserving the stable 1.0.x contract.

### Highlights

- Added a clearer recommended adoption playbook for practical project rollout
- Improved regression coverage for JSON projection and Markdown summary stability
- Enhanced CLI summary output with better totals and canonical status ordering
- Refined installation guidance, including Windows-friendly execution notes
- Updated cross-links across adoption, maintainer checklists, and examples for a more consistent user path

### Improvements

- Better onboarding support through a more actionable recommended adoption path
- Stronger regression confidence with expanded golden fixtures and report validation tests
- Improved CLI usability with clearer summary output in both human-readable and JSON formats
- Better consistency in report interpretation through stable controls table behavior
- Enhanced documentation alignment across examples, maintainer guidance, and adoption materials
- Improved usability for Windows environments when console scripts are not available on PATH

### Notes

- This is an additive patch release in the 1.0.x line
- No breaking changes are expected for the CLI contract or public report schema
- Focused on adoption clarity, test confidence, and day-to-day usability improvements
- Continues strengthening the stable foundation established in the 1.0 line

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v1.0.1

This patch release improves documentation, workflow hygiene, adoption assets, and GitHub Pages presentation, while keeping the project aligned with the 1.0.x stable line.

### Highlights

- Improved maintainer documentation and patch-readiness guidance
- Expanded adoption templates for waivers, views, and workflow integration
- Refined GitHub Actions hygiene with stronger action pinning and workflow consistency
- Improved GitHub Pages presentation for better readability and layout behavior
- Updated repository documentation and validation guidance for smoother project adoption

### Improvements

- Better maintainer support with clearer operational and patch validation guidance
- Improved adoption readiness through additional starter templates and workflow scaffolding
- Stronger CI/CD hygiene with more consistent third-party action pinning practices
- Better alignment between package workflow and security workflow expectations
- Improved GitHub Pages hero layout to avoid visual overlap on larger screens
- Enhanced site readability through softer visual effects and cleaner spacing
- Refined documentation across README, adoption guidance, release readiness, and troubleshooting notes

### Notes

- This is a maintenance-focused patch release in the 1.0.x line
- No major breaking changes are expected
- Focused on documentation quality, workflow hygiene, and presentation improvements
- Continues strengthening repository trust, adoption clarity, and day-to-day maintainability

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v1.0.0

This release marks the first stable major version of the kit, improving workflow organization, packaging alignment, and release maturity while establishing a clearer and more reliable foundation for ongoing evolution.

### Highlights

- First stable major release of the OSS Security Policy as Code Starter Kit
- Improved GitHub Actions structure with clearer CI, security, and deploy workflow separation
- Better packaging alignment for current Python distribution expectations
- Enhanced CLI version visibility and installed package identification
- Refined documentation for release, packaging, contribution, and roadmap guidance

### Improvements

- More organized workflow layout for CI/CD, security checks, and deployment
- Better repository trust posture through stronger action pinning practices
- Improved packaging metadata consistency for release readiness
- Clearer CLI behavior for version reporting and installed package validation
- Enhanced documentation quality across README, contribution flow, and release guidance
- Stronger foundation for stable public usage and future versioned evolution

### Notes

- This is the first stable major release in the 1.x line
- Focused on stability, release maturity, and maintainability
- No major breaking changes are expected for normal CLI usage
- Some schema references may continue to reflect the evaluation output contract version rather than the Python package version

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v0.4.0

This release improves policy data maturity, strengthens evidence validation, and expands release integrity signals with SBOM, build provenance, and broader CI coverage.

### Highlights

- Added lifecycle metadata to controls for clearer policy maturity tracking
- Introduced new experimental controls for dependency scanning and SBOM generation
- Strengthened branch protection evidence validation with a more explicit trust model
- Improved package workflow with SBOM generation and signed build provenance
- Expanded CI coverage across Ubuntu, macOS, and Windows
- Added coverage reporting to improve test visibility in CI

### Improvements

- Better control maturity visibility across JSON and Markdown reports
- Improved schema enforcement for policy data consistency
- Stronger evidence handling for branch protection validation
- Enhanced release integrity with CycloneDX SBOM generation
- Improved supply chain trust signals through build provenance attestation
- Better cross-platform confidence with multi-OS quality validation
- Increased test observability through CI coverage reporting

### Notes

- This release focuses on policy lifecycle clarity, stronger evidence validation, and release trust
- The new controls are currently experimental and should be treated as advisory until they mature
- JSON reports generated by v0.3.x are not compatible with the v0.4.0 schema because `lifecycle` is now required in `control_result`
- Re-generate reports with v0.4.0 to align with the updated schema

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v0.3.0

This release strengthens packaging, CLI usability, CI reliability, and release governance, making the kit easier to distribute, validate, and operate with clearer automation behavior.

### Highlights

- Improved package and release workflow for more reliable distribution
- Expanded CLI behavior with clearer output and exit-code handling
- Stronger report validation and test coverage for release confidence
- Better release-readiness guidance and repository governance documentation
- More consistent CI decisions for automation and publishing workflows

### Improvements

- Added package CI workflow with build, validation, and install checks
- Improved maintainers' ability to validate distribution artifacts before publishing
- Enhanced CLI usability with new output and summary options
- Clearer pass/fail automation through documented exit-code behavior
- Stronger report validation against the project schema
- Improved test coverage for JSON, Markdown, and failure-path scenarios
- Better documentation for release readiness, required checks, and maintainer workflows

### Notes

- This release focuses on packaging maturity, CLI clarity, and release engineering quality
- No major breaking changes are expected in the core evaluation model
- Strengthens the project for safer publishing and more predictable CI/CD usage
- Continues improving maintainability, trust, and automation confidence across the repository

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v0.2.0

This release improves package structure, installation readiness, and test organization, making the kit cleaner to consume, easier to maintain, and more aligned with a distributable Python package model.

### Highlights

- Reorganized the project into a more installable package-oriented layout
- Moved policy profiles and controls into package data for cleaner distribution
- Restructured the test suite by layers with better repository-based fixtures
- Removed duplicated root-level artifacts to improve maintainability
- Updated CI, contribution guidance, and architecture/adoption documentation to match the new model

### Improvements

- Better packaging consistency for local installation and distribution workflows
- Improved maintainability through a cleaner repository structure
- More reliable test organization with clearer separation of application, infrastructure, CLI, and adapter layers
- Stronger fixture strategy for workflow and parsing validation scenarios
- Better alignment between documentation, repository layout, and actual project usage

### Notes

- This release focuses on structural maturity, packaging hygiene, and maintainability
- No major conceptual change to the CLI behavior or control scope
- Users consuming root-level `controls/` and `profiles/` should now use the packaged artifacts under `src/oss_policy_kit/data/`
- Continues the same local-first assessment philosophy established in v0.1.0

**License:** Apache-2.0.

---

## OSS Security Policy as Code Starter Kit v0.1.0

This first publishable release delivers a local-first starter kit for evaluating OSS governance signals, GitHub Actions hygiene, and release readiness, with structured reports and explicit boundaries about what automation can and cannot verify.

### Highlights

- Local CLI to evaluate repositories directly from disk
- Versioned policy profiles with Markdown and JSON reporting
- Initial control catalog covering governance files, workflow hygiene, permissions, and release readiness signals
- Example vulnerable and hardened repositories for validation and learning
- Waiver format with schema validation, tests, and security-focused CI workflows
- Honest evidence model that clearly distinguishes automated findings from manual-review-required items

### Improvements

- Better structure for OSS governance and policy-as-code evaluation
- Clearer reporting outputs for local review and decision-making
- Stronger baseline for GitHub Actions security hygiene assessments
- Improved consistency across controls, examples, waivers, and CLI workflows
- More transparent handling of checks that require platform-side verification or human validation

### Notes

- This is the first publishable baseline of the kit
- Focused on local assessment, governance visibility, and release readiness support
- Does not replace GitHub platform configuration review, threat modeling, or formal OpenSSF certification processes
- Several controls intentionally remain manual-review-required when evidence cannot be proven locally

**License:** Apache-2.0.
