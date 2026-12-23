# Security policy

## Supported versions

Security fixes are generally applied to the latest supported default branch. Release tags may exist for packaging and changelog traceability, but this repository is maintained primarily on the default branch.

## Reporting a vulnerability

### Preferred channel

GitHub private vulnerability reporting is enabled on this repository. Use it:

- Repository: `https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit`
- Entry point: **Security** tab -> **Report a vulnerability**
- Direct link: <https://github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit/security/advisories/new>

That form opens a private advisory visible only to you and the maintainer. It is the only
channel this project asks you to use; nothing here requires you to find a private address
on your own.

Do not open a public issue for an undisclosed vulnerability.

### What to include

Include, when possible:

- a concise description of the issue
- steps to reproduce
- impact notes
- affected versions, commits, or files
- proof-of-concept details only when necessary to reproduce safely

### Response expectations

This is a volunteer-maintained OSS project. Reports will be reviewed in a reasonable timeframe, but no formal SLA is guaranteed.

### Coordinated disclosure

Please allow reasonable time for validation and remediation before public disclosure, unless immediate disclosure is required by law or the issue is already being actively exploited in public.

## Sensitive data exposure

If a credential, key, or other sensitive value is committed to this repository, follow [docs/secret-leak-response.md](docs/secret-leak-response.md). Rotate the credential at the issuer first; rewriting Git history does not invalidate a secret already published.

Preventive scanning is provided by [templates/workflows/secret-scanning.yml](templates/workflows/secret-scanning.yml), which downstream consumers of this kit can copy into `.github/workflows/`.

## Posture, and what the Scorecard does not measure

The repository publishes an [OpenSSF Scorecard](https://securityscorecards.dev/viewer/?uri=github.com/lucashgrifoni/OSS-Security-Policy-as-Code-Starter-Kit). Some of its checks score zero or near zero and will stay that way; they are listed here so the score is read correctly rather than as an unaddressed defect.

| Check | Score | Why it is where it is |
|---|---|---|
| Code-Review | 0 | One maintainer. A pull request cannot be reviewed by its author, and there is nobody else. Every change still passes the 14 required status checks, a required commit signature, and a linear-history rule before it reaches `master`. |
| Contributors | 0 | The check counts contributors from several organizations. This project has one. |
| CII-Best-Practices | 0 | The check looks for an OpenSSF Best Practices badge. This project has not applied for one; the badge is a self-assessment programme, not a measurement of the repository. |
| Branch-Protection | 3 | The ruleset requires signatures, 14 status checks, linear history and no force-push. It does not require a review (see above) and it allows the repository owner to bypass — which is how a solo maintainer merges at all. |

What the score *does* reflect: SAST, signed releases, pinned dependencies, token permissions, dangerous-workflow analysis, fuzzing, and a vulnerability-free dependency tree are each measured and each at or near the maximum. A drop in any of those is a regression worth reporting.

### Findings dismissed on purpose

Three classes of alert are dismissed in code scanning as won't fix, and one class of Dependabot alert as tolerable risk, each for the reason below. All of them are accurate about what they measure, and none of them describes a defect that can be closed here.

**Pinned-Dependencies on five CI installs.** Exactly five `pip install` commands resolve versions this repository has not committed to. Naming them rather than describing them is deliberate: the count moved twice on 2026-09-02, and on both occasions a prose description was what let it move unnoticed. This table listed three until 2026-09-24, two releases after the dependency-floors job and the live collector canary had each added one.

| File | Command |
| --- | --- |
| `.github/workflows/github-ci-cd.yml` | `python -m pip install -e ".[dev]"` (quality job) |
| `.github/workflows/github-ci-cd.yml` | `python -m pip install -e ".[dev]"` (package job) |
| `.github/workflows/github-ci-cd.yml` | `python -m pip install -e ".[dev]"` (dependency-floors job) |
| `.github/workflows/live-collector-canary.yml` | `python -m pip install -e ".[dev]"` (collect job) |
| `.github/workflows/security-ci-cd.yml` | `python -m pip install -e .` (pip-audit job) |

The four `dev` installs resolve the dev tool ranges `pyproject.toml` declares. A lock for them would have to be regenerated inside every Dependabot pull request that bumps a dev tool, and a lock that drifts from `pyproject.toml` fails silently rather than loudly: CI would test one version of ruff or mypy while the project declares another, and a green run would stop meaning what it says. That is a worse outcome than the finding, which covers tools that run only in CI, in jobs with `contents: read`. Three of the four pass no secret or token to any step. The canary passes its read-only token to the test step and never to the install step, and its workflow records the condition for revisiting this: a permission beyond `contents: read`, or a secret of its own. The dependency-floors job then forces every runtime dependency down to its declared floor, which a lock would defeat.

This acceptance is a bet that a version change lands loudly rather than quietly, and on 2026-09-02 it paid out in the pleasant direction: CI resolved mypy 2.3.1 and passed, while a contributor machine still on mypy 1.20.1 reported an error in `application/evaluators/cicd.py` that CI does not see. An older checker being stricter is the harmless case. A newer one being *laxer* would have been a false green, and nothing here would have caught it — which is the residual risk this acceptance carries, stated rather than implied.

The fifth is the editable install in the `pip-audit` job, and pinning it would defeat the job. That job exists to audit the runtime closure the ranges in `pyproject.toml` actually resolve to; installing a frozen lock would audit the lock instead, and report clean on precisely the day a newly published range-satisfying version became vulnerable.

Everything shipped to a user *is* hash-pinned — the container image installs from `.github/requirements/`, which Dependabot watches. The five are enforced as a closed set by `tests/infrastructure/test_every_unpinned_pip_install_is_a_decision.py`, which applies Scorecard's own rule to every workflow and the `Dockerfile`: a sixth unpinned install fails the build in the pull request that adds it, rather than arriving later as an alert. Do not add to that list without adding the reason here.

**Base-image CVEs in `pip`.** A job scans the base image pinned by digest in the `Dockerfile` and reports six CVEs in the `pip 25.0.1` that Debian's Python image ships. The published image does not contain them: the runtime stage uninstalls pip from both interpreters, and a scan of the built image reports no fixable vulnerability at any severity. Bumping the digest does not clear them either, because the current upstream image ships the same pip. They describe the image this project builds *from*, which is worth knowing, not the image it publishes.

**Base-image CVEs in `libpcre2-8-0`.** The same job reports six advisories against `libpcre2-8-0 10.42-1`, all six naming the same fixed version `10.42-1+deb12u1`. It was five until 2026-09-12, when the five `CVE-2026-891xx` advisories arrived together. Unlike the pip six, this is a system library that a Python image genuinely ships, so it cannot be answered by removing it. The runtime stage runs `apt-get upgrade` instead, and measured on 2026-09-09 that moves exactly this one package: the built image carried `10.42-1+deb12u1` and Trivy reported zero fixable vulnerabilities against it, at any severity, where the base image it was built from then reported eleven and now reports twelve.

These alerts were dismissed rather than closed by a fix, and it is worth being precise about why, because it is not the reason that applies to pip. They are raised against the *base* image by digest, so no change in this repository moves them — including the fix that already shipped. Refreshing the pin does not help either: scanned directly from the registry on 2026-09-13, the current upstream `python:3.12-slim-bookworm` tag carries the identical twelve, `10.42-1` included. The consequence is that the alert list cannot be used to tell whether this is handled, so `tests/infrastructure/test_the_runtime_stage_keeps_the_base_image_cves_out.py` is what holds the two runtime commands in place. Deleting either one would put these CVEs back into the published image without changing a single alert.

**Update, 2026-10-02.** By then the upstream tag had been rebuilt, and refreshing the pin did help. The old digest also carried `openssl` and `libssl3 3.0.20-1~deb12u2`, with twelve open alerts against them. The rebuilt image has `3.0.22-1~deb12u1` and `libpcre2-8-0 10.42-1+deb12u1`, and Trivy against it reports only the six `pip` CVEs above. The `Dockerfile` now pins that digest. The `apt-get upgrade` stays, because the next Debian advisory will again arrive before the next upstream rebuild.

**Update, 2026-10-06.** It did. Fourteen alerts opened against the pinned digest: thirteen on `perl-base 5.36.0-7+deb12u3`, three of them critical, and one on `libpcre2-8-0 10.42-1+deb12u1`. The upstream tag had been rebuilt with `perl-base 5.36.0-7+deb12u4` and `libpcre2-8-0 10.42-1+deb12u2`, and the `Dockerfile` now pins that digest. The published 10.0.30 image was not exposed: built without cache, it already had both fixed versions from `apt-get upgrade`, and Trivy reported no fixable critical or high finding in it.

**Update, 2026-11-23.** Seventeen alerts were open against the 3.12 digest: `openssl` and `libssl3 3.0.22-1~deb12u1` (one high, four medium, one low each), `apt` and `libapt-pkg6.0 2.6.1` (high), and `tzdata` and `ca-certificates` (Debian advisories with no severity). The base image moved to `python:3.15-slim-bookworm` in the same change, and Trivy against the new digest reports no fixable Debian vulnerability. What it does report is in the base image's own pip and the copies pip vendors (`msgpack`, `setuptools`, `urllib3`), the class described above, which the runtime stage uninstalls. The built image reported no fixable vulnerability at any severity.

**Update, 2026-12-15.** The weekly freshness check (#481) found the upstream `python:3.15-slim-bookworm` tag rebuilt on 2026-12-09. At the job's severities, fixed only, the pinned digest reported 48 findings (21 high, 27 medium) and the live tag 34 (13 high, 21 medium). The rebuilt image carries `libc6` and `libc-bin 2.36-9+deb12u15`, `zlib1g 1:1.2.13.dfsg-1+deb12u1`, `libzstd1 1.5.4+dfsg2-5+deb12u1`, and newer pip-vendored `msgpack` and `urllib3`; it still lags on `util-linux` and PAM. The `Dockerfile` now pins it. The published 10.0.42 image was not exposed: Trivy against it from the registry reported no fixable vulnerability at any severity, because `apt-get upgrade` had already applied every one of these Debian fixes. The image built from the new pin also reports none, and carries `util-linux 2.38.1-5+deb12u4` and `libpam0g 1.5.2-6+deb12u3` through the same upgrade.

**Update, 2026-12-21.** The weekly freshness check (#495, run `50801171520`) found a rebuilt `python:3.15-slim-bookworm` digest (`sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017`) that reduces fixable MEDIUM/HIGH/CRITICAL base-image findings from 36 (15 high, 21 medium) down to 2 (1 high, 1 medium). Both `FROM` stages in `Dockerfile` now pin the refreshed digest while keeping the runtime `apt-get upgrade` and `pip uninstall` guards in place.

**Dependabot alerts on `mcp`, `opentelemetry-api` and `wcmatch` in the Semgrep lock.** Sixteen Dependabot alerts (ten `mcp`, four `opentelemetry-api`, two `wcmatch`, each counted once in `semgrep.in` and once in `semgrep.txt`) are dismissed as tolerable risk. None of the three is a dependency of the kit: they reach `.github/requirements/semgrep.txt` only because Semgrep requires them, and Semgrep pins them exactly. Measured on 2026-11-23, the newest release, `semgrep 1.186.0`, declares `mcp==1.29.0`, `opentelemetry-api~=1.37.0` and `wcmatch~=8.3`, while the fixes are `mcp 1.30.0`, `opentelemetry-api 1.45.2` and `wcmatch 11.2`. Dependabot's own security update fails on that conflict, and forcing the versions with a resolver override would ship a Semgrep that its maintainers never tested, inside the SAST gate this repository relies on.

The advisories describe paths the CI job does not take. The `mcp` five concern the MCP client and server transports and OAuth; the job runs `semgrep scan` and never `semgrep mcp`. The two `opentelemetry-api` advisories are denial of service in parsing an inbound `traceparent` or `tracestate`, and the scan receives no trace context. The `wcmatch` one is a polynomial-time match of untrusted names against multi-star patterns: a pull request could add a file with a crafted name, and the worst outcome is a Semgrep job that hits its timeout and fails closed. Semgrep installs only in CI, in a job with `contents: read`, and never reaches the wheel or the container image. Review this when Semgrep relaxes any of the three pins: regenerate the lock and the alerts close instead of staying dismissed.

**Update, 2026-12-23.** Two more `wcmatch` alerts (#120 and #121, both for CVE-2026-141598) are dismissed for the same reason: the fix is `wcmatch 13.0.0`, and the newest release, `semgrep 1.190.0`, still declares `wcmatch~=8.3`. The advisory needs the `GLOBSTAR` flag, which Semgrep sets when it filters file paths, and a pattern with three or more `**` separated by other text. Measured on this date, no path pattern in the two rule packs the job loads (`p/security-audit` and `p/github-actions`) or in the job's own `--exclude` has more than two after Semgrep converts it. The packs are downloaded on every run, so a later rule could add such a pattern; a crafted path in a pull request would then have the outcome described above, a Semgrep job that hits its timeout and fails closed. The same release does relax one of the three pins: it declares `opentelemetry-api~=1.45.2`, which includes the fix, so the four `opentelemetry-api` alerts can now be fixed by regenerating the lock. That is a separate change, and their dismissal stands until it lands.

**Two secret-scanning settings that stay off, and cannot be turned on from the API.**
`secret_scanning_validity_checks` and `secret_scanning_non_provider_patterns` are both
`disabled`. Secret scanning itself and push protection are enabled.

This is recorded here because the obvious conclusion from the outside is that nobody tried.
Measured on 2026-09-16: `PATCH /repos/{owner}/{repo}` with either field returns **HTTP 200**
with `X-Accepted-Github-Permissions: administration=write`, the response body reports the
field as `disabled`, and an independent re-read reports `disabled`. There is no dedicated
endpoint either; `secret-scanning/validity-checks`, `secret-scanning-validity-checks` and
`secret-scanning/settings` all return 404. So the request is accepted and discarded, which
is worse than a refusal: an operator scripting it would see success and never learn otherwise.

The web UI is the only route, and turning them on is a maintainer action rather than an
automated one. Recorded rather than silently pending, because the same probe was run twice
across two sessions before anyone wrote down that it does not work.

Worth separating from the two above it: this is a repository setting, not a code-scanning
alert, and nothing in this repository can close it. The neighbouring setting on the same
surface, immutable releases, was in the same state until the dedicated
`/repos/{owner}/{repo}/immutable-releases` endpoint turned out to exist and accept a `PUT`.
It is now `enabled`. That is the reason this entry names the exact endpoints that were tried:
"the API cannot do it" was already wrong once.

## Scope

Reports should target this repository and its distributed artifacts:

- the Python CLI
- bundled policy data
- schemas
- templates
- documentation and workflow material that directly affects the distributed project

## Out of scope examples

- vulnerabilities in downstream repositories that only consume this kit
- generic security questions unrelated to this codebase
- issues in third-party services not operated by this repository
