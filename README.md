# secure-pipeline-lab

Ledgerline is a fictional B2B invoicing company whose customers read and pay invoices through a small Flask portal. I planted three security flaws in that portal, built a GitHub Actions pipeline that blocks them, then fixed each one in its own pull request.

> **Warning:** this is a demo app, and its Git history is vulnerable on purpose. Do not deploy it. See [SECURITY.md](SECURITY.md).

## How it works

```mermaid
flowchart LR
    dev["Commit<br/>pre-commit: gitleaks, ruff"] --> pr["Pull request"]
    pr --> checks["CI<br/>ruff, mypy, pytest"]
    pr --> secrets["secrets<br/>gitleaks, full history"]
    pr --> sast["sast<br/>Semgrep"]
    pr --> deps["deps<br/>Trivy on uv.lock"]
    pr --> image["image<br/>Trivy on the container"]
    pr --> dast["dast<br/>ZAP baseline on the running app"]
    secrets --> gate{"gate.py"}
    sast --> gate
    deps --> gate
    image --> gate
    dast --> gate
    policy["policy.toml<br/>mode, severities, exceptions"] --> gate
    gate -->|"exit 0"| pass["Gate passes"]
    gate -->|"exit 1 or 2"| fail["Gate fails"]
```

The scanners only report. One script, [security/gate.py](security/gate.py), reads all five reports and applies one policy. The same scans run on pull requests, on pushes to `main` and every Monday, because new CVEs appear without a code change.

Failing the gate stops a merge because `main` is protected and requires the `gate` and `checks` checks, for admins too. That is a GitHub setting, not something in these files.

## The planted flaws

The links show the original vulnerable code.

| Flaw | Where | Scanner that catches it | Gate severity |
| --- | --- | --- | --- |
| SQL injection: the invoice search joins `q` into the query, so one customer can read another's invoices | [invoices.py](https://github.com/underratedgitter/secure-pipeline-lab/blob/b3d18ae9030eaa22cf833875f26072c3943d0986/src/invoice_portal/invoices.py#L32-L37) | Semgrep, rule [sql-string-building](security/semgrep/sql-string-building.yaml) | high |
| Stored XSS: invoice notes are rendered without escaping | [invoice.html](https://github.com/underratedgitter/secure-pipeline-lab/blob/b3d18ae9030eaa22cf833875f26072c3943d0986/src/invoice_portal/templates/invoice.html#L19) | Semgrep, rule [unescaped-template-output](security/semgrep/unescaped-template-output.yaml) | high |
| Hardcoded secret: the key that signs payment links is a literal. It is random and has never protected anything | [payments.py](https://github.com/underratedgitter/secure-pipeline-lab/blob/b3d18ae9030eaa22cf833875f26072c3943d0986/src/invoice_portal/payments.py#L6) | gitleaks, rule `generic-api-key` | critical |

I don't expect ZAP to catch the first two. The baseline scan is passive and never signs in, and both flaws sit behind the login. It is there for what the running app exposes, such as missing headers and weak cookie settings.

Each flaw has a test in [tests/security](tests/security/test_planted_flaws.py) that asserts the secure behaviour. Each started as a strict expected failure, so fixing the flaw failed the build until the marker was removed too.

## What blocks a merge

| Finding | In `enforce` mode |
| --- | --- |
| Critical or high | Blocks |
| Critical or high from Trivy with no fixed version | Warns |
| Medium | Warns |
| Low or info | Counted only |
| Covered by an exception that has not expired | Listed, does not block |
| Missing or malformed report | Fails, in `report` mode too |

`report` mode shows what would have blocked without failing the build, so I can see the noise before turning on `enforce`. The current mode is in [policy.toml](security/policy.toml) and the reasoning is in [docs/policy.md](docs/policy.md).

## Evidence

| Step | Pull request | Gate |
| --- | --- | --- |
| Pipeline added in `report` mode | [#2](https://github.com/underratedgitter/secure-pipeline-lab/pull/2) | Passes, lists 4 findings that would block |
| Switch to `enforce` | [#3](https://github.com/underratedgitter/secure-pipeline-lab/pull/3) | [Blocked: 4 findings](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51247440133) |
| Fix the SQL injection | [#5](https://github.com/underratedgitter/secure-pipeline-lab/pull/5) | Passes in `report` mode |
| Fix the stored XSS | [#6](https://github.com/underratedgitter/secure-pipeline-lab/pull/6) | Passes in `report` mode |
| Fix the hardcoded key | [#7](https://github.com/underratedgitter/secure-pipeline-lab/pull/7) | Passes in `report` mode |
| Same `enforce` pull request, updated with the fixes | [#3](https://github.com/underratedgitter/secure-pipeline-lab/pull/3) | [Passes, merged](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51248529885) |

The four blocking findings were the three planted flaws, with the SQL injection caught by two Semgrep rules:

| Severity | Tool | Rule | Location |
| --- | --- | --- | --- |
| critical | gitleaks | `generic-api-key` | `payments.py:6` |
| high | Semgrep | `tainted-sql-string` (registry) | `invoices.py:33` |
| high | Semgrep | `sql-string-building` (mine) | `invoices.py:37` |
| high | Semgrep | `unescaped-template-output` (mine) | `invoice.html:19` |

## What needed extra work

- **The registry rules under-rated the XSS.** Semgrep's own rule reports it as a warning, which this policy lets through. I wrote a tested rule that reports it as an error.
- **Fixing the key did not clear the finding.** gitleaks reads the full history, so the old commit would have blocked every later merge. A gate exception would also have hidden new keys in that file, so [.gitleaksignore](.gitleaksignore) skips that one line in that one commit.
- **The base image has high-severity CVEs with no fix.** On 23 December 2026 Trivy listed 53 high findings in the image, none with a fixed version. They warn instead of blocking, and start to block when a fix is published.

## Stack, and why

| Tool | Why I chose it over the alternatives |
| --- | --- |
| GitHub Actions | The code is already on GitHub, so there is no server to run as there would be with Jenkins, and results appear on the pull request. |
| gitleaks | Scans the full history offline. TruffleHog's strength is checking whether a found key is live, which cannot work for a made-up key with no vendor behind it. |
| Semgrep | Rules are short YAML files I can write and test, and it reads Jinja templates as well as Python. Bandit covers Python only. CodeQL follows data more deeply, but custom queries take much more work and private repos need a paid licence. |
| Trivy | One tool and one report format for both the lockfile and the container image. pip-audit covers only Python packages. |
| ZAP baseline | Free, scriptable and passive, so it is safe on every pull request. Burp Suite is stronger for manual testing. |
| Own gate script | Each scanner has its own severities and exit codes. A small, tested, standard-library script gives one policy. DefectDojo would add history and triage, but also a service to run. |
| uv | Installs from a lockfile with hashes, which plain pip does not do by default. |

Actions are pinned to commit SHAs and container images to digests. [docs/action-pinning.md](docs/action-pinning.md) explains why.

## Run it

You need [uv](https://docs.astral.sh/uv/), Docker and Git.

Checks:

```sh
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

Scans and gate. The first run downloads large scanner images:

```sh
for scan in secrets sast deps image dast; do scripts/scan.sh "$scan" || break; done
uv run python security/gate.py --reports reports --policy security/policy.toml
```

The app, on your own machine only:

```sh
docker build --tag ledgerline:scan .
docker run --rm --publish 127.0.0.1:8000:8000 \
  --env INVOICE_PORTAL_DEMO_PASSWORD=local-demo \
  --env INVOICE_PORTAL_PAYMENT_SIGNING_KEY="$(openssl rand -hex 32)" \
  --env INVOICE_PORTAL_SESSION_COOKIE_SECURE=false \
  ledgerline:scan
```

Open <http://localhost:8000> and sign in as `amira@harbour.example` or `lena@pinewood.example` with the password `local-demo`. They belong to different customers. The second variable lets the session cookie work over plain HTTP.

## Accepted risks, and what a real company would do

| Accepted here | At a real company |
| --- | --- |
| A pull request can edit the policy, the gate or the workflow that judges it. | Require security team review of those files through CODEOWNERS, or run the gate from a central repository. |
| The planted key stays in Git history after the fix, so [.gitleaksignore](.gitleaksignore) skips that one commit and line. | Revoke the key first, then follow the [leaked key runbook](docs/leaked-key-runbook.md). |
| ZAP does not sign in, so pages behind the login get no dynamic scan. | Run an authenticated scan against staging, plus manual testing. |
| Semgrep registry rules and Trivy's vulnerability data are fetched at scan time, so the same commit can give a different result later. | Mirror and version the rules. Keep vulnerability data fresh on purpose. |
| Trivy skips development-only packages in the lockfile. | Scan them too, because they run on developer machines and in CI. |
| Actions, container images and packages are updated by hand. The scans flag known CVEs in packages and the app image, but not outdated versions. | Use an update tool such as Renovate, which can also match versions in scripts. |
| Findings live in build summaries and short-lived artifacts. | Send them to a tracker with owners and deadlines. |
| The app uses SQLite and demo accounts. | Use a managed database, single sign-on and a secrets manager. |

## More

- [Block and warn policy](docs/policy.md)
- [What my Semgrep rules cannot see](docs/semgrep-rules.md)
- [Why actions are pinned to SHAs](docs/action-pinning.md)
- [Leaked key runbook](docs/leaked-key-runbook.md)
- [Security notice](SECURITY.md)

Licensed under [MIT](LICENSE).
