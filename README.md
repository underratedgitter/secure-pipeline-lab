# secure-pipeline-lab

Ledgerline is a fictional B2B invoicing company whose customers read and pay invoices through a small Flask portal. I planted three security flaws in that portal, built a GitHub Actions pipeline that blocks them, then fixed each one in its own pull request.

> **Warning:** this is a demo app, and its Git history is vulnerable on purpose. Do not deploy it. See [SECURITY.md](SECURITY.md).

## How it works

```mermaid
flowchart LR
    dev["Commit<br/>optional pre-commit hook: gitleaks, ruff"] --> pr["Pull request"]
    pr --> checks["CI<br/>ruff, mypy, pytest"]
    pr --> secrets["secrets<br/>gitleaks, full history"]
    pr --> sast["sast<br/>Semgrep"]
    pr --> deps["deps<br/>Trivy on uv.lock"]
    pr --> image["image<br/>Trivy on the container: CVEs and secrets"]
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

The scanners only report. One script, [security/gate.py](security/gate.py), reads all five reports and applies one policy. The same scans run on pull requests and on pushes to `main`. They are also scheduled for every Monday, because new CVEs appear without a code change.

Failing the gate stops a merge because `main` is protected and requires the `gate` and `checks` checks, for admins too. That is a GitHub setting, not something in these files.

## See it block something

This takes a minute or two and needs only Git, a Unix shell and [uv](https://docs.astral.sh/uv/), which downloads Python 3.13 if you don't have it. Start with a full clone:

```sh
git clone https://github.com/underratedgitter/secure-pipeline-lab.git
cd secure-pipeline-lab
```

Then run the gate on the example reports:

```sh
uv run --no-project python security/gate.py --reports examples/blocked --policy security/policy.toml
echo "exit code: $?"
```

**The input is an example.** The five small reports in [examples/blocked](examples/blocked) are invented, about a shop that does not exist. The gate and the policy are the real ones that CI uses. You should see:

```text
## Security gate

**BLOCKED: 2 blocking finding(s)**

| Report | Critical | High | Medium | Low | Info |
| --- | ---: | ---: | ---: | ---: | ---: |
| gitleaks.json | 1 | 0 | 0 | 0 | 0 |
| semgrep.json | 0 | 1 | 0 | 0 | 0 |
| trivy-deps.json | 0 | 0 | 0 | 0 | 0 |
| trivy-image.json | 0 | 1 | 0 | 0 | 0 |
| zap.json | 0 | 0 | 0 | 0 | 0 |

| Decision | Severity | Tool | Rule | Location | Detail |
| --- | --- | --- | --- | --- | --- |
| block | critical | gitleaks | `generic-api-key` | `src/example_shop/payments.py:12` | `commit 01234567` |
| block | high | semgrep | `security.semgrep.sql-string-building` | `src/example_shop/orders.py:34` |  |
| warn | high | trivy | `CVE-2026-00000` | `example-shop (debian)` | `example-lib 1.0.0, no fix available` |

exit code: 1
```

The hardcoded key and the SQL injection block. The CVE is high too, but it only warns because it has no fixed version. In CI, exit code 1 fails the `gate` check. To see the gate block real scan results, open the [blocked run of pull request #3](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51247440133).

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
| Any secret found in the container image, whatever its severity | Blocks |
| Medium | Warns |
| Low or info | Counted only |
| Covered by an exception that has not expired | Listed, does not block |
| Missing or malformed report | Fails, in `report` mode too |

`report` mode shows what would have blocked without failing the build, so I can see the noise before turning on `enforce`. The current mode is in [policy.toml](security/policy.toml) and the reasoning is in [docs/policy.md](docs/policy.md).

## Evidence

| Step | Pull request | Gate run |
| --- | --- | --- |
| Pipeline added in `report` mode | [#2](https://github.com/underratedgitter/secure-pipeline-lab/pull/2) | [Passes, lists 4 findings that would block](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51247151698) |
| Switch to `enforce` | [#3](https://github.com/underratedgitter/secure-pipeline-lab/pull/3) | [Blocked: 4 findings](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51247440133) |
| Fix the SQL injection | [#5](https://github.com/underratedgitter/secure-pipeline-lab/pull/5) | [Passes in `report` mode, the other 2 would block](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51248007632) |
| Fix the stored XSS | [#6](https://github.com/underratedgitter/secure-pipeline-lab/pull/6) | [Passes in `report` mode, the other 3 would block](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51248021975) |
| Fix the hardcoded key | [#7](https://github.com/underratedgitter/secure-pipeline-lab/pull/7) | [Passes in `report` mode, the other 3 would block](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51248036503) |
| Same key fix, updated with the two merged fixes | [#7](https://github.com/underratedgitter/secure-pipeline-lab/pull/7) | [Passes in `report` mode, nothing would block](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51248333555) |
| Same `enforce` pull request, updated with all three fixes | [#3](https://github.com/underratedgitter/secure-pipeline-lab/pull/3) | [Passes, merged](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51248529885) |

Each fix has its own branch, so its first run still lists the flaws that the other branches fix. Pull request #7 was the last fix to merge. By then #5 and #6 were in `main` and its branch had been updated from `main`, so its last run had nothing left to block.

GitHub shows run logs only to signed-in users, and this repository keeps them for 90 days.

The four blocking findings were the three planted flaws, with the SQL injection caught by two Semgrep rules:

| Severity | Tool | Rule | Location |
| --- | --- | --- | --- |
| critical | gitleaks | `generic-api-key` | `payments.py:6` |
| high | Semgrep | `tainted-sql-string` (registry) | `invoices.py:33` |
| high | Semgrep | `sql-string-building` (mine) | `invoices.py:37` |
| high | Semgrep | `unescaped-template-output` (mine) | `invoice.html:19` |

## What needed extra work

- **The registry rule packs missed the XSS.** In the [blocked run](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51247440133) only my own rule reported it, as an error. Semgrep's registry does have a rule for it, `template-unescaped-with-safe`, but the five packs in [scan.sh](scripts/scan.sh) did not report it. In a local scan of the vulnerable code on 24 December 2026, that rule run by itself gave a warning, which this policy would not block.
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

You need:

- Git, and a full clone. **The `secrets` scan refuses a shallow clone**, such as one made with `git clone --depth 1`, because it reads the whole history. `git fetch --unshallow` repairs one.
- [uv](https://docs.astral.sh/uv/), for the checks and the gate.
- Docker, running, for the scans and the app.
- Bash and OpenSSL, for the scans. The app command below uses OpenSSL too.
- jq, for the image scan and the [leaked key runbook](docs/leaked-key-runbook.md).

Checks:

```sh
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

Scans and gate. The first run downloads about 1.6 GB of scanner images:

```sh
for scan in secrets sast deps image dast; do scripts/scan.sh "$scan" || break; done
uv run python security/gate.py --reports reports --policy security/policy.toml
```

The loop stops at the first scan that fails. The gate then exits with code 2, because that report is missing.

On `main`, expect the gate to pass and still list many warnings. The [run on 23 December 2026](https://github.com/underratedgitter/secure-pipeline-lab/actions/runs/51390893421) listed 146, all from Trivy and all for Debian packages in the base image. None had a fixed version:

- 53 were high. They would block if a fix existed.
- 93 were medium, which never blocks. Trivy had not scored 22 of these, and the gate counts an unscored CVE as medium.

The number changes as Trivy's data changes. [The policy page](docs/policy.md#cves-with-no-fix-warn) explains the choice.

The app, on your own machine only:

```sh
docker build --tag ledgerline:scan .
docker run --rm --publish 127.0.0.1:8000:8000 \
  --env INVOICE_PORTAL_DEMO_PASSWORD=local-demo \
  --env INVOICE_PORTAL_PAYMENT_SIGNING_KEY="$(openssl rand -hex 32)" \
  --env INVOICE_PORTAL_SESSION_COOKIE_SECURE=false \
  ledgerline:scan
```

Open <http://localhost:8000> and sign in as `amira@harbour.example` or `lena@pinewood.example` with the password `local-demo`. They belong to different customers. `INVOICE_PORTAL_SESSION_COOKIE_SECURE=false` lets the session cookie work over plain HTTP.

## Accepted risks, and what a real company would do

| Accepted here | At a real company |
| --- | --- |
| A pull request can edit the policy, the gate or the workflow that judges it. | Require security team review of those files through CODEOWNERS, or run the gate from a central repository. |
| The planted key stays in Git history after the fix, so [.gitleaksignore](.gitleaksignore) skips that one commit and line. | Revoke the key first, then follow the [leaked key runbook](docs/leaked-key-runbook.md). |
| ZAP does not sign in, so pages behind the login get no dynamic scan. | Run an authenticated scan against staging, plus manual testing. |
| Semgrep registry rules and Trivy's vulnerability data are fetched at scan time, so the same commit can give a different result later. | Mirror and version the rules. Keep vulnerability data fresh on purpose. |
| The image scan misses random keys and files in the base image, and the gate cannot tell that the secret search ran. | Search for secrets with a second tool, and require review of `scripts/`. |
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
