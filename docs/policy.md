# Block and warn policy

[security/policy.toml](../security/policy.toml) holds the policy and [security/gate.py](../security/gate.py) applies it. This page explains the choices.

## One severity scale

| Tool | critical | high | medium | low | info |
| --- | --- | --- | --- | --- | --- |
| gitleaks | every finding | | | | |
| Semgrep | CRITICAL | ERROR, HIGH | WARNING, MEDIUM | INFO, LOW | |
| Trivy | CRITICAL | HIGH | MEDIUM, UNKNOWN | LOW | |
| ZAP | | risk 3 | risk 2 | risk 1 | risk 0 |

Every gitleaks finding is critical because a committed key must be treated as leaked, and the tool cannot tell how much the key opens. An unscored Trivy finding counts as medium so that it stays visible.

## Critical and high block

These are the findings most likely to expose customer data or credentials. Fixing one before merge is a small change by someone who still has the code in their head. After release it can be an incident.

## Medium warns

Medium findings more often depend on context or turn out not to matter. If they blocked, people would learn to add exceptions without reading them, and the exceptions list would stop meaning anything. They appear in the gate summary instead. The cost is that a warning can be ignored, so a real team needs someone to review them on a schedule.

## CVEs with no fix warn

With `ignore_unfixed = true`, a critical or high Trivy finding with no fixed version warns instead of blocking. The author of a pull request cannot install a patch that does not exist, and blocking would stop unrelated work, including other security fixes. When a fixed version appears in Trivy's data, the same finding starts to block. The weekly run picks that up even if nobody opens a pull request.

"No fix" does not mean "no risk". If the flaw is reachable and serious, the answer is to remove the package, replace it or add another control.

## Report and enforce

- `report` lists what would block and exits 0.
- `enforce` exits 1 when anything blocks.

I start with `report` to measure noise, then switch in a pull request of its own.

A missing or malformed report or policy exits 2 in both modes. A scanner that crashed is not a scanner that found nothing.

A Semgrep report that lists errors or skipped rules also exits 2, because part of the code was not checked. The one exception is a partial-parsing warning on this app's own HTML templates, which Semgrep gives because its HTML parser cannot read Jinja tags. **Rules that use the HTML parser may miss problems in the parts of a template it could not parse.** I accept that gap because the generic rules, including the one that catches unescaped output, do not use that parser. A warning about any other file, or in any other form, fails the gate.

## Secrets in the container image

The `image` scan also searches the built image for secrets. The Git scan cannot see a secret that exists only at build time, such as a file that was never committed or a build argument.

I tested what it catches on 24 December 2026, with Trivy 0.77.0, throwaway images and invented secrets.

**It catches**, if the secret has a format Trivy knows, such as a GitHub token, an AWS access key ID or a private key:

- a secret in a file, **also when a later layer deletes or overwrites that file**. The secret is still in the earlier layer, and anyone with the image can read it there.
- a secret in an `ENV` or `ARG` value, or in the text of a `RUN` command. The summary shows these at `image settings`, because they are not in a file.

**It misses:**

- **Random keys with no known format.** This app's planted signing key was one. gitleaks has a rule for those and Trivy does not.
- **Files in the base image.** Trivy takes everything up to the last `CMD` that has a layer after it for the base image, and does not search those files. A `CMD` halfway through a Dockerfile therefore hides every file copied above it. A `CMD` at the end is fine.
- **Paths Trivy skips**, such as `node_modules`, `vendor`, `/usr/share`, `.md` files, archives, and any path that contains `example` or `/test`.
- **Binary files**, apart from compiled Python.
- **Build stages that are not copied into the final image.** The secret is not in this image, but it can be in the build cache.

**Any secret found in the image blocks, whatever severity Trivy gives it.** Trivy rates a secret by its format. More than half of its rules are medium or low, including SendGrid tokens, but the format does not say what a secret opens. The summary still shows Trivy's severity.

When it finds a secret, revoke the secret first, as in the [leaked key runbook](leaked-key-runbook.md). Then stop copying it in. Deleting it in a later step does not help. If the build needs it, use a [build secret](https://docs.docker.com/build/building/secrets/), which is not stored in the image.

### What the stored report leaves out

Trivy masks the secret it matched, but its report quotes the lines around it and copies `ENV` and `ARG` values in full. A file name can be a secret too, for example after `COPY settings.ini /app/$TOKEN`. So `scripts/scan.sh` builds the stored report from a short list of checked fields, and a finding in the image has no path:

- A secret keeps its rule, severity, line and a location: `image layer 7`, counted from 1 at the bottom of the image, or `image settings`.
- A CVE keeps its ID, severity, package name, fixed version and layer. The installed version is left out. A package name that looks more like a key is shown as `unusual-name`.

If a report is incomplete or a value has an unexpected form, the scan fails and stores nothing. The gate also rejects a partial result, such as a secret result with no list of secrets, and exits 2.

### From a finding to the file

Check out the commit that was scanned and run the image scan on your own machine, with a file for the details:

```sh
SCAN_LOG=/tmp/scan.log scripts/scan.sh image
grep '^image ' /tmp/scan.log
```

Each line starts with the location from the gate summary and ends with the real path, such as `image layer 7:2 sendgrid-api-token /app/settings.ini`. CVE lines also give the installed version. For `image settings`, look at the `ENV`, `ARG` and `RUN` lines in the Dockerfile. The line number there refers to Trivy's own copy of the settings.

A secret that exists only in the CI build will not be in your local image. In that case, look at what the CI build adds in that layer.

**The log can hold secrets.** Keep it outside the repository, do not share it, and delete it when you are done.

### Build and scanner output is hidden

Docker prints expanded file names and `RUN` output while it builds, and scanners can quote what they read. `scripts/scan.sh` hides all of this for every scan, whether it passes or fails. A failed scan names the step that failed, such as `building the image`, and prints the `SCAN_LOG` command that shows the details locally. Do not set `SCAN_LOG` in CI.

### The gate cannot tell that this search ran

**For an image with no secrets, Trivy writes the same report whether or not it searched for them.** I compared the two. The gate therefore cannot notice if the search is switched off. A test checks that `scripts/scan.sh` asks for it, and review has to protect both.

## Exceptions

An exception accepts one known finding for a limited time:

```toml
[[exceptions]]
tool = "trivy"
rule = "CVE-2026-00000"
path = "uv.lock"
reason = "The affected function is never called. Upgrade planned for January."
expires = 2027-01-31
```

- All five fields are required. Leaving one out, or adding another, fails the gate with exit 2.
- `tool`, `rule` and `path` must match the finding exactly. There are no wildcards. Copy `rule` and `path` from the gate summary, without the line number. For the image, `path` is the location, such as `image layer 1`.
- `expires` is a date without quotes. The exception works through that day, in UTC, and stops the day after. The finding then blocks again and the summary lists the exception as expired.
- A covered finding still appears in the summary, marked `excepted`.

Expiry turns "ignore this" into "decide again by this date". Renewing takes a pull request with a new date and a reason that is still true.

### When an exception is too broad

An exception matches a rule in a file, not a single line or commit. One for gitleaks on `src/invoice_portal/payments.py` would also hide a new key committed to that file later. This matters because gitleaks scans the full history, so a removed key is still reported after the fix.

An exception for a secret in the image is broader still. It covers every secret of that rule in the layer, and layer numbers shift when the Dockerfile gains a step. Remove the secret instead.

For a removed key that gitleaks still reports, I use [.gitleaksignore](../.gitleaksignore), which names one commit, file, rule and line. A new key in the same file still blocks. The cost is that an entry never expires and the finding no longer appears in the gate summary, so add one only after the key is revoked, as described in the [leaked key runbook](leaked-key-runbook.md).

## Known limit

The gate uses the policy from the branch it is checking, so a pull request can loosen its own rules. Here, review is the only control on that. A real team should require security review for changes to `security/`, `scripts/` and `.github/`.
