# Why actions are pinned to SHAs

Every action in this repo is referenced by its full commit SHA, with the version in a comment:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

A tag such as `v7` is a label that anyone with write access to the action's repository can move to different code. A full commit SHA identifies one exact version of the code.

## What happened in March 2025

`tj-actions/changed-files`, an action that lists the files changed in a pull request, was compromised. The GitHub advisory says it affected over 23,000 repositories [2].

- Attackers moved several existing version tags to a malicious commit [2]. A workflow that used one of those tags ran the new code with no change to its own files.
- The code read secrets from the memory of the runner process and printed them, base64-encoded, to the build log [2]. In a public repository with public logs, anyone could read them.
- CISA lists access keys, GitHub personal access tokens, npm tokens and private RSA keys among the secrets that could be exposed [1].
- CISA says the compromise was potentially enabled by an earlier one, of `reviewdog/action-setup@v1` [1].
- The flaw is tracked as CVE-2025-30066 and was patched in v46.0.1. The reviewdog one is CVE-2025-30154. CISA added both to its Known Exploited Vulnerabilities catalog [1].

A workflow already pinned to an earlier, clean SHA would not have followed the moved tags.

## What pinning does not do

- **It does not make the code safe.** Pinning to a malicious commit runs that commit every time.
- **It does not cover nested actions.** A pinned action can itself call another action by tag.
- **It does not prove where a commit came from.** GitHub advises checking that the SHA belongs to the action's own repository and not a fork [3].
- **It does not update itself.** An old pin misses security fixes.

## What this repo does about that

- Dependabot proposes action updates weekly. It waits seven days after a release, which gives time for a bad one to be noticed. The settings are in [.github/dependabot.yml](../.github/dependabot.yml).
- Workflows get a read-only token, and checkout does not leave credentials on disk, so there is less for a bad action to steal.
- The workflows use few third-party actions. Scanners run from [scripts/scan.sh](../scripts/scan.sh) as container images pinned by digest, for the same reason.

GitHub now documents a [workflow dependency lockfile](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles) that also pins nested actions, and recommends it over SHA pinning for repositories that can adopt it [3]. This repo does not use it yet.

## Sources

1. CISA, [Supply Chain Compromise of Third-Party tj-actions/changed-files (CVE-2025-30066) and reviewdog/action-setup@v1 (CVE-2025-30154)](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction), 18 March 2025, updated 26 March 2025.
2. GitHub Advisory Database, [GHSA-mrrh-fwg8-r2c3](https://github.com/advisories/ghsa-mrrh-fwg8-r2c3).
3. GitHub Docs, [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use).
