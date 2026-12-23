# Leaked key runbook

Use this when a key, token or password reaches a commit. The example is Ledgerline's `PAYMENT_SIGNING_KEY`, which signs payment links. Anyone who has it can create a link with any amount and a valid signature.

**Deleting the key from the code does not fix the leak.** Git keeps every earlier version, so the key stays readable in the old commit, in every clone and in every fork. Treat it as stolen from the moment it was pushed.

## 1. Revoke

Make the old key useless before you clean up any code.

- **Vendor key:** revoke it in the vendor's console.
- **Our own signing key:** remove it from every service that accepts it. Links signed with it stop working, so tell support first.

If revoking would cause an outage, put the new key in place first, but keep the overlap to minutes or hours and write down when it ends.

## 2. Rotate

1. Generate a new key: `openssl rand -hex 32`. Send the output straight to the secrets manager, not to chat or a ticket.
2. Change the app to read the key from its configuration and to refuse to start without it.
3. Deploy, then check that a new link works and an old one is rejected.
4. Replace any other secret that the old key could unlock.

## 3. Check the logs

Find when the key was first exposed, without printing it:

```sh
scripts/scan.sh secrets
jq -r '.[] | [.Date, .Commit, .File, .RuleID] | @tsv' reports/gitleaks.json
```

From that date until the key was revoked, look for:

- payments where the amount does not match the invoice
- payment links the app has no record of creating
- use of the key from unknown addresses, if it is a vendor key
- who could read the repository, including forks and CI logs

Save the evidence before logs expire. If customers or money were affected, start the incident process and bring in legal.

## 4. Prevent

- Run `uvx pre-commit install` in each clone, so gitleaks checks a commit before it is made.
- Keep the `secrets` scan in CI, because a local hook can be skipped.
- Turn on GitHub push protection. It recognises known vendor formats, so it may miss a random key like this one.
- Write down how the key got there and fix that cause.

## Should I rewrite history?

Usually not. [GitHub's guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) is to revoke or rotate first, after which a rewrite is generally unnecessary. A rewrite changes commit hashes, disrupts open pull requests and cannot reach existing clones or forks. It is worth considering for data that cannot be revoked, such as personal data.

Without a rewrite, gitleaks keeps reporting the old commit. Once the key is revoked, add the finding's `Fingerprint` from `reports/gitleaks.json` to [.gitleaksignore](../.gitleaksignore), with a comment saying when it was revoked. [The policy page](policy.md#when-an-exception-is-too-broad) explains why that is safer than a gate exception.
