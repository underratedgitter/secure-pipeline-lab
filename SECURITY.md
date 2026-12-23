# Security

**This is a demo app whose early commits are vulnerable on purpose. Do not deploy it, expose it to a network or put real data in it.**

It exists to test a security pipeline. It was built with a SQL injection, a stored cross-site scripting flaw and a hardcoded signing key, all listed in the [README](README.md#the-planted-flaws) and since fixed on `main`. The key is random and has never protected anything. Ledgerline, its customers and its invoices are fictional.

Those fixes do not make the app ready for production.

## Reporting a problem

You don't need to report the three planted flaws. If you find another flaw in the app, or a way to get past the gate that the README does not list as an accepted risk, please open a GitHub issue. Nothing here is deployed, so a public issue is fine. Do not include real secrets or personal data.

No version is supported.
