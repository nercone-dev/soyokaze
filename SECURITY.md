# Security policy

## Reporting

Report a vulnerability privately with GitHub's "Report a vulnerability"
button (Security → Advisories) on this repository. Do not open a public
issue.

Only the latest release is supported.

## Scope

A vulnerability is any of these:

- memory unsafety;
- a panic, a hang or an unbounded allocation that input can cause;
- a deviation from a specification that weakens security;
- a timing leak of secret data in code that is documented as constant time;
- a default that is weaker than its documentation says.

These are not vulnerabilities:

- a bug in a dependency that Soyokaze does not make worse;
- denial of service within the documented limits;
- an attack that needs control of the process already;
- a timing leak in code that is documented as not constant time (the
  table-based ciphers listed in [`.docs/security.md`](.docs/security.md)).
