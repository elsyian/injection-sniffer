# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.4.x | yes |
| < 0.4 | no, please upgrade |

Only the latest minor release receives fixes while the project is pre-1.0.

## Reporting a vulnerability

Please **do not open a public issue** for security problems in the tool itself.
Report them privately through GitHub's
[private vulnerability reporting](https://github.com/elsyian/injection-sniffer/security/advisories/new)
("Security" tab, then "Report a vulnerability").

Helpful details: the version (`injection-sniffer --version`), Python version and
OS, a minimal input file or command that reproduces the problem, and what you
expected to happen.

## What to expect

This is a small project maintained in spare time, so these are good-faith
targets rather than guarantees:

- acknowledgement within 7 days;
- an initial assessment within 14 days;
- a fix or mitigation for confirmed issues as soon as practical, released with a
  GitHub security advisory and a changelog entry. You are welcome to be
  credited in the advisory.

## Scope

In scope, for example:

- crashes, hangs or excessive memory/CPU use on crafted input (ReDoS, parser
  blow-ups);
- the sanitiser writing outside its output directory, overwriting inputs or
  following links;
- reading files outside the paths the user asked to scan;
- terminal escape injection or other output that lets a scanned document
  tamper with the report;
- anything in the release workflow that could compromise published packages.

**Detection bypasses** (an injection the scanner does not flag) are expected for
a heuristic tool and are not vulnerabilities. Please report them as ordinary
issues with a test case; they are very welcome.

Out of scope: vulnerabilities in third-party LLMs or applications, and issues
that need an already-compromised machine.

## Safe use

`injection-sniffer` is a heuristic pre-filter. A clean result means none of the
known techniques were found, not that a document is safe to give to a model
with access to tools or private data. Use it as one layer alongside least
privilege for agent tools, human confirmation of side-effecting actions, and
careful handling of model output (for example, not auto-rendering images from
untrusted URLs). See [docs/WRITEUP.md](docs/WRITEUP.md).

Sample files in `samples/malicious/` contain only harmless text and reserved
example domains.
