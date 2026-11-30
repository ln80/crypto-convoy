# Security policy

crypto-convoy is end-to-end encryption code: a flaw in it can expose what it protects. Reports are welcome and taken seriously.

The design is documented, and a report is easiest to act on when it names what it breaks:

- [docs/threat-model.md](docs/threat-model.md): assets, adversaries, assumptions, `TH-` ids, and the risks the protocol accepts
- [docs/security-properties.md](docs/security-properties.md): guarantees and the tests that check them, `SP-` ids
- [docs/key-hierarchy.md](docs/key-hierarchy.md): keys and their lifecycles
- [docs/protocol.md](docs/protocol.md): algorithms, records and operations

## Supported versions

| Version | Security fixes |
| --- | --- |
| 1.x | Yes |
| < 1.0 | Never released |

Fixes land on `main` and ship in the next 1.x release.

## Reporting a vulnerability

Report privately through GitHub: [open a private vulnerability report](https://github.com/ln80/crypto-convoy/security/advisories/new) (the repository's **Security** tab, then **Report a vulnerability**).

Do not file exploitable issues as public GitHub issues, pull requests or discussions.

A useful report includes:

- the affected commit;
- the `TH-` or `SP-` id it breaks, when one applies;
- the impact, what the attacker must hold (the server, a session, a device, a credential…), and a minimal reproduction;
- whether you want credit, and under which name.

A risk the threat model already lists as accepted is not a vulnerability by itself. A report showing that its reason no longer holds, or that it combines with another into something worse, is one.

## Disclosure and coordination

- You get an acknowledgement within 7 days, and an assessment within 30.
- We agree on a disclosure date with you. The default is 90 days after the report, or when a fix ships, whichever comes first.
- The fix, a GitHub security advisory and the credit you asked for are published together.
- Please don't disclose before that date unless we agree to it. If the report goes unanswered past the acknowledgement window, you may disclose.

## Security updates

Fixes are published as GitHub security advisories on this repository. Once releases exist, each fix also ships as a release that names its advisory.

## Support limitations

- crypto-convoy has had **no independent security audit, paid or unpaid**. Its protocol reviews were run by the maintainer with AI coding agents ([the ledger](.agents/reviews/ledger.md)). Parts of it are checked by Tamarin models (`formal/`). Neither of these is an audit.
- The library's guarantees hold only when the integration meets its duties ([docs/scope.md](docs/scope.md), [docs/integration.md](docs/integration.md)). A flaw in an application built on crypto-convoy belongs to that application.
- Vulnerabilities in libsodium, `@noble/curves` or `@scure/bip39` go to those projects. Report them here as well if crypto-convoy uses the affected function in a way that matters.
