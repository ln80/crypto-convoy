# crypto-convoy

[![npm](https://img.shields.io/npm/v/@ln80/crypto-convoy)](https://www.npmjs.com/package/@ln80/crypto-convoy)
[![CI](https://github.com/ln80/crypto-convoy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ln80/crypto-convoy/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ln80/crypto-convoy/badge)](https://scorecard.dev/viewer/?uri=github.com/ln80/crypto-convoy)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

End-to-end encrypted team storage. The service that stores your data can hide it or refuse it. It cannot read it, add a reader, or appoint an owner: your software checks that, not the service.

| | |
| --- | --- |
| **Version** | 1.x, protocol v1. Stored formats and test vectors are frozen from 1.0.0. |
| **Audit** | **No independent security audit, paid or unpaid, has been done.** |
| **Reviews so far** | 84 internal protocol reviews before 1.0.0, all run by the maintainer with AI coding agents, some with fresh-context AI reviewers. None is an independent human review. Every finding and every accepted risk is public: [the ledger](.agents/reviews/ledger.md). |
| **Formal models** | Six Tamarin models of selected flows, each with mutations that must break it. They rest on stated abstractions and don't cover everything ([formal/README.md](formal/README.md)). |
| **Accepted risks** | Listed, with their reasons, in the [threat model](docs/threat-model.md) and in [what a malicious server can still do](docs/scope.md). |
| **License** | [AGPL-3.0-or-later](LICENSE), or a commercial license ([below](#license)). |
| **Vulnerabilities** | Report them privately: [SECURITY.md](SECURITY.md). |

Use it knowing that. Independent review is the help this project needs most, and the rest of this page is written for reviewers first.

## Independent security review wanted

crypto-convoy is looking for independent review of its cryptographic design and its TypeScript implementation.

- **Scope:** protocol correctness; the key lifecycle; recovery; membership and access control, that is who can read, who can change that, and what a malicious server can do about it; the implementation's fidelity to the protocol.
- **What's ready for you:** the threat model, the security properties with their tests, the exact protocol, frozen test vectors, Tamarin models, and every past finding with how it was resolved ([how to review](#reviewing-crypto-convoy)).
- **Status:** no independent security audit has been completed.
- **Findings:** report them privately through the [security policy](SECURITY.md). Credit is given in the advisory, under the name you choose ([findings and fixes](#findings-and-fixes)).

A partial review is welcome too: one area of the [audit brief](.agents/reviews/audit-brief.md), one property, or one record parser.

## What it does

The service stores the data and delivers it, while the keys stay with the members. Who can read, and who can change that, is signed. The software on each member's side checks the signature before it opens anything. Many systems let the service decide who belongs; here, your software can refuse that decision.

The service can hide something or refuse to answer. It cannot read an item, add itself or anyone else as a reader, appoint an owner, or replace a key without your software noticing.

You still trust it for three things:

- it slows down guesses of your PIN;
- it gives the locked copy of your account to you alone;
- it doesn't overwrite the history of who had access.

If it fails at those, you can be locked out, or a short PIN becomes easier to guess. Reading the team's data, or joining the team unnoticed, stays beyond it. Whoever runs the service follows the [server contract](docs/scope.md#server-contract).

Someone who already had access keeps what they could open. A person approves each new member. The service can see who is in the team.

## Reviewing crypto-convoy

### Start here

1. [docs/scope.md](docs/scope.md): what the library promises, what it leaves to the application, and what a malicious server can still do.
2. [docs/threat-model.md](docs/threat-model.md): the attackers (`A1`–`A11`), the assumptions (`AS-`) and the threats (`TH-`), each mitigated or accepted, with the reason.
3. [docs/security-properties.md](docs/security-properties.md): the guarantees (`SP-`), each with the tests that check it and its limits.
4. [docs/protocol.md](docs/protocol.md): the exact algorithms, records, validation order (§8) and errors. The code implements this document and nothing else.
5. [docs/decisions.md](docs/decisions.md): why each choice was made (`D-`), and what was rejected.
6. [docs/key-hierarchy.md](docs/key-hierarchy.md): every key, where it lives and how it changes.

Then, to choose where to look:

- **[The audit brief](.agents/reviews/audit-brief.md):** the areas the project's own checks covered least, ranked. Start there if your time is short.
- **[The ledger](.agents/reviews/ledger.md):** every finding of the internal reviews, its severity and how it was resolved, and every accepted residual risk. Read it before reporting an accepted risk as new.
- **[The forgeability table](.agents/reviews/forgeability.md):** each value a component accepts, who can produce it, and what authenticates it.
- **The reviews:** `.agents/reviews/NNN-*.md`, one per review, each saying what it checked and what it didn't.

### Run the checks

You need Node from `.nvmrc` (24). Docker is needed only for the formal models.

```bash
npm ci
```

```bash
npm audit signatures
```

| Command | What it shows |
| --- | --- |
| `npm run check:spec` | `docs/` is consistent: labels, ids, § references, vectors, traceability, errors, retired wording |
| `npm run typecheck` | TypeScript, strict |
| `npm test` | Unit, property, security, compatibility and browser-adapter tests |
| `npm run test:security` | The adversarial tests alone: one file or more per `SP-`, each attacking with a malicious in-memory server |
| `npm run test:fuzz` | Bounded fuzzing of every record parser (5,000 runs per record; raise `RUNS` in `test/fuzz/records.fuzz.test.ts` for longer runs) |
| `npm run check:formal` | Every Tamarin lemma as `formal/expected.json` states, and every mutation caught (about 10 minutes; build the image as `formal/README.md` says) |
| `npm run build && npm run test:package` | The built package, run as a consumer would run it |
| `npm run bench` | What a device fetches per operation, for a few team sizes |

CI runs them on every push and pull request; the formal models run when they change, weekly, and on demand ([.github/workflows](.github/workflows)).

### How the checks fit together

- **Properties to tests.** Each `SP-` lists its tests. `test/unit/traceability.test.ts` fails if a listed test file is missing, so a guarantee can't lose its tests without the suite failing.
- **Vectors.** `test/vectors/*.v1.json` hold inputs, fixed randomness, intermediate values and outputs for every record and building block. They come from generators in `test/vectors/generate/`, written apart from the library code. A generator never overwrites a vector, and from 1.0.0 a changed vector means stored data would break.
- **Formal models.** `formal/*.spthy` model the team key chain, the transfer between contexts, the recovery proof, the invite proof and owners' own re-keys. [formal/README.md](formal/README.md) maps each lemma to the property it stands for, and lists what each model leaves out.
- **Guards.** A security test should fail when the rule it guards is removed. Testing that is a good first contribution: delete a check in `src/`, run `npm run test:security`, and see which test catches it. A check nothing catches is a finding.

### Code map

| Path | What |
| --- | --- |
| `src/suites/cc1/` | The only algorithm suite: every libsodium and `@noble/curves` call, strict Ed25519 verification, small-order checks |
| `src/encoding/` | Canonical encoding, labels, link values |
| `src/blocks/` | Wrap, seal, sign, the stream of parts (secretstream), part references |
| `src/records/` | One parser and writer per record, validating before any crypto (§8) |
| `src/account/` | The vault: PIN (OPRF and Argon2id), recovery phrase, devices, account rotation |
| `src/team/` | The signed key chain, anchors and floor, rosters, owner operations, rotations, the transfer receiver |
| `src/content/` | Items, drafts, link shares, inboxes |
| `src/browser/` | IndexedDB key store, reading a key from a link |
| `src/testing/` | The in-memory server and OPRF used by the tests |
| `test/security/` | The adversarial tests, by property |

Runtime dependencies: `libsodium-wrappers-sumo`, `@noble/curves` (the OPRF) and `@scure/bip39`, all pinned to exact versions. Randomness comes from libsodium only.

### What makes a finding

- A way for one actor (`A1`–`A11`) to break an `SP-` or reach an asset, with no mistake by the application. This matters most.
- A claim in `docs/` that the code doesn't deliver, or code doing what the protocol doesn't say.
- A risk the threat model accepts whose reason no longer holds, or two accepted risks that combine into something worse.
- A parser accepting what §8 says to refuse, or failing open.

### Findings and fixes

| You have | Do this |
| --- | --- |
| An exploitable finding | Report it privately ([SECURITY.md](SECURITY.md)). A fix can be worked on in the advisory's temporary private fork, out of public view, and is published with the advisory. |
| A finding that isn't exploitable (wrong text, a missing test, a weak guard) | Open a public issue. |
| A fix you want to submit | A pull request. Code contributions need the [CLA](CLA.md): a bot asks you to sign it once, by a comment. |
| A fix, but you'd rather not sign the CLA | Describe it in your report or issue. The maintainer writes it, and you are credited. |

Reviews, reports and issues need no agreement.

### Verify the package you install

Each release is staged on npm by GitHub Actions ([publish.yml](.github/workflows/publish.yml)) through trusted publishing, with no token, and made public only when the maintainer approves it with 2FA ([RELEASING.md](RELEASING.md)). Its provenance attestation ties the tarball to this repository, the release's commit and the workflow run.

```bash
npm audit signatures
```

In a project that depends on crypto-convoy, this checks the registry signature and provenance attestation of every installed package, this one included. Each GitHub release also carries the same tarball, with a GitHub build-provenance attestation (`.sigstore.json`). To check that a tarball came from this repository's workflow:

```bash
gh attestation verify ln80-crypto-convoy-1.0.0.tgz --repo ln80/crypto-convoy
```

To compare the package with the source, build the release's tag (`git checkout v1.0.0 && npm ci && npm run build`) and compare `dist/` with the tarball you get from `npm pack @ln80/crypto-convoy@1.0.0`.

## Using it

| Import | For |
| --- | --- |
| `@ln80/crypto-convoy` | The account vault, team sessions, and link handling |
| `@ln80/crypto-convoy/browser` | Device storage and reading a key from a link |
| `@ln80/crypto-convoy/testing` | An in-memory server, for tests |

```ts
import { createVault } from "@ln80/crypto-convoy";
import { FakeOprfServer, MemoryLocalKeyStore, MemoryRecordStore } from "@ln80/crypto-convoy/testing";

const keyStore = new MemoryRecordStore();
const local = new MemoryLocalKeyStore();
const oprf = new FakeOprfServer();
// In production, the OPRF public keys ship in your client code, never from your server (D-53).
const settings = { oprf: await oprf.clientSettings() };
const vault = await createVault(
  { store: keyStore.as("alice"), oprf, deviceKeys: local, anchors: local, settings },
  "alice",
);

await vault.setup("1234");
const { recoveryPhrase } = vault.beginRecoverySetup(); // show it, then ask the user to type it back
await vault.confirmRecoveryPhrase(typedBack, { currentPin: "1234" });
await vault.createTeam("team-1");
const team = await vault.openTeam("team-1");
```

- [docs/using.md](docs/using.md): the rest of the client API.
- [docs/integration.md](docs/integration.md): how a backend implements the server contract, and the application's duties. The library's guarantees hold only when those duties are met.

Instructions for AI coding agents are in [AGENTS.md](AGENTS.md).

## License

crypto-convoy is free software under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`). You may use, study, change and share it. If you distribute software that includes it, a web application whose code reaches browsers included, you must offer its recipients that software's complete source under the same license. If you change crypto-convoy and let users interact with your version over a network, you must offer them its source too.

A commercial license, without those obligations, is available from the copyright holder: ask through the [maintainer's GitHub profile](https://github.com/redaLaanait).

Code contributions need the [Contributor License Agreement](CLA.md), which lets the project keep offering both licenses; reviews and reports don't ([findings and fixes](#findings-and-fixes)).
