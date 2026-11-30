# Releasing

How a crypto-convoy version reaches npm, and the repository and registry settings that protect that path. The workflows are public on purpose: a provenance attestation names the workflow that built the package, so anyone verifying a release must be able to read it. The protection is in the settings below, not in hiding the files.

## How a release is made

1. `package.json` and `src/index.ts` carry the new version, and CI passes on `main`.
2. Create a GitHub release with the tag `vX.Y.Z` at that commit.
3. [publish.yml](.github/workflows/publish.yml) runs in the `npm` environment, after your approval: it checks the tag against the version, runs every check, and **stages** the package on npm with a provenance attestation.
4. Inspect the staged tarball, then approve it with 2FA. Until then, nobody can install it:

   ```bash
   npm stage list crypto-convoy
   ```

   ```bash
   npm stage download <stage-id>
   ```

   ```bash
   npm stage approve <stage-id>
   ```

5. Check the result: the package page shows the provenance; in any project that installs it, `npm audit signatures` verifies it; the GitHub release carries the same tarball and its attestation, which `gh attestation verify` checks.

Compare the staged tarball's `dist/` with a build of the tag (`git checkout vX.Y.Z && npm ci && npm run build`) before approving.

## One-time setup

### GitHub repository settings

- **Private vulnerability reporting:** Settings → Code security → enable it. `SECURITY.md` links to it.
- **`main`:** a ruleset (Settings → Rules) that blocks force-pushes and deletion, and requires the CI checks `check (node 22)` and `check (node 24)` to pass.
- **Release tags:** a tag ruleset on `v*` that only you can create, update or delete.
- **The `npm` environment** (Settings → Environments): you as required reviewer, and deployments allowed from `v*` tags only.
- **Actions** (Settings → Actions → General):
  - require approval before running workflows from outside contributors' pull requests;
  - keep the default `GITHUB_TOKEN` permissions read-only.
- **The CLA branch:** `cla-signatures` must exist and stay unprotected; [cla.yml](.github/workflows/cla.yml) commits signatures there.

### npm

1. **2FA** on your npm account. Approving a staged version requires it.
2. **Trusted publisher:** on npmjs.com, the package's Settings → Trusted publishing → GitHub Actions:
   - repository `ln80/crypto-convoy`;
   - workflow `publish.yml`;
   - environment `npm`;
   - allowed actions: stage only.

   A new configuration must complete a publish within 2 days, or it expires.
3. **If npm refuses a trusted publisher before the package exists:** for 1.0.0 only, create a granular access token with read and write access to `crypto-convoy` alone and a short expiry. Store it as the `NPM_TOKEN` secret **of the `npm` environment**, not of the repository. Stage 1.0.0, approve it, then configure the trusted publisher, delete the secret and revoke the token.
4. **After the first version:** the package's Settings → Publishing access → "Require two-factor authentication and disallow tokens". Trusted publishing keeps working.

## Before 1.0.0 only

From 1.0.0 on, released labels, layouts and vectors never change (AGENTS.md, rule 2; protocol §13). Check that every vector in `test/vectors/` is the one you mean to freeze.
