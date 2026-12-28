---
description: Prepare the monorepo for a release. Runs a pre-release multi-agent swarm review (security / DRY / TS / Go / cross-PR), then for minor/major bumps sweeps every version-bearing file (package.json, go.mod, schema $id URLs, version-claiming docs) and propagates schema content into the spec, and finally reconciles the beads board and GitHub issues. Use for any version bump ("prep a 3.3.1 patch", "cut a 3.4.0 release", "cut 4.0.0").
allowed-tools: Read, Glob, Grep, Bash, Edit, Write, AskUserQuestion, Workflow, Agent
---

## When to use this skill

Run this skill whenever the workspace is moving to a new version. The monorepo uses **unified lockstep versioning**: every workspace package and every Go cross-module require moves to the same new version, and for minor/major bumps every schema `$id` URL moves with them. Drift between any of those is a release bug.

**Tier determines how much of the middle runs:**

- **Minor / major** (`3.2.0 → 3.3.0`, `3.x → 4.0`) — the full skill: schema `$id`s bump, the site archive gains a new version, version-claiming docs and the spec are swept, and (for minors that add fields) schema content is propagated into the spec.
- **Patch** (`3.2.0 → 3.2.1`) — the schema did not change, so its `$id` URLs **stay** at the old version (publishing an identical bumped schema would be dishonest) and the doc/archive/spec phases (Phases 2–4) **do not apply**. A patch bumps only the workspace `package.json` files + `go.mod` requires and finalizes the CHANGELOG.

**Phase 1 (swarm review), Phase 1.5 (pre-release reconciliation of beads and GitHub issues), and Phase 9 (post-publish backstop and gate-CLI check) run for *every* release, patch included.** Only the mechanical sweep and content phases are tier-gated.

**Closing policy (one clock): beads and GitHub issues close when the fix reaches `main`.**
- **Beads close at the commit that delivers them.** Phase 1.5 catches the ones that were left open, so the board shows only work that still genuinely needs addressing *before* cutting the release.
- **A reporter's GitHub issue closes once its fix lands on `main`.** Every push to `main` publishes a snapshot that consumers install from the `next` dist-tag (and the Go `next` branch), so the reporter can verify the fix without waiting for a tag. Prefer `Closes #N` in the PR description, so the merge closes the issue itself; a closing comment points the reporter at `@mitre/<package>@next`. Until 3.8.0, issues waited for the release tag and Phase 9 bulk-closed them; 3.8.0 was the last such batch.

The current ("from") version is whatever the workspace `package.json` files agree on; mismatch between them means a prior release was incomplete and is itself a finding (treat as a separate cleanup before bumping).

## Version-bump policy (project rule)

The bump tier is determined by **what changed in the schema**, not by feature volume or perceived impact:

- **Schema changed in any way** (new field, new enum value, new `$defs` type, modified validation, modified `$id` URL) → **minor bump** (`3.x.0`). Schema changes are forwards-compatible by default but may break consumers that did exhaustive type matching, so they're always at least a minor.
- **No schema changes** (converter additions/fixes, CLI work, docs, fetcher additions, dep bumps, refactors) → **patch bump** (`3.x.y`). Even substantial feature work — and even a consumer-visible *behavior* change that does not touch the schema — is a patch by this project's convention (early-stage; breaking behavior changes have shipped as patches before, with a prominent CHANGELOG call-out). When a patch carries a behavior change, say so loudly in the CHANGELOG rather than escalating the tier.
- **Major bump** (`4.0.0` and up) → **only when the user explicitly says so**. Do not infer a major bump from breaking changes, removed features, or `!` markers in commit messages. If you see signs of a breaking change and the user hasn't said "major," surface it as a question (could this be a patch/minor with a breaking-change call-out instead?) — don't unilaterally jump to a major.

Practical signal at Phase 0:

```bash
# Did anything under hdf-schema/src/schemas/ change since the last release tag?
git diff --name-only "$(git describe --tags --abbrev=0)..HEAD" -- hdf-schema/src/schemas/
# If output is non-empty → minor.
# If output is empty → patch (or skip this skill entirely).
```

Even within "minor," walk the schema diff before settling on the tier — a single new optional field is a minor; a removed `$defs` type or tightened required-list might warrant the user-flagged major.

## Lessons learned from prior releases

These are the traps this skill exists to prevent. Real failure modes from the 3.2.0 release:

1. **Only the schema bumped.** `hdf-schema/package.json` and the seven schema `$id` URLs moved to 3.2.0, but the other nine workspace packages and every `go.mod` require line stayed at the old version. Result: schema released as 3.2.0, consumers shipped as 3.1.1.
2. **A README claimed the wrong version.** Root `README.md` said *"All schemas are at v3.1.0"* after schemas had moved to 3.2.0 — a flat-out wrong claim that survives unless you sweep for current-version assertions, not just literal old-version strings.
3. **The formal spec doc lagged the schema.** `site/docs/specification/hdf-specification.md` titled itself "v3.1.0 Specification", carried six stale `Schema ID:` URLs, AND was missing the new requirement fields entirely. A version-string substitution would have caught the URLs but left the canonical spec missing the content it's supposed to describe.
4. **`$ref` URI pattern examples in `site/docs/contributing/developer-guide.md` froze at the version they were written against.** These are shown as the canonical lookup pattern, not historical examples, so they need to track the current schema version.
5. **`go.work.sum` churn appears mid-release.** The Go toolchain speculatively adds checksum entries (`golang.org/x/sys`, AWS SDK, etc.) during builds. These are NOT part of the release — exclude them from the commit.
6. **Historical CHANGELOG entries are NOT version-string substitutions.** Lines like `## [3.1.0]` or `Schema version bumped from v3.0.0 to v3.1.0` are factual history. Touching them rewrites the past.
7. **Cross-library duplication slips in via agent-swarm work.** New code re-implements a function that already exists in a shared package instead of importing it (the architecture's single most common violation). Phase 1's DRY review exists to catch this before it ships.
8. **A pre-release tag published Go modules nobody could build.** Go reads a module's `go.mod` from the tagged commit and ignores its `replace` directives, so tagging `hdf-converters/v3.6.0-rc.4` on a tree whose requires name `v3.6.0` produced a module requiring siblings at a version no tag provides. `go get` still succeeded, so it looked fine; `go build` failed on first import. Every pre-release from rc.1 to rc.4 shipped that way and nobody noticed, because local builds pass through the replaces. The fix is Phase 7.5's prepare-release commit; the lesson is that a pre-release must name **itself** in every intra-repo require, not the stable version it is a candidate for.
9. **READMEs drift silently from the CLI/API they document.** `hdf-cli/README.md` documented removed `info`/`stats` commands and the old `hdf list <what> <file>` syntax long after the CLI folded those into `hdf list <file> --detail`; `hdf-diff/README.md` documented a non-existent `--mode baseline` flag. This drift is **not diff-scoped** — it predates the release window and survives any review that only looks at `BASE..HEAD`. Phase 1's docs-accuracy dimension checks each README against the *actual* current command/flag surface, not just what changed.

## Execution

### Phase 0 — Confirm scope

1. Determine `OLD_VERSION` by reading `hdf-schema/package.json` → `version`. Confirm with the user if it doesn't match the other workspace `package.json` files (drift = pre-existing bug, surface before continuing).
2. **Compute the recommended tier from the schema diff** before asking the user. Run:
   ```bash
   git diff --name-only "$(git describe --tags --abbrev=0)..HEAD" -- hdf-schema/src/schemas/
   ```
   - Non-empty → minor (next `3.x.0`). Recommend that to the user.
   - Empty → patch (next `3.x.y`). Recommend patch; the mechanical sweep / archive / doc / spec phases will be skipped.
   - **Never recommend a major bump.** Per project rule, major bumps happen only when the user explicitly says "this is a major." If the user picks major without saying so, ask them to confirm.
3. Ask the user for the target version, presenting the schema-diff-derived recommendation as the default. Capture it as `NEW_VERSION`. A consumer-visible behavior change with no schema change is still a patch by default — confirm the user wants to escalate before treating it as a minor.
4. **Sweep pending breaking changes.** Run `bd list --label breaking-change`. These are deprecations/aliases parked awaiting a break (e.g. removing version-baked API aliases). For each, ask the user whether *this* release removes it — a major is the natural home, but the project has also shipped breaking changes as a patch with a loud CHANGELOG call-out, so it's the user's call, not automatic. Anything removed this release gets closed here and documented under CHANGELOG "Removed" in Phase 5; anything deferred simply carries forward (the label keeps it visible next time). This is the recurring reminder that a deprecation added in an earlier release doesn't get forgotten.
5. Record `BASE=$(git describe --tags --abbrev=0)` (last release tag) — Phase 1 reviews everything from `BASE` to `HEAD`.

### Phase 1 — Pre-release swarm review (release gate)

Before touching any version, run a multi-agent review of everything merged since the last release. **This repo's most frequent defect is cross-library duplication** — agent swarms re-implementing logic that already exists in a shared package (`hdf-utilities`, `hdf-converters/shared`, `hdf-mappings`, `hdf-parsers`) instead of importing it, violating the import-don't-duplicate architecture. The review is a **gate**: critical/high findings block the release until fixed or explicitly waived by the user.

**Scope**
- Primary: `git diff BASE..HEAD` (file list: `git diff --name-only BASE..HEAD`).
- DRY/architecture additionally compares new code against the **whole shared surface**, not just the diff — a re-implementation is a finding even if the duplicated original is untouched.
- Cross-PR: enumerate everything merged since `BASE` (`git log BASE..HEAD --oneline`, PR refs in subjects).

**The six dimensions**
1. **Security** — every converter calls `ValidateJSONSize`/`ValidateXMLInput` as its first op; entity-expansion guards on XML; `safePath()` on JSON-derived file paths; `LimitSliceWithWarning`/`limitArrayWithWarning` on unbounded input arrays; no secrets; `gosec`/`govulncheck` deltas vs. `BASE`; injection/traversal.
2. **DRY / cross-library duplication (weighted heaviest).** For each new/changed function, ask: does an equivalent already exist in a shared package? Hotspots to check against: severity↔impact (`hdf-utilities/severity`), timestamp parse/normalize (`hdf-utilities`, `hdf-parsers.normalizeTimestamps`), CWE/CCI/NIST mapping (`hdf-mappings`), checksum/integrity + JSON-size/XML validation + HTML strip + CWE→NIST + control-type derivation (`hdf-converters/shared`), CVSS. Also flag a Go or TS converter that re-implements logic its language-peer or shared builder already owns (the legacyhdf/checklist class of divergence). Every hit = a finding citing the exact existing symbol to import.
   **Duplicated fixture files count as DRY violations too, and are checked repo-wide, not diff-scoped.** Content-hash every committed fixture under `hdf-fixtures/`, `hdf-converters/converters/*/fixtures/`, and every package's `testdata`/`test/fixtures` directory, and report any file whose bytes appear more than once. A fixture loaded by a second package moves to `hdf-fixtures` and the original is deleted — a copy is never the answer (`CLAUDE.md`, "Where fixtures live: local vs shared"). This has drifted repeatedly: one converter golden has been found living in three places at once. Every hit = a finding naming both paths and which one is canonical.
3. **TypeScript best practices** — no unjustified `any`/`as`; exhaustive switches; no floating promises; ESM import correctness; closed-shape outputs (no schema-invalid passthroughs); matches the eslint config's intent.
4. **Go best practices** — error wrapping (`%w`), no swallowed errors, `omitempty` consistency, struct-tag correctness, context usage, no goroutine leaks; matches the 39-linter `golangci-lint` intent.
5. **Cross-PR consistency & regression** — for the PRs merged since `BASE`: did any two touch the same area inconsistently? Are shared-code changes reflected in *all* consumers? Is Go↔TS parity preserved where both exist? Did any PR reintroduce something another removed, or silently regress a third? **Do NOT flag the CHANGELOG as missing/out-of-date — the new-version section is authored later, in Phase 5, so its absence at review time is by design, not a finding.** The one CHANGELOG-adjacent thing worth surfacing is a *consumer-visible behavior change* that Phase 5 must call out loudly (report it as a low-severity note so Phase 5 remembers it — not as a blocking gap).
6. **Docs / README accuracy (full-surface, not diff-scoped).** For every package `README.md` (root, `hdf-cli`, `hdf-diff`, and each `@mitre/hdf-*` package), verify what it documents still matches reality: every documented command/subcommand and flag actually exists in the current CLI (`hdf <cmd> --help`) or public API; no *removed* command or renamed syntax is still shown; example invocations use real flags; and any embedded example output is faithful to a real run (statuses, counts, column headers, summary lines — not fabricated or stale). Because drift here predates the release window, this dimension inspects the **current** binary/API surface, not just `BASE..HEAD`. Every mismatch = a finding naming the README, the stale claim, and the correct current form. Also confirm the generated converter catalog page (`site/docs/guides/converters.md`, rendered by `site/generate-converters.mjs` from the committed, registry-golden-tested `site/data/converters.json`) is current: if any converter was added or removed this cycle, regenerate the manifest (`go test ./cmd/hdf/cmd -run TestConverterCatalogManifest -update-catalog`) and confirm the golden test then passes — the catalog must list exactly the registry's converters.

**Orchestration** — use the `Workflow` tool (this instruction is the multi-agent opt-in). Fan out one finder per dimension (shard dimension×package when the diff is large), adversarially verify each finding with an independent skeptic prompted to *refute* (drop unless it survives — this kills best-practice nitpicks and hallucinated issues), then synthesize a deduped report grouped by dimension and severity. Pass `BASE`, the changed-file list, and the PR list in via `args`. Skeleton:

```js
export const meta = {
  name: 'pre-release-review',
  description: 'Pre-release swarm review: security, DRY, TS/Go best practices, cross-PR consistency',
  phases: [{ title: 'Review' }, { title: 'Verify' }],
}
const FINDINGS = { type: 'object', required: ['findings'], properties: { findings: { type: 'array',
  items: { type: 'object', required: ['severity', 'file', 'description'], properties: {
    severity: { enum: ['critical', 'high', 'medium', 'low'] },
    file: { type: 'string' }, line: { type: 'number' },
    description: { type: 'string' }, suggestedFix: { type: 'string' },
    existingSymbol: { type: 'string' } } } } } }   // DRY: the symbol that should have been imported
const VERDICT = { type: 'object', required: ['real'], properties: { real: { type: 'boolean' }, why: { type: 'string' } } }

const ctx = `Changes since ${args.base}. Changed files:\n${args.files.join('\n')}`
const DIMENSIONS = [
  { key: 'security', prompt: `${ctx}\n\nReport SECURITY issues (input-size/XML validation as first op, entity expansion, safePath, unbounded slices, secrets, injection, govulncheck/gosec deltas).` },
  { key: 'dry',      prompt: `${ctx}\n\nReport cross-library DUPLICATION: new code re-implementing functionality that already exists in hdf-utilities / hdf-converters/shared / hdf-mappings / hdf-parsers (or a Go/TS converter diverging from its shared builder or language-peer). For each, name the existing symbol that should be imported. Inspect the shared packages, not just the diff.` },
  { key: 'ts',       prompt: `${ctx}\n\nReport TypeScript best-practice violations in the changed .ts files (unjustified any/as, non-exhaustive switch, floating promises, bad ESM imports, schema-invalid passthroughs).` },
  { key: 'go',       prompt: `${ctx}\n\nReport Go best-practice violations in the changed .go files (unwrapped/swallowed errors, omitempty drift, struct-tag errors, context misuse, goroutine leaks).` },
  { key: 'crosspr',  prompt: `${ctx}\n\nPRs merged since ${args.base}:\n${args.prs}\n\nReport cross-PR inconsistencies/regressions: same area touched inconsistently, shared-code change not reflected in all consumers, broken Go/TS parity, one PR reverting/regressing another. Do NOT report a missing or out-of-date CHANGELOG — its new-version section is written later in Phase 5, so its absence now is expected. The only CHANGELOG-adjacent finding worth raising is a consumer-visible BEHAVIOR CHANGE Phase 5 must document loudly — report that as a low-severity note, not a blocking gap.` },
  { key: 'docs',     prompt: `Ignore the diff scope for this one — audit the CURRENT state. For every package README.md (root, hdf-cli, hdf-diff, each @mitre/hdf-* package), verify documented commands/subcommands/flags still exist in the real CLI (build ./hdf and run 'hdf <cmd> --help') or public API, that no removed/renamed command or syntax is still shown, and that any embedded example output is faithful to a real run (status labels, counts, headers, summary lines). Also verify the generated converter catalog (site/docs/guides/converters.md, from site/data/converters.json) matches the live registry: run the hdf-cli golden test 'go test ./cmd/hdf/cmd -run TestConverterCatalogManifest' and report a finding if it fails (manifest stale — regenerate with -update-catalog). Report each mismatch with the README/page path, the stale claim, and the correct current form.` },
]

phase('Review')
const reviewed = await pipeline(
  DIMENSIONS,
  d => agent(d.prompt, { label: `review:${d.key}`, phase: 'Review', schema: FINDINGS }),
  (r, d) => parallel((r?.findings ?? []).map(f => () =>
    agent(`Adversarially verify this ${d.key} finding — try to REFUTE it; set real=false if uncertain or if it is a stylistic nit:\n${JSON.stringify(f)}`,
          { label: `verify:${d.key}`, phase: 'Verify', schema: VERDICT })
      .then(v => ({ ...f, dimension: d.key, confirmed: v?.real === true })))),
)
return { confirmed: reviewed.flat().filter(Boolean).filter(f => f.confirmed) }
```

**Gate & output**
- Emit the confirmed findings (dimension × severity). Present to the user.
- **Block the version bump on unresolved critical/high findings.** Fix them (re-run the affected `pnpm check` slice), then continue. Medium/low: the user decides — fix now, file a bead, or waive with a one-line rationale recorded in the release notes.
- Deferred findings → `bd create` beads, linked in the response.
- This phase produces no version edits; it only gates and (optionally) drives fixes.

### Phase 1.5 — Pre-release bead reconciliation (close delivered beads)

Beads close when their fix is **merged**, not when the release ships — do this as a pre-release step so the board reflects only work that still genuinely needs addressing *before* the release. GitHub issues share that clock: an open issue whose fix is on `main` is closed here too (step 5a).

1. `bd dolt pull`.
2. Build the delivered set: `git log BASE..HEAD` (merged since the last tag) plus any fix commits this release's own prep just produced (Phase 1). Note the `#N` / `hdf-libs-xxxx` refs.
3. Walk every **open / in_progress** bead and check it against the *actual delivered code on this branch* — not the card's status, and not its title. `in_progress` cards are the highest-suspicion for done-but-not-closed (a fix merged but the card was never moved). Verify the deliverable is really present (grep the code / read the diff) before closing — never close on a title match alone.
4. Close each genuinely-delivered bead citing the delivering PR/commit: `bd close <id> -r "Delivered by #N (<commit>); shipping in vNEW."`.
5. Leave genuinely-open work open. **Do not close** a bead just because it is adjacent to a shipped PR — a symptom fix does not close the deeper follow-up card (e.g. a converter bug fix does not close its test-strategy hardening card).
   5a. **GitHub issues (public):** for each `#N` in the delivered set that is still open, confirm the fix is really on `main`, then present the list with a one-sentence closing comment per issue (what changed, the delivering PR, and that `@mitre/<package>@next` already carries it) and close them on the user's OK. One OK covers the batch; never post as the user without it.
6. `bd dolt push`.

Then present a one-line-per-card summary of what remains open, grouped by whether it is a **release-blocking bug** vs. **patchable / enhancement / future** — this is the "what's left before we can cut the release" view. Only genuine correctness regressions in *this release's* surface should block; pre-existing narrow bugs and hardening/enhancement cards are candidates for a fast-follow patch series, at the user's call.

### Phase 1.6 — Suppression & deferral review (retire what's no longer needed)

The repo carries several **deliberate-suppression / "don't-bump" mechanisms**, each valid when added but each with a *condition under which it should be revisited* — and nothing else tracks those conditions, so they silently rot (a pinned "patched" version becomes the new vulnerable floor; a suppressed advisory that now has a fix stays suppressed; an ignore rule outlives the incompatibility that motivated it). The release is the periodic checkpoint. Walk each system and either confirm it's still needed or retire/refresh it — this phase runs for **every** release, patch included.

1. **`pnpm-workspace.yaml` `overrides`** (forced transitive versions for the security gate). Re-run `pnpm audit --prod --audit-level=moderate` and `pnpm audit --dev --audit-level=high`; for each pinned override confirm it's still the advisory's *current* patched floor (an escalated advisory turns the pin itself into the vulnerable floor). Bump stale pins, verifying the target version actually exists on the registry. Full procedure: `site/docs/contributing/developer-guide.md` → Dependency Audit Overrides.
2. **`pnpm-workspace.yaml` `auditConfig.ignoreGhsas`** (suppressed advisories). For each GHSA, check whether a patched version now exists; if so, drop the suppression and take the fix instead.
3. **`pnpm-workspace.yaml` `minimumReleaseAgeExclude`** (per-package opt-outs from the supply-chain cooldown). An entry exempts a bare package name, an `@org/*` pattern, or one exact `pkg@x.y.z`, and is meant to come out once it has served its purpose; several entries say exactly that in their own comments, and nothing outside this phase checks. It cannot be done by eye. For an exact-version entry, read that version's publish date off the registry (`npm view <pkg> time.<version>`) and compare its age against `minimumReleaseAge` (10080 minutes, 7 days): at or past the window it exempts nothing and comes out. A bare name or a glob names no version and so never ages out on its own — date the version the lockfile actually holds, and if that is outside the window the entry is doing nothing today and the question is whether the standing exemption is still wanted at all, which is a judgement rather than a date. Removing one re-applies the cooldown, which can only *shrink* the candidate set — versions younger than the window become ineligible, so a removal can never make pnpm prefer a newer version. The check is therefore that no **locked** version of the affected package is itself younger than the window (one that is would become ineligible), plus `pnpm security`. Do not reach for an install to prove it: the cooldown keys are not recorded in `pnpm-lock.yaml`, so pnpm's up-to-date check short-circuits and `pnpm install`, `--lockfile-only` and `--resolution-only` all report "Already up to date" without resolving anything, whatever the removal did — a newer release of that package published *inside* the window would otherwise move the resolution.
4. **`.github/renovate.json` held `packageRules`** (held bumps). For each rule with `"enabled": false`, check whether its blocking condition still holds (e.g. a `typescript` major hold is gated on typescript-eslint adding support — `typescript-eslint#10940`). Lift the rule once the condition clears so the bump can flow.
5. **Spot-check code-level suppressions** *(lighter touch — these track the code, so only sweep when the diff touched them)*: `//nolint` (Go) and `/* c8 ignore */` (TS) directives added since `BASE` — confirm each still describes a genuinely-unreachable or justified case, not a masked new gap.
6. **HDF thresholds and amendments** (`.github/hdf-thresholds/*.yaml`, `.github/hdf-amendments/*.json`) — the CI gates themselves, reviewed for accuracy against the latest green run of the release branch. Download that run's `hdf-normalized-scans` and `hdf-normalized-tests` artifacts (`gh run download <id> -n <name> -D <dir>`) and check:
   - **Every amendment still matches a live finding.** `hdf amend apply` in `ci.yml` runs without `--require-match`, so an amendment whose finding has gone (a dependency bump cleared the CVE, the flagged code was rewritten) matches nothing and fails nothing — it stays on as an adjudication of nothing until someone looks. Delete those. For each survivor, re-check the premise in its `reason` (`pnpm why <pkg> -r --prod` for a dev-only claim, the named call sites for a false-positive claim) and that its `type` says what the reason argues.
   - **Every count budget is still exact.** The skip budgets (`tests-<os>.yaml`, the semgrep `notReviewed` bound) are measured numbers with a run id in the file; re-measure from the artifact, tighten a budget that has slack, and record the new run id. A budget raised to get a red run green is only acceptable after the new skips are explained one by one (see the Windows comment for the form).
   - **Every skip is still needed.** An exact count says nothing about whether the skips behind it still have a cause. List the `notReviewed` testcases per leg from the same artifact and check each against the reason its budget comment gives: a platform skip (POSIX mode bits, symlinks, names a filesystem cannot hold) whose test has since found a portable way to run, an opt-in suite (`HDF_EMASS_SPEC`, `HDF_EMASS_MOCK`, a live-instance address) that CI could now provide, or a skip whose test was deleted or renamed. Drop the ones that no longer apply, lower the budget to match, and update the comment so it explains only skips that remain.
   - **Every rule still means what the README says.** The disposition `not:` list is the set of override types that count as acceptance; check it against the override semantics in the spec, not against the full vocabulary (a type that cannot change status, such as `riskAdjustment`, is not an acceptance).
   - **Expiry dates.** List them; every `expiresAt` lapsing before the next likely release turns CI red on that date, by design. Do **not** re-date an amendment to dodge that: a lapse is the forced re-review, and the re-review is what re-dates it. Note the cliff for the user instead.
   - **Reasons are a sentence or two, about why the amendment is appropriate.** "The affected code is reachable only under `vitepress dev`, which is not published" is a complete reason. Where the finding was, which lines matched, what the advisory says: that is the finding, and the scan already records it. The existing paragraphs are not to be rewritten, but new ones are not to copy them.
   Threshold and amendment edits are CI-gate changes: validate locally first (`hdf validate threshold <docs> -T <file>` over the artifact documents, `hdf amend apply` with the edited file) and land them as their own commits, like the retirements below.

Retirements are their own small commits/PRs (they change behavior — a dropped override or lifted ignore can surface a real advisory or bump), not folded into the version-bump commit. Anything that can't be retired yet: leave it, and note the still-blocking condition so the next release re-checks it.

### Phase 1.7 — Vendored external-schema freshness *(minor/major only)*

Converters that emit a format with a published schema validate their output
against a **vendored copy** of that schema (see `converters/*/schemas/` and
sibling `*/fixtures/*schema*.json`, each with a `provenance.json`). Vendoring keeps
the tests hermetic and pins validation to the exact schema version the converter
claims — but the copy can drift from upstream. This phase is the checkpoint.
**Minor/major only** — the schemas don't change between patches, so this must not
hold up a patch release.

This is now automated. Run it rather than re-fetching by hand:

```bash
cd hdf-converters && HDF_PROVENANCE_NETWORK=1 go test ./shared/... -run SchemaLoadProvenanceSourcesStillResolve
```

It re-fetches every `source` in every `provenance.json` and compares the bytes to
the recorded `sha256` (or `upstream_sha256` for a file we modified on purpose).
A failure is either upstream drift or link rot; both need a human decision. For
each one:

1. Re-fetch the pinned source URL and compare its SHA-256 against the value
   recorded in the schema's `provenance.json`.
2. **Match** → still current; done.
3. **Mismatch** → upstream changed the artifact in place. Investigate: for a
   *versioned* spec (XCCDF 1.2, OSCAL 1.1.2, CSAF 2.0) an in-place change is rare
   and worth scrutiny; for a date-stamped one (e.g. FIRST.org CVSS) it may be a
   routine re-stamp. Refresh the vendored file, re-run that converter's
   output-validation test, re-apply any local edits the provenance documents
   (e.g. XCCDF `schemaLocation` rewrites), and update the recorded SHA-256.
4. **Fetch fails / URL moved** → note it; the pin still validates offline, but
   record the new canonical URL in `provenance.json`.

A drift or a new upstream schema version can surface real converter
conformance gaps — treat any resulting fix as its own commit, not folded into the
version bump. If nothing drifted, this phase is a no-op confirmation.

### Phase 2 — Mechanical version sweep *(minor/major only)*

> **Patch:** edit only the workspace `package.json` versions and `go.mod` requires (rows 1–2 and 4 below). Leave schema `$id` URLs at `OLD_VERSION` — the schema didn't change — and skip Phases 2.5–4 entirely.

These edits are uniform across the workspace and safe to script. Use a small Python script (per [global Memory guidance](#)) for the bulk substitutions — `sed` invocations can clobber unrelated `3.x.y` substrings in fixture files.

**Targets:**

| File pattern | What to change |
|---|---|
| Workspace `package.json` — **discover, never enumerate**: `grep -l '"version": "OLD"' hdf-*/package.json` (13 at the time of writing, including `hdf-fixtures`, which a hand-kept list of 10 missed; root and `site/` are not lockstep-versioned) | `"version": "OLD"` → `"version": "NEW"` on the top-level `version` line only |
| `hdf-schema/package.json` | Same |
| `hdf-engine/go/engine.go` — the `Version()` constant | `return "OLD"` → `return "NEW"`. TestVersion asserts this equals `hdf-engine/package.json`, so a missed bump fails CI (bead 4908.19). It is NOT an ldflags stamp — the engine is consumed as a library where no linker flags are set. |
| `hdf-engine/src/version.ts` — the `engineVersion` constant (re-exported by `index.ts`) | `'OLD'` → `'NEW'`. The TypeScript twin of the above, asserted against `hdf-engine/package.json` by `hdf-engine/test/index.test.ts`. Missing it is what left hdf-engine a release behind the workspace at 3.6.0. |
| `hdf-cli/internal/mcp/evals/testdata/tool-responses.golden.json` — the MCP tool-response golden | Regenerate, never hand-edit: `cd hdf-cli && REGEN_GOLDEN=1 go test ./internal/mcp/evals -run TestGolden_ToolResponses`. Every response stamps `engineSchemaVersion` (and the base64 document handles encode it), so the golden pins the engine version and `TestGolden_ToolResponses` fails the pre-commit hook of *any* commit made while the bump sits in the working tree — including an unrelated fix commit staged ahead of it. Confirm the diff is version-only before staging it with the bump. |
| `hdf-cli/internal/mcp/evalharness/testdata/mcp-envelopes.golden.json` — the paged-envelope capture golden | Regenerate, never hand-edit: `cd hdf-cli && go test ./internal/mcp/evalharness -run TestEnvelopeGolden -update-envelopes`. Version-pinned the same way as the row above — `hdf_query`'s reply stamps `engineSchemaVersion`, and three base64 handles encode it (`hdf_query.handle`, `hdf_diff.fromHandle`, `hdf_diff.toHandle`) — so it fails the pre-commit hook while a bump sits in the working tree. Confirm the diff is version-only. No longer copied into `hdf-openapi`: the reference API document that consumed it moved to `hdf-data-platform` on 2026-10-13, so this golden has one consumer, which is the MCP's own drift test. |
| `hdf-schema/src/schemas/*.schema.json` (8 root schemas) | `"$id"` URLs ending in `/vOLD` → `/vNEW`. Also any `$ref` URLs in primitives that quote a version path. |
| Cross-module `go.mod` requires — **discover them, never enumerate**: `grep -rlE 'github.com/mitre/hdf-libs/[^ ]+ v[0-9]' --include=go.mod . \| grep -v node_modules` (nine files at the time of writing, including `hdf-extension-graph/go/go.mod`, `hdf-fixtures/go.mod` and `hdf-schema/testhdf/go/go.mod`, which a hand-kept list has missed twice) | Lines matching `github.com/mitre/hdf-libs/<x>/v3 vOLD` → `vNEW`. Regex: `s/(hdf-libs/[^ ]+) vOLD/$1 vNEW/g`. Then the hard gate: `grep -rE 'hdf-libs/[^ ]+ vOLD' --include=go.mod .` must return nothing. Use `scripts/set-go-module-versions.sh vNEW` rather than editing by hand — it rewrites with `go mod edit` (a regex misses a require carrying a trailing comment) and then re-reads every file to prove none was left behind. **The version it writes must be the exact version the commit will be tagged with**, so a pre-release writes its own `-rc.N` suffix; see Phase 7.5. |

Use `git status` after the script run to spot-check no `node_modules`, `dist/`, or `.git/` paths got touched.

**Deliberately NOT swept:** the CI gates' CLI carries no version to sweep. The `gate-cli` job resolves the newest `snapshots/v*` tag for itself and builds that commit, so a PR cannot change the CLI that judges it and nothing here has to name the commit the release ships. Once the release lands on `main` and the snapshot workflow publishes it, the gates pick it up on the next run with no edit.

### Phase 2.5 — Site archive: stage the new version's raw schema files *(minor/major only)*

The docs site at mitre.github.io/hdf-libs/ archives every released schema version under `site/public/schemas/<name>/v<X.Y.Z>/index.json`. The archive backs both the canonical `$id` URL (consumers fetching `.../schemas/hdf-amendments/v3.2.0/` get the right file forever) and the per-version rendered docs at `/v3.2.0/schemas/`. New version files for THIS release must be added to the archive as part of this commit.

```bash
# Rebuild bundled schemas at the new version
cd hdf-schema && pnpm build:schemas && cd ..
# Generator writes the current version's archive entries as a side effect
cd site && pnpm generate && cd ..
# Confirm the new files appear (8 schemas × 1 new version dir each)
ls site/public/schemas/*/v$NEW/index.json
# Stage them with the rest of the release commit
git add 'site/public/schemas/*/v$NEW/'
```

**A released version's archive is immutable.** Before tagging, confirm that no `site/public/openapi/*/v*/` or `site/public/schemas/*/v*/` entry for an ALREADY-RELEASED version has changed in this release's diff — a consumer fetching a pinned `$id` or a pinned OpenAPI version must get the same bytes forever. Only the version being released may be added or rewritten:

```bash
# Versions whose archive changed since the last release tag; each one must be this release's.
git diff --name-only "$(git describe --tags --abbrev=0)"..HEAD -- 'site/public/*/*/v*/index.json'
```

It has happened: between 3.7.2 and 3.8.0, two merged PRs ran `pnpm generate` while the `$id` still read v3.7.0 (the 3.7.x patches kept it), so the released v3.7.0 archive picked up a description edit and new examples. Restore any such file to the last stable tag's bytes before the bump commit, `git checkout vOLD -- 'site/public/schemas/*/vOLD_ID/index.json'`, where `vOLD_ID` is the `$id` version the last release carried.

The generator cannot enforce this: it has no way to know which versions are released, and refusing every overwrite blocks iterating on an unreleased one. What it does enforce is that two different contracts cannot share a version — `hdf-openapi/test/baseline/contract.json` records the reference API's digest and fails when it moves under an unchanged `API_VERSION`. Re-recording with `pnpm run contract:update` is correct while that version is unreleased and wrong once it has shipped, which is what this step checks.

If you forget the archive step, the archive 404s as soon as the next release ships and the rendered v$NEW snapshot is missing from the docs site. The site `pnpm exec vitepress build` smoke job in `ci.yml` won't catch this (it builds whatever's on disk locally) — only the post-deploy archive coverage suffers. Treat it as a release-time checklist item.

### Phase 3 — Current-version doc sweep *(minor/major only)*

These claims are not URL-pattern uniform — they're prose ("All schemas are at vX") or pedagogical examples. Each must be inspected. Verified targets:

| File | What to look for |
|---|---|
| `README.md` (root) | Any *"schemas are at vX"* / *"current schema vX"* / *"latest vX"* sentences. Update to NEW. |
| `site/docs/specification/hdf-specification.md` | (a) **Document title** (line 1) `# Heimdall Data Format (HDF) vX Specification`. (b) **Version metadata** (`**Version**: X`). (c) **Every `**Schema ID**: …/vX` line** — there's one per top-level document type (currently 8: results, baseline, system, plan, amendments, comparison, evidence-package, requirement-change-event). |
| `site/docs/contributing/developer-guide.md` | `$ref` URI pattern examples (the `### $ref URI Pattern` section). These show the canonical URL pattern, not historical examples, so they bump. |
| `hdf-cli/README.md` | Archive-naming example `hdf_<version>_<os>_<arch>.tar.gz (e.g., hdf_X_darwin_arm64.tar.gz)`. Bump the example. |
| `hdf-schema/README.md` | **Add a new `### What's new in vNEW` subsection** above the existing `### What's new in vOLD`. Keep the old "What's new" sections — they're historical. |
| `CLAUDE.md` (root) | Any field annotations marked `*(vX)*` are historical and stay. New 3.2-style annotations for fields added in this release should be added if applicable. |

**Search command to spot anything missed:**

```bash
grep -rnE "v?OLD_VERSION_REGEX\b" --include="*.md" --include="*.yml" --include="*.yaml" . \
  | grep -v node_modules | grep -v "/dist/" | grep -v ".vitepress/cache" \
  | grep -v "CHANGELOG.md"  # historical entries stay
```

For every hit: decide if it's a *current-version claim* (bump) or *historical record* (leave).

### Phase 4 — Schema content propagation to the spec doc *(minor/major only)*

This is the step that the 3.2.0 release missed. **The formal spec doc must list the same fields the schema does.** For minor releases that add new fields, the workflow is:

1. `grep` the schema source (`hdf-schema/src/schemas/primitives/*.json` and the root schemas) for fields added since OLD.
2. For each new field, identify which `$defs` type it lives on (commonly `Requirement_Core`, `Override_Type`, etc.).
3. In `site/docs/specification/hdf-specification.md`, find every spec-doc table that documents that `$defs` type. Some types appear in multiple tables (e.g. `Requirement_Core` fields surface in BOTH `Evaluated_Requirement` and `Baseline_Requirement`).
4. Add a new row per new field: `| name | TypeName | no | one-line description |`. Use the same type-name convention the table already uses (PascalCase without `_Enum` suffix — e.g. `Severity`, `ControlType`, not `Severity_Enum`).
5. Update field-set-overview prose anywhere it enumerates the fields explicitly.

For removed/deprecated fields, the same walk applies in reverse: remove the row, add a CHANGELOG migration note.

### Phase 5 — CHANGELOG

1. Open `CHANGELOG.md`. Insert a new `## [NEW_VERSION] - YYYY-MM-DD` block at the top (rename the existing `## [Unreleased]` block if the changes are already drafted there).
2. **Open the block with a `### Highlights` prose summary — the first thing under the version heading, before `### Added`.** The per-change bullets are one line per PR, so a reader meets the new converters and a behaviour overhaul at the same weight as a dependency bump and a PR that changed nothing they can see. The summary is where the release says what mattered: three to six short paragraphs, one per theme, written for a consumer deciding whether to upgrade — name the capability and what it lets them do, link each theme to the bullet or section that details it, and say which themes change behaviour. Choose the themes from the `BASE..HEAD` PR list (Phase 0) and the swarm review's release-note findings (Phase 1), not from the bullet order: a converter, a fetcher, a report format, a reworked command or policy surface, a cross-cutting correctness fix. Leave out of the summary anything with no consumer-visible effect — dependency updates, CI, refactors, test-only work — even when it was most of the diff. For 3.7.2 the themes were the hadolint, HTML and GitLab vulnerability converters and the reworked threshold policy; the bullets alone buried all four. Write it last, once the bullets are final, verify every claim in it against the code or a real run the same way as any other doc sentence, and then **stop: present the draft and get an editing pass from the user before it goes into the file.** The summary is the release's voice, and the themes and their weighting are an editorial call the maintainer makes, not a derivation; the 3.7.2 draft was close on the first pass and still needed that read.
3. **Actively derive the breaking changes — do not leave them implied by the version bump.** A minor bump signals *"the schema changed"* but never explains *what broke*; that explanation is this section's job, and consumers cannot infer it from a version number. Walk the diff since `BASE` and enumerate every change that could break a downstream consumer, **excluding genuinely new/additive features** (a new optional field or new converter is a New Feature, not a breaking change). Concretely, treat as breaking and explain each in plain English (what changed, why, and the migration): schema field renames or removals; enum value removals; tightened/added validation (previously-valid docs now rejected); changed defaults; renamed/re-numbered CLI flags, arguments, or version identifiers; changed output shape or semantics of an existing command; and any consumer-visible behavior change (even one shipping in a patch). If the walk finds none, state "No breaking changes" explicitly rather than omitting the section. Sources for the walk: `git diff BASE..HEAD -- hdf-schema/src/schemas/`, the Phase 1 crosspr behavior-change note, and CLI help/output deltas.
4. Sections to fill in (skip empty ones, but never skip Breaking Changes silently — see step 3):
   - **New Features**
   - **Breaking Changes / Notable behavior changes** (each item explained, not just named: field renames, enum removals, schema-validation tightening, changed defaults, renamed/re-numbered CLI flags or version identifiers, changed command output/semantics — *and* any consumer-visible behavior change shipping in a patch, prominently).
   - **Architecture Changes** (for minor/major, note the schema `$id` bump explicitly: *"Schema version bumped from vOLD to vNEW across all `$id`/`$ref` URLs"*).
   - **Compatibility** (state backward-compat posture; "v(OLD-1).x documents validate cleanly under vNEW" is the typical line for additive minors).
   - **Internal consumer notes** if quicktype-generated Go names changed (constant-name collisions etc.)
5. **Do not touch any earlier `## [vX]` entry.** Those are factual history.

### Phase 6 — Build / lint / test gate

Run the full CI gate to confirm the bumped versions compile and don't introduce drift:

```bash
pnpm install            # regenerate pnpm-lock.yaml from bumped package.json files
pnpm build              # build TS + Go (proves go.mod requires resolve via replace directives)
pnpm test               # full TS + Go suite
pnpm lint               # eslint + golangci-lint
pnpm security           # pnpm audit + govulncheck + gosec
```

If any step fails, fix before proposing the commit. A common failure: forgetting one `go.mod` require line — `go build ./...` per-module will surface it.

Also run `bash scripts/check-go-mod-tidy.sh`, which `pnpm check` does not include but CI's Check Go job does. `go mod tidy` ignores `go.work`, so a module that reaches a sibling only transitively (hdf-generators reached hdf-validators through hdf-fixtures' tests) and carries no `replace` for it resolves that sibling from the module proxy at the bumped version, which does not exist until the tag is pushed. At the old version the proxy answered, so the gap was invisible until the bump; the fix is the missing `replace` plus `go mod tidy` in that module.

### Phase 7 — Stage and propose the commit

0. **Branch first.** If the current branch is `main`, create `release/vNEW-prep` before staging anything: a release commit on the default branch has had to be moved to a branch after the fact, and the `main` ruleset now requires the gate checks on a pull request anyway.
1. **Exclude `go.work.sum`** from the staged set. It collects speculative checksums from the Go toolchain during builds; it's environmental churn, not the release.
2. Explicit `git add` of every file you intended to change (per global rule: no `git add .` / `git add -A`).
3. Run `git status --short` and verify only the intended files are staged.
4. Propose a single atomic commit:
   - **Subject:** `chore(release): bump workspace from OLD to NEW`
   - **Body:** Two or three sentences. State the unified-lockstep model. Call out anything special (new fields documented in spec, removed enum, behavior change). Do *not* enumerate files — `git diff` shows them.
5. Wait for explicit user approval before committing. The pre-commit hook will run `pnpm check`; if you ran Phase 6 first, this is a no-op.
6. **Only the root tag is pushed by hand, and only onto a prepare commit.** The workflow runs on a pushed `vNEW` or `vNEW-rc.N` root tag and creates the per-module tags itself (`hdf-cli/vNEW`, `hdf-converters/vNEW`, etc.) in lockstep on the same commit; never push those by hand. The root tag must sit on the squash commit of that version's prepare PR (Phase 7.5 step 0), checked by subject before tagging — on any other commit the modules publish with requires no tag provides. Push it only after that commit's `main` CI run has completed green: `release-evidence` takes the evidence package from that run and fails closed while it is still running, and a tag pushed straight after the merge (3.8.0-rc.1) lands in exactly that window. Recovery is `gh run rerun <id> --failed` once CI is green; the tag itself is fine.
7. **npm dist-tags are workflow-owned.** Formal stable releases publish `@mitre/hdf-converters` under `stable`; its `latest` remains owned by heimdall2's v2 line. Other packages keep `latest` for a stable release. Formal RCs publish under `rc`. `next` belongs to the automatic main-snapshot workflow and must not be moved by a formal release. Never run a manual publish for hdf-converters or move its `latest` to v3. See `site/docs/contributing/main-snapshots.md` for the channel migration and snapshot policy. The formal workflow retains its inline Bash publisher, including dependency order, pnpm packing, provenance and immutable-content retry verification; the preparation, review, signing and approval phases of this skill remain required for formal releases.

### Phase 7.5 — Prerelease (RC) publish dry-run *(only when the publishing pipeline changed)*

**Gate condition — run this phase ONLY if the publishing pipeline itself changed since the last release.** Check:

```bash
git diff --name-only "$BASE..HEAD" -- \
  .github/workflows/release.yml \
  hdf-cli/.goreleaser.yml \
  .github/actions/setup-npm/action.yml \
  scripts/list-npm-packages.sh \
  scripts/set-go-module-versions.sh \
  scripts/check-release-version.sh
```

Every path is one `release.yml` runs on a tag: goreleaser runs with `workdir: hdf-cli`, `setup-npm` installs the pinned npm client the publish job runs for `npm version` (pnpm publishes natively), `list-npm-packages.sh` decides which packages publish, and the two scripts gate the tag against the `go.mod` requires and the built CLI version. The pnpm version also matters for OIDC publishing (`release.yml` says so); it comes from root `package.json` `packageManager` through `mise.lock`, so also run the dry-run when that pin moved: `git diff "$BASE..HEAD" -- package.json | grep -c packageManager` non-zero. Two neighbors stay out, because an RC tag would not exercise them: `snapshot.yml` publishes on every push to `main`, so `main` already runs it, and `deploy-schemas.yml` is skipped for `-rc` tags.

Non-empty (or any change to how packages are published — OIDC, dist-tag logic, goreleaser config, SBOM/signing/provenance steps) → run the dry-run. Empty → **skip** to Phase 8; the pipeline is unchanged, so a stable publish carries no new pipeline risk. (This is deliberately conditional: an RC round-trip is cheap insurance against a *broken pipeline*, not something every release needs. When in doubt, run it.)

**Why:** the publishing workflow is the one part of a release you cannot dry-run by reading the diff — it only proves itself by running. When it changed, validate it on a throwaway RC **before** the stable, so a broken publish surfaces on `rc` and never on `latest`.

**Steps (after the release PR is merged to `main`):**

0. **Prepare-release commit — REQUIRED before the tag, and the step this phase most often skips.** Rewrite every intra-repo `go.mod` require to the exact prerelease version, commit that on a short branch, and land it through a PR — the `main` ruleset blocks direct pushes even for the owner:

   ```bash
   git checkout -b release/vNEW-rc.1-prepare main
   scripts/set-go-module-versions.sh vNEW-rc.1
   git commit -s -am "chore(release): prepare vNEW-rc.1"
   # push, open the PR, merge; then tag the SQUASH-MERGE COMMIT ON MAIN —
   # the branch commit has a different SHA and is not what main carries.
   # Check the subject before tagging; 3.7.2-rc.1 was tagged on the commit
   # BEFORE its prepare commit and published modules nobody could build:
   git fetch origin && git log -1 --format='%h %s' origin/main   # must read "chore(release): prepare vNEW-rc.1"
   # Wait for main's CI on that commit to finish green. release-evidence fetches the
   # evidence package from that run and fails closed when it is still in progress;
   # 3.8.0-rc.1 was tagged three minutes after the merge and died there.
   gh run list --workflow ci.yml --branch main --event push --commit "$(git rev-parse origin/main)" --json status,conclusion
   git tag -s vNEW-rc.1 origin/main -m vNEW-rc.1 && git push origin vNEW-rc.1
   ```

   Without it the tag publishes Go modules that resolve for nobody: Go reads each module's `go.mod` from the tagged commit and ignores its `replace` directives, so requires naming the stable `vNEW` point at a version no tag provides. `go get` still succeeds and only `go build` fails, which is why rc.1 through rc.4 of 3.6.0 all shipped broken. This mirrors etcd's `release_mod.sh` and opentelemetry-go's `multimod prerelease`; both commit the rewrite before tagging.

   The workflow deliberately does NOT do this for you. It runs on the tag, so any commit it made would come too late.

   Every module the workflow tags, `hdf-fixtures` and `hdf-schema/testhdf/go` included, is rewritten; the script fails closed if any require's path cannot carry the version.

   After the prerelease, the stable cut needs the same rewrite at the stable version, through the same short-PR flow (`release/vNEW-stable-prepare`) — a prerelease always moves the requires, so this is not optional. The stable tag then lands on its own squash commit, which is what keeps it off the rc's commit (goreleaser prefers an `-rc` tag sharing a commit with the stable; `GORELEASER_CURRENT_TAG` is the proven backstop, the separate commit is the first line).

1. Push the prerelease tag: `git push origin vNEW-rc.1` (the sanctioned manual tag from Phase 7 note 6). This triggers `release.yml` in prerelease mode — it is NOT a manual `npm publish`/`pnpm publish`.
2. Watch the workflow run to green (`gh run watch`, or the Actions UI). A failed prerelease run is the whole point — diagnose and fix the pipeline, then cut `-rc.2`, etc.
3. Verify the publish landed correctly — the same checks as Phase 8, but against the RC:
   - all per-module tags appear at `vNEW-rc.1` in lockstep;
   - **npm dist-tags:** `@mitre/hdf-converters` got `rc` and **`latest` is UNTOUCHED** (still the 2.x heimdall2 line) — `npm view @mitre/hdf-converters dist-tags`. An RC that moves `latest` is an incident (restore per Phase 8).
   - the other packages published under `rc`, **not** `latest` or `next`;
   - the supply-chain artifacts are actually attached to the GitHub prerelease: syft SBOM, cosign signature, SLSA build provenance (whichever the pipeline change added);
   - **the Go modules actually build for a consumer** — this is the check that catches a bad prepare-release commit, and the one whose absence let four prereleases ship unbuildable. Do it outside the repo so no `replace` or workspace can mask it:

     ```bash
     d=$(mktemp -d) && cd "$d" && printf 'module example.com/c\n\ngo 1.26.6\n' > go.mod
     GOWORK=off GOFLAGS=-mod=mod go get github.com/mitre/hdf-libs/hdf-converters/v3@vNEW-rc.1
     cat > main.go <<'GO'
     package main
     import ("fmt"; shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go")
     func main() { fmt.Println(shared.DefaultMaxJSONSize) }
     GO
     GOWORK=off GOFLAGS=-mod=mod go build ./...
     ```

     A passing `go get` proves nothing on its own: resolution of the named module succeeds while its requires are still unresolvable. The build is the assertion.
4. **Gate:** cut the stable `vNEW` (Phase 8) ONLY after a clean RC run. If the RC needed fixes, they land as their own commits/PR and the RC is re-cut before stable.

### Phase 8 — Post-stable verification (after the user pushes and merges the stable)

Once the release PR is merged to `main`, the user runs the release workflow. Confirm with the user that:
- All per-module Git tags appear at the same version
- Generated `site/` schema reference is at the new version (it's regenerated from the schemas, so it should auto-track) — minor/major only
- `pkg.go.dev` resolves the new versions for `github.com/mitre/hdf-libs/<module>/v3@vNEW`
- `npm view @mitre/hdf-converters dist-tags` shows `latest` still on the 2.x line (heimdall2 owns it) and `stable` on vNEW (stable) or `rc` on the RC; `next` stays on the latest published main snapshot; there is no per-major tag. If `latest` moved to 3.x, treat it as an incident: the user restores it (`npm dist-tag add @mitre/hdf-converters@<newest 2.x> latest`) and we find what published it.

If anything lags, surface it; don't paper over.

### Phase 9 — Post-publish backstop (after the release is published)

Beads and GitHub issues were closed when their fixes reached `main` (Phase 1.5 and the merges before it); nothing bulk-closes here. After the release workflow publishes `vNEW`:

1. Build the delivered set: cross-reference this release's CHANGELOG entry (its `#N` and `hdf-libs-xxxx` references) plus `git log BASE..HEAD` for `Closes #N` / `Refs #N` / bead IDs.
2. **GitHub issues backstop:** every issue in that set should already be closed. One still open means a fix merged without closing it: confirm the fix is on `main`, then close it with the user's OK, citing the PR and `vNEW`. Never post as the user without that OK.
3. **Beads backstop:** `bd dolt pull`; catch any straggler bead that was delivered but missed in Phase 1.5 and close it citing `vNEW`; `bd dolt push`. In the normal flow Phase 1.5 already handled these — this is only a safety net.
4. Surface any mismatch (a bead with no issue, an issue with no shipped fix, a `#N` whose issue was closed before its fix merged) rather than papering over it.
5. **Confirm the gates' CLI picked up the release**, which needs no commit: `gate-cli` resolves the newest `snapshots/v*` tag itself. After publish, check that the snapshot workflow produced a snapshot whose prepared commit descends from the released commit, and that a later CI run's `Resolve the snapshot to build` step names it. If the publisher did not run, `gate-cli` refuses once `main` runs past the newest snapshot by more than `GATE_CLI_MAX_MAIN_LAG`, so a stalled channel surfaces as a failing gate rather than a stale CLI. If a parked branch or card was waiting on gate-relevant CLI behavior shipping in this release (check `bd list --label breaking-change`), that snapshot publishing is what unblocks it.

## Quick checklist (paste into the response after Phase 0)

- [ ] Phase 1 swarm review run (incl. docs/README-accuracy dimension); critical/high findings resolved or waived; deferrals filed as beads
- [ ] Phase 1.5 pre-release bead reconciliation: every delivered open/in_progress bead verified against the code and closed citing its PR; remaining-open cards triaged as blocking-bug vs. patchable
- [ ] Phase 1.6 suppression review: pnpm overrides re-validated against current advisory floors; `ignoreGhsas` checked for now-available fixes; every `minimumReleaseAgeExclude` entry's version dated against the cooldown window and the aged-out ones dropped; `.github/renovate.json` held `packageRules` checked against their still-blocking conditions; retirements filed as their own commits
- [ ] Phase 1.6 gate review: every `.github/hdf-amendments/` entry matches a live finding in the latest green run and its reason still holds; every `.github/hdf-thresholds/` budget re-measured and exact, and every skip behind it still needed; `not:` lists checked against override semantics; upcoming `expiresAt` cliffs reported, not re-dated
- [ ] *(minor/major)* Phase 1.7 vendored external-schema freshness: `HDF_PROVENANCE_NETWORK=1 go test ./shared/... -run SchemaLoadProvenanceSourcesStillResolve` passes (it re-fetches every recorded source and SHA-256-compares); drift refreshed + revalidated, or confirmed no-op
- [ ] Every workspace `package.json` at NEW (13 at the time of writing — discover with `grep -l '"version": "OLD"' hdf-*/package.json`, never a fixed list; `hdf-fixtures` was missed by the old count of 10)
- [ ] `hdf-engine/go/engine.go` `Version()`, `hdf-engine/src/version.ts` `engineVersion`, and the regenerated MCP tool-response golden at NEW — and the regenerated paged-envelope golden, synced into `hdf-openapi/src/`
- [ ] Every `go.mod` with a cross-module require (discovered by grep, not a fixed count) at `hdf-libs/<x>/v3 vNEW`; the post-sweep grep for `vOLD` returns nothing
- [ ] *(minor/major)* 8 schema `$id` URLs at NEW
- [ ] *(minor/major)* 8 new archive files staged: `site/public/schemas/<name>/vNEW/index.json` (one per main schema). `cd site && pnpm generate` writes them; `git add 'site/public/schemas/*/vNEW/'` stages them. See Phase 2.5.
- [ ] *(minor/major)* Root `README.md` current-version claims updated
- [ ] *(minor/major)* `site/docs/specification/hdf-specification.md`: title + version metadata + 8 `Schema ID` URLs + new-field rows in every affected requirement/type table
- [ ] *(minor/major)* `site/docs/contributing/developer-guide.md` `$ref` URI pattern at NEW
- [ ] *(minor/major)* `hdf-cli/README.md` archive example at NEW
- [ ] *(minor/major)* `hdf-schema/README.md` new "What's new in vNEW" section added
- [ ] Breaking changes actively derived from the `BASE..HEAD` diff (excluding new/additive features) and each explained in the CHANGELOG's Breaking Changes section — or "No breaking changes" stated explicitly (never left implied by the version bump)
- [ ] `CHANGELOG.md` has a new `## [NEW] - YYYY-MM-DD` entry; historical entries untouched
- [ ] The new entry opens with a `### Highlights` prose summary: one paragraph per consumer-visible theme, each linked to its detail, behaviour changes named, nothing internal in it — and the user edited the draft before it went in
- [ ] `pnpm check` (build + lint + test + security) all green
- [ ] `git status` shows no `go.work.sum`, `node_modules/`, `dist/`, or unrelated files staged
- [ ] Each root tag (`vNEW-rc.N`, then `vNEW`) was pushed onto its own prepare commit, subject checked first and that commit's `main` CI already green; no per-module tag pushed by hand
- [ ] Each root tag is a signed tag object (`git tag -s`, never `-a` alone or a lightweight tag) made with a key GitHub verifies for a maintainer: the workflow's `verify-tag-signature` job fails the whole release — nothing publishes — when GitHub reports `verification.verified` false (reason `unsigned`, `unknown_key`, `bad_email`, `expired_key`, …) or the ref is not a tag object. On that failure: delete the tag, re-create it signed on the same commit, push it again. Never bypass the job or the ruleset.
- [ ] *(when cutting any prerelease tag)* Phase 7.5 step 0 prepare-release commit: `scripts/set-go-module-versions.sh vNEW-rc.N` run and committed BEFORE the tag, and a consumer `go build` against the published prerelease passes outside the repo
- [ ] *(only if `.github/workflows/release.yml` / publishing config changed since BASE)* Phase 7.5 RC dry-run: `vNEW-rc.1` pushed, workflow ran green, dist-tags correct (`rc`; `latest` untouched on 2.x), SBOM/cosign/provenance artifacts present — stable cut only after a clean RC
- [ ] Phase 8: `@mitre/hdf-converters` dist-tags verified post-publish — `latest` still on 2.x, `next` (or `rc`) at NEW, no per-major tag expected; no manual publishes or dist-tag moves to `latest`
- [ ] Phase 1.5 / Phase 9: every GitHub issue the delivered set references is closed, at merge or as a backstop with the user's OK; beads backstop checked for stragglers
- [ ] Phase 9: the gates' CLI confirmed to have picked up the release — a snapshot published from the released commit, named by a later run's resolve step; parked breaking-change cards waiting on the new CLI unblocked
