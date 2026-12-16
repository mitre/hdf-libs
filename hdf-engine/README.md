# @mitre/hdf-engine

Shared, schema-typed read-side engines for Heimdall Data Format (HDF) documents — document-type **detection**, requirement **query/filtering**, **compliance** rollups and threshold verdicts, the document **loader**, the **evidence-verify** core, and multi-document **merge**.

## Why this exists

Reading an HDF document correctly is harder than it looks. Deciding a requirement's effective status means resolving amendments and impact-zero rules; counting by severity means agreeing on what an absent severity derives to; detecting a document's type means fingerprinting keys that several types share. Each of those has exactly one right answer, and every consumer that reimplements it drifts from the others.

So the engines live here rather than in any one consumer. The `hdf` CLI and the HDF MCP server both delegate to this package, which is why they cannot disagree about the same document. It sits above `@mitre/hdf-schema` (types) and `@mitre/hdf-utilities` (schema-free primitives), and is a sibling to `@mitre/hdf-diff`, which owns diff, change events and amend.

Dual-language and kept at parity: TypeScript (`@mitre/hdf-engine`) and Go (`github.com/mitre/hdf-libs/hdf-engine/go/v3`).

## Installation

```bash
npm install @mitre/hdf-engine
```

```bash
go get github.com/mitre/hdf-libs/hdf-engine/go/v3
```

## Usage

### Detect a document's type

Returns the HDF document type, or an empty string when the input is not an HDF document. TypeScript takes the document's text, Go its bytes:

```ts
import { detect } from '@mitre/hdf-engine';

const docType = detect(text); // 'results' | 'baseline' | 'system' | ... ('' when not HDF)
```

```go
import hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"

docType := hdfengine.Detect(data) // "" when not an HDF document
```

### Query requirements

Filter a results document by status, severity, impact, control identifiers, tags or free text. Filters combine with AND; the values within one filter combine with OR:

```ts
import { filter } from '@mitre/hdf-engine';

const matches = filter(results, {
  status: ['failed'],
  severity: ['critical', 'high'],
});
```

```go
matches := hdfengine.Filter(ctx, results, hdfengine.Options{
    Status:   hdfengine.In("failed"),
    Severity: hdfengine.In("critical", "high"),
})
```

`Tag` matches `key:value` — the colon is required — and globs the value, which is how source-specific data reaches a query without this package knowing the vocabulary of every scanner.

`Nist` is a glob too, so a value without a wildcard is an exact match — `AC-2` reaches neither the enhancement `AC-2 (1)` nor the statement sub-part `CM-6 b`. Reach them with a wildcard: `AC-2*` covers one control's enhancements and sub-parts in both spellings NIST documents use (`AC-2 (1)`, `AC-2(1)`), and `AC-*` covers the family. The axis is deliberately not hierarchy-aware: a control id is a string here, and inferring the hierarchy would mean choosing one normalized spelling for every consumer. `Cci` is not a glob — it is case-insensitive equality against each value of the `cci` tag.

`Search` is a case-insensitive substring over a requirement's id, title and descriptions. It does not read `code`, and it does read id, so it matches a CVE another finding merely cross-references — use an `Id` glob when you mean the identifier alone.

### Roll up compliance

Counts are sliced by status and, within each status, by severity:

```ts
import { countControlsByStatusSeverity, calculateCompliance } from '@mitre/hdf-engine';

const counts = countControlsByStatusSeverity(results);
const pct = calculateCompliance(counts); // passed / (passed+failed+skipped+error) * 100
```

```go
counts := hdfengine.CountControlsByStatusSeverity(results)
pct := hdfengine.CalculateCompliance(counts)
```

`notApplicable` is excluded from the denominator: a requirement that does not apply is not evidence of compliance either way.

### Count amendments

How much of a result's posture comes from amendments rather than from the scan:

```ts
import { countAmendments } from '@mitre/hdf-engine';

const amendments = countAmendments(results, statusOf, now, 30);
// { applied, byType, byEffectiveStatus: { passed: { total, byType }, ... },
//   expired, expiringWithin: { days: 30, count }, rawCompliance }
```

```go
amendments := hdfengine.CountAmendments(results, statusOf, ref, 30)
```

`applied` and `byType` count each requirement under the amendment that governs it, which is the rule the `disposition` filter uses: overrides and `poams[]` as one set, the most recently applied unexpired entry winning, never the stored `disposition` field. So each `byType` count equals the number of matches for that `disposition` filter.

`byEffectiveStatus` credits each status to the amendment that set it: the governing override that carries a status, which is where the effective status comes from. A requirement no such override decided is credited to its governing amendment, so a POA&M on a failed requirement counts under `failed`. The two rules differ only when a newer entry that sets no status governs, such as a POA&M or an impact-only `riskAdjustment`. A POA&M added after a false positive, for example, counts under `poam` in `byType` and under `falsePositive` in `byEffectiveStatus.notApplicable`.

`applied` and the status totals count requirements. `expired` counts override and POA&M entries lapsed at the reference instant. `expiringWithin` counts governing amendments that lapse within the window, the far edge included. `rawCompliance` is `calculateCompliance` over raw result statuses. `statusOf` resolves effective status, injected as for `countControlsByStatus`.

For one requirement, `governingAmendmentType` / `GoverningAmendmentType` gives the type that governs it and `statusAmendmentType` / `StatusAmendmentType` the type its status is credited to. `countBaselineAmendments` counts one baseline. `countAmendmentGroups` / `CountAmendmentGroups` counts several groups of baselines as one set, each judged at its own reference instant, as a report over documents assessed at different times needs. `DEFAULT_EXPIRING_WITHIN_DAYS` / `DefaultExpiringWithinDays` is the default window, 30 days.

### Apply a threshold

A threshold is a policy of bounds over those counts. `validateThresholds` returns one message per breached bound, and an empty list when the document passes:

```ts
import { validateThresholds } from '@mitre/hdf-engine';

const violations = validateThresholds(config, counts, pct, controlMap);
```

```go
violations := hdfengine.ValidateThresholds(config, counts, pct, controlMap)
```

See the [thresholds guide](https://mitre.github.io/hdf-libs/docs/guides/thresholds-workflow) for the file format and how a pipeline gates on it.

### Merge several scans into one view

Combine several results documents into one multi-baseline document — one baseline
per input baseline, renamed `<tool>/<original>`, with each input's provenance kept
verbatim. The semantics are a union: no requirement is deduplicated, re-keyed or
dropped, and the same inputs in the same order always produce the same output.

```go
merged, warnings, err := hdfengine.Merge([]hdfengine.MergeSource{
    {Name: "nessus-scan", Doc: nessusResults},
    {Name: "checkov-scan", Doc: checkovResults},
})
```

The warnings report what the merge could not carry cleanly; they are advisory
rather than failures, so check them rather than assuming a clean pass.

Because `tool` and `generator` are document-root fields, a merged view cannot say
per baseline which scanner produced it — so the merge writes that provenance onto
each baseline's labels instead.

### Verify an evidence package

Parse a package, check the checksums of everything it references, and report whether the plan's baselines are covered:

```go
planRef, contents, err := hdfengine.ParseEvidencePackage(pkg)
results := hdfengine.VerifyChecksums(contents, fetch)
report := hdfengine.Completeness(planned, covered)
```

The `fetch` function is supplied by the caller, so this package never reads the filesystem or the network itself.

## API

### Detection

- `detect(text)` / `Detect(data)` — the document's type, empty when not HDF. The TypeScript form takes a string, the Go form `[]byte`
- `KnownTypes()` (Go) — every type detection can return

### Query

- `filter(results, options)` / `Filter(ctx, results, opts)` — matching requirements
- `FilterOptions` / `Options` — `status`, `severity`, `impact`, `rawImpact`, `cvss`, `epss`, `kev`, `cwe`, `cci`, `nist`, `id`, `tag`, `search`, `baseline`, `baselineLabel`, `disposition`, `poams`, `poamType`, `now`, `limit`, `count`, and a `statusOf` hook to override how status is resolved
- `Match` — one result row

### Compliance

- `countControlsByStatusSeverity` / `CountControlsByStatusSeverity` — counts by status and severity
- `countControlsByStatus` / `CountControlsByStatus` — counts with a caller-supplied status resolver; an optional `now` (TypeScript) or `CountControlsByStatusAt` (Go) judges override expiry at a reference time instead of the clock
- `calculateCompliance` / `CalculateCompliance` — the percentage
- `countAmendments`, `countBaselineAmendments` / `CountAmendments`, `CountBaselineAmendments` — amendment counts for a document or one baseline (see [Count amendments](#count-amendments))
- `deriveSeverity` / `DeriveSeverity` — a requirement's severity, explicit or derived from impact
- `filterValues`, `filterAliases`, `advertisedFilterValues` / `FilterValues`, `FilterAliases`, `AdvertisedFilterValues` — a field's closed vocabulary, the non-canonical forms accepted for it, and the subset a help string or tool schema should NAME. Each alias carries `advertise`: a separator variant of the canonical name is taught, a name a release retired is honoured and never taught. Callers build help text from these rather than keeping their own list
- `severityBucket` / `SeverityBucket` — the counting bucket a severity falls in; anything outside the schema enum lands in `informational`, so a caller assembling its own control map buckets the way the counts do
- `overallStatus` (TypeScript only) — the worst status across a requirement's results; the Go peer is internal to the package
- `mapControlIDs`, `mapControlIDsByStatus` / `MapControlIDs`, `MapControlIDsByStatus` — control id to status and severity bucket; `mapControlIDsByStatus` takes the same optional `now`, and Go has `MapControlIDsByStatusAt`
- `agentOverrideCount` / `AgentOverrideCount` — overrides attributed to an agent
- `validateThresholds` / `ValidateThresholds` — threshold verdicts over the grid bounds alone
- `evaluateRules` / `EvaluateRules`, `EvaluateRulesContext` — rule verdicts: each `rules:` entry is a filter predicate plus a bound. The Go context variant stops filtering on cancellation and returns what it had, so a caller checks `ctx.Err()` before treating the result as a verdict
- `evaluate` / `Evaluate`, `EvaluateContext` — the grid bounds and the rules in one verdict, as `hdf validate threshold` applies them
- `NewThresholdInput`, `NewThresholdInputAt` (Go only) — the counts, control map and status resolver a verdict needs; the `At` form judges override expiry at a reference time, which the rules half then shares
- `StatusCounts`, `SeverityCounts`, `ControlIDMapping`, `ThresholdConfig`, `ThresholdSeverity`, `ThresholdBound`, `ComplianceBound`, `ThresholdRule`, `RulePredicate`, `RuleOptions`, `ThresholdInput`, `Violation`

### Merge

- `merge` / `Merge` — combine results documents into one multi-baseline view; the Go form returns the document, warnings and an error, the TypeScript form a `MergeResult`
- `MergeSource` — one input: a results document plus the name it is recorded under

### Loader

- `load(data, maxSize)` / `Load(data, maxSize)` — parse and normalize input
- `detectFormat` (TypeScript only) — the detected input shape; `InputFormat` and `LoadResult` are the accompanying types

### Evidence

- `parseEvidencePackage` / `ParseEvidencePackage` — the package's `planRef` and its `contents[]` entries (TypeScript returns `{ planRef, contents }`)
- `verifyChecksums` / `VerifyChecksums` — per-reference checksum status. Asynchronous in TypeScript (`await verifyChecksums(...)`): it hashes the SHA family with Web Crypto so the package bundles for the browser.
- `checksumHex` / `ChecksumHex` — hash bytes under a named `Hash_Algorithm`; the one definition of which algorithms this codebase can verify. Asynchronous in TypeScript for the same reason.
- `plannedBaselineRefs`, `coveredBaselineNames`, `coveredBaselinesInPackage` — plan coverage inputs
- `agentOverridesInPackage` / `AgentOverridesInPackage` — agent-attributed overrides across a package
- `completeness` / `Completeness` — planned versus covered
- `ChecksumStatus`, `EvidenceContent`, `ChecksumResult`, `CompletenessResult`, `FetchFn` / `FetchFunc`

### Version

- `engineVersion` (TS) / `Version()` (Go) — the package version, used to stamp generated documents
