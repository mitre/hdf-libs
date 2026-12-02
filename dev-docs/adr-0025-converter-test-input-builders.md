# ADR-0025: Converter tests build source-format input through one builder per format

Date: 2026-11-30
Status: Accepted

## Context

Converter tests write a snippet of the source format inline and copy the scaffolding around the one element under test. Measured across `hdf-converters/converters` on 2026-11-23: 1,117 inline input literals across 49 `*-to-hdf` converters, led by sarif-to-hdf at 176 and oscal-to-hdf at 110. A further 335 across 17 `hdf-to-*` exporters are not source-format snippets at all, since an exporter's input is an HDF document that the existing hdf-schema helpers already model.

The Nessus suites are the best of the set and still show the problem. On current main they carry five Go builders totalling 126 lines and four TypeScript builders totalling 98, of which 55 and 44 lines are the same scan envelope repeated. Each builder is called two or three times, so none is amortized. Suites with no builders are worse: xccdf-results-to-hdf holds 37 raw XML literals in one TypeScript file.

The repo already solved the same problem on the HDF side. `hdf-schema/testhdf/go` offers functional options (`Req(id, Severity(...), Impact(...))`, `Baseline`, `Doc`) and `hdf-schema/src/helpers`, published at the `./helpers` subpath, offers `create*` factories. Both are consumed by other packages. This ADR applies that pattern to incoming source formats.

## Decision

**One builder per source format, repo-internal, per language, driven by the shared case tables that already exist.**

1. **Placement.** Go builders live under `hdf-converters/internal/testinput`, beside the existing `hdf-converters/internal/corpus`. Go's `internal` rule makes them importable by every package in the module, including each converter's tests, and by nothing outside it. TypeScript builders live under `hdf-converters/test/helpers`, beside `expectValidHdf.ts`, which the published `dist` does not carry.

2. **Not published.** The hdf-schema helpers are published because consumers outside this repo write HDF documents. Nobody outside this repo writes a Nessus file to test our converter, so publication earns nothing and would ship test-only code. The maintainer's rule governs: no new package, and publish only where that costs nothing beyond a subpath on something already published. Should a consumer ever need one, the Go package moves out of `internal` and the TypeScript one gains an export; neither requires a redesign.

3. **Shape.** A scan-level entry point takes report items; an item takes its plugin id and an ordered list of element name and raw-text pairs. Values are rendered verbatim, so a test can pass `NaN`, an empty string or malformed text without the builder judging it. Ordered pairs rather than a map keep the rendered text deterministic.

   The two languages use each one's own idiom rather than a forced common surface. Go uses functional options, following `hdf-schema/testhdf/go`: `NessusScan(opts ...NessusOption)` with `Item`, `NamedItem`, `El`, `HostStart`, `NoHostStart` and `HostTag`. TypeScript uses an options object, following the `create*` factories: `nessusScan({hostStart, items})` with `item`, `namedItem` and `el`; it has no `HostTag` analogue, because no TypeScript case needs a host property other than the scan start. Each language's builder is read by that language's suites only; the two are held to the same cases by the shared case tables under `hdf-converters/shared`, which both suites load — the Go side through `shared.GetSharedDir()`, the TypeScript side through a relative path to the same directory. `cvss-computed-severity-cases.json`, `nessus-non-finite-cases.json` and `nessus-epss-date-cases.json` are the three that drive the Nessus cases.

4. **Attributes are named, elements are ordered.** This answers the open question of whether a functional-options shape reads badly for XML attributes as against elements. An element is positional data a case varies freely, so elements are ordered pairs. A report item's attributes are not: `pluginFamily` selects a NIST mapping and appears in the default description, and `pluginName` becomes the requirement title, so a case that cares must state them rather than inherit a default. `NamedItem` and `namedItem` take them as named parameters; `Item` and `item` default them for the cases that do not care. The remaining attributes — port, service name, protocol and severity — are fixed, and a case needing one of those gets a parameter when the need appears rather than a speculative option now.

5. **The synthesis line.** A unit test for a small function or an edge case inside a library may build its input. A root CLI command must run on a real file, and where it emits an HDF document its output must be validated through the same shipped validators that power `hdf validate`. The validate half applies only to commands that emit an HDF document: `query`, `list`, `threshold` and `generate inspec-profile` emit something else and need their own oracle. No builder may stand in for a real file at that level, and no CLI integration test may be converted away from its real fixture. `hdf-libs-hb49q` carries the gap between that standard and today's coverage. Where no real source exists at all, the schema-confirmed fallback in CLAUDE.md stands, as the amendments family already records.

## Alternatives Considered

### Keep improving suites individually
**Pros:** no new mechanism; each change is small and local.
**Cons:** the Nessus suites are already the best of the set and still carry 99 repeated envelope lines; the pattern reproduces itself in every new converter.
**Why rejected:** the maintainer's judgment is that this is the same category of problem the hdf-schema helpers already solved, and the fix is the pattern rather than another round of local tidying.

### One cross-language snippet generator
**Pros:** one implementation; no chance of the two languages' builders drifting.
**Cons:** the input is format text assembled in each language's own idiom, so a shared generator means either generating text from a schema at test time or shipping a code generator.
**Why rejected:** the shared case tables already hold the two languages to the same cases, which is where drift actually hurts. Generating the text twice from one table is cheaper than generating it once from a new machine.

### A fixture file per case instead of a builder
**Pros:** no builder; each case is a readable file.
**Cons:** hundreds of near-identical files, and a synthesized file in a `fixtures/` directory invites being mistaken for a capture.
**Why rejected:** the fixture-integrity rules reserve `fixtures/` for real or schema-confirmed documents. Keeping synthesized input in test code keeps that boundary legible.

### Do nothing
**Pros:** no work; no risk to a green suite.
**Cons:** the duplication grows with every converter, and the next reader asks the same question again.
**Why rejected:** the cost is already measured and the pattern to copy already exists in this repo.

## Consequences

**What becomes easier.** A new edge case costs one line rather than a copied envelope. A format-wide change, such as a new required element, happens once per language. Reading a test shows which element is under test instead of burying it in scaffolding.

**What becomes harder.** A reader must look at one more file to see the full input. Each builder is a dependency of its suites, so a change to it touches every case; that is the point, and it is why each builder gets its own tests.

**Risks.** A builder that is too clever starts validating or normalizing its input and the suite stops testing what it thinks it does; mitigated by rendering values verbatim and by a builder test that pins exactly that.

A conversion that quietly changes a case's input would weaken an assertion without failing anything. This one did, and two rounds of independent review were needed to get it out. The first builder hardcoded every report-item attribute, so all five converted cases lost their own plugin name and two of them lost `pluginFamily="Misc."`. Measured, the NIST tags did not move, because both families fall to the same default at those plugin ids; what moved was the default description text and the requirement title, which follows the plugin name. Round one caught the family; round two caught that the first fix had restored only two cases and had guarded Go alone, with a mutant that discarded the family in TypeScript surviving the whole suite.

The fix is decision 4 above, every case stating its own attributes through `NamedItem` or `namedItem`, and a guard in **both** languages that converts each case and asserts the plugin name and the family its input carried. Each guard is load-bearing, and the plugin-name assertion is what carries it: a builder mutated to discard only the name fails all five Go subtests and all four TypeScript ones. The two surfaces are not symmetric in extent — TypeScript carries four of the five cases, having no peer for the non-finite base score — and the family assertion alone discriminates only on the two `Misc.` cases in Go and the one in TypeScript, since `General` is also the default. A case that wants the family watched has to be a `Misc.` case. Keeping every assertion untouched was necessary and not sufficient; the input needs a guard of its own, and so does each language.

## Implementation Plan

**Scope IN:** the Nessus builders in both languages; the Nessus suites converted; a census script recording before and after; this ADR.
**Scope OUT:** every other format, which later children of `hdf-libs-2sjyv` carry; the `hdf-to-*` exporters, which move to the hdf-schema helpers; CLI real-file coverage, which `hdf-libs-hb49q` carries.

**Phase 1 — the builder.** Files: `hdf-converters/internal/testinput/nessus.go`, `hdf-converters/test/helpers/nessusInput.ts`, and a test beside each. AC: one entry point renders the envelope; an item takes ordered element pairs; values render verbatim; the host start is present, absent or raw text; a named item carries the plugin name and family a case states while the defaulting item supplies both; output is deterministic. Verification: the builders' own tests, plus a scan built by each converting through its language's converter.

**Phase 2 — the conversion.** Files: the two Nessus test files. AC: all five Go and four TypeScript synthetic functions are gone; every existing assertion is unchanged; the suites pass.

**Phase 3 — the census.** Files: `scripts/census-converter-test-input.mjs` and the committed baseline it reads, `scripts/census-converter-test-input.baseline.json`. AC: it counts inline input literals per converter and prints each converter's recorded before beside its current count. The baseline records the Nessus figure as measured on main before this change; enforcing it is `hdf-libs-2sjyv.5`, not this card.

**Verification strategy.** Red first for the builder, which does not exist. The conversion cannot be red, since it preserves the behavior of green tests, and is verified instead by the suites passing with no assertion edited. A live run converts a built scan through the CLI.

## Note on numbering

`adr-0024` is already used by two files in `dev-docs`, which predates this ADR and is not corrected here.
