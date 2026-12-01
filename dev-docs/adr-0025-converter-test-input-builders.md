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

4. **The synthesis line.** A unit test for a small function or an edge case inside a library may build its input. A root CLI command must run on a real file, and where it emits an HDF document its output must be validated through the same shipped validators that power `hdf validate`. The validate half applies only to commands that emit an HDF document: `query`, `list`, `threshold` and `generate inspec-profile` emit something else and need their own oracle. No builder may stand in for a real file at that level, and no CLI integration test may be converted away from its real fixture. `hdf-libs-hb49q` carries the gap between that standard and today's coverage. Where no real source exists at all, the schema-confirmed fallback in CLAUDE.md stands, as the amendments family already records.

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

**Risks.** A builder that is too clever starts validating or normalizing its input and the suite stops testing what it thinks it does; mitigated by rendering values verbatim and by a builder test that pins exactly that. A conversion that quietly changes a case's input would weaken an assertion without failing anything; mitigated by converting mechanically and keeping every assertion untouched, which the diff must show.

## Implementation Plan

**Scope IN:** the Nessus builders in both languages; the Nessus suites converted; a census script recording before and after; this ADR.
**Scope OUT:** every other format, which later children of `hdf-libs-2sjyv` carry; the `hdf-to-*` exporters, which move to the hdf-schema helpers; CLI real-file coverage, which `hdf-libs-hb49q` carries.

**Phase 1 — the builder.** Files: `hdf-converters/internal/testinput/nessus.go`, `hdf-converters/test/helpers/nessus-input.ts`, and a test beside each. AC: one entry point renders the envelope; an item takes ordered element pairs; values render verbatim; the host start is present, absent or raw text; output is deterministic. Verification: the builders' own tests, plus a scan built by each converting through its language's converter.

**Phase 2 — the conversion.** Files: the two Nessus test files. AC: all five Go and four TypeScript synthetic functions are gone; every existing assertion is unchanged; the suites pass.

**Phase 3 — the census.** Files: the census script and its recorded baseline. AC: it counts inline input literals per converter and prints the Nessus before and after.

**Verification strategy.** Red first for the builder, which does not exist. The conversion cannot be red, since it preserves the behavior of green tests, and is verified instead by the suites passing with no assertion edited. A live run converts a built scan through the CLI.

## Note on numbering

`adr-0024` is already used by two files in `dev-docs`, which predates this ADR and is not corrected here.
