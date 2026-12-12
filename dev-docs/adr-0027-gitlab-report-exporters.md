# ADR-0027: Exporting HDF to GitLab's SAST, Dependency Scanning and Code Quality reports

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

### Why this matters

GitLab shows scan results in the merge request widget, the pipeline Security tab and the Vulnerability Report, and it fills all three from report artifacts a CI job publishes (`artifacts: reports: sast | dependency_scanning | codequality`). `hdf` reads GitLab data (`gitlab-to-hdf`, `hdf fetch gitlab`, `hdf fetch gitlab-vulnerabilities`) but cannot write it back, so results held as HDF reach those views only through a hand-written transform. GitHub #678 asks for the three exporters. This ADR settles the carriage decisions #678 left open before any exporter code is written.

### What GitLab defines

- **SAST and Dependency Scanning share one security-report format**, published per version as JSON Schema (draft-07) in `gitlab-org/security-products/security-report-schemas`, one file per report type. A report names its version in `version`, and GitLab validates it against that version.
- **GitLab accepts 15.0.0 through 15.2.5.** That is the `supported_versions` list of the `gitlab-security_report_schemas` gem GitLab validates with (tag `v0.2.1.min15.0.0.max15.2.5`). A report on an unsupported version is not ingested. GitLab's own tracker records that a 15.1.0 report was refused by a GitLab 16 installation, which accepted only 15.0.x.
- **The required shape is the same in 15.0.7, 15.1.4 and 15.2.5, with one exception:** a vulnerability needs `id`, `identifiers` and `location`; `scan` needs `analyzer`, `scanner`, `type`, `status`, `start_time` and `end_time`, and both `scanner` and `analyzer` need a non-empty `id`, `name`, `version` and `vendor.name`; and a Dependency Scanning location needs `file` (the manifest) and `dependency.package.name` plus `dependency.version`. The exception: Dependency Scanning 15.0.7 also requires a top-level `dependency_files` array (`path`, `package_manager`, `dependencies`), which 15.1.0 dropped. `scan.start_time` and `end_time` match `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`, with no zone. `severity` is one of `Info`, `Unknown`, `Low`, `Medium`, `High`, `Critical`.
- **There is no property bag, but there is `details`:** an object of named, typed fields (`text`, `code`, `value`, `named-list`, …) that GitLab renders on the vulnerability page.
- **Code Quality has no published schema.** GitLab's documentation gives a table of five required fields (`description`, `check_name`, `fingerprint`, `location.path`, `location.lines.begin` or `location.positions.begin.line`) and the `severity` vocabulary `info`, `minor`, `major`, `critical`, `blocker`, as a reduced form of the CodeClimate format, which has no schema either. The file is a single JSON array.

### What HDF already carries

#678 says HDF has no structured field for a dependency's package. It does: `Evaluated_Requirement.affectedPackages[]` (`purl`, or `name` + `version` + `ecosystem`, plus `fixedInVersion`), filled by the grype, trivy, snyk, CycloneDX, Dependency-Track, JFrog Xray, Prisma, Twistlock and NeuVector importers among others. `gitlab-to-hdf` is the exception: it puts the package into `codeDesc` text and leaves `affectedPackages` empty.

The requirement also carries `cwe[]`, `cvss[]` (`baseVector` and `source` per entry), a structured `severity`, and `sourceLocation` (`{ref, line}`, closed). Extra location members ride in the documented `sarif-region` tag, and per-result locations in the `sarif-results` tag, both of which `hdf-to-sarif` already reads. `gitlab-to-hdf` keeps each original vulnerability as indented JSON in `requirement.code`. It drops the scan's scanner id and vendor.

`tool` has `name`, `version` and `format`, but no vendor.

### Constraints

- Go and TypeScript twins with byte-identical output, built on `exportmap` and the canonical encoder, as `hdf-to-sarif` is.
- Fixtures must be real or schema-confirmed (CLAUDE.md, Fixture Integrity).
- `--report-type` is taken: `convert` uses it for the HTML detail level, and `hdf fetch gitlab-vulnerabilities` uses it for GitLab's report-type values.

## Decision

### 1. Three targets, one registration each

`hdf convert <file> --to gitlab-sast`, `--to gitlab-dependency-scanning` and `--to gitlab-codequality` (#678's Option B, chosen by the owner). Each is its own converter, `hdf-to-gitlab-sast`, `hdf-to-gitlab-dependency-scanning` and `hdf-to-gitlab-codequality`, registered as `DirectionExport`, `OutputRaw`, with its own fingerprint, as `--to oscal-sar` and `--to oscal-poam` are. SAST and Dependency Scanning build on one shared security-report package (Go and TypeScript), since they differ only in `scan.type` and the location object.

### 2. What is emitted

A requirement produces findings when its effective status (`shared.RequirementEffectiveStatus`) is `failed`, so an override in force that changed the status, such as a waiver or a false positive, keeps it out of the report. A report with no findings is still written and still valid.

One finding is written per location. The locations are the per-result ones the document carries (`sarif-results`), else the requirement's `sourceLocation`. A SAST or Code Quality finding with no file, a Code Quality finding with no line (GitLab requires `lines.begin`; skipped by the owner's choice rather than pinned to a line HDF does not record), or a Dependency Scanning finding with no manifest file or no package, is skipped. The skipped findings are counted by reason in one warning on stderr, and never written with an invalid location.

### 3. All baselines in one report by default, `--baseline` to pick one

Outside InSpec, a document has several baselines when one tool's findings are split by target or by standard, not because several tools ran: ZAP splits by site, Nessus by host, ASFF by standard, and Prisma, Conveyor and Ion Channel each split their own output. A SARIF file with several runs gets one baseline per run, and those runs can be different tools under one producer (Microsoft Security DevOps runs credscan and checkov). In every case the document-level `tool` names the producer, so one report covering every baseline under that scanner is accurate. That is the default. `--baseline <name>` exports one baseline alone.

This replaces #678's "one report per baseline", which would need one output file per baseline from a command that writes one file. Several input documents are out of scope: they can name different tools, and a GitLab report has one scanner.

### 4. Security report fields

| GitLab field | From HDF |
|---|---|
| `id` | the `id` in `requirement.code` when it holds a GitLab vulnerability; otherwise a name-based UUIDv8 (RFC 9562 Appendix B.2: SHA-256 over the URL namespace, since UUIDv5's SHA-1 is a weak hash the repo's gosec gate rejects) of `https://mitre.github.io/hdf-libs/gitlab-report-id/` followed by the baseline name, requirement id, file and line and, for Dependency Scanning, the package name and version, joined by NUL, so two packages at one manifest line do not share an id |
| `name`, `description`, `solution` | requirement `title` (else its id); the `default` description; the `fix` description. GitLab caps `name` at 255 characters and `solution` at 7,000, so a longer value is cut there and ends in `…`; the full text survives in `details["hdf"]` |
| `severity` | Decision 6 |
| `identifiers[]` | the GitLab-origin identifiers when `requirement.code` holds them; otherwise the requirement id first (type `hdf_requirement`, since GitLab treats the first identifier as primary), then each `cwe[]` entry (type `cwe`, value without the `CWE-` prefix) and each CVE id in `cvss[].source` (type `cve`) |
| `cvss_vectors[]` | each `cvss[].baseVector` the target version's pattern admits, read from the vendored schema itself (CVSS v2 and v3.x in every version, and v4.0 from 15.2.0), at most 10, with vendor `unknown`, the schema's own default: `cvss[].source` holds the CVE id the score belongs to, not who issued it |
| `location.file`, `start_line`, `end_line` | the location's file and line; `end_line` from the carried region's `endLine` (`sarif-results` or `sarif-region`), omitted otherwise |
| `location.dependency` (Dependency Scanning) | `affectedPackages[]`, one finding per package: `purl`, else `name`, `version` and `ecosystem` |
| `details["hdf"]` | Decision 5 |
| `scan.type` | the target |
| `scan.scanner` | the document's `tool`, its provenance for the tool that produced the findings: `name`, `version`, and a lowercase-hyphenated `name` as `id`; `vendor.name` `MITRE`. With no `tool.name`, the HDF `generator` stands in, since it is the only producer the document names. With no `tool.version`, the version is the literal `unknown`, by the owner's choice: GitLab requires one, and `unknown` says HDF recorded none rather than inventing it. |
| `dependency_files` (Dependency Scanning at 15.0.7 only) | the original list when `gitlab-to-hdf` carried it (Decision 5), otherwise `[]`, by the owner's choice: HDF does not record the package manager, which a purl cannot settle (yarn and npm share `pkg:npm`), and the schema admits an empty list. Omitted at 15.1.4 and 15.2.5. |
| `scan.analyzer` | the exporter, named the way HDF's own `generator` field names the converter that wrote a document: `id` `hdf`, `name` the exporter (`hdf-to-gitlab-sast` or `hdf-to-gitlab-dependency-scanning`), `version` the hdf-libs version (`unknown` if none is set), `vendor.name` `MITRE` |
| `scan.start_time`, `end_time` | the earliest result `startTime` and the latest `startTime` plus `runTime`, in UTC without a zone, falling back to the document `timestamp`, and to HDF's own zero time (`0001-01-01T00:00:00`, what importers write when the source recorded none) when the document has neither, by the owner's choice; never the wall clock |

### 5. Round trip: GitLab fields first, HDF data in `details`, by the owner's choice

- **GitLab → HDF → GitLab.** `gitlab-to-hdf` already keeps each vulnerability in `requirement.code`, and the exporter restores `id`, `identifiers`, `location` and `severity` from it. The reader will also carry the report's `scan` object (scanner and analyzer with their vendors, start and end times, status) and its `dependency_files` in `extensions.passthrough.gitlab`, so they are restored rather than replaced by Decision 4's values; `scan.type` is always the target's.
- **HDF → GitLab → HDF.** HDF data with no GitLab field goes in one `details` entry, key `hdf`, of type `code` with `lang` `json` and `name` `HDF requirement`. Its value is the whole requirement as canonical JSON (keys sorted, compact), `code` included. The whole requirement rather than only the fields GitLab lacks, because several GitLab fields hold a lossy form of an HDF one (`severity` of `impact`, a `name` capped at 255 characters of `title`), and because a GitLab-origin requirement's `code` holds the vulnerability with its original key order, which the exporter's sorted output cannot reproduce. The reader restores the requirement from it unchanged, and several findings carrying the same requirement restore it once. `gitlab-to-hdf` learns to read it back. A report is untrusted input, so the reader validates the entry against `Evaluated_Requirement` first, and ignores it with a warning if it does not validate.
- **Code Quality is lossy.** It has no `details`, and the ADR does not invent a field for it.

### 6. Severity

The first that applies:

1. **An impact override in force:** the band of the effective impact.
2. **A GitLab-origin requirement:** the original severity.
3. **A structured `severity`:** that value.
4. **An unrated requirement** (`tags.severity_rating` = `unrated`, the marker importers set when the source gave no rating, with impact 0.5 as a placeholder): `Unknown`, by the owner's choice, so that nothing failed is dropped. `impact` itself is required, so this marker is how HDF says a requirement has none.
5. **Otherwise:** the bands of the shared `ImpactToSeverity` (≥0.9 `Critical`, ≥0.7 `High`, ≥0.4 `Medium`, >0 `Low`, 0 `Info`).

`gitlab-to-hdf` reads `Critical` 0.9, `High` 0.7, `Medium` 0.5, `Low` 0.3, `Info` 0.0, and `Unknown` 0.5 plus the unrated marker, so steps 4 and 5 invert it exactly for all six values.

For Code Quality the same five levels map one step down the scale: `Critical` → `blocker`, `High` → `critical`, `Medium` → `major`, `Low` → `minor`, and `Info` and `Unknown` → `info`.

### 7. Target schema version

The version is chosen the way the CLI already chooses an output schema version, with `format@version` (as `--to hdf@2` does), which reaches the converter through `OutputVersionSetter`: `--to gitlab-sast@15.2.5`, `--to gitlab-dependency-scanning@15.1.4`. The versions offered are 15.0.7, 15.1.4 and 15.2.5, the newest patch of each minor GitLab supports, and a bare `--to gitlab-sast` means **15.0.7**. The default is the oldest because every supported GitLab accepts it, while 15.1.x was refused by a GitLab 16 installation, and the fields this exporter writes exist unchanged in all three. Any other version is refused, naming the supported ones, before anything is written. Output is validated against the selected vendored schema before it is written.

### 8. Code Quality

| Field | From HDF |
|---|---|
| `description` | the result `message`, else the requirement `title` |
| `check_name` | the requirement id |
| `fingerprint` | SHA-256, lowercase hex, of baseline name, requirement id, path, line and description, separated by NUL |
| `severity` | Decision 6 |
| `location.path`, `lines.begin`, `lines.end` | file, line, and the carried `endLine` when present; a leading `./` is dropped, as GitLab's table asks, and any other path (absolute, or a URI) is written as carried, by the owner's choice |

An issue whose fingerprint was already written is not written again, since GitLab shows issues with one fingerprint as one. The format has no versions, so `--to gitlab-codequality@<version>` is refused.

With no published schema, output is checked against GitLab's documented field table, by the owner's choice: the five required fields, their types, the severity vocabulary and the single-array shape are asserted in code. No schema is written or vendored for it. The table was read from `doc/ci/testing/code_quality.md` at `gitlab-org/gitlab` commit `068a2f32905f215c0dfbaed6d94f706a1e92173d`, the last to change it as of 2026-12-09. Part 3's fixtures record that GitLab publishes no schema, citing that page and commit.

### 9. Answers to #678's open questions

1. **Several report types from one document: deferred.** Each target exports the whole document's failed requirements. Routing by a requirement tag would need a vocabulary no importer writes, and it can be added later as a flag without changing the default output.
2. **No impact: `Unknown`** (Decision 6).
3. **A Code Quality reader: deferred.** #678 asks for the round trip only for SAST and Dependency Scanning, and a reader written against a documentation table rather than a schema deserves its own card and real Code Quality fixtures.

### 10. Fixtures for the round trip

GitLab's own repository publishes complete reports that its QA suite uploads as report artifacts: `qa/qa/ee/fixtures/secure_premade_reports/gl-sast-report.json` (Brakeman 5.2.2, schema 15.1.4, 8 vulnerabilities, 5 with `end_line`) and `gl-dependency-scanning-report.json` (gemnasium 3.10.7, schema 15.0.0, 4 vulnerabilities, severities `High`, `Low` and `Unknown`), read at `gitlab-org/gitlab` commit `f916c76cb8e3ef17bb0b2ec08ea99f50e510143c`. Both validate against the version they declare and against 15.2.5. They are the real anchor for part 2's round trip, in place of `gitlab-to-hdf/fixtures/input/minimal-sast.json`, whose origin is not established.

GitLab's analyzer repositories also publish `qa/expect/**/gl-*-report.json`. They were rejected because they are test expectations with ids, timestamps and versions masked as `:AUTO_SKIP:`, and they fail their own schema.

## Reviewer challenge points

- **The vendor is `MITRE`, on scanner and analyzer alike.** GitLab's own reports use `vendor` for the organization that packaged a tool into a report, not for the tool's author: Brakeman, Semgrep and Gemnasium all carry `GitLab`. The scanner's name and version say which tool found the issues; the vendor says who produced the report, and that is MITRE's hdf-libs. `GitLab` would misattribute the report, and `Heimdall Data Format` names a format, not an organization. A GitLab-origin document restores its original scanner and analyzer, vendor included.
- **Effective status, not raw.** A waived failure leaves the report. That is right for a posture view, but a team that tracks waivers in GitLab's own dismissal workflow would want them listed. A flag can add them later.
- **Default 15.0.7.** The oldest supported version is the most widely accepted, at the cost of the newer optional fields, none of which this exporter writes.
- **`details["hdf"]` is visible on GitLab's vulnerability page** as a JSON block. That is the price of a lossless round trip without a property bag.

## Alternatives Considered

### A: One target with a type flag (#678's Option A)

`--to gitlab --gitlab-report sast|dependency_scanning|codequality`. **Rejected by the owner:** the outputs are different documents, and one registration per output keeps fingerprints and `--help` listing honest.

### B: A `purl` requirement tag for the dependency package

Chosen first, on #678's premise that HDF had no structured field. **Rejected** once `affectedPackages[]` was found: a tag would duplicate a schema field that a dozen importers already fill and none of them write the tag.

### C: Lossy export with no `details` carriage

Simpler, and it was the recommendation. **Rejected by the owner** in favour of a lossless HDF → GitLab → HDF round trip.

### D: Omit requirements with no impact

**Rejected:** a failed requirement would vanish from the report, which is worse than `Unknown`.

### E: Write a JSON Schema for Code Quality from GitLab's table

**Rejected:** CLAUDE.md forbids a schema nothing upstream vouches for. The documented fields are asserted in code instead.

## Consequences

**Easier:** HDF results from any importer reach GitLab's MR widget and Vulnerability Report through a standard CI artifact, and a GitLab report survives a trip through HDF.

**Harder:** three exporters and a shared package in two languages; `gitlab-to-hdf` changes so that it fills `affectedPackages`, carries the scanner identity, and reads `details["hdf"]` back.

`affectedPackages` needs an `ecosystem` alongside name and version, and GitLab's `location.dependency` carries none. By the owner's choice the reader takes it from the report's `dependency_files[].package_manager` for that file when the report lists one (15.0.x): `yarn`, `npm` and `pnpm` → `npm`; `bundler` → `gem`; `pip`, `pipenv`, `poetry` and `setuptools` → `pypi`; `go` → `go`; `maven`, `gradle` and `sbt` → `maven`; `nuget` → `nuget`; `cargo` → `cargo`. Otherwise it uses a fixed table of well-known manifest names (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` → `npm`; `Gemfile.lock`, `gems.locked` → `gem`; `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `setup.py` → `pypi`; `go.mod`, `go.sum` → `go`; `pom.xml`, `build.gradle`, `build.gradle.kts`, `build.sbt`, `gradle.lockfile` → `maven`; `packages.lock.json` → `nuget`; `Cargo.lock` → `cargo`). Anything else, a bundled `.js` file or a `composer` or `conan` project, gets no `affectedPackages` entry rather than a guessed `generic`.

**Reversible?** Yes. Everything is additive, and no schema change is made.

## Implementation Plan

- **Part 1 (this card):** this ADR, and the vendored schemas: `hdf-converters/converters/hdf-to-gitlab-sast/schemas/` and `hdf-to-gitlab-dependency-scanning/schemas/`, versions 15.0.7, 15.1.4 and 15.2.5 at tags `v15.0.7` (`12d0c70e`), `v15.1.4` (`2338bb34`) and `v15.2.5` (`94999aa4`), with `provenance.json` and `provenance.txt`.
- **Part 2:** the shared security-report package and the SAST and Dependency Scanning exporters; the `gitlab-to-hdf` changes in Decision 5 and the `affectedPackages` fill; the premade reports from Decision 10 as fixtures, with their schemas vendored at their declared versions; and the round-trip, schema, golden and parity tests.
- **Part 3:** the Code Quality exporter and its documented-field check.

## References

- GitHub #678
- [security-report-schemas](https://gitlab.com/gitlab-org/security-products/security-report-schemas) and the [`supported_versions` list](https://gitlab.com/gitlab-org/ruby/gems/gitlab-security_report_schemas/-/blob/main/supported_versions)
- [Security report validation](https://docs.gitlab.com/ee/user/application_security/detect/security_report_validation.html) and [Code Quality report format](https://docs.gitlab.com/ci/testing/code_quality)
- [GitLab issue 468655](https://gitlab.com/gitlab-org/gitlab/-/issues/468655): a 15.1.0 report refused by GitLab 16
- ADR-0026, the format precedent
