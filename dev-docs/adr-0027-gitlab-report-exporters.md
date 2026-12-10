# ADR-0027: Exporting HDF to GitLab's SAST, Dependency Scanning and Code Quality reports

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

### Why this matters

GitLab shows scan results in the merge request widget, the pipeline Security tab and the Vulnerability Report, and it fills all three from report artifacts a CI job publishes (`artifacts: reports: sast | dependency_scanning | codequality`). `hdf` reads GitLab data (`gitlab-to-hdf`, `hdf fetch gitlab`, `hdf fetch gitlab-vulnerabilities`) but cannot write it back, so results held as HDF reach those views only through a hand-written transform. GitHub #678 asks for the three exporters. This ADR settles the carriage decisions #678 left open before any exporter code is written.

### What GitLab defines

- **SAST and Dependency Scanning share one security-report format**, published per version as JSON Schema (draft-07) in `gitlab-org/security-products/security-report-schemas`, one file per report type. A report names its version in `version`, and GitLab validates it against that version.
- **GitLab accepts 15.0.0 through 15.2.5.** That is the `supported_versions` list of the `gitlab-security_report_schemas` gem GitLab validates with (tag `v0.2.1.min15.0.0.max15.2.5`). A report on an unsupported version is not ingested. GitLab's own tracker records that a 15.1.0 report was refused by a GitLab 16 installation, which accepted only 15.0.x.
- **The required shape is the same in 15.0.7, 15.1.4 and 15.2.5:** a vulnerability needs `id`, `identifiers` and `location`; `scan` needs `analyzer`, `scanner`, `type`, `status`, `start_time` and `end_time`; and a Dependency Scanning location needs `file` (the manifest) and `dependency.package.name` plus `dependency.version`. `scan.start_time` and `end_time` match `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`, with no zone. `severity` is one of `Info`, `Unknown`, `Low`, `Medium`, `High`, `Critical`.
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

One finding is written per location. The locations are the per-result ones the document carries (`sarif-results`), else the requirement's `sourceLocation`. A SAST or Code Quality finding with no file, or a Dependency Scanning finding with no manifest file or no package, is skipped. The skipped findings are counted by reason in one warning on stderr, and never written with an invalid location.

### 3. All baselines in one report by default, `--baseline` to pick one

Outside InSpec, a document has several baselines when one tool's findings are split by target or by standard, not because several tools ran: ZAP splits by site, Nessus by host, ASFF by standard, and Prisma, Conveyor and Ion Channel each split their own output. A SARIF file with several runs gets one baseline per run, and those runs can be different tools under one producer (Microsoft Security DevOps runs credscan and checkov). In every case the document-level `tool` names the producer, so one report covering every baseline under that scanner is accurate. That is the default. `--baseline <name>` exports one baseline alone.

This replaces #678's "one report per baseline", which would need one output file per baseline from a command that writes one file. Several input documents are out of scope: they can name different tools, and a GitLab report has one scanner.

### 4. Security report fields

| GitLab field | From HDF |
|---|---|
| `id` | the `id` in `requirement.code` when it holds a GitLab vulnerability; otherwise a UUIDv5, in the URL namespace, of `https://mitre.github.io/hdf-libs/gitlab-report-id/` followed by baseline name, requirement id, file and line |
| `name`, `description`, `solution` | requirement `title`; the `default` description; the `fix` description |
| `severity` | Decision 6 |
| `identifiers[]` | the GitLab-origin identifiers when `requirement.code` holds them; otherwise the requirement id first (type `hdf_requirement`, since GitLab treats the first identifier as primary), then each `cwe[]` entry and each CVE the requirement names |
| `cvss_vectors[]` | `cvss[]` entries that carry a `baseVector`, with `source` as the vendor |
| `location.file`, `start_line`, `end_line` | the location's file and line; `end_line` from the carried region's `endLine` (`sarif-results` or `sarif-region`), omitted otherwise |
| `location.dependency` (Dependency Scanning) | `affectedPackages[]`, one finding per package: `purl`, else `name`, `version` and `ecosystem` |
| `details["hdf"]` | Decision 5 |
| `scan.type` | the target |
| `scan.scanner` | the document's `tool`, its provenance for the tool that produced the findings: `name`, `version`, and a lowercase-hyphenated `name` as `id`; `vendor.name` `MITRE`. With no `tool.name`, the HDF `generator` stands in, since it is the only producer the document names. |
| `scan.analyzer` | the HDF `generator`: its `name` and `version`, `id` `hdf`, `vendor.name` `MITRE` |
| `scan.start_time`, `end_time` | the earliest result `startTime` and the latest `startTime` plus `runTime`, in UTC without a zone, falling back to the document `timestamp`; never the wall clock |

### 5. Round trip: GitLab fields first, HDF data in `details`, by the owner's choice

- **GitLab → HDF → GitLab.** `gitlab-to-hdf` already keeps each vulnerability in `requirement.code`, and the exporter restores `id`, `identifiers`, `location` and `severity` from it. The reader will also carry `scan.scanner` and `scan.analyzer` (id, name, version and vendor) in `extensions.passthrough`, so they are restored rather than replaced by Decision 4's values.
- **HDF → GitLab → HDF.** HDF data with no GitLab field goes in one `details` entry, key `hdf`, of type `code` with `lang` `json`. Its value is the requirement's canonical JSON, minus the fields the finding already carries and minus `code` (which, for a GitLab-origin requirement, is the vulnerability itself). `gitlab-to-hdf` learns to read it back. A report is untrusted input, so the reader validates the entry against `Evaluated_Requirement` first, and ignores it with a warning if it does not validate.
- **Code Quality is lossy.** It has no `details`, and the ADR does not invent a field for it.

### 6. Severity

The first that applies:

1. **An impact override in force:** the band of the effective impact.
2. **A GitLab-origin requirement:** the original severity, which keeps `Info` and `Unknown`, two values impact cannot tell apart.
3. **A structured `severity`:** that value.
4. **An impact:** the bands of `ImpactToSeverity` (≥0.9 `Critical`, ≥0.7 `High`, ≥0.4 `Medium`, >0 `Low`, 0 `Info`).
5. **No impact:** `Unknown`, by the owner's choice, so that nothing failed is dropped.

For Code Quality the same five levels map one step down the scale: `Critical` → `blocker`, `High` → `critical`, `Medium` → `major`, `Low` → `minor`, and `Info` and `Unknown` → `info`.

### 7. Target schema version

`--gitlab-schema-version 15.0.7 | 15.1.4 | 15.2.5`, default **15.0.7**, the newest patch of each minor GitLab supports. The default is the oldest because every supported GitLab accepts it, while 15.1.x was refused by a GitLab 16 installation, and the fields this exporter writes exist unchanged in all three. Output is validated against the selected vendored schema before it is written.

### 8. Code Quality

| Field | From HDF |
|---|---|
| `description` | the result `message`, else the requirement `title` |
| `check_name` | the requirement id |
| `fingerprint` | SHA-256, lowercase hex, of baseline name, requirement id, path, line and description, separated by NUL |
| `severity` | Decision 6 |
| `location.path`, `lines.begin`, `lines.end` | file, line, and the carried `endLine` when present |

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
