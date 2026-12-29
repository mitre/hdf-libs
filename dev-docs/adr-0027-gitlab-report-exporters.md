# ADR-0027: Exporting HDF to GitLab's SAST, Dependency Scanning, Container Scanning and Code Quality reports

- **Status:** Accepted
- **Date:** 2026-12-09, revised 2026-12-16 to 2026-12-20 after review

## Context

### Why this matters

GitLab shows scan results in the merge request widget, the pipeline Security tab and the Vulnerability Report, and it fills all three from report artifacts a CI job publishes (`artifacts: reports: sast | dependency_scanning | container_scanning | codequality`). `hdf` reads GitLab data (`gitlab-to-hdf`, `hdf fetch gitlab`, `hdf fetch gitlab-vulnerabilities`) but cannot write it back, so results held as HDF reach those views only through a hand-written transform. GitHub #678 asks for the SAST, Dependency Scanning and Code Quality exporters; review added Container Scanning. This ADR settles the carriage decisions before the exporter code is merged.

### What GitLab defines

- **SAST, Dependency Scanning and Container Scanning share one security-report format**, published per version as JSON Schema (draft-07) in `gitlab-org/security-products/security-report-schemas`, one file per report type. A report names its version in `version`, and GitLab validates it against that version.
- **GitLab accepts 15.0.0 through 15.2.5.** That is the `supported_versions` list of the `gitlab-security_report_schemas` gem GitLab validates with (tag `v0.2.1.min15.0.0.max15.2.5`). A report on an unsupported version is not ingested. GitLab's own tracker records that a 15.1.0 report was refused by a GitLab 16 installation, which accepted only 15.0.x.
- **The required shape is the same in 15.0.7, 15.1.4 and 15.2.5, with one exception:** a vulnerability needs `id`, `identifiers` and `location`; `scan` needs `analyzer`, `scanner`, `type`, `status`, `start_time` and `end_time`, and both `scanner` and `analyzer` need a non-empty `id`, `name`, `version` and `vendor.name`. The exception: Dependency Scanning 15.0.7 also requires a top-level `dependency_files` array (`path`, `package_manager`, `dependencies`), which 15.1.0 dropped. `scan.start_time` and `end_time` match `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`, with no zone. `severity` is one of `Info`, `Unknown`, `Low`, `Medium`, `High`, `Critical`.
- **Each report type has its own location:**
  - SAST: `file`, `start_line`, `end_line`.
  - Dependency Scanning: `file` (the manifest) and `dependency.package.name` plus `dependency.version`.
  - Container Scanning: `image`, `operating_system` (non-empty strings, no pattern) and `dependency.package.name` plus `dependency.version`, all required. GitLab's own premade report writes `operating_system` as `debian:9`; its current analyzer (GitLab Container Scanning 8.8.0, Trivy 0.76.0) writes `debian 11.7`.
- **GitLab follows a finding across pipelines by its location fingerprint and its first identifier.** `doc/development/integrations/secure.md` (gitlab-org/gitlab at `00e03cc8`): the SAST fingerprint "combines `file`, `start_line`, and `end_line`"; Dependency Scanning's "combines the `file` and the package `name`"; Container Scanning's "combines the `operating_system` and the package `name`", and "the `image` is also mandatory". "The first item of the `identifiers` array is called the primary identifier, and it is used to track vulnerabilities as new commits are pushed".
- **`flags` marks a finding, it does not hide it.** Every version's `flags[]` item needs `type`, `origin` and `description`, and `type`'s only value is `flagged-as-likely-false-positive`.
- **There is no property bag, but there is `details`:** an object of named, typed fields (`text`, `code`, `value`, `named-list`, …) that GitLab renders on the vulnerability page.
- **Code Quality has no published schema.** GitLab's documentation gives a table of five required fields (`description`, `check_name`, `fingerprint`, `location.path`, `location.lines.begin` or `location.positions.begin.line`) and the `severity` vocabulary `info`, `minor`, `major`, `critical`, `blocker`, as a reduced form of the CodeClimate format, which has no schema either. The file is a single JSON array. "Multiple code quality findings with identical fingerprints display as a single entry. To determine which findings are new or resolved, GitLab compares them with the findings from a baseline pipeline on the target branch" (`doc/ci/testing/code_quality.md`).

### What HDF already carries

#678 says HDF has no structured field for a dependency's package. It does: `Evaluated_Requirement.affectedPackages[]` (`purl`, `cpe`, or `name` + `version` + `ecosystem`, plus `fixedInVersion`), filled by the grype, trivy, snyk, CycloneDX, Dependency-Track, JFrog Xray, Prisma, Twistlock and NeuVector importers among others. hdf-libs-63vo5 adds `locations[]`, where a package was found (Decision 2). `gitlab-to-hdf` was the exception: it put the package into `codeDesc` text and left `affectedPackages` empty; it now fills them (Decision 5).

**HDF has no manifest for a package.** Across every committed importer golden (2026-12-16), 785 requirements carry `affectedPackages`, from nine converters, and none of them also carries a `sourceLocation`. The one importer that sets both, `trivy-to-hdf`, copies `PkgPath` into `sourceLocation.ref`, and for an image scan that is a file inside the image: its `image-webgoat.json` input gives `home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar` beside the maven package `com.thoughtworks.xstream:xstream`. hdf-libs-63vo5 adds that record, `Affected_Package.locations[]`: each a path as the scanner reported it and its context, `sourceTree` or `containerImage` (Decision 2).

**A container image carries its operating system.** `components[]` of type `containerImage` has `osName` and `osVersion`. Every grype and NeuVector golden has exactly one, with both set (`alpine` `3.11.3`, `rhel` `8.10`), and none sets `baselineRefs`.

**`sourceLocation.ref` is not always a file**, although the schema defines it as "Path to the file that this requirement originates from". ZAP and Burp write URLs (`https://example.com/login`, `http://zero.webappsecurity.com/`), AWS Config writes rule ARNs, and ScoutSuite writes configuration paths (`cloudtrail.regions.id.trails.id`). When it is a file, it is not always a repository path: ESLint, through SARIF, writes absolute `file:///` URIs of the runner's checkout, and Veracode can put two paths on one line.

The requirement also carries `cwe[]`, `cvss[]` (`baseVector` and `source` per entry), a structured `severity`, and `sourceLocation` (`{ref, line}`, closed). Extra location members ride in the documented `sarif-region` tag, and per-result locations in the `sarif-results` tag, both of which `hdf-to-sarif` already reads.

**Both GitLab importers keep the source record in `requirement.code`,** as indented JSON. ADR-0017 §5 rules that a mapping error: `code` is the code that ran, and a finding's raw record belongs in `results[].rawSourceRecord`, which shipped in 3.8.0. `gitlab-to-hdf` keeps a security-report vulnerability; `gitlab-vulnerabilities-to-hdf` keeps a GraphQL `Vulnerability` node, a different shape. `gitlab-to-hdf` also drops the scan's scanner id and vendor.

**Overrides decide the effective status.** `statusOverrides[]` has seven types: `waiver`, `attestation`, `poam`, `inherited`, `falsePositive`, `riskAdjustment` and `operationalRequirement`. The governing override's own `status` becomes the effective status, whatever its type, so a POA&M or a risk adjustment can leave a requirement `failed`. `hdf-to-sarif` writes a suppression only "when an override actually drove a failing verdict non-failing".

`tool` has `name`, `version` and `format`, but no vendor. `generator` names the converter that wrote the document (`scoutsuite-to-hdf`).

### Constraints

- Go and TypeScript twins with byte-identical output, built on `exportmap` and the canonical encoder, as `hdf-to-sarif` is.
- Fixtures must be real or schema-confirmed (CLAUDE.md, Fixture Integrity).
- `--report-type` is taken: `convert` uses it for the HTML detail level, and `hdf fetch gitlab-vulnerabilities` uses it for GitLab's report-type values.

## Decision

### 1. Four targets, one registration each

`hdf convert <file> --to gitlab-sast`, `--to gitlab-dependency-scanning`, `--to gitlab-container-scanning` and `--to gitlab-codequality` (#678's Option B, chosen by the owner). Each is its own converter, `hdf-to-gitlab-sast`, `hdf-to-gitlab-dependency-scanning`, `hdf-to-gitlab-container-scanning` and `hdf-to-gitlab-codequality`, registered as `DirectionExport`, `OutputRaw`, with its own fingerprint, as `--to oscal-sar` and `--to oscal-poam` are. The three security reports build on one shared security-report package (Go and TypeScript), since they differ only in `scan.type` and the location object.

### 2. What is emitted

**Which requirements.** A requirement whose results, before overrides, are `failed` produces findings, unless an override changed that:

| Governing override | Effect |
|---|---|
| none, or one whose status leaves the requirement `failed` (a POA&M or a risk adjustment can) | exported as a finding, at the effective impact's severity (Decision 6) |
| `falsePositive` with a non-failing status | exported, with one `flags[]` entry: `type` `flagged-as-likely-false-positive`, `origin` `hdf`, `description` the override's `reason` (else `HDF falsePositive override`). Code Quality has no flags, so there it is omitted and counted like the types below |
| any other type with a non-failing status | omitted, and counted by override type in the warning |

GitLab has no waiver or acceptance marker in a report, so an omitted finding reads in GitLab as **no longer detected** — the same as fixed. That is the price of this rule for waived, attested, inherited and similar requirements: a team tracking them in GitLab must use GitLab's own dismissal, or the HDF amendments document, as the record. False positives are kept because GitLab has a field for them; this is `hdf-to-sarif`'s rule, which writes a suppression only when an override drove a failure non-failing. Code Quality has no `flags`, so there a cleared false positive is omitted and counted like the other types, by the owner's choice: written unmarked, it would show as a live issue. A report with no findings is still written and still valid.

**Which locations.** One finding is written per location. Each failed result's location is, in this order, its own `sourceLocation` (`Requirement_Result.sourceLocation`, which `sonarqube-to-hdf` and `checkov-to-hdf` write), the location `sarif-to-hdf` carried for it (`sarif-results`), else the requirement's `sourceLocation`. When a requirement has several failed results and some carry no location of their own, the requirement's location is written once for them, not once per result, and the others are counted in one warning, "N failed result(s) carry no location of their own and were not written again at their requirement's location", by the owner's choice: N findings at one place would misreport where the rule failed. A requirement with one failed result is unchanged. An exporter never parses `codeDesc` to recover a location, and a result with a file but no line has no line: it is never given line 1. Each target then needs a usable location, or the finding is skipped:

- **SAST needs a file in the repository.** GitLab links `location.file` as a path from the repository root, `File.join(commit_sha, location.file)` plus a line anchor, and never checks that the file exists (the reviewer's reading of the GitLab 18.9 EE source and a test instance, on #685): `src/app.js` resolves, and so does Checkov's `/main.tf`, whose leading slash the join drops; an absolute runner path, a `file:` URI, a URL, an ARN, a ScoutSuite configuration path and two paths on one line do not. The exporter therefore rewrites each location's ref, in this order; the importers keep what the tool reported.
  1. **Paths joined by newlines** (Veracode) are split, one finding per path. The path is part of the id (Decision 4), so each gets its own, as each `affectedPackages[]` entry does for Container Scanning.
  2. **A `file:` URI** (RFC 8089) with an empty or `localhost` authority loses its scheme and authority and is percent-decoded into an absolute path; one whose path starts with a drive (`file:///C:/src/app.cs`, RFC 8089 Appendix E.2) becomes that Windows path, `C:/src/app.cs`. One with any other authority, or whose path does not decode, is not a file.
  3. **Windows paths are paths**, so a report from a Windows runner links as one from Linux does. A backslash is a separator and becomes `/`, in an absolute path and a relative one alike, by the owner's choice: Windows scanners write `src\main\App.java`, and a backslash inside a tracked file name is unportable and rare. A ref starting with a drive and a separator (`C:\`, `C:/`) is absolute. A UNC path (`\\server\share\…`) names another host, as a `file:` URI with an authority does, and a drive-relative ref (`C:src\app.cs`) depends on a per-drive working directory HDF does not record; neither is a file.
  4. **Dot segments are resolved**, as RFC 3986 §5.2.4 does for a URI path: `.` is dropped and `..` removes the segment before it, so `./src/app.js` is written `src/app.js` and `/builds/p/src/../../etc/x` is checked against the root as `/builds/etc/x`. A relative ref that climbs above its start (`../lib/x.js`) names a file outside the repository and is skipped and counted.
  5. **An absolute path under the project root** is written relative to it. The root is `--project-root`, which in the CLI defaults to `$CI_PROJECT_DIR` when that is set, since HDF is often exported away from the job that ran the scan; the libraries take it only as an option, so their output does not depend on the environment. The root is read by the same rules, so a Windows runner's `C:\GitLab-Runner\builds\group\project` works, and a Windows path is matched against a Windows root without regard to the case of ASCII letters, as NTFS matches it (only ASCII, so both languages agree); the rest of the path keeps the case it was reported in. An absolute path not under the root, or with no root given, loses its leading `/` or its drive and is written as repo-relative, which keeps `/main.tf` working; these are named in one warning, "not under the project root, written as repo-relative", so a wrong root cannot go unnoticed.
  6. **Any other URI scheme** (`^[A-Za-z][A-Za-z0-9+.-]+:`, RFC 3986 §3.1, two characters or more so that a Windows drive letter such as `C:\` is still a path), which covers URLs and ARNs, is not a file, nor is any ref in a document whose `generator.name` is `scoutsuite-to-hdf`. These are skipped and counted.

  The rule is the same on every operating system and in both languages: it never asks the host how to read a path.
- **Code Quality needs a file and a line.** Its locations follow SAST's rule above, by the owner's choice, since GitLab links a Code Quality path from the repository root as well. Code Quality also needs a line: GitLab requires `lines.begin`, and the finding is skipped rather than pinned to a line HDF does not record.
- **Dependency Scanning needs a manifest in the repository.** A GitLab-origin finding restores its location from its record (Decision 5). Otherwise one finding is written per `affectedPackages[]` entry with a `name` and `version` and per `locations[]` entry of that package whose `context` is `sourceTree` (hdf-libs-63vo5), its `path` written as a repository path by SAST's rule above. When an importer de-duplicates a package, it keeps every location in first-seen order, by the owner's choice, so no place the package was found is lost. A `containerImage` location is a path inside an image, such as trivy's or NeuVector's, and is never written as a manifest; a package with no `sourceTree` location is skipped and counted. The CLI help says so. `gitlab-vulnerabilities-to-hdf` fills `affectedPackages` for a Vulnerability Report's Dependency Scanning findings from `location.dependency` and `location.file`, by the ecosystem rule under Consequences; the GraphQL API names no package manager, so the manifest's name decides. A dependency GitLab found without a manifest is reported at `file: "."`, which names no ecosystem, so it gets no package and the reader counts it in a warning of its own rather than writing a placeholder path, by the owner's choice (2026-12-21).
- **Container Scanning needs an image, an operating system and a package.** A GitLab-origin finding restores its location from its record. Otherwise: the image is the document's only `containerImage` component, or, with several, the one whose `baselineRefs` names the finding's baseline; `operating_system` is that component's `osName` and `osVersion` joined by `:`, the form GitLab's premade report uses; and one finding is written per `affectedPackages[]` entry with a `name` and `version`. A missing image, an ambiguous one, a missing `osName` or `osVersion`, or a package with no version is skipped, never filled with a placeholder. A repeated `affectedPackages[]` entry would give the same id and is written once. For the operating-system package types `apk`, `deb` and `rpm`, the package is the purl's name without its namespace, as GitLab's own premade report writes it (`glibc`, not `alpine/glibc`), by the owner's choice; other types keep the namespace until a source shows GitLab's form.

A requirement with an empty `id`, which HDF admits, cannot give the identifier and `check_name` every target requires, so its findings are skipped and counted rather than failing the report. The skipped and omitted findings are counted by reason in one warning on stderr, and never written with an invalid location.

**An empty report is not an all-clear.** GitLab reads a report with no findings as nothing found. When the export writes none, but failed findings that no override cleared could not be written, the report is still written, valid and empty, and the export says so: `EmptyReportError` in Go and TypeScript, and in the CLI exit status 3, the existing partial-output code, with the reason on stderr. A finding an override cleared is no such case, since the authorization record has accepted it. The owner chose this over a louder warning alone (2026-12-21), after testing showed 211 failed requirements exported as an empty report that converted back to one `passed` requirement.

### 3. All baselines in one report by default, `--baseline` to pick one

Outside InSpec, a document has several baselines when one tool's findings are split by target or by standard, not because several tools ran: ZAP splits by site, Nessus by host, ASFF by standard, and Prisma, Conveyor and Ion Channel each split their own output. A SARIF file with several runs gets one baseline per run, and those runs can be different tools under one producer (Microsoft Security DevOps runs credscan and checkov). In every case the document-level `tool` names the producer, so one report covering every baseline under that scanner is accurate. That is the default. `--baseline <name>` exports one baseline alone.

The exception is a document that records each baseline's GitLab report type. `gitlab-vulnerabilities-to-hdf` writes one baseline per report type and records it in the baseline's `extensions.passthrough.gitlab.reportType`, as GitLab's API spells it (`DEPENDENCY_SCANNING`). Each exporter then takes only the baselines of its own type, and those that record none, and names the others in a warning, so `--to gitlab-sast` no longer writes Dependency Scanning or Secret Detection findings as SAST. `--baseline` still takes the named baseline whatever its type. Code Quality is no GitLab security report type and takes every baseline.

This replaces #678's "one report per baseline", which would need one output file per baseline from a command that writes one file. Several input documents are out of scope: they can name different tools, and a GitLab report has one scanner.

### 4. Security report fields

| GitLab field | From HDF |
|---|---|
| `id` | the GitLab-origin record's `id` (Decision 5); otherwise a name-based UUIDv8 (RFC 9562 Appendix B.2: SHA-256 over the URL namespace, since UUIDv5's SHA-1 is a weak hash the repo's gosec gate rejects) of `https://mitre.github.io/hdf-libs/gitlab-report-id/` followed by the baseline name, requirement id, file as written (Decision 2), line and, when the location carries one, end line and, for Dependency and Container Scanning, the image (Container Scanning only) and the package name and version, joined by NUL, so two packages at one location, or two ranges starting on one line, do not share an id |
| `name`, `description`, `solution` | requirement `title` (else its id); the `default` description; the `fix` description. GitLab caps `name` at 255 characters and `solution` at 7,000, so a longer value is cut there and ends in `…` |
| `severity` | Decision 6 |
| `identifiers[]` | the GitLab-origin record's identifiers; otherwise the requirement id first (type `hdf_requirement`, since GitLab treats the first identifier as primary), then each `cwe[]` entry (type `cwe`, value without the `CWE-` prefix) and each CVE id in `cvss[].source` (type `cve`) |
| `links[]` | the GitLab-origin record's `links` (Decision 5); otherwise one `{url}` per `refs[]` entry whose `url` the schema's `^(https?|ftp)://.+` pattern admits, in order and without repeats, omitted when there is none. HDF keeps no link name, so a derived link has none |
| `cvss_vectors[]` | the GitLab-origin record's `cvss_vectors`, vendor kept (Decision 5), when it carries any; otherwise each `cvss[].baseVector`. Either way, only the vectors the target version's pattern admits, read from the vendored schema itself (CVSS v2 and v3.x in every version, and v4.0 from 15.2.0), at most 10, and a derived vector has vendor `unknown`, the schema's own default: `cvss[].source` holds the CVE id the score belongs to, not who issued it |
| `flags[]` | the GitLab-origin record's `flags` (Decision 5), a scanner's own false-positive marks; then, for an HDF false positive, Decision 2's flag after them |
| `location` | Decision 2: `file`, `start_line` and `end_line` (from the carried region's `endLine`, `sarif-results` or `sarif-region`, omitted otherwise) for SAST; the record's location for a GitLab-origin Dependency Scanning finding, otherwise `file` from a `sourceTree` package location and `dependency` from the package (Decision 2); `image`, `operating_system` and `dependency` for Container Scanning, the package's name from its `purl`, else `name`, without the purl's namespace for `apk`, `deb` and `rpm` (Decision 2), with its `version` |
| `details["hdf"]` | Decision 5, only with `--gitlab-hdf-details` |
| `tracking` | not written (Decision 5) |
| `scan.type` | the target |
| `scan.scanner` | the document's `tool`, its provenance for the tool that produced the findings: `name`, `version`, and a lowercase-hyphenated `name` as `id`; `vendor.name` `MITRE`. With no `tool.name`, the HDF `generator` stands in, since it is the only producer the document names. With no `tool.version`, the version is the literal `unknown`, by the owner's choice: GitLab requires one, and `unknown` says HDF recorded none rather than inventing it. |
| `remediations[]` (report root) | Decision 5: each carried remediation whose `fixes[]` names a written finding by `id` or by the legacy `cve` key, verbatim; `[]` when a carried list has no match; nothing when none was carried |
| `dependency_files` (Dependency Scanning at 15.0.7 only) | the original list when `gitlab-to-hdf` carried it (Decision 5), otherwise `[]`, by the owner's choice: HDF does not record the package manager, which a purl cannot settle (yarn and npm share `pkg:npm`), and the schema admits an empty list. Omitted at 15.1.4 and 15.2.5. |
| `scan.analyzer` | the exporter, named the way HDF's own `generator` field names the converter that wrote a document: `id` `hdf`, `name` the exporter (`hdf-to-gitlab-sast`, `hdf-to-gitlab-dependency-scanning` or `hdf-to-gitlab-container-scanning`), `version` the hdf-libs version (`unknown` if none is set), `vendor.name` `MITRE` |
| `scan.start_time`, `end_time` | the earliest result `startTime` and the latest `startTime` plus `runTime`, in UTC without a zone, falling back to the document `timestamp`, and to HDF's own zero time (`0001-01-01T00:00:00`, what importers write when the source recorded none) when the document has neither, by the owner's choice; never the wall clock |

### 5. Round trip: GitLab fields from the raw record, HDF data in `details` on request

- **The GitLab record lives in `results[].rawSourceRecord`** (ADR-0017 §5), not `requirement.code`. `gitlab-to-hdf` moves it there: `content` the vulnerability as read, `encoding` `utf-8`, `mediaType` `application/json`, `pointer` `/vulnerabilities/<n>`, and `code` is no longer written. The reader also carries the report's `scan` object (scanner and analyzer with their vendors, start and end times, status, and `type`), its `dependency_files` and its `remediations` in `extensions.passthrough.gitlab`. It files the vulnerability's `solution` as the `fix` description, the remediation label the exporter writes `solution` from, not `check`, which in HDF is how to test for the issue.
- **Remediations are restored, never derived.** A carried remediation is written into a report of its own type when one of its `fixes[]` names a written finding by that finding's `id`, or exactly by the legacy `cve` compare key in the finding's own GitLab record (GitLab's deprecated `file:package:source:id`, not a CVE id), by the owner's choice. It is written as carried, `diff` included; no remediation is written otherwise, since HDF holds no patch. A carried list none of whose remediations match is written as `[]`, as GitLab's own Container Scanning report carries it. A match by `cve` alone lasts one trip, since the exporter does not write the deprecated `cve` back; a match by `id` lasts every trip.
- **A Container Scanning report's images are the document's components.** Each image a finding names becomes a `containerImage` component, in order of first mention. It gets `osName` and `osVersion` only when every finding on that image names the same `operating_system` and that value is exactly `name:version`, the inverse of the export rule, or a name and version split at the first space, as the current analyzer writes it (`debian 11.7`); with no image named, the scanner's component is kept. The reader does not fill `affectedPackages` for Container Scanning: HDF requires an ecosystem, and a Container Scanning location names none.
- **A record is GitLab-origin** when the document's `extensions.passthrough.gitlab.scan.type` names a security report type and the result carries a `rawSourceRecord`. The exporter restores `id`, `identifiers`, `links`, `flags`, `cvss_vectors`, `location`, `severity` and `details` (without a carried `details["hdf"]`) from it, and `scan.scanner`, `scan.analyzer` and the times from the passthrough; `scan.type` is always the target's. A record is restored only into a target of its own report type, since a SAST location is not a Container Scanning one. A record with no `name` whose title is still the reader's id fallback is written with no `name`, so GitLab titles the finding itself as it did.
- **`gitlab-vulnerabilities-to-hdf` documents are not GitLab-origin for this purpose.** Their record is a GraphQL `Vulnerability` node, not a report vulnerability, and they carry no `scan` passthrough, so they export through Decision 4's derived fields like any other HDF. Moving that importer's record out of `code` is the same ADR-0017 fix and belongs to its own card.
- **Documents written before this change**, with the record still in `code`, are not GitLab-origin either: the exporter does not read `code`.
- **HDF → GitLab → HDF, opt-in.** With `--gitlab-hdf-details`, the requirement's HDF data goes in one `details` entry, key `hdf`, of type `code` with `lang` `json` and `name` `HDF requirement`, on the **first** finding the requirement produces only. The reader attaches the requirement's other findings to it by their primary identifier: a finding with no `details["hdf"]` whose first identifier is of type `hdf_requirement`, with the id of a requirement restored earlier in the same report, belongs to that requirement and is not converted on its own, by the owner's choice. The exporter writes the requirement id as that identifier and its findings in document order, so the carrying finding always comes first; when two baselines share a requirement id, a finding belongs to the nearest earlier one. The fidelity count follows the same rule. Its value is the whole requirement as canonical JSON (keys sorted, compact). The whole requirement rather than only the fields GitLab lacks, because several GitLab fields hold a lossy form of an HDF one (`severity` of `impact`, a `name` capped at 255 characters of `title`). It is off by default for two measured reasons. Size: written on every finding, it took #689's build of a SpotBugs document from 76,032 to 1,156,754 bytes and a CodeQL one from 360,506 to 2,825,043, of which `details["hdf"]` was 82% and 84%. Exposure: GitLab renders it on the vulnerability page, and for TruffleHog that shows the key id, the AWS account and the IAM ARN. Without the flag, HDF → GitLab → HDF is lossy.
- **What the reader trusts.** A report is untrusted input. `gitlab-to-hdf` validates a `details["hdf"]` entry against `Evaluated_Requirement` first, and ignores it with a warning if it does not validate. A valid entry is restored, except that `statusOverrides` (impact overrides included, as `statusOverrides[].impact`), `disposition`, `effectiveStatus` and `effectiveImpact` are dropped and named in one warning, because an edited report could otherwise add a waiver that schema validation cannot catch. An override is a signed, attributed record in an HDF amendments document, not a field in a scan artifact. `--trust-report-overrides` keeps them, for a pipeline that produces and consumes its own artifacts.
- **`tracking` is not written.** Its only defined type is `source`, the schema lists no signature algorithms, and the calculator that fills it is confidential to GitLab (`doc/user/application_security/sast/_index.md`). GitLab already follows findings by location fingerprint and primary identifier (Context), so a value we invented would add nothing GitLab reads.
- **Code Quality is lossy.** It has no `details`, and the ADR does not invent a field for it.

### 6. Severity

The first that applies:

1. **An impact override in force:** the band of the effective impact.
2. **A GitLab-origin record:** the original severity.
3. **A structured `severity`:** that value.
4. **An unrated requirement** (`tags.severity_rating` = `unrated`, the marker importers set when the source gave no rating, with impact 0.5 as a placeholder): `Unknown`, by the owner's choice, so that nothing failed is dropped. `impact` itself is required, so this marker is how HDF says a requirement has none.
5. **Otherwise:** the bands of the shared `ImpactToSeverity` (≥0.9 `Critical`, ≥0.7 `High`, ≥0.4 `Medium`, >0 `Low`, 0 `Info`).

`gitlab-to-hdf` reads `Critical` 0.9, `High` 0.7, `Medium` 0.5, `Low` 0.3, `Info` 0.0, and `Unknown` 0.5 plus the unrated marker, so steps 4 and 5 invert it exactly for all six values.

For Code Quality the same five levels map one step down the scale: `Critical` → `blocker`, `High` → `critical`, `Medium` → `major`, `Low` → `minor`, and `Info` and `Unknown` → `info`.

### 7. Target schema version

The version is chosen the way the CLI already chooses an output schema version, with `format@version` (as `--to hdf@2` does), which reaches the converter through `OutputVersionSetter`: `--to gitlab-sast@15.2.5`, `--to gitlab-container-scanning@15.1.4`. The versions offered are 15.0.7, 15.1.4 and 15.2.5, the newest patch of each minor GitLab supports, and a bare `--to gitlab-sast` means **15.0.7**. The default is the oldest because every supported GitLab accepts it, while 15.1.x was refused by a GitLab 16 installation, and the fields this exporter writes exist unchanged in all three. Any other version is refused, naming the supported ones, before anything is written. Output is validated against the selected vendored schema before it is written.

### 8. Code Quality

| Field | From HDF |
|---|---|
| `description` | the result `message`, else the requirement `title` |
| `check_name` | the requirement id |
| `fingerprint` | SHA-256, lowercase hex, of baseline name, requirement id, path, description and occurrence, separated by NUL. The line is left out, so moving code does not make an issue look fixed and a new one appear. The occurrence is the issue's position, counting from 0 in document order, among the issues with the same baseline, requirement, path and description, so repeats in one file stay distinct. An issue identical to one already written, in path, lines and description, is written once |
| `severity` | Decision 6 |
| `location.path`, `lines.begin`, `lines.end` | file, line, and the carried `endLine` when present; a leading `./` is dropped, as GitLab's table asks. A location that is not a file is skipped (Decision 2) |

The format has no versions, so `--to gitlab-codequality@<version>` is refused.

With no published schema, output is checked against GitLab's documented field table, by the owner's choice: the five required fields, their types, the severity vocabulary and the single-array shape are asserted in code. No schema is written or vendored for it. The table was read from `doc/ci/testing/code_quality.md` at `gitlab-org/gitlab` commit `068a2f32905f215c0dfbaed6d94f706a1e92173d`, the last to change it as of 2026-12-09. Part 3's fixtures record that GitLab publishes no schema, citing that page and commit.

### 9. Answers to #678's open questions

1. **Several report types from one document: deferred.** Each target exports the whole document's failed requirements. Routing by a requirement tag would need a vocabulary no importer writes, and it can be added later as a flag without changing the default output.
2. **No impact: `Unknown`** (Decision 6).
3. **A Code Quality reader: deferred.** #678 asks for the round trip only for SAST and Dependency Scanning, and a reader written against a documentation table rather than a schema deserves its own card and real Code Quality fixtures.

### 10. Fixtures for the round trip

GitLab's own repository publishes complete reports that its QA suite uploads as report artifacts, in `qa/qa/ee/fixtures/secure_premade_reports/`:

- `gl-sast-report.json`: Brakeman 5.2.2, schema 15.1.4, 8 vulnerabilities, 5 with `end_line`, read at `gitlab-org/gitlab` commit `f916c76cb8e3ef17bb0b2ec08ea99f50e510143c`.
- `gl-dependency-scanning-report.json`: gemnasium 3.10.7, schema 15.0.0, 4 vulnerabilities, severities `High`, `Low` and `Unknown`, at the same commit.
- `gl-container-scanning-report.json`: Trivy 0.32.1 under GitLab Container Scanning 5.2.5, schema 15.0.0, 8 vulnerabilities, last changed in commit `3b34e2f1cd580ccc9bfd9b24c75bb038d18fe68f`; its first location is `glibc` `2.24-11+deb9u3` on `debian:9`.

They are the real anchor for part 2's round trip, in place of `gitlab-to-hdf/fixtures/input/minimal-sast.json`, whose origin is not established. Part 2 validates each against the version it declares and records the result in its provenance.

GitLab's analyzer repositories also publish `qa/expect/**/gl-*-report.json`. They were rejected because they are test expectations with ids, timestamps and versions masked as `:AUTO_SKIP:`, and they fail their own schema.

## Reviewer challenge points

- **The vendor is `MITRE`, on scanner and analyzer alike.** GitLab's own reports use `vendor` for the organization that packaged a tool into a report, not for the tool's author: Brakeman, Semgrep, Gemnasium and Trivy all carry `GitLab`. The scanner's name and version say which tool found the issues; the vendor says who produced the report, and that is MITRE's hdf-libs. `GitLab` would misattribute the report, and `Heimdall Data Format` names a format, not an organization. A GitLab-origin document restores its original scanner and analyzer, vendor included.
- **An omitted waiver looks fixed in GitLab** (Decision 2). The alternative, writing a waived finding as active, would report as open something the authorization record has accepted.
- **Dependency Scanning writes only repository manifests.** A package's `sourceTree` locations (hdf-libs-63vo5) are its manifests; an in-image path never is. Container Scanning is where most image package findings belong.
- **ScoutSuite is skipped by its generator.** Its configuration paths cannot be told from a file name by shape. A new importer that writes non-paths into `sourceLocation` must be added to that list or, better, stop doing so, since the schema defines the field as a file path.
- **Default 15.0.7.** The oldest supported version is the most widely accepted, at the cost of the newer optional fields, none of which this exporter writes.

## Alternatives Considered

### A: One target with a type flag (#678's Option A)

`--to gitlab --gitlab-report sast|dependency_scanning|codequality`. **Rejected by the owner:** the outputs are different documents, and one registration per output keeps fingerprints and `--help` listing honest.

### B: A `purl` requirement tag for the dependency package

Chosen first, on #678's premise that HDF had no structured field. **Rejected** once `affectedPackages[]` was found: a tag would duplicate a schema field that a dozen importers already fill and none of them write the tag.

### C: `details["hdf"]` on every finding, always

The first revision. **Rejected in review:** measured size and secret exposure (Decision 5), and on re-import it overrode GitLab's fields with values nothing vouched for.

### D: Omit every overridden requirement

The first revision. **Rejected in review:** a false positive vanished as if fixed although GitLab has a flag for it, and `hdf-to-sarif` already keeps them.

### E: Dependency Scanning from any importer's `sourceLocation`

**Rejected in review:** at the time no importer recorded a manifest, and trivy's `sourceLocation` is a path inside an image. Superseded by `Affected_Package.locations` (hdf-libs-63vo5), which records where a package was found and whether that is the source tree or an image.

### F: Secret Detection and DAST targets

**Deferred.** A Secret Detection location requires `commit.sha`, which HDF does not record. A DAST report requires `scan.scanned_resources`, the list of URLs scanned, which HDF does not record either, and its locations are URLs rather than files.

### G: Omit requirements with no impact

**Rejected:** a failed requirement would vanish from the report, which is worse than `Unknown`.

### H: Write a JSON Schema for Code Quality from GitLab's table

**Rejected:** CLAUDE.md forbids a schema nothing upstream vouches for. The documented fields are asserted in code instead.

## Consequences

**Easier:** HDF results from code scanners reach GitLab's MR widget and Vulnerability Report as SAST, image scans as Container Scanning, and a GitLab report survives a trip through HDF.

**Harder:** four exporters and a shared package in two languages; `gitlab-to-hdf` changes so that it writes `rawSourceRecord` instead of `code`, fills `affectedPackages` and `cvss[]`, carries the scan, and reads `details["hdf"]` back. Documents converted by an earlier `gitlab-to-hdf` export as non-GitLab-origin until they are converted again.

`affectedPackages` needs an `ecosystem` alongside name and version, and GitLab's `location.dependency` carries none. By the owner's choice the readers (`gitlab-to-hdf`, and `gitlab-vulnerabilities-to-hdf`, whose API names no package manager) take it from the report's `dependency_files[].package_manager` for that file when the report lists one (15.0.x): `yarn`, `npm` and `pnpm` → `npm`; `bundler` → `gem`; `pip`, `pipenv`, `poetry` and `setuptools` → `pypi`; `go` → `go`; `maven`, `gradle` and `sbt` → `maven`; `nuget` → `nuget`; `cargo` → `cargo`. Otherwise it uses a fixed table of well-known manifest names (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` → `npm`; `Gemfile.lock`, `gems.locked` → `gem`; `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `setup.py` → `pypi`; `go.mod`, `go.sum` → `go`; `pom.xml`, `build.gradle`, `build.gradle.kts`, `build.sbt`, `gradle.lockfile` → `maven`; `packages.lock.json` → `nuget`; `Cargo.lock` → `cargo`). Anything else, a bundled `.js` file or a `composer` or `conan` project, gets no `affectedPackages` entry rather than a guessed `generic`.

**Reversible?** Yes. Everything is additive. The one schema change, `Affected_Package.locations` (hdf-libs-63vo5), is an optional field, so existing documents stay valid.

## Implementation Plan

- **Part 1 (this card):** this ADR, and the vendored schemas: `hdf-converters/converters/hdf-to-gitlab-sast/schemas/` and `hdf-to-gitlab-dependency-scanning/schemas/`, versions 15.0.7, 15.1.4 and 15.2.5 at tags `v15.0.7` (`12d0c70e`), `v15.1.4` (`2338bb34`) and `v15.2.5` (`94999aa4`), with `provenance.json` and `provenance.txt`. The Container Scanning schemas, `hdf-to-gitlab-container-scanning/schemas/`, land with that exporter.
- **Part 2:** the shared security-report package and the SAST and Dependency Scanning exporters; the `gitlab-to-hdf` changes in Decision 5 and the `affectedPackages` fill; the premade reports from Decision 10 as fixtures, with their schemas vendored at their declared versions; and the round-trip, schema, golden and parity tests.
- **Part 2b:** the Container Scanning exporter and the reader's image components (hdf-libs-xp3ah.7).
- **Part 3:** the Code Quality exporter and its documented-field check.
- **Remediations** carried and restored (hdf-libs-xp3ah.9), and **`Affected_Package.locations`** with Dependency Scanning written from source-tree manifests (hdf-libs-63vo5).

## References

- GitHub #678
- [security-report-schemas](https://gitlab.com/gitlab-org/security-products/security-report-schemas) and the [`supported_versions` list](https://gitlab.com/gitlab-org/ruby/gems/gitlab-security_report_schemas/-/blob/main/supported_versions)
- [Security report validation](https://docs.gitlab.com/ee/user/application_security/detect/security_report_validation.html), [Security scanner integration](https://docs.gitlab.com/development/integrations/secure/) and [Code Quality report format](https://docs.gitlab.com/ci/testing/code_quality)
- [GitLab issue 468655](https://gitlab.com/gitlab-org/gitlab/-/issues/468655): a 15.1.0 report refused by GitLab 16
- ADR-0017 §5, raw source records
- ADR-0026, the format precedent
- hdf-libs-63vo5, a manifest for `Affected_Package`
